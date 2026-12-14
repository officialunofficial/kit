//! `kit clone --depth`, `kit fetch --deepen` and `--unshallow`, and
//! `kit rev-parse --is-shallow-repository`, over a real `kit serve`
//! (SPEC-SHALLOW §8.4).
//!
//! A `/bin/sh` stand-in for `ssh` passes the conversation to
//! `kit serve <path>`, so the real binary talks to the real server.
#![allow(clippy::unwrap_used)] // unwrap is the assertion in test helpers
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn kit_bin() -> &'static str {
    env!("CARGO_BIN_EXE_kit")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn ok(out: &Output, what: &str) {
    assert!(out.status.success(), "{what}: {}", stderr(out));
}

/// An `ssh` stand-in that runs `kit serve <path>` from its arguments.
fn write_ssh_wrapper(dir: &Path) -> PathBuf {
    let wrapper = dir.join("fake_ssh.sh");
    let script = r#"#!/bin/sh
set -eu
found=0
path=""
for a in "$@"; do
  if [ "$found" = 2 ]; then
    path="$a"
    break
  fi
  if [ "$found" = 1 ] && [ "$a" = serve ]; then
    found=2
    continue
  fi
  if [ "$a" = kit ]; then
    found=1
  fi
done
exec "$KIT_SSH_TARGET_BIN" serve "$path"
"#;
    fs::write(&wrapper, script).unwrap();
    let mut perms = fs::metadata(&wrapper).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&wrapper, perms).unwrap();
    wrapper
}

/// A source repository with `c1` to `c3` on `main`, pushed to a served
/// remote.
struct Fixture {
    work: tempfile::TempDir,
    xdg: tempfile::TempDir,
    wrapper: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let work = tempfile::tempdir().unwrap();
        let xdg = tempfile::tempdir().unwrap();
        let wrapper = write_ssh_wrapper(work.path());
        let fx = Self { work, xdg, wrapper };
        for dir in [fx.source(), fx.remote()] {
            fs::create_dir_all(&dir).unwrap();
            ok(&fx.run(&dir, &["init"]), "init");
        }
        ok(&fx.run(&fx.source(), &["keygen"]), "keygen");
        for i in 1..=3 {
            fx.commit(i);
        }
        let url = format!("kit+file://{}", fx.remote().display());
        ok(
            &fx.run(&fx.source(), &["remote", "add", "origin", &url]),
            "remote add",
        );
        ok(&fx.run(&fx.source(), &["push", "origin"]), "push");
        fx
    }

    fn source(&self) -> PathBuf {
        self.work.path().join("source")
    }

    fn remote(&self) -> PathBuf {
        self.work.path().join("remote")
    }

    fn clone_dir(&self) -> PathBuf {
        self.work.path().join("clone")
    }

    fn url(&self) -> String {
        format!("kit+ssh://e2e@localhost{}", self.remote().display())
    }

    fn commit(&self, i: usize) {
        let source = self.source();
        fs::write(source.join("f.txt"), format!("{i}\n")).unwrap();
        ok(&self.run(&source, &["add", "."]), "add");
        ok(
            &self.run(&source, &["commit", "-m", &format!("c{i}")]),
            "commit",
        );
    }

    /// Run `kit <args>` in `cwd`, isolated from the developer's environment,
    /// with `ssh` replaced by the stand-in.
    fn run(&self, cwd: &Path, args: &[&str]) -> Output {
        Command::new(kit_bin())
            .args(args)
            .current_dir(cwd)
            .env("XDG_CONFIG_HOME", self.xdg.path())
            .env("HOME", self.xdg.path())
            .env("EDITOR", "true")
            .env("VISUAL", "true")
            .env("KIT_SSH_PROGRAM", &self.wrapper)
            .env("KIT_SSH_TARGET_BIN", kit_bin())
            .stdin(Stdio::null())
            .output()
            .expect("spawn kit")
    }

    fn shallow_clone(&self, depth: &str) -> Output {
        self.run(
            self.work.path(),
            &[
                "clone",
                "--depth",
                depth,
                &self.url(),
                self.clone_dir().to_str().unwrap(),
            ],
        )
    }

    fn subjects(&self) -> Vec<String> {
        let out = self.run(&self.clone_dir(), &["log", "--oneline"]);
        ok(&out, "log");
        stdout(&out)
            .lines()
            .map(|l| l.split_once(' ').unwrap().1.to_owned())
            .collect()
    }

    fn is_shallow(&self, dir: &Path) -> String {
        let out = self.run(dir, &["rev-parse", "--is-shallow-repository"]);
        ok(&out, "rev-parse --is-shallow-repository");
        stdout(&out).trim().to_owned()
    }
}

#[test]
fn a_clone_with_a_depth_holds_the_last_commits() {
    let fx = Fixture::new();
    ok(&fx.shallow_clone("1"), "clone --depth 1");
    assert_eq!(fx.is_shallow(&fx.clone_dir()), "true");
    assert_eq!(fx.subjects(), ["c3"]);
    assert_eq!(fs::read(fx.clone_dir().join("f.txt")).unwrap(), b"3\n");
    assert_eq!(fx.is_shallow(&fx.source()), "false");
}

#[test]
fn a_deepen_and_an_unshallow_fill_the_history() {
    let fx = Fixture::new();
    ok(&fx.shallow_clone("1"), "clone --depth 1");
    let verify = || fx.run(&fx.clone_dir(), &["verify", "--full", "HEAD"]);
    let out = verify();
    assert!(!out.status.success(), "--full needs the whole history");
    assert!(stderr(&out).contains("--unshallow"), "{}", stderr(&out));
    ok(
        &fx.run(&fx.clone_dir(), &["fetch", "--deepen", "1"]),
        "fetch --deepen 1",
    );
    assert_eq!(fx.subjects(), ["c3", "c2"]);
    assert_eq!(fx.is_shallow(&fx.clone_dir()), "true");

    ok(
        &fx.run(&fx.clone_dir(), &["fetch", "--unshallow"]),
        "fetch --unshallow",
    );
    assert_eq!(fx.subjects(), ["c3", "c2", "c1"]);
    assert_eq!(fx.is_shallow(&fx.clone_dir()), "false");
    assert!(!fx.clone_dir().join(".kit/shallow").exists());
    ok(&verify(), "verify --full HEAD after unshallow");

    let out = fx.run(&fx.clone_dir(), &["fetch", "--unshallow"]);
    assert!(!out.status.success(), "a full repository cannot unshallow");
    assert!(
        stderr(&out).contains("the repository is not shallow"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn a_plain_fetch_and_pull_keep_a_shallow_repository_shallow() {
    let fx = Fixture::new();
    ok(&fx.shallow_clone("2"), "clone --depth 2");
    fx.commit(4);
    ok(&fx.run(&fx.source(), &["push", "origin"]), "push");
    ok(&fx.run(&fx.clone_dir(), &["pull"]), "pull");
    assert_eq!(fs::read(fx.clone_dir().join("f.txt")).unwrap(), b"4\n");
    assert_eq!(fx.is_shallow(&fx.clone_dir()), "true");
    assert_eq!(fx.subjects(), ["c4", "c3", "c2"]);
}

#[test]
fn a_file_remote_refuses_a_depth() {
    let fx = Fixture::new();
    let url = format!("kit+file://{}", fx.remote().display());
    let out = fx.run(
        fx.work.path(),
        &[
            "clone",
            "--depth",
            "1",
            &url,
            fx.clone_dir().to_str().unwrap(),
        ],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("this remote cannot serve a shallow fetch"),
        "{}",
        stderr(&out)
    );
    assert!(!fx.clone_dir().join(".kit/shallow").exists());
}

#[test]
fn a_depth_of_zero_and_conflicting_flags_are_refused() {
    let fx = Fixture::new();
    // A value out of range is a data error, as for every flag.
    let out = fx.shallow_clone("0");
    assert_eq!(out.status.code(), Some(65), "{}", stderr(&out));
    let out = fx.run(&fx.source(), &["fetch", "--depth", "1", "--unshallow"]);
    assert_eq!(out.status.code(), Some(64), "{}", stderr(&out));
    let out = fx.run(&fx.source(), &["fetch", "--deepen", "1", "--depth", "2"]);
    assert_eq!(out.status.code(), Some(64), "{}", stderr(&out));
}

/// The subjects of `main` in a full clone of the served remote.
fn remote_subjects(fx: &Fixture) -> Vec<String> {
    let check = fx.work.path().join("check");
    ok(
        &fx.run(
            fx.work.path(),
            &["clone", &fx.url(), check.to_str().unwrap()],
        ),
        "full clone of the remote",
    );
    let out = fx.run(&check, &["log", "--oneline"]);
    ok(&out, "log");
    stdout(&out)
        .lines()
        .map(|l| l.split_once(' ').unwrap().1.to_owned())
        .collect()
}

/// Commit `name` with `body` in the shallow clone.
fn clone_commit(fx: &Fixture, body: &str, subject: &str) {
    let dir = fx.clone_dir();
    fs::write(dir.join("g.txt"), body).unwrap();
    ok(&fx.run(&dir, &["add", "."]), "add");
    ok(&fx.run(&dir, &["commit", "-m", subject]), "commit");
}

#[test]
fn a_push_from_a_shallow_clone_onto_its_own_window_lands() {
    let fx = Fixture::new();
    ok(&fx.shallow_clone("1"), "clone --depth 1");
    ok(&fx.run(&fx.clone_dir(), &["keygen"]), "keygen");
    clone_commit(&fx, "x\n", "x1");
    ok(&fx.run(&fx.clone_dir(), &["push"]), "push");
    // The remote still holds the whole history under the new commit.
    assert_eq!(remote_subjects(&fx), ["x1", "c3", "c2", "c1"]);
    assert_eq!(fx.is_shallow(&fx.clone_dir()), "true");
}

#[test]
fn a_forced_push_over_a_remote_that_moved_is_refused() {
    let fx = Fixture::new();
    ok(&fx.shallow_clone("1"), "clone --depth 1");
    ok(&fx.run(&fx.clone_dir(), &["keygen"]), "keygen");
    fx.commit(4);
    ok(&fx.run(&fx.source(), &["push", "origin"]), "push c4");
    clone_commit(&fx, "x\n", "x1");
    let out = fx.run(&fx.clone_dir(), &["push", "--force"]);
    assert!(!out.status.success(), "a forced push must not land");
    assert!(
        stderr(&out).contains("shallow"),
        "the refusal names the shallow boundary: {}",
        stderr(&out)
    );
    // The remote head did not move, and its history is whole.
    assert_eq!(remote_subjects(&fx), ["c4", "c3", "c2", "c1"]);
}

#[test]
fn a_push_of_a_new_branch_from_a_shallow_clone_is_refused() {
    let fx = Fixture::new();
    ok(&fx.shallow_clone("1"), "clone --depth 1");
    ok(&fx.run(&fx.clone_dir(), &["keygen"]), "keygen");
    ok(
        &fx.run(&fx.clone_dir(), &["switch", "-c", "topic"]),
        "switch -c",
    );
    clone_commit(&fx, "t\n", "t1");
    let out = fx.run(&fx.clone_dir(), &["push", "default", "topic"]);
    assert!(
        !out.status.success(),
        "a new branch has no remote head to check"
    );
    assert!(stderr(&out).contains("shallow"), "{}", stderr(&out));
}

/// Run `git <args>` in `cwd` with the host's configuration shut out.
fn git(fx: &Fixture, cwd: &Path, args: &[&str]) -> Output {
    let home = fx.xdg.path();
    Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home)
        .env("GIT_CONFIG_GLOBAL", home.join("gitconfig-absent"))
        .env("GIT_CONFIG_SYSTEM", home.join("gitconfig-system-absent"))
        .env("GIT_AUTHOR_NAME", "parity")
        .env("GIT_AUTHOR_EMAIL", "parity@example.com")
        .env("GIT_COMMITTER_NAME", "parity")
        .env("GIT_COMMITTER_EMAIL", "parity@example.com")
        .stdin(Stdio::null())
        .output()
        .expect("spawn git")
}

/// The subjects of `log --oneline --decorate`, sorted, and the sorted
/// subjects of the commits it marks `grafted`. Each subject is one word.
fn window_and_boundary(log: &str) -> (Vec<String>, Vec<String>) {
    let mut window = Vec::new();
    let mut boundary = Vec::new();
    for line in log.lines() {
        let subject = line.split_whitespace().last().unwrap().to_owned();
        if line.contains("grafted") {
            boundary.push(subject.clone());
        }
        window.push(subject);
    }
    window.sort();
    boundary.sort();
    (window, boundary)
}

/// A shallow clone holds the same commits as `git clone --depth` of the same
/// history, and marks the same boundary, at each depth. The history has a
/// side branch merged into `main`, so a depth counts along both parents.
#[test]
fn a_shallow_clone_holds_the_window_git_clone_depth_holds() {
    let probe = Command::new("git").arg("--version").output();
    if !probe.is_ok_and(|o| o.status.success()) {
        return;
    }
    let fx = Fixture::new();

    // kit: c1 c2 c3 are on main; side forks at c2.
    let source = fx.source();
    let kit_commit = |file: &str, subject: &str| {
        fs::write(source.join(file), format!("{subject}\n")).unwrap();
        ok(&fx.run(&source, &["add", "."]), "add");
        ok(&fx.run(&source, &["commit", "-m", subject]), "commit");
    };
    ok(
        &fx.run(&source, &["switch", "-c", "side", "HEAD~1"]),
        "switch",
    );
    kit_commit("s.txt", "s1");
    kit_commit("s.txt", "s2");
    ok(&fx.run(&source, &["switch", "main"]), "switch main");
    kit_commit("f.txt", "c4");
    ok(&fx.run(&source, &["merge", "-m", "m5", "side"]), "merge");
    kit_commit("f.txt", "c6");
    ok(&fx.run(&source, &["push", "origin"]), "push");

    // git: the same graph.
    let gsrc = fx.work.path().join("git-source");
    fs::create_dir_all(&gsrc).unwrap();
    ok(&git(&fx, &gsrc, &["init", "-q", "-b", "main"]), "git init");
    let git_commit = |file: &str, subject: &str| {
        fs::write(gsrc.join(file), format!("{subject}\n")).unwrap();
        ok(&git(&fx, &gsrc, &["add", "."]), "git add");
        ok(
            &git(&fx, &gsrc, &["commit", "-q", "-m", subject]),
            "git commit",
        );
    };
    for i in 1..=3 {
        git_commit("f.txt", &format!("c{i}"));
    }
    ok(
        &git(&fx, &gsrc, &["switch", "-q", "-c", "side", "HEAD~1"]),
        "git switch",
    );
    git_commit("s.txt", "s1");
    git_commit("s.txt", "s2");
    ok(
        &git(&fx, &gsrc, &["switch", "-q", "main"]),
        "git switch main",
    );
    git_commit("f.txt", "c4");
    ok(
        &git(&fx, &gsrc, &["merge", "-q", "--no-ff", "-m", "m5", "side"]),
        "git merge",
    );
    git_commit("f.txt", "c6");
    let gurl = format!("file://{}", gsrc.display());

    for depth in 1..=6 {
        let d = depth.to_string();
        let gclone = fx.work.path().join(format!("git-clone-{depth}"));
        ok(
            &git(
                &fx,
                fx.work.path(),
                &[
                    "clone",
                    "-q",
                    "--depth",
                    &d,
                    &gurl,
                    gclone.to_str().unwrap(),
                ],
            ),
            "git clone --depth",
        );
        let git_log = git(&fx, &gclone, &["log", "--oneline", "--decorate"]);
        ok(&git_log, "git log");

        let kclone = fx.work.path().join(format!("kit-clone-{depth}"));
        ok(
            &fx.run(
                fx.work.path(),
                &["clone", "--depth", &d, &fx.url(), kclone.to_str().unwrap()],
            ),
            "kit clone --depth",
        );
        let kit_log = fx.run(&kclone, &["log", "--oneline", "--decorate"]);
        ok(&kit_log, "kit log");

        // git also lists a root commit as shallow when the depth reaches
        // it; kit records only commits with a missing parent (SH2, SH4).
        let (git_window, mut git_boundary) = window_and_boundary(&stdout(&git_log));
        git_boundary.retain(|s| s != "c1");
        assert_eq!(
            window_and_boundary(&stdout(&kit_log)),
            (git_window, git_boundary),
            "depth {depth}\nkit:\n{}\ngit:\n{}",
            stdout(&kit_log),
            stdout(&git_log)
        );
    }
}
