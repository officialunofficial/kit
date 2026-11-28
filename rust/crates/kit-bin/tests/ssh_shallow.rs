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
