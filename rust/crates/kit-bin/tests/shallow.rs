//! A shallow repository: the boundary record `.kit/shallow` and the
//! commands that stop at it (SPEC-SHALLOW §4 to §6).
//!
//! A test makes a repository shallow without a server, the way the record
//! allows: it writes the record, then runs `gc`, which keeps the history
//! only down to the record and drops what lies beyond it.
//! `ssh_shallow.rs` covers `clone --depth` over `kit serve`.
#![allow(clippy::unwrap_used)] // unwrap is the assertion in test helpers

mod common;

use std::process::Output;

use common::Repo;

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn rev(repo: &Repo, spec: &str) -> String {
    stdout(&repo.ok(&["rev-parse", spec])).trim().to_owned()
}

/// Write the record as `ids` in canonical order.
fn write_record(repo: &Repo, ids: &[&str]) {
    let mut ids: Vec<&str> = ids.to_vec();
    ids.sort_unstable();
    let body: String = ids.iter().flat_map(|id| [*id, "\n"]).collect();
    std::fs::write(repo.kit_dir().join("shallow"), body).unwrap();
}

/// Commits `c1` to `c5` on `main`, with the record at `c3` and the history
/// beyond it dropped. Returns the ids, oldest first.
fn shallow_at_c3() -> (Repo, Vec<String>) {
    let repo = Repo::new();
    for i in 1..=5 {
        repo.commit_file("f.txt", format!("{i}\n").as_bytes(), &format!("c{i}"));
    }
    let ids: Vec<String> = (1..=5)
        .map(|i| rev(&repo, &format!("HEAD~{}", 5 - i)))
        .collect();
    write_record(&repo, &[&ids[2]]);
    repo.ok(&["gc", "--grace-secs", "0"]);
    (repo, ids)
}

fn object_exists(repo: &Repo, id: &str) -> bool {
    repo.run(&["cat-file", "-t", id]).status.success()
}

#[test]
fn gc_drops_the_history_beyond_the_boundary_and_keeps_the_boundary() {
    let (repo, ids) = shallow_at_c3();
    assert!(!object_exists(&repo, &ids[0]), "c1 is beyond the boundary");
    assert!(!object_exists(&repo, &ids[1]), "c2 is beyond the boundary");
    for id in &ids[2..] {
        assert!(object_exists(&repo, id), "the window stays: {id}");
    }
    // The record stays as it was.
    let record = std::fs::read_to_string(repo.kit_dir().join("shallow")).unwrap();
    assert_eq!(record, format!("{}\n", ids[2]));
}

#[test]
fn log_and_rev_list_stop_at_the_boundary() {
    let (repo, ids) = shallow_at_c3();
    let subjects: Vec<String> = stdout(&repo.ok(&["log", "--oneline"]))
        .lines()
        .map(|l| l.split_once(' ').unwrap().1.to_owned())
        .collect();
    assert_eq!(subjects, ["c5", "c4", "c3"]);
    let listed: Vec<String> = stdout(&repo.ok(&["rev-list", "HEAD"]))
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(listed, [ids[4].clone(), ids[3].clone(), ids[2].clone()]);
    assert_eq!(
        stdout(&repo.ok(&["rev-list", "--count", "HEAD"])).trim(),
        "3"
    );
    let short: Vec<String> = stdout(&repo.ok(&["shortlog", "-s", "HEAD"]))
        .lines()
        .map(|l| l.trim().split('\t').next().unwrap().to_owned())
        .collect();
    assert_eq!(short, ["3"]);
}

#[test]
fn log_decorate_marks_the_boundary_grafted() {
    let (repo, _) = shallow_at_c3();
    let out = stdout(&repo.ok(&["log", "--oneline", "--decorate"]));
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert!(
        lines[2].contains("grafted") && lines[2].ends_with("c3"),
        "{out}"
    );
    assert!(
        !lines[0].contains("grafted") && !lines[1].contains("grafted"),
        "{out}"
    );
}

#[test]
fn closure_verify_accepts_the_window() {
    let (repo, _) = shallow_at_c3();
    let out = repo.run(&["closure", "verify", "HEAD", "--history"]);
    assert!(out.status.success(), "{}{}", stdout(&out), stderr(&out));
}

#[test]
fn closure_verify_refuses_a_record_that_names_a_whole_commit() {
    // c4's parent is present, so naming c4 breaks the record's rule that a
    // commit is in it exactly when a parent is missing.
    let (repo, ids) = shallow_at_c3();
    write_record(&repo, &[&ids[2], &ids[3]]);
    let out = repo.run(&["closure", "verify", "HEAD", "--history"]);
    assert_eq!(
        out.status.code(),
        Some(65),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    assert!(stdout(&out).contains(&ids[3]) || stderr(&out).contains(&ids[3]));
}

#[test]
fn a_merge_base_beyond_the_boundary_is_a_typed_error() {
    // c1 - c2 - c3 - c4 - c5 on main, s1 on side from c2. The windows are
    // c4..c5 and s1, so the merge base c2 is beyond the boundary.
    let repo = Repo::new();
    repo.commit_file("f.txt", b"1\n", "c1");
    repo.commit_file("f.txt", b"2\n", "c2");
    repo.ok(&["branch", "side"]);
    for i in 3..=5 {
        repo.commit_file("f.txt", format!("{i}\n").as_bytes(), &format!("c{i}"));
    }
    repo.ok(&["switch", "side"]);
    repo.commit_file("g.txt", b"s\n", "s1");
    repo.ok(&["switch", "main"]);
    let (c4, s1) = (rev(&repo, "main~1"), rev(&repo, "side"));
    write_record(&repo, &[&c4, &s1]);
    repo.ok(&["gc", "--grace-secs", "0"]);
    let head = rev(&repo, "HEAD");

    for args in [&["merge-base", "main", "side"][..], &["merge", "side"]] {
        let out = repo.run(args);
        assert!(!out.status.success(), "{args:?}: {}", stdout(&out));
        let err = stderr(&out);
        assert!(
            err.contains("the merge base is beyond the shallow boundary")
                && err.contains("kit fetch --deepen"),
            "{args:?}: {err}"
        );
    }
    assert_eq!(rev(&repo, "HEAD"), head, "the merge changed nothing");
}

#[test]
fn a_merge_base_inside_the_window_is_found() {
    let (repo, ids) = shallow_at_c3();
    repo.ok(&["update-ref", "refs/heads/side", &ids[3]]);
    assert_eq!(
        stdout(&repo.ok(&["merge-base", "main", "side"])).trim(),
        ids[3]
    );
}

#[test]
fn a_record_that_is_not_canonical_is_refused() {
    let (repo, ids) = shallow_at_c3();
    let (a, b) = if ids[2] < ids[3] {
        (&ids[3], &ids[2])
    } else {
        (&ids[2], &ids[3])
    };
    for body in [
        format!("{a}\n{b}\n"),
        format!("{b}\n{b}\n"),
        String::new(),
        format!("{}\n", b.to_uppercase()),
        b.clone(),
    ] {
        std::fs::write(repo.kit_dir().join("shallow"), &body).unwrap();
        let out = repo.run(&["log", "--oneline"]);
        assert!(!out.status.success(), "{body:?}: {}", stdout(&out));
        assert!(
            stderr(&out).contains("shallow"),
            "{body:?}: {}",
            stderr(&out)
        );
    }
}

#[test]
fn verify_checks_the_window_and_names_the_boundary() {
    let (repo, ids) = shallow_at_c3();
    let out = repo.run(&["verify", "HEAD"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("ok: signature valid"), "{text}");
    let boundary_line = text
        .lines()
        .find(|l| l.contains("shallow boundary"))
        .unwrap_or_else(|| panic!("one line names the boundary: {text}"));
    assert!(boundary_line.contains(&ids[2][..12]), "{boundary_line}");
    // Nothing beyond the boundary is called verified, unsigned or missing.
    for word in ["unsigned", "missing"] {
        assert!(!text.contains(word), "{text}");
    }
}

#[test]
fn verify_reports_complete_history_when_the_revision_reaches_no_boundary() {
    let repo = Repo::new();
    repo.commit_file("f.txt", b"one", "root");
    let root = rev(&repo, "HEAD");
    repo.commit_file("f.txt", b"two", "child");
    write_record(&repo, &[&rev(&repo, "HEAD")]);

    let text = stdout(&repo.ok(&["verify", &root]));
    assert!(text.lines().any(|line| line == "ok: history verified"));
    assert!(!text.contains("shallow"));
    let full = repo.run(&["verify", "--full", &root]);
    assert_eq!(full.status.code(), Some(65));
    assert!(stderr(&full).contains("--unshallow"));
}

#[test]
fn verify_full_fails_in_a_shallow_repository() {
    let (repo, _) = shallow_at_c3();
    let out = repo.run(&["verify", "--full", "HEAD"]);
    assert!(!out.status.success(), "--full needs the whole history");
    assert!(stderr(&out).contains("--unshallow"), "{}", stderr(&out));
}

#[test]
fn verify_full_checks_the_whole_history_of_a_full_repository() {
    let repo = Repo::new();
    for i in 1..=3 {
        repo.commit_file("f.txt", format!("{i}\n").as_bytes(), &format!("c{i}"));
    }
    let out = repo.run(&["verify", "--full", "HEAD"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("history verified"), "{text}");
    assert!(!text.contains("shallow"), "{text}");
}

/// Export translates the whole history from the roots, which a shallow
/// repository does not hold (SPEC-SHALLOW §10).
#[cfg(feature = "git-bridge")]
#[test]
fn git_export_refuses_a_shallow_repository() {
    let (repo, _) = shallow_at_c3();
    let root = tempfile::tempdir().unwrap();
    let mirror = root.path().join("mirror");
    let out = repo.run(&["git", "export", mirror.to_str().unwrap()]);
    assert!(!out.status.success(), "a shallow export must not run");
    assert!(stderr(&out).contains("shallow"), "{}", stderr(&out));
    assert!(
        !mirror.exists(),
        "the refusal comes before the mirror exists"
    );
}

#[test]
fn blame_credits_a_line_older_than_the_boundary_to_the_boundary_commit() {
    let repo = Repo::new();
    for i in 1..=5 {
        repo.commit_file("f.txt", format!("keep\n{i}\n").as_bytes(), &format!("c{i}"));
    }
    let ids: Vec<String> = (1..=5)
        .map(|i| rev(&repo, &format!("HEAD~{}", 5 - i)))
        .collect();
    write_record(&repo, &[&ids[2]]);
    repo.ok(&["gc", "--grace-secs", "0"]);
    let text = stdout(&repo.ok(&["blame", "f.txt"]));
    let first = text.lines().next().unwrap();
    assert!(first.starts_with(&ids[2][..12]), "{text}");
    assert!(
        text.lines().nth(1).unwrap().starts_with(&ids[4][..12]),
        "{text}"
    );
    let porcelain = stdout(&repo.ok(&["blame", "--porcelain", "f.txt"]));
    assert!(porcelain.lines().any(|l| l == "boundary"), "{porcelain}");
}

#[test]
fn rebase_inside_the_window_replays_the_branch() {
    let (repo, ids) = shallow_at_c3();
    repo.ok(&["switch", "-c", "topic", &ids[3]]);
    repo.commit_file("t.txt", b"t\n", "t1");
    repo.ok(&["rebase", "main"]);
    let log = stdout(&repo.ok(&["log", "--oneline"]));
    let subjects: Vec<&str> = log.lines().map(|l| l.split_once(' ').unwrap().1).collect();
    assert_eq!(subjects, ["t1", "c5", "c4", "c3"]);
}

#[test]
fn cherry_pick_inside_the_window_applies_the_commit() {
    let (repo, ids) = shallow_at_c3();
    repo.ok(&["switch", "-c", "topic", &ids[3]]);
    repo.commit_file("t.txt", b"t\n", "t1");
    let t1 = rev(&repo, "HEAD");
    repo.ok(&["switch", "main"]);
    repo.ok(&["cherry-pick", &t1]);
    assert_eq!(std::fs::read(repo.path().join("t.txt")).unwrap(), b"t\n");
}

#[test]
fn rebase_onto_a_base_beyond_the_boundary_is_a_typed_error() {
    let repo = Repo::new();
    for i in 1..=4 {
        repo.commit_file("f.txt", format!("{i}\n").as_bytes(), &format!("c{i}"));
    }
    let c2 = rev(&repo, "HEAD~2");
    let c3 = rev(&repo, "HEAD~1");
    repo.ok(&["switch", "-c", "side", &c2]);
    repo.commit_file("s.txt", b"s\n", "s1");
    let s1 = rev(&repo, "HEAD");
    write_record(&repo, &[&c3, &s1]);
    repo.ok(&["gc", "--grace-secs", "0"]);
    let out = repo.run(&["rebase", "main"]);
    assert!(!out.status.success(), "the base is beyond the boundary");
    assert!(
        stderr(&out).contains("beyond the shallow boundary"),
        "{}",
        stderr(&out)
    );
    assert_eq!(rev(&repo, "HEAD"), s1, "nothing moved");
}

/// The commit id that `kit bisect` printed for the next test.
fn candidate_in(text: &str) -> String {
    text.split_whitespace()
        .find(|w| w.len() >= 12 && w.chars().all(|c| c.is_ascii_hexdigit()))
        .expect("bisect names a commit to test")
        .to_owned()
}

#[test]
fn bisect_inside_the_window_finds_the_first_bad_commit() {
    let (repo, ids) = shallow_at_c3();
    repo.ok(&["bisect", "start"]);
    repo.ok(&["bisect", "bad"]);
    let out = repo.ok(&["bisect", "good", &ids[2]]);
    let text = format!("{}{}", stdout(&out), stderr(&out));
    assert!(!text.contains("not found"), "{text}");
    // c4 and c5 are left; bisect prints the commit to test, and marking
    // each one bad leads to c4.
    let mut answer = text;
    for _ in 0..3 {
        let candidate = candidate_in(&answer);
        let out = repo.ok(&["bisect", "bad", &candidate]);
        answer = format!("{}{}", stdout(&out), stderr(&out));
        if answer.contains("first bad commit") {
            break;
        }
    }
    assert!(answer.contains("first bad commit"), "{answer}");
    assert!(answer.contains(&ids[3][..7]), "{answer}");
}

#[test]
fn bisect_that_needs_a_commit_beyond_the_boundary_is_a_typed_error() {
    let repo = Repo::new();
    for i in 1..=4 {
        repo.commit_file("f.txt", format!("{i}\n").as_bytes(), &format!("c{i}"));
    }
    let c2 = rev(&repo, "HEAD~2");
    let c3 = rev(&repo, "HEAD~1");
    repo.ok(&["switch", "-c", "side", &c2]);
    repo.commit_file("s.txt", b"s\n", "s1");
    let s1 = rev(&repo, "HEAD");
    repo.ok(&["switch", "main"]);
    write_record(&repo, &[&c3, &s1]);
    repo.ok(&["gc", "--grace-secs", "0"]);
    repo.ok(&["bisect", "start"]);
    repo.ok(&["bisect", "bad"]);
    let out = repo.run(&["bisect", "good", &s1]);
    assert!(
        !out.status.success(),
        "the range reaches beyond the boundary"
    );
    assert!(
        stderr(&out).contains("beyond the shallow boundary"),
        "{}",
        stderr(&out)
    );
}
