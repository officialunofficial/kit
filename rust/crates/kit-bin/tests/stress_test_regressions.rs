//! Regression tests for stress-test findings F-08, F-09, F-10, and F-13 (part 2).
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn kit_bin() -> &'static str {
    env!("CARGO_BIN_EXE_kit")
}

fn run_kit(cwd: &Path, xdg: &Path, args: &[&str]) -> Output {
    Command::new(kit_bin())
        .args(args)
        .current_dir(cwd)
        .env("XDG_CONFIG_HOME", xdg)
        .env("HOME", xdg)
        .output()
        .expect("spawn kit")
}

fn init_signed_repo(dir: &Path, xdg: &Path) {
    assert!(run_kit(dir, xdg, &["init"]).status.success());
    assert!(run_kit(dir, xdg, &["keygen"]).status.success());
    fs::write(dir.join("hello.txt"), b"hello world\n").unwrap();
    assert!(run_kit(dir, xdg, &["add", "hello.txt"]).status.success());
    let out = run_kit(dir, xdg, &["commit", "-m", "initial commit"]);
    assert!(
        out.status.success(),
        "commit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn f08_and_f09_clone_local_worktree_by_dot_kit_and_worktree_path() {
    let td = tempfile::tempdir().unwrap();
    let xdg = td.path().join("xdg");
    fs::create_dir_all(&xdg).unwrap();

    let src = td.path().join("src-repo");
    fs::create_dir_all(&src).unwrap();
    init_signed_repo(&src, &xdg);

    // Source is a local worktree without transport-format packmaps or packs.
    assert!(!src.join(".kit/packs").exists());
    assert!(!src.join(".kit/refs/kit/packmap").exists());
    let before_entries = list_tree_entries(&src.join(".kit"));

    // F-08: clone via `kit+file://<worktree>/.kit`
    let dest_dot_kit = td.path().join("clone-dot-kit");
    let url_dot_kit = format!("kit+file://{}", src.join(".kit").display());
    let out = run_kit(
        td.path(),
        &xdg,
        &["clone", &url_dot_kit, dest_dot_kit.to_str().unwrap()],
    );
    assert!(
        out.status.success(),
        "clone via .kit failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(dest_dot_kit.join("hello.txt")).unwrap(),
        "hello world\n"
    );

    // F-09: clone via `kit+file://<worktree>` (auto-discovers `.kit/`)
    let dest_wt = td.path().join("clone-worktree");
    let url_wt = format!("kit+file://{}", src.display());
    let out = run_kit(
        td.path(),
        &xdg,
        &["clone", &url_wt, dest_wt.to_str().unwrap()],
    );
    assert!(
        out.status.success(),
        "clone via worktree failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(dest_wt.join("hello.txt")).unwrap(),
        "hello world\n"
    );

    // Strictly read-only on source `.kit/`: no new files or directories created
    // (no `.kit/.kit/refs/.repo-id`, no `.lock`, no `packs/`, no `refs/kit/packmap/`).
    let after_entries = list_tree_entries(&src.join(".kit"));
    assert_eq!(
        before_entries, after_entries,
        "cloning a local worktree must not mutate or create any file under source .kit/"
    );

    // Cloning a read-only (`chmod -R a-w`) local worktree must also succeed.
    #[cfg(unix)]
    {
        set_tree_writable(&src, false);
        let dest_ro = td.path().join("clone-readonly");
        let out_ro = run_kit(
            td.path(),
            &xdg,
            &["clone", &url_wt, dest_ro.to_str().unwrap()],
        );
        // Restore write permissions before asserting so tempdir cleanup always succeeds.
        set_tree_writable(&src, true);
        assert!(
            out_ro.status.success(),
            "clone of read-only worktree failed: stderr={}",
            String::from_utf8_lossy(&out_ro.stderr)
        );
        assert_eq!(
            fs::read_to_string(dest_ro.join("hello.txt")).unwrap(),
            "hello world\n"
        );
    }
}

fn list_tree_entries(root: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            out.push(path.strip_prefix(root).unwrap().to_path_buf());
            if entry.file_type().unwrap().is_dir() {
                stack.push(path);
            }
        }
    }
    out.sort();
    out
}

#[cfg(unix)]
fn set_tree_writable(root: &Path, writable: bool) {
    use std::os::unix::fs::PermissionsExt;
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let meta = fs::symlink_metadata(&path).unwrap();
        if meta.is_dir() {
            if writable {
                let mut perms = meta.permissions();
                perms.set_mode(perms.mode() | 0o200);
                fs::set_permissions(&path, perms).unwrap();
            }
            for entry in fs::read_dir(&path).unwrap() {
                stack.push(entry.unwrap().path());
            }
            dirs.push(path);
        } else {
            files.push(path);
        }
    }
    for file in files {
        let meta = fs::symlink_metadata(&file).unwrap();
        let mut perms = meta.permissions();
        let mode = if writable {
            perms.mode() | 0o200
        } else {
            perms.mode() & !0o222
        };
        perms.set_mode(mode);
        fs::set_permissions(&file, perms).unwrap();
    }
    if !writable {
        // Remove write bits on directories bottom-up so traversal above succeeded.
        for dir in dirs.into_iter().rev() {
            let meta = fs::symlink_metadata(&dir).unwrap();
            let mut perms = meta.permissions();
            perms.set_mode(perms.mode() & !0o222);
            fs::set_permissions(&dir, perms).unwrap();
        }
    }
}

#[test]
fn f09_clone_non_store_directory_fails_with_clear_error_and_leaves_no_dest() {
    let td = tempfile::tempdir().unwrap();
    let xdg = td.path().join("xdg");
    fs::create_dir_all(&xdg).unwrap();

    let empty_dir = td.path().join("not-a-repo");
    fs::create_dir_all(&empty_dir).unwrap();
    let dest = td.path().join("should-not-exist");

    let url = format!("kit+file://{}", empty_dir.display());
    let out = run_kit(td.path(), &xdg, &["clone", &url, dest.to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "cloning non-repo dir must fail, stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("not a kit repository or remote store"),
        "expected clear error, got: {stderr}"
    );
    assert!(
        !dest.exists(),
        "failed clone must not leave an empty destination directory"
    );
}

#[test]
fn f10_keygen_outside_repo_refuses_without_creating_dot_kit() {
    let td = tempfile::tempdir().unwrap();
    let xdg = td.path().join("xdg");
    fs::create_dir_all(&xdg).unwrap();

    let uninit = td.path().join("uninitialized");
    fs::create_dir_all(&uninit).unwrap();

    let out = run_kit(&uninit, &xdg, &["keygen"]);
    assert!(
        !out.status.success(),
        "keygen outside repo must fail: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("not a kit repository"),
        "expected clear error, got: {stderr}"
    );
    assert!(
        !uninit.join(".kit").exists(),
        "keygen outside repo must not create .kit/"
    );

    // An external signing_key configured in user config (under $HOME) IS still allowed outside a repo.
    let ext_key = xdg.join("global.key");
    let cfg_dir = xdg.join("kit");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::write(
        cfg_dir.join("config"),
        format!("signing_key = {}\n", ext_key.display()),
    )
    .unwrap();
    let out = run_kit(&uninit, &xdg, &["keygen"]);
    assert!(
        out.status.success(),
        "keygen with external signing_key should succeed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(ext_key.is_file());
    assert!(!uninit.join(".kit").exists());
}

#[test]
fn f13_attest_predicate_file_canonicalizes_pretty_unsorted_json() {
    let td = tempfile::tempdir().unwrap();
    let xdg = td.path().join("xdg");
    fs::create_dir_all(&xdg).unwrap();

    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_signed_repo(&repo, &xdg);

    let pred = td.path().join("predicate.json");
    fs::write(
        &pred,
        b"{\n  \"z\": 1,\n  \"a\": {\n    \"y\": true,\n    \"x\": -0.0\n  }\n}\n",
    )
    .unwrap();

    let out = run_kit(
        &repo,
        &xdg,
        &[
            "attest",
            "--predicate-type",
            "https://example.com/test/v1",
            "--predicate-file",
            pred.to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "kit attest should canonicalize pretty JSON predicate: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Non-object JSON must still be rejected with a clear message.
    let bad_pred = td.path().join("bad.json");
    fs::write(&bad_pred, b"[1, 2, 3]\n").unwrap();
    let out = run_kit(
        &repo,
        &xdg,
        &[
            "attest",
            "--predicate-type",
            "https://example.com/test/v1",
            "--predicate-file",
            bad_pred.to_str().unwrap(),
        ],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("RFC 8785 JCS"),
        "expected updated JCS error message, got: {stderr}"
    );
}
