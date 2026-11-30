//! `kit remote compact` against a `kit+file://` remote: the pack chain of a
//! branch pushed one commit at a time becomes one node with one pack, the
//! head keeps its value, and clones and fetches before and after see the
//! same history.
#![allow(clippy::unwrap_used)] // unwrap is the assertion in test helpers

mod common;

use std::path::Path;

use common::Repo;
use kit_core::hash::Hash;
use kit_core::layout::RepoLayout;
use kit_core::protocol::{PackKey, Transport};
use kit_core::refs;
use kit_core::transfer::{self, PackListNode};
use kit_transport_file::FileTransport;

fn head_hash(dir: &Path) -> Hash {
    refs::read_ref(&RepoLayout::single(dir), "main")
        .unwrap()
        .unwrap()
}

fn chain(remote: &Path) -> Vec<PackListNode> {
    let tx = FileTransport::new(remote);
    let mut nodes = Vec::new();
    let mut cursor = tx.read_ref("refs/kit/packmap/main").unwrap();
    while let Some(key) = cursor {
        let bytes = tx
            .download_blob(&PackKey::from_hash(key), None, u64::MAX)
            .unwrap();
        let node = transfer::decode_packlist(&bytes).unwrap();
        cursor = node.prev;
        nodes.push(node);
    }
    nodes
}

#[test]
fn compact_merges_a_branch_chain_into_one_pack_and_clones_still_work() {
    let alice = Repo::new();
    let remote = tempfile::tempdir().unwrap();
    let url = format!("kit+file://{}", remote.path().display());
    alice.ok(&["remote", "add", &url]);
    for i in 0..5u32 {
        alice.commit_file("f.txt", i.to_string().as_bytes(), &format!("c{i}"));
        alice.ok(&["push"]);
    }
    let tip = head_hash(alice.path());
    assert_eq!(chain(remote.path()).len(), 5);

    // A clone taken before the merge.
    let dest = tempfile::tempdir().unwrap();
    let xdg = tempfile::tempdir().unwrap();
    assert!(
        common::kit(dest.path(), xdg.path(), &["clone", &url, "bob"])
            .status
            .success()
    );
    let bob = dest.path().join("bob");

    let out = alice.ok(&["remote", "compact"]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("main: merged 5 pack(s) in 5 node(s) into 1 pack(s)"),
        "{said}"
    );
    let nodes = chain(remote.path());
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].prev, None);
    assert_eq!(nodes[0].packs.len(), 1);
    assert_eq!(
        FileTransport::new(remote.path())
            .read_ref("refs/heads/main")
            .unwrap(),
        Some(tip)
    );

    // Nothing is left to merge.
    let out = alice.ok(&["remote", "compact", "default", "main"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("main: nothing to merge (1 pack(s))"));

    // A fresh clone gets the whole history from the merged pack.
    let dest2 = tempfile::tempdir().unwrap();
    assert!(
        common::kit(dest2.path(), xdg.path(), &["clone", &url, "carol"])
            .status
            .success()
    );
    let carol = dest2.path().join("carol");
    assert_eq!(head_hash(&carol), tip);
    assert_eq!(std::fs::read(carol.join("f.txt")).unwrap(), b"4");
    assert!(common::kit(&carol, xdg.path(), &["log"]).status.success());

    // A push after the merge appends, and the clone from before the merge
    // pulls it.
    alice.commit_file("f.txt", b"5", "c5");
    alice.ok(&["push"]);
    assert_eq!(chain(remote.path()).len(), 2);
    assert!(common::kit(&bob, xdg.path(), &["pull"]).status.success());
    assert_eq!(head_hash(&bob), head_hash(alice.path()));
    assert_eq!(std::fs::read(bob.join("f.txt")).unwrap(), b"5");
}

#[test]
fn compact_of_an_unknown_branch_fails() {
    let alice = Repo::new();
    let remote = tempfile::tempdir().unwrap();
    let url = format!("kit+file://{}", remote.path().display());
    alice.ok(&["remote", "add", &url]);
    alice.commit_file("f.txt", b"0", "c0");
    alice.ok(&["push"]);
    let out = alice.run(&["remote", "compact", "default", "nope"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("compact:"));
}
