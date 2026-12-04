//! Merging a branch's pack chain (SPEC-TRANSPORT §7.4).
//!
//! Every test checks what a reader relies on: whenever the head resolves to
//! `T`, the packmap chain rebuilds the closure of `T`, and a merged chain holds
//! exactly the objects of the chain it replaced.

use super::merge::{MergeReport, merge_chain};
use super::rebaseline_tests::{
    HEAD, Remote, chain, commit, push, push_at, rebuilds, remote_of, store,
};
use super::{PushContext, PushError};
use crate::TransportSource;
use crate::observer::NoopObserver;
use crate::packmap::packmap_ref;
use kit_core::hash::Hash;
use kit_core::pack::PackReader;
use kit_core::protocol::{PackKey, Transport};
use kit_core::refs::RefWriteCondition;
use kit_core::store::ObjectStore;
use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

const KINDS: [&str; 3] = ["ordered", "serialized", "atomic"];

/// Merge `main` on `remote`, reading objects through `store`.
fn merge(remote: &Remote<'_>, store: &ObjectStore) -> Result<(MergeReport, Vec<Hash>), PushError> {
    let source = TransportSource::new(remote);
    let tx = PushContext::new(&source, &NoopObserver, store);
    merge_chain(&tx, store, "main")
}

/// Every object the packs of `main`'s chain hold.
fn objects(remote: &Remote<'_>) -> BTreeSet<Hash> {
    let (_dir, scratch) = store();
    let mut out = BTreeSet::new();
    let mut nodes = chain(remote);
    nodes.reverse();
    for key in nodes.iter().flat_map(|node| &node.packs) {
        let bytes = remote
            .download_blob(&PackKey::from_hash(*key), None, u64::MAX)
            .unwrap();
        out.extend(PackReader::read(&bytes, &scratch).unwrap().stored);
    }
    out
}

/// A history of `n` commits that each change one large file a little, pushed
/// one commit at a time with no re-baseline, so each push is one node whose
/// pack holds a delta. Returns the commits, oldest first.
fn history(remote: &Remote<'_>, store: &ObjectStore, n: u8) -> Vec<Hash> {
    let mut commits = Vec::new();
    let mut body = String::new();
    for i in 0..20_000u32 {
        body.push_str("line ");
        body.push_str(&i.to_string());
        body.push('\n');
    }
    for i in 0..n {
        let big = format!("{body}edit {i}\n");
        let parents: Vec<Hash> = commits.last().copied().into_iter().collect();
        let c = commit(
            store,
            &[("big", &big), ("small", &format!("v{i}"))],
            &parents,
            i,
        );
        let condition = parents
            .first()
            .map_or(RefWriteCondition::Missing, |p| RefWriteCondition::Match(*p));
        push_at(remote, store, c, condition, 0).unwrap();
        commits.push(c);
    }
    commits
}

/// A merge replaces a chain of one node per push with one node with no
/// predecessor. Its packs hold exactly the objects of the old chain, the head
/// keeps its value, and the chain rebuilds every commit of the history.
#[test]
fn a_merge_keeps_exactly_the_objects_of_the_chain_in_one_node() {
    for kind in KINDS {
        let (_dir, store) = store();
        let remote = remote_of(kind);
        let commits = history(&remote, &store, 6);
        let before = objects(&remote);
        assert_eq!(chain(&remote).len(), 6, "{kind}");

        let (report, merged) = merge(&remote, &store).unwrap();

        assert!(report.merged, "{kind}");
        assert_eq!((report.nodes_before, report.packs_before), (6, 6), "{kind}");
        let nodes = chain(&remote);
        assert_eq!(nodes.len(), 1, "{kind}");
        assert_eq!(nodes[0].prev, None, "{kind}");
        assert_eq!(nodes[0].packs, merged, "{kind}");
        assert_eq!(merged.len(), 1, "{kind}");
        assert_eq!(report.packs_after, 1, "{kind}");
        assert_eq!(objects(&remote), before, "{kind}");
        assert_eq!(
            remote.read_ref(HEAD).unwrap(),
            commits.last().copied(),
            "{kind}"
        );
        for c in &commits {
            assert!(rebuilds(&remote, *c), "{kind}");
        }
    }
}

/// The merged pack keeps the small edits as deltas, so it is far smaller
/// than the history sent whole.
#[test]
fn a_merge_keeps_deltas_over_earlier_objects() {
    let (_dir, store) = store();
    let remote = Remote::new();
    history(&remote, &store, 6);
    let sent: u64 = chain(&remote)
        .iter()
        .flat_map(|node| &node.packs)
        .map(|key| {
            remote
                .download_blob(&PackKey::from_hash(*key), None, u64::MAX)
                .unwrap()
                .len() as u64
        })
        .sum();
    let (_, merged) = merge(&remote, &store).unwrap();
    let bytes = remote
        .download_blob(&PackKey::from_hash(merged[0]), None, u64::MAX)
        .unwrap();
    let (_d, fresh) = super::rebaseline_tests::store();
    let report = PackReader::read(&bytes, &fresh).unwrap();
    assert!(report.delta_count >= 5, "{report:?}");
    assert!((bytes.len() as u64) < sent * 2, "{} vs {sent}", bytes.len());
}

/// A chain of one node that lists one pack has nothing to merge: no upload
/// and no write.
#[test]
fn a_chain_of_one_pack_is_left_alone() {
    let (_dir, store) = store();
    let remote = Remote::new();
    let c = commit(&store, &[("a", "one")], &[], 0);
    push(&remote, &store, c, RefWriteCondition::Missing).unwrap();
    let node = remote.read_ref(&packmap_ref("main")).unwrap();
    let uploads = remote.uploads.load(Ordering::SeqCst);
    let (report, merged) = merge(&remote, &store).unwrap();
    assert!(!report.merged);
    assert!(merged.is_empty());
    assert_eq!(remote.read_ref(&packmap_ref("main")).unwrap(), node);
    assert_eq!(remote.uploads.load(Ordering::SeqCst), uploads);
}

/// A merge after a merge has nothing left to do.
#[test]
fn a_merged_chain_is_not_merged_again() {
    let (_dir, store) = store();
    let remote = Remote::new();
    history(&remote, &store, 3);
    assert!(merge(&remote, &store).unwrap().0.merged);
    let node = remote.read_ref(&packmap_ref("main")).unwrap();
    assert!(!merge(&remote, &store).unwrap().0.merged);
    assert_eq!(remote.read_ref(&packmap_ref("main")).unwrap(), node);
}

/// A push that lands while the merge runs moves the chain head, so the
/// merge's write loses and the merge reads the chain again. The final chain
/// holds the pushed commit too, every head rebuilds, and a push after the
/// merge appends to the merged chain.
#[test]
fn a_push_during_the_merge_is_kept() {
    for kind in KINDS {
        let (_dir, store) = store();
        let remote = remote_of(kind);
        let commits = history(&remote, &store, 4);
        let tip = *commits.last().unwrap();
        let racer = commit(&store, &[("big", "raced"), ("small", "r")], &[tip], 40);
        let racer_store = &store;
        remote.before_advance(move |r: &Remote<'_>| {
            push_at(r, racer_store, racer, RefWriteCondition::Match(tip), 0).unwrap();
        });

        let (report, _) = merge(&remote, &store).unwrap();

        assert!(report.merged, "{kind}");
        assert_eq!(
            report.packs_before, 5,
            "{kind}: the second attempt saw the push"
        );
        assert_eq!(remote.read_ref(HEAD).unwrap(), Some(racer), "{kind}");
        assert_eq!(chain(&remote).len(), 1, "{kind}");
        for c in commits.iter().chain([&racer]) {
            assert!(rebuilds(&remote, *c), "{kind}");
        }
        let next = commit(&store, &[("big", "after"), ("small", "n")], &[racer], 41);
        push_at(&remote, &store, next, RefWriteCondition::Match(racer), 0).unwrap();
        let nodes = chain(&remote);
        assert_eq!(nodes.len(), 2, "{kind}");
        assert!(rebuilds(&remote, next), "{kind}");
    }
}

/// A head that moves alone while the merge runs (a push whose packs the
/// chain already listed) fails the merge's head condition. The merge reads
/// the head again and publishes, and the chain still rebuilds every head.
#[test]
fn a_head_that_moves_alone_during_the_merge_is_read_again() {
    let (_dir, store) = store();
    let remote = remote_of("ordered");
    let commits = history(&remote, &store, 3);
    let back = commits[1];
    remote.before_advance(move |r: &Remote<'_>| {
        r.inner
            .update_ref(HEAD, RefWriteCondition::Any, &back)
            .unwrap();
    });
    let (report, _) = merge(&remote, &store).unwrap();
    assert!(report.merged);
    assert_eq!(remote.read_ref(HEAD).unwrap(), Some(back));
    for c in &commits {
        assert!(rebuilds(&remote, *c));
    }
}

/// The objects a merge stores locally on the way are ones the chain holds,
/// and the merge can run from a store that lacks them all.
#[test]
fn a_merge_from_an_empty_store_downloads_what_it_needs() {
    let (_dir, store) = store();
    let remote = Remote::new();
    let commits = history(&remote, &store, 4);
    let (_d, empty) = super::rebaseline_tests::store();
    let (report, _) = merge(&remote, &empty).unwrap();
    assert!(report.merged);
    for c in &commits {
        assert!(rebuilds(&remote, *c));
        assert!(empty.contains(c));
    }
}

/// A push that has written its packmap but not yet its head, as on an ordered
/// advance between the two writes, leaves the head where the merge read it.
/// Only the packmap condition stops the merge from replacing that packmap
/// with a chain that lacks the push's packs; the merge reads it again, so
/// when the push's head write lands, the chain rebuilds the new head.
#[test]
fn a_push_between_its_two_writes_is_kept() {
    for kind in KINDS {
        let (_dir, store) = store();
        let remote = remote_of(kind);
        let commits = history(&remote, &store, 3);
        let tip = *commits.last().unwrap();
        let racer = commit(&store, &[("big", "raced"), ("small", "r")], &[tip], 40);
        let racer_store = &store;
        remote.before_advance(move |r: &Remote<'_>| {
            r.crash.store(true, Ordering::SeqCst);
            assert!(push_at(r, racer_store, racer, RefWriteCondition::Match(tip), 0).is_err());
        });

        merge(&remote, &store).unwrap();

        assert_eq!(remote.read_ref(HEAD).unwrap(), Some(tip), "{kind}");
        remote
            .inner
            .update_ref(HEAD, RefWriteCondition::Match(tip), &racer)
            .unwrap();
        for c in commits.iter().chain([&racer]) {
            assert!(rebuilds(&remote, *c), "{kind}");
        }
    }
}
