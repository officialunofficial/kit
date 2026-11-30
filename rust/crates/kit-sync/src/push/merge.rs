//! Merge the packs of a branch's packmap chain into fewer packs
//! (SPEC-TRANSPORT §7.4).
//!
//! The merge reads the chain, downloads its packs, writes packs that hold
//! exactly their objects, and publishes one node with no predecessor that
//! lists the merged packs. The node write is conditioned on the chain head
//! the merge read; the branch head keeps its value. The new chain holds every
//! object the old one held, so it rebuilds every head the old one rebuilt.

use super::packmap::{PACKMAP_CAS_ATTEMPTS, probe_chain};
use super::{DEFAULT_PACK_PAYLOAD_CAP, PushContext, PushError, build_and_upload_packs};
use crate::packmap::{branch_head_ref, packmap_ref};
use crate::{Observer, RemoteSource, SourceError, SyncError, SyncEvent};
use kit_core::hash::Hash;
use kit_core::pack::{PackReader, PackSpool, pack_key};
use kit_core::protocol::{AdvanceOutcome, CommitOutcome, PACK_BODY_LIMIT, PackKey};
use kit_core::refs::RefWriteCondition;
use kit_core::store::ObjectStore;
use kit_core::transfer::{self, DeltaCandidate, PackPlan};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// What a merge of one branch's chain found and did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MergeReport {
    /// Nodes of the chain the merge read last.
    pub nodes_before: usize,
    /// Distinct packs that chain listed.
    pub packs_before: usize,
    /// Packs the branch's chain lists now: the merged packs, or the packs it
    /// listed before when the merge published nothing.
    pub packs_after: usize,
    /// Whether the merge published a new chain.
    pub merged: bool,
}

/// Merge the packs of `branch`'s chain on `source`, with the repository at
/// `dir` as the place the objects pass through. The packs the merge writes
/// are recorded as applied for `remote`, as a fetch records the packs it
/// applies, so a later fetch from here does not download them.
///
/// A chain of one node that lists at most one pack is left alone, and so is
/// one whose merge would list as many packs as it does now.
///
/// # Errors
/// The branch or its packmap is missing, the chain is invalid, a download,
/// upload or write fails, the merged packs need more upload tickets than one
/// advance carries, or a push moved the chain under every one of eight
/// attempts.
pub fn merge_branch_packs(
    dir: &Path,
    source: &dyn RemoteSource,
    remote: &str,
    branch: &str,
    observer: &dyn Observer<SyncEvent>,
) -> Result<MergeReport, PushError> {
    if !source.supports_push() {
        return Err(SourceError::ProtocolError.into());
    }
    let layout = kit_core::layout::discover(dir)?;
    let store = ObjectStore::open(&layout)?;
    let tx = PushContext::new(source, observer, &store);
    // Held while the merge reads objects back from the store: a gc that runs
    // meanwhile deletes nothing.
    let _prune_guard = store.prune_guard()?;
    let (report, merged) = merge_chain(&tx, &store, branch)?;
    if !merged.is_empty() {
        let mut applied =
            crate::applied_packs::AppliedPacks::load_or_empty(&layout, remote, observer);
        for key in merged {
            if let Err(error) = applied.record_applied(&PackKey::from_hash(key)) {
                observer.event(&SyncEvent::AppliedPacksPersistFailed {
                    remote: remote.to_owned(),
                    error: error.to_string(),
                });
            }
        }
        crate::fetch::persist_record(&mut applied, observer, remote);
    }
    Ok(report)
}

/// The id of every entry of a pack, in pack order, with the base of each
/// entry that is a delta.
type Entries = Vec<(Hash, Option<Hash>)>;

/// The merge driver: up to eight attempts, each from the chain it reads.
/// Returns the report and the keys of the packs it published.
pub(super) fn merge_chain(
    tx: &PushContext<'_>,
    store: &ObjectStore,
    branch: &str,
) -> Result<(MergeReport, Vec<Hash>), PushError> {
    let head_name = branch_head_ref(branch);
    let packmap_name = packmap_ref(branch);
    // Packs are immutable, so an attempt after a conflict downloads only
    // the packs the earlier attempts did not.
    let mut listed: HashMap<Hash, Entries> = HashMap::new();
    for _ in 0..PACKMAP_CAS_ATTEMPTS {
        if tx.observer.cancelled() {
            return Err(PushError::Sync(SyncError::Interrupted));
        }
        let Some(chain_head) = tx.read_ref(&packmap_name)? else {
            return Err(SyncError::PackmapMissing(branch.to_owned()).into());
        };
        let Some(head) = tx.read_ref(&head_name)? else {
            return Err(SyncError::PackmapMissing(branch.to_owned()).into());
        };
        let (nodes, packs) = probe_chain(tx, branch, chain_head)?;
        let mut distinct = HashSet::new();
        let packs: Vec<Hash> = packs.into_iter().filter(|k| distinct.insert(*k)).collect();
        let mut report = MergeReport {
            nodes_before: nodes,
            packs_before: packs.len(),
            packs_after: packs.len(),
            merged: false,
        };
        if nodes == 1 && packs.len() <= 1 {
            return Ok((report, Vec::new()));
        }
        for key in &packs {
            if !listed.contains_key(key) {
                let entries = download_entries(tx, store, *key, &head_name)?;
                listed.insert(*key, entries);
            }
        }
        let plan = merge_plan(tx, store, packs.iter().map(|key| &listed[key]))?;
        let limits = tx.upload_limits();
        let merged = build_and_upload_packs(
            tx,
            &head_name,
            store,
            plan,
            DEFAULT_PACK_PAYLOAD_CAP,
            limits,
        )?;
        if merged.len() >= packs.len() && nodes == 1 {
            return Ok((report, Vec::new()));
        }
        let bytes = transfer::encode_packlist(None, &merged)?;
        let node = pack_key(&bytes);
        tx.upload_blob(&bytes, &PackKey::from_hash(node), &head_name)
            .map_err(|error| super::repository_operation_error(tx, error))?;
        let commit_keys: Vec<PackKey> = merged
            .iter()
            .chain(std::iter::once(&node))
            .copied()
            .map(PackKey::from_hash)
            .collect();
        // The head is written with its own value: the write carries the
        // packmap's upload commitments on every transport, and changes
        // nothing a reader sees.
        let outcome = tx
            .advance_refs_committing(
                &head_name,
                RefWriteCondition::Match(head),
                &head,
                &packmap_name,
                RefWriteCondition::Match(chain_head),
                &node,
                &commit_keys,
            )
            .map_err(|error| super::repository_operation_error(tx, error))?;
        report.packs_after = merged.len();
        report.merged = true;
        match outcome {
            CommitOutcome::Advanced(AdvanceOutcome::Committed) => return Ok((report, merged)),
            CommitOutcome::Advanced(AdvanceOutcome::PackmapConflict) => {}
            // An ordered advance writes the packmap before it checks the
            // head, so the node may have landed; otherwise read and retry.
            CommitOutcome::Advanced(AdvanceOutcome::HeadConflict) => {
                if tx.read_ref(&packmap_name)? == Some(node) {
                    return Ok((report, merged));
                }
            }
            CommitOutcome::TicketRejected => return Err(PushError::TicketRejected),
            CommitOutcome::PacklistNotInRepository => {
                return Err(PushError::PacklistNotInRepository);
            }
            CommitOutcome::DeltaBaseUnavailable => return Err(PushError::DeltaBaseUnavailable),
            _ => return Err(PushError::from(SourceError::InvalidResponse)),
        }
    }
    Err(PushError::PackmapContended {
        branch: branch.to_owned(),
    })
}

/// Download pack `key`, check it against its key, store its objects, and
/// list its entries.
fn download_entries(
    tx: &PushContext<'_>,
    store: &ObjectStore,
    key: Hash,
    head_ref: &str,
) -> Result<Entries, PushError> {
    let key = PackKey::from_hash(key);
    let mut spool = PackSpool::create(&tx.spool_dir, PACK_BODY_LIMIT)?;
    tx.download_pack(&key, head_ref, &mut spool)
        .map_err(|error| super::repository_operation_error(tx, error))?;
    let pack = spool.finish(&key)?;
    let report = PackReader::read_verified_listing(&pack, store)?;
    let bases: HashMap<Hash, Hash> = report.deltas.into_iter().collect();
    Ok(report
        .stored
        .into_iter()
        .map(|id| (id, bases.get(&id).copied()))
        .collect())
}

/// The plan of the merged packs: each object of `packs` once, at its first
/// entry. An object that was a delta over an object listed before it goes
/// as a delta over that base when the encoder finds one that saves bytes;
/// every other object goes raw. Raw entries come first and deltas follow in
/// chain order, so every base precedes its delta.
fn merge_plan<'e>(
    tx: &PushContext<'_>,
    store: &ObjectStore,
    packs: impl Iterator<Item = &'e Entries>,
) -> Result<PackPlan, PushError> {
    let mut seen = HashSet::new();
    let mut raw = Vec::new();
    let mut candidates = Vec::new();
    for entries in packs {
        for &(id, base) in entries {
            if !seen.insert(id) {
                continue;
            }
            match base {
                Some(base) if seen.contains(&base) => {
                    candidates.push(DeltaCandidate { target: id, base });
                }
                _ => raw.push(id),
            }
        }
    }
    let encoded = tx
        .deltas
        .encode(store, &candidates)
        .map_err(SyncError::Store)?;
    let mut deltas = Vec::new();
    for (candidate, delta) in candidates.iter().zip(encoded) {
        match delta {
            Some(delta) => deltas.push(delta),
            None => raw.push(candidate.target),
        }
    }
    Ok(PackPlan {
        raw,
        deltas,
        self_contained: true,
    })
}
