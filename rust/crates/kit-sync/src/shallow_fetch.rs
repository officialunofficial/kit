//! Fetching windows instead of the full history (SPEC-SHALLOW §8.4).
//!
//! A clone or fetch with a depth, and any fetch in a repository with a
//! boundary record, comes here instead of reading packmap chains. Each remote
//! branch gets a depth, the windows are received and checked, and then the
//! fetch writes in the order of SH8: the objects are already in the store,
//! the record follows, and the tracking refs come last.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use kit_core::hash::Hash;
use kit_core::layout::RepoLayout;
use kit_core::object::Object;
use kit_core::protocol::{SHALLOW_UNSUPPORTED, WindowRequest};
use kit_core::refs;
use kit_core::shallow::{self, Boundary, MAX_DEPTH, MAX_WINDOW_COMMITS, MAX_WINDOW_TIPS};
use kit_core::store::ObjectStore;

use crate::error::SyncError;
use crate::fetch::{FetchReport, ensure_commit_tip};
use crate::lock::{LockWait, wait_for_worktree_lock};
use crate::observer::{Observer, SyncEvent};
use crate::source::RemoteSource;
use crate::window::receive_window_from;
use crate::{Depth, SourceError, SyncOptions};

/// Whether a fetch with `options` into `layout` fetches windows: it has a
/// depth, or the repository already has a record.
pub(crate) fn wants_windows(layout: &RepoLayout, options: &SyncOptions) -> Result<bool, SyncError> {
    Ok(options.depth.is_some() || !shallow::read(layout)?.is_empty())
}

/// Fetch the window of each remote branch and publish its tracking ref, as
/// SPEC-SHALLOW §8.4 describes. A shallow fetch takes no tags and no
/// attestations, and records no verified tip.
pub(crate) fn fetch_windows(
    store: &ObjectStore,
    layout: &RepoLayout,
    source: &dyn RemoteSource,
    observer: &dyn Observer<SyncEvent>,
    remote: &str,
    options: &SyncOptions,
    lock_wait: &LockWait,
) -> Result<FetchReport, SyncError> {
    let record = shallow::read(layout)?;
    if options.depth == Some(Depth::Unshallow) && record.is_empty() {
        return Err(SyncError::NotShallow);
    }
    if !source.supports_download_window() {
        return Err(SourceError::Unsupported(SHALLOW_UNSUPPORTED).into());
    }
    let branches = list_branches(source, options)?;
    let mut report = FetchReport::default();
    if branches.is_empty() {
        return Ok(report);
    }
    store.ensure_packed_once()?;
    let _guard = store.prune_guard()?;
    kit_core::pack::sweep_spool_dir(&store.spool_dir());

    let (groups, have) = plan(store, layout, remote, &record, &branches, options)?;

    // SH8, step 1: receive and check every window before anything names it.
    let mut commits: BTreeSet<Hash> = BTreeSet::new();
    let mut boundary: BTreeSet<Hash> = BTreeSet::new();
    for (depth, tips) in groups {
        let tips: Vec<Hash> = tips.into_iter().collect();
        for part in tips.chunks(MAX_WINDOW_TIPS) {
            if observer.cancelled() {
                return Err(SyncError::Interrupted);
            }
            let request = WindowRequest {
                tips: part.to_vec(),
                depth,
                have: have.clone(),
            };
            let window = receive_window_from(source, store, &request)?;
            commits.extend(window.commits);
            boundary.extend(window.boundary.iter().copied());
        }
    }
    for (name, tip) in &branches {
        ensure_commit_tip(store, name, tip)?;
    }

    // Step 2: the signature of each commit of each window (SH6).
    if options.verify_signatures {
        let mut signed = Vec::with_capacity(commits.len());
        for id in &commits {
            let size = u32::try_from(store.object_size(id)?).unwrap_or(u32::MAX);
            signed.push((*id, size));
        }
        crate::verify::verify_new_object_signatures(store, &signed, true)?;
    }
    if observer.cancelled() {
        return Err(SyncError::Interrupted);
    }

    // Step 3: the record. Each commit of the old record or of a new boundary
    // that still has a parent outside the store.
    {
        let held = shallow::lock(layout)?;
        let current = shallow::read(layout)?;
        let mut next = BTreeSet::new();
        for id in current.iter().chain(&boundary) {
            if has_absent_parent(store, id)? {
                next.insert(*id);
            }
        }
        shallow::write_locked(layout, &held, &Boundary::new(next))?;
    }

    // Step 4: the tracking refs. A cursor an earlier fetch recorded no longer
    // describes them.
    let _ = std::fs::remove_file(crate::cursor::path(layout, source, remote));
    let _lock = wait_for_worktree_lock(layout, observer, lock_wait)?;
    let mut tracking = refs::RemoteRefBatch::new(layout, remote)?;
    for (name, tip) in &branches {
        tracking.write(name, tip)?;
        report.branches_fetched += 1;
    }
    tracking.commit()?;
    Ok(report)
}

/// The tips of the window requests, by depth.
type Groups = BTreeMap<u32, BTreeSet<Hash>>;

/// The tips to ask for at each depth, and the commits to list as `have`.
fn plan(
    store: &ObjectStore,
    layout: &RepoLayout,
    remote: &str,
    record: &Boundary,
    branches: &[(String, Hash)],
    options: &SyncOptions,
) -> Result<(Groups, Vec<Hash>), SyncError> {
    // Each branch's depth, from the local window of its tracking tip.
    let tracked: BTreeMap<&str, Hash> = branches
        .iter()
        .filter_map(|(name, _)| {
            refs::read_remote_ref(layout, remote, name)
                .ok()
                .flatten()
                .filter(|tip| store.contains(tip))
                .map(|tip| (name.as_str(), tip))
        })
        .collect();
    let mut local: BTreeMap<&str, u32> = BTreeMap::new();
    for (name, tip) in &tracked {
        local.insert(name, local_depth(store, record, *tip)?);
    }
    let shallowest = local.values().min().copied().unwrap_or(1);
    let mut groups = Groups::new();
    for (name, tip) in branches {
        let base = local.get(name.as_str()).copied().unwrap_or(shallowest);
        let depth = match options.depth {
            Some(Depth::Exact(n)) => n,
            Some(Depth::Deepen(n)) => base.saturating_add(n).min(MAX_DEPTH),
            Some(Depth::Unshallow) => MAX_DEPTH,
            None => base,
        };
        groups.entry(depth).or_default().insert(*tip);
    }
    let have: Vec<Hash> = tracked
        .values()
        .chain(record.iter())
        .copied()
        .filter(|id| store.contains(id))
        .collect::<BTreeSet<Hash>>()
        .into_iter()
        .take(MAX_WINDOW_TIPS)
        .collect();

    Ok((groups, have))
}

/// The remote's branches with their tips. A named target branch that the
/// listing lacks is read by name, as a full fetch does.
fn list_branches(
    source: &dyn RemoteSource,
    options: &SyncOptions,
) -> Result<Vec<(String, Hash)>, SyncError> {
    let mut branches: Vec<(String, Hash)> = source
        .list_branches()
        .map_err(|error| source.repository_error(error))?
        .into_iter()
        .filter_map(|r| r.hash.map(|hash| (r.name, hash)))
        .collect();
    if let Some(branch) = options.target_branch.as_deref()
        && !branches.iter().any(|(name, _)| name == branch)
    {
        match source.read_ref(&format!("refs/heads/{branch}"))? {
            Some(hash) => branches.push((branch.to_owned(), hash)),
            None => return Err(SyncError::RemoteBranchMissing(branch.to_owned())),
        }
    }
    Ok(branches)
}

/// The parents of `id`, or `None` when it is not in the store.
fn parents(store: &ObjectStore, id: &Hash) -> Result<Option<Vec<Hash>>, SyncError> {
    match store.read_object(id) {
        Ok(Object::Commit(c)) => Ok(Some(c.parents)),
        Ok(Object::Remix(r)) => Ok(Some(r.parents)),
        Ok(_) => Err(SyncError::NotCommit),
        Err(kit_core::store::StoreError::ObjectNotFound(_)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn has_absent_parent(store: &ObjectStore, id: &Hash) -> Result<bool, SyncError> {
    Ok(parents(store, id)?.is_some_and(|ps| ps.iter().any(|p| !store.contains(p))))
}

/// The local depth of `tip` (SPEC-SHALLOW §8.4): one more than the greatest
/// distance from `tip` to a commit that a walk reaches, where the walk does
/// not follow the parents of a commit in `record`. A history longer than a
/// window holds is the full history.
fn local_depth(store: &ObjectStore, record: &Boundary, tip: Hash) -> Result<u32, SyncError> {
    let mut seen: HashSet<Hash> = HashSet::from([tip]);
    let mut queue: VecDeque<(Hash, u32)> = VecDeque::from([(tip, 0)]);
    let mut deepest = 0;
    while let Some((id, distance)) = queue.pop_front() {
        deepest = deepest.max(distance);
        if record.contains(&id) {
            continue;
        }
        for p in parents(store, &id)?.unwrap_or_default() {
            if seen.len() >= MAX_WINDOW_COMMITS {
                return Ok(MAX_DEPTH);
            }
            if store.contains(&p) && seen.insert(p) {
                queue.push_back((p, distance + 1));
            }
        }
    }
    Ok(deepest.saturating_add(1).min(MAX_DEPTH))
}
