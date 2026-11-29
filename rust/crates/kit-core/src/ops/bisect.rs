//! Bisect.
//!
//! Stores state in `.kit/bisect` (a single file, NOT a directory). The
//! on-disk format is a plain-text manifest:
//!
//! ```text
//! <orig_head_hex>
//! <orig_branch_or_empty>
//! <bad_hash_or_empty>
//! <good_hash_1>
//! <good_hash_2>
//! ...
//! skip:<skipped_hash_1>
//! skip:<skipped_hash_2>
//! ...
//! ```
//!
//! The `skip:` prefix lines are additive — old state files without them
//! deserialize with an empty `skipped` set. [`pick_midpoint_skip`] skips
//! over any candidate whose hash is in `skipped`, searching neighbors.
//!
//! Trailing whitespace on any line is tolerated on read.
//!
//! [`enumerate_range`] and [`pick_midpoint`] form the search core; the
//! caller drives the loop, calling `pick_midpoint` on the candidates
//! returned by `enumerate_range` and updating `bad`/`good` based on the
//! tester's verdict. [`BisectStep`] is a convenience response type.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io;
use std::path::PathBuf;

use crate::durable::Parents;
use crate::hash::{self, HEX_LEN, Hash, ZERO};
use crate::layout::RepoLayout;
use crate::store::ObjectStore;

/// Single-file state path under `<kit_dir>`.
pub const BISECT_FILE: &str = "bisect";

const MAX_BISECT_FILE_BYTES: u64 = 1024 * 1024;

/// The most commits a bisect keeps skipped. Each takes a 70-byte line of the
/// state file, which is read back under `MAX_BISECT_FILE_BYTES` (1 MiB), so this
/// keeps the file inside it however many candidates the range has.
pub const MAX_SKIPPED_COMMITS: usize = 10_000;

/// The limit bisect reports when the ancestors of a good commit exceed
/// [`crate::ops::merge::MAX_STRICT_WALK_COMMITS`].
const GOOD_ANCESTOR_LIMIT: &str = "1,000,000-commit ancestor walk of a good commit";

/// The limit bisect reports when the candidates of a range exceed
/// [`crate::ops::merge::MAX_STRICT_WALK_COMMITS`].
const CANDIDATE_LIMIT: &str = "1,000,000-commit candidate walk of a bisect range";

/// Errors raised by this module.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BisectError {
    #[error("no bisect in progress")]
    NoBisectInProgress,
    #[error("bisect state on disk is malformed")]
    InvalidBisectState,
    /// More commits were skipped than the state file holds.
    #[error("more than 10,000 commits skipped in one bisect")]
    TooManySkipped,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Object(#[from] crate::object::KitError),
    #[error(transparent)]
    Store(#[from] crate::store::StoreError),
    /// A commit of the range or of the history of a good commit cannot be
    /// read or is not a commit, or a walk reached its cap. The error names
    /// the commit or the limit.
    #[error(transparent)]
    History(#[from] crate::ops::graph::AncestorError),
    /// The shallow record cannot be read or is not canonical.
    #[error("shallow record: {0}")]
    Shallow(#[from] crate::shallow::ShallowError),
}

/// Result alias.
pub type BisectResult<T> = Result<T, BisectError>;

/// Persisted bisect state.
///
/// Commits in `skipped` are excluded from midpoint selection. Old state
/// files without `skip:` lines deserialize with an empty `skipped` set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BisectState {
    /// HEAD as it was when bisect started.
    pub orig_head: Hash,
    /// Branch HEAD pointed at when bisect started, or `None` for detached.
    pub orig_branch: Option<String>,
    /// The known-bad commit, or `None` if not yet provided.
    pub bad_hash: Option<Hash>,
    /// All known-good commits.
    pub good_hashes: Vec<Hash>,
    /// Commits explicitly skipped by `kit bisect skip`. Excluded from
    /// midpoint selection; neighbour search falls back to the nearest
    /// non-skipped candidate.
    pub skipped: BTreeSet<Hash>,
}

/// Outcome of a single bisect iteration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BisectStep {
    /// We are now testing this commit. `remaining` is the candidate
    /// count BEFORE this iteration's pick.
    Testing { hash: Hash, remaining: usize },
    /// First-bad commit identified.
    Found(Hash),
    /// Only skipped commits remain between good and bad, so the first-bad
    /// commit is ambiguous — it could be `bad` or any commit in `skipped`
    /// (git's "The first bad commit could be any of …"). Distinguished from
    /// [`Found`](BisectStep::Found) so callers don't report a skipped-over
    /// guess as definitive.
    Ambiguous { bad: Hash, skipped: Vec<Hash> },
    /// We need both at least one good and a bad before we can compute a midpoint.
    NeedMore,
}

/// Returns `true` when `<kit_dir>/bisect` exists.
#[must_use]
pub fn is_bisect_in_progress(layout: &RepoLayout) -> bool {
    layout.bisect_file().is_file()
}

/// Read bisect state from `<kit_dir>/bisect`.
///
/// # Errors
/// - [`BisectError::NoBisectInProgress`] if the file does not exist.
/// - [`BisectError::InvalidBisectState`] for any malformed line.
pub fn read_state(layout: &RepoLayout) -> BisectResult<BisectState> {
    let path = layout.bisect_file();
    let raw = match crate::bounded_read::read_capped_string(&path, MAX_BISECT_FILE_BYTES) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(BisectError::NoBisectInProgress);
        }
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            return Err(BisectError::InvalidBisectState);
        }
        Err(e) => return Err(BisectError::Io(e)),
    };
    if raw.is_empty() {
        return Err(BisectError::InvalidBisectState);
    }

    let mut lines = raw.split('\n');

    let orig_head_line = lines.next().ok_or(BisectError::InvalidBisectState)?;
    let orig_head_trim = orig_head_line.trim_end_matches(['\r', ' ']);
    if orig_head_trim.is_empty() {
        return Err(BisectError::InvalidBisectState);
    }
    let orig_head = hash::from_hex(orig_head_trim).map_err(|_| BisectError::InvalidBisectState)?;

    let branch_line = lines.next().ok_or(BisectError::InvalidBisectState)?;
    let branch_trim = branch_line.trim_end_matches(['\r', ' ']);
    let orig_branch = if branch_trim.is_empty() {
        None
    } else {
        Some(branch_trim.to_string())
    };

    let bad_line = lines.next().ok_or(BisectError::InvalidBisectState)?;
    let bad_trim = bad_line.trim_end_matches(['\r', ' ']);
    let bad_hash = if bad_trim.is_empty() {
        None
    } else {
        Some(hash::from_hex(bad_trim).map_err(|_| BisectError::InvalidBisectState)?)
    };

    let mut good_hashes = Vec::new();
    let mut skipped = BTreeSet::new();
    for line in lines {
        let line = line.trim_end_matches(['\r', ' ']);
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("skip:") {
            // Skipped hash entry (additive extension; old parsers do not
            // write these, so old state files get an empty skipped set).
            if rest.len() != HEX_LEN {
                return Err(BisectError::InvalidBisectState);
            }
            let h = hash::from_hex(rest).map_err(|_| BisectError::InvalidBisectState)?;
            skipped.insert(h);
        } else {
            if line.len() != HEX_LEN {
                return Err(BisectError::InvalidBisectState);
            }
            let h = hash::from_hex(line).map_err(|_| BisectError::InvalidBisectState)?;
            good_hashes.push(h);
        }
    }

    Ok(BisectState {
        orig_head,
        orig_branch,
        bad_hash,
        good_hashes,
        skipped,
    })
}

/// Persist `state` to `<kit_dir>/bisect`.
///
/// # Errors
/// - [`BisectError::TooManySkipped`] when `state` skips more than
///   [`MAX_SKIPPED_COMMITS`] commits. Nothing is written.
/// - [`BisectError::Io`] for filesystem failures.
pub fn write_state(layout: &RepoLayout, state: &BisectState) -> BisectResult<()> {
    if state.skipped.len() > MAX_SKIPPED_COMMITS {
        return Err(BisectError::TooManySkipped);
    }
    let mut buf = String::new();
    buf.push_str(&hash::to_hex(&state.orig_head));
    buf.push('\n');
    if let Some(b) = &state.orig_branch {
        buf.push_str(b);
    }
    buf.push('\n');
    if let Some(bad) = &state.bad_hash {
        buf.push_str(&hash::to_hex(bad));
    }
    buf.push('\n');
    for g in &state.good_hashes {
        buf.push_str(&hash::to_hex(g));
        buf.push('\n');
    }
    for s in &state.skipped {
        buf.push_str("skip:");
        buf.push_str(&hash::to_hex(s));
        buf.push('\n');
    }
    // Atomic + durable write (write-to-temp, fsync, rename, fsync parent
    // dir) so a crash mid-write cannot leave a truncated bisect state file
    // that `read_state` would reject as InvalidBisectState. Matches the
    // rest of the ops state writers (stash/recovery/restore).
    crate::durable::write_pointer(&layout.bisect_file(), buf.as_bytes(), Parents::Create)?;
    Ok(())
}

/// Remove `<kit_dir>/bisect`. Idempotent.
///
/// # Errors
/// - [`BisectError::Io`] for filesystem failures other than "not found".
pub fn cleanup_bisect(layout: &RepoLayout) -> BisectResult<()> {
    let path = layout.bisect_file();
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(BisectError::Io(e)),
    }
}

/// Convenience: full path to the bisect state file under `kit_dir`.
#[must_use]
pub fn bisect_file_path(layout: &RepoLayout) -> PathBuf {
    layout.bisect_file()
}

/// Walk ancestors of `bad`, stopping at any commit that is `good` or an
/// ancestor of `good`. Returns the candidate set in BFS order from `bad`.
/// Every commit of both walks is read: a walk that ended at a commit it
/// could not read would miss candidates, or offer commits that are known
/// good.
///
/// # Errors
/// [`BisectError::History`] when a commit of either walk cannot be read or
/// is another kind of object, or when a good commit has more ancestors, or
/// the range more candidates, than one walk visits. The error names the
/// commit or the limit. It never returns part of the range.
pub fn enumerate_range(
    store: &ObjectStore,
    bad: Hash,
    good_hashes: &[Hash],
) -> BisectResult<Vec<Hash>> {
    enumerate_range_with_cap(
        store,
        &crate::shallow::Boundary::default(),
        bad,
        good_hashes,
        crate::ops::merge::MAX_STRICT_WALK_COMMITS,
    )
}

/// [`enumerate_range`] with a caller-supplied cap on the ancestors of each
/// good commit and on the candidates of the range.
///
/// In a shallow repository the walks do not follow the parents of a commit
/// in `boundary`. A candidate of the record that has parents needs the
/// history beyond the boundary, which is
/// [`crate::ops::graph::AncestorError::BeyondShallowBoundary`]
/// (SPEC-SHALLOW §6).
fn enumerate_range_with_cap(
    store: &ObjectStore,
    boundary: &crate::shallow::Boundary,
    bad: Hash,
    good_hashes: &[Hash],
    max_ancestors: usize,
) -> BisectResult<Vec<Hash>> {
    // A partial good set would offer commits that are already known good.
    let mut good_set: HashSet<Hash> = HashSet::new();
    if boundary.is_empty() {
        for g in good_hashes {
            crate::ops::graph::collect_history_with_cap(
                store,
                *g,
                &mut good_set,
                max_ancestors,
                GOOD_ANCESTOR_LIMIT,
            )?;
        }
    } else {
        let mut stack: Vec<Hash> = good_hashes.to_vec();
        good_set.extend(good_hashes.iter().copied());
        while let Some(id) = stack.pop() {
            if boundary.contains(&id) {
                continue;
            }
            for p in crate::ops::graph::read_history_commit(store, id)?.parents {
                if good_set.len() >= max_ancestors {
                    return Err(BisectError::History(
                        crate::ops::graph::AncestorError::Limit(
                            crate::store::StoreError::OperationLimitExceeded(GOOD_ANCESTOR_LIMIT),
                        ),
                    ));
                }
                if good_set.insert(p) {
                    stack.push(p);
                }
            }
        }
    }

    let mut visited: HashSet<Hash> = HashSet::new();
    let mut candidates: Vec<Hash> = Vec::new();
    let mut queue: Vec<Hash> = vec![bad];
    let mut head = 0usize;
    while head < queue.len() {
        let current = queue[head];
        head += 1;
        if !visited.insert(current) {
            continue;
        }
        if good_set.contains(&current) {
            continue;
        }
        if candidates.len() >= max_ancestors {
            return Err(BisectError::History(
                crate::ops::graph::AncestorError::Limit(
                    crate::store::StoreError::OperationLimitExceeded(CANDIDATE_LIMIT),
                ),
            ));
        }
        let commit = crate::ops::graph::read_history_commit(store, current)?;
        candidates.push(current);
        if boundary.contains(&current) {
            if !commit.parents.is_empty() {
                return Err(BisectError::History(
                    crate::ops::graph::AncestorError::BeyondShallowBoundary,
                ));
            }
            continue;
        }
        queue.extend(commit.parents);
    }
    Ok(candidates)
}

/// Pick the midpoint commit. Returns `Hash::ZERO` when `candidates` is
/// empty.
#[must_use]
pub fn pick_midpoint(candidates: &[Hash]) -> Hash {
    if candidates.is_empty() {
        return ZERO;
    }
    candidates[candidates.len() / 2]
}

/// Pick the midpoint commit, skipping over any commit in `skipped`.
///
/// Starts at `candidates[len/2]` (the natural midpoint). If that commit
/// is in `skipped`, searches outward — alternating lower and upper
/// neighbors — until a non-skipped candidate is found. Returns `ZERO`
/// only when all candidates are skipped (or the list is empty).
///
/// This implements a skip-neighbor scan.
#[must_use]
pub fn pick_midpoint_skip(candidates: &[Hash], skipped: &BTreeSet<Hash>) -> Hash {
    if candidates.is_empty() {
        return ZERO;
    }
    let mid = candidates.len() / 2;
    // Walk outward from mid: try mid, mid-1, mid+1, mid-2, mid+2, …
    for delta in 0..=candidates.len() {
        // Positive direction: mid + delta
        if let Some(idx) = mid.checked_add(delta).filter(|&i| i < candidates.len()) {
            let h = candidates[idx];
            if !skipped.contains(&h) {
                return h;
            }
        }
        // Negative direction: mid - delta (skip delta==0 to avoid double-check)
        if let (true, Some(idx)) = (delta > 0, mid.checked_sub(delta)) {
            let h = candidates[idx];
            if !skipped.contains(&h) {
                return h;
            }
        }
    }
    // All candidates are skipped.
    ZERO
}

/// Drive a single bisect iteration: enumerate the range, then pick the
/// midpoint or report completion.
///
/// - If both `bad_hash` and at least one `good_hash` are present:
///     - Empty candidate set ⇒ [`BisectStep::Found`] (the only suspect
///       is `bad_hash` itself, but the candidate set excludes good
///       ancestors; if it's empty the bug is at `bad`).
///     - One candidate ⇒ [`BisectStep::Found`].
///     - Otherwise pick the midpoint and return [`BisectStep::Testing`].
/// - Otherwise return [`BisectStep::NeedMore`].
///
/// # Errors
/// - [`BisectError::History`] when a commit of the range cannot be read;
///   see [`enumerate_range`].
pub fn next_step(store: &ObjectStore, state: &BisectState) -> BisectResult<BisectStep> {
    step_within(store, &crate::shallow::Boundary::default(), state)
}

/// [`next_step`] in the repository at `layout`, whose history may stop at a
/// shallow record (SPEC-SHALLOW §6).
///
/// # Errors
/// [`BisectError::Shallow`] when the record cannot be read, and the errors
/// of [`next_step`], with
/// [`crate::ops::graph::AncestorError::BeyondShallowBoundary`] for a range
/// that reaches beyond the boundary.
pub fn next_step_in(
    store: &ObjectStore,
    layout: &RepoLayout,
    state: &BisectState,
) -> BisectResult<BisectStep> {
    step_within(store, &crate::shallow::read(layout)?, state)
}

fn step_within(
    store: &ObjectStore,
    boundary: &crate::shallow::Boundary,
    state: &BisectState,
) -> BisectResult<BisectStep> {
    let Some(bad) = state.bad_hash else {
        return Ok(BisectStep::NeedMore);
    };
    if state.good_hashes.is_empty() {
        return Ok(BisectStep::NeedMore);
    }
    let candidates = enumerate_range_with_cap(
        store,
        boundary,
        bad,
        &state.good_hashes,
        crate::ops::merge::MAX_STRICT_WALK_COMMITS,
    )?;
    if candidates.is_empty() {
        return Ok(BisectStep::Found(bad));
    }
    // Filter out skipped commits for the Found-check, but keep them in
    // the candidate list for neighbor search.
    let non_skipped: Vec<Hash> = candidates
        .iter()
        .copied()
        .filter(|h| !state.skipped.contains(h))
        .collect();
    // Skipped commits that are still in the live range — the candidates
    // that make the answer ambiguous if nothing testable is left to
    // disambiguate them.
    let skipped_in_range: Vec<Hash> = candidates
        .iter()
        .copied()
        .filter(|h| state.skipped.contains(h))
        .collect();
    if non_skipped.len() == 1 {
        let only = non_skipped[0];
        // The lone survivor is normally the first-bad commit. But when it is
        // the `bad` boundary itself and in-range candidates were skipped, the
        // first bad commit is ambiguous — it could be `bad` or any skipped
        // one (git's "only skipped commits left") — so don't report a guess
        // as definitive.
        if only == bad && !skipped_in_range.is_empty() {
            return Ok(BisectStep::Ambiguous {
                bad,
                skipped: skipped_in_range,
            });
        }
        return Ok(BisectStep::Found(only));
    }
    if non_skipped.is_empty() {
        // Defensive: every candidate (bad not among them) is skipped.
        return Ok(BisectStep::Ambiguous {
            bad,
            skipped: skipped_in_range,
        });
    }
    let mid = pick_midpoint_skip(&candidates, &state.skipped);
    Ok(BisectStep::Testing {
        hash: mid,
        remaining: candidates.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::{Commit, Identity, Object, Tree, TreeEntry};
    use crate::ops::graph::{names_commit, names_limit};
    use crate::serialize;
    use tempfile::TempDir;

    fn fresh_store() -> (TempDir, ObjectStore) {
        let dir = TempDir::new().unwrap();
        let store = ObjectStore::init(&RepoLayout::single(dir.path())).unwrap();
        (dir, store)
    }

    fn put_blob(store: &ObjectStore, data: &[u8]) -> Hash {
        let bytes = serialize::serialize(&Object::Blob(crate::object::Blob {
            data: data.to_vec(),
        }))
        .unwrap();
        store.write(&bytes).unwrap()
    }

    fn put_tree(store: &ObjectStore, name: &str, blob_h: Hash) -> Hash {
        let tree = Object::Tree(Tree {
            entries: vec![TreeEntry {
                name: name.as_bytes().to_vec(),
                mode: crate::object::EntryMode::Blob,
                object_hash: blob_h,
            }],
        });
        store.write(&serialize::serialize(&tree).unwrap()).unwrap()
    }

    fn put_commit(store: &ObjectStore, tree_h: Hash, parents: Vec<Hash>, ts: u64) -> Hash {
        let commit = Object::Commit(Commit::new_unannotated(
            tree_h,
            parents,
            Identity::ed25519([0u8; 32]),
            [0u8; 32],
            b"msg".to_vec(),
            ts,
            [0u8; 64],
        ));
        store
            .write(&serialize::serialize(&commit).unwrap())
            .unwrap()
    }

    #[test]
    fn state_roundtrip_with_branch_and_bad() {
        let tmp = TempDir::new().unwrap();
        let kit = RepoLayout::single(tmp.path());
        fs::create_dir_all(kit.worktree_state_dir()).unwrap();
        let state = BisectState {
            orig_head: hash::hash(b"orig-head"),
            orig_branch: Some("main".to_string()),
            bad_hash: Some(hash::hash(b"bad")),
            good_hashes: vec![hash::hash(b"g1"), hash::hash(b"g2")],
            skipped: BTreeSet::new(),
        };
        write_state(&kit, &state).unwrap();
        let read = read_state(&kit).unwrap();
        assert_eq!(read, state);
    }

    #[test]
    fn state_roundtrip_with_no_branch_no_bad() {
        let tmp = TempDir::new().unwrap();
        let kit = RepoLayout::single(tmp.path());
        fs::create_dir_all(kit.worktree_state_dir()).unwrap();
        let state = BisectState {
            orig_head: hash::hash(b"head"),
            orig_branch: None,
            bad_hash: None,
            good_hashes: Vec::new(),
            skipped: BTreeSet::new(),
        };
        write_state(&kit, &state).unwrap();
        let read = read_state(&kit).unwrap();
        assert_eq!(read, state);
    }

    #[test]
    fn state_roundtrip_with_skipped_hashes() {
        let tmp = TempDir::new().unwrap();
        let kit = RepoLayout::single(tmp.path());
        fs::create_dir_all(kit.worktree_state_dir()).unwrap();
        let s1 = hash::hash(b"skip1");
        let s2 = hash::hash(b"skip2");
        let mut skipped = BTreeSet::new();
        skipped.insert(s1);
        skipped.insert(s2);
        let state = BisectState {
            orig_head: hash::hash(b"head"),
            orig_branch: Some("main".to_string()),
            bad_hash: Some(hash::hash(b"bad")),
            good_hashes: vec![hash::hash(b"good")],
            skipped,
        };
        write_state(&kit, &state).unwrap();
        let read = read_state(&kit).unwrap();
        assert_eq!(read, state);
        assert_eq!(read.skipped.len(), 2);
        assert!(read.skipped.contains(&s1));
        assert!(read.skipped.contains(&s2));
    }

    #[test]
    fn the_skipped_set_always_fits_the_state_file() {
        let tmp = TempDir::new().unwrap();
        let kit = RepoLayout::single(tmp.path());
        fs::create_dir_all(kit.worktree_state_dir()).unwrap();
        let mut state = BisectState {
            orig_head: hash::hash(b"head"),
            orig_branch: Some("main".to_string()),
            bad_hash: Some(hash::hash(b"bad")),
            good_hashes: vec![hash::hash(b"good")],
            skipped: (0..MAX_SKIPPED_COMMITS as u64)
                .map(|i| hash::hash(&i.to_le_bytes()))
                .collect(),
        };
        // The largest state is written and read back under the file cap.
        write_state(&kit, &state).unwrap();
        assert_eq!(read_state(&kit).unwrap(), state);
        // One more skip is refused and the file is untouched.
        state.skipped.insert(hash::hash(b"one more"));
        assert!(matches!(
            write_state(&kit, &state),
            Err(BisectError::TooManySkipped)
        ));
        assert_eq!(read_state(&kit).unwrap().skipped.len(), MAX_SKIPPED_COMMITS);
    }

    #[test]
    fn write_state_creates_missing_dir_and_overwrites_atomically() {
        // Regression: write_state now uses the durable atomic helper
        // (write-to-temp + rename) instead of a bare fs::write. Verify it
        // (a) creates the parent dir when absent, (b) cleanly overwrites an
        // existing state file, and (c) leaves no `.bisect.tmp.*` sibling
        // behind after the rename.
        let tmp = TempDir::new().unwrap();
        let kit = RepoLayout::single(tmp.path());
        // Note: directory intentionally NOT pre-created.
        let first = BisectState {
            orig_head: hash::hash(b"head"),
            orig_branch: Some("main".to_string()),
            bad_hash: Some(hash::hash(b"bad")),
            good_hashes: vec![hash::hash(b"g1")],
            skipped: BTreeSet::new(),
        };
        write_state(&kit, &first).unwrap();
        assert_eq!(read_state(&kit).unwrap(), first);

        let second = BisectState {
            orig_head: hash::hash(b"head2"),
            orig_branch: None,
            bad_hash: None,
            good_hashes: Vec::new(),
            skipped: BTreeSet::new(),
        };
        write_state(&kit, &second).unwrap();
        assert_eq!(read_state(&kit).unwrap(), second);

        // No temp artefact left in the directory: only the bisect file.
        let stray: Vec<_> = fs::read_dir(kit.worktree_state_dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n != BISECT_FILE)
            .collect();
        assert!(stray.is_empty(), "stray temp files left behind: {stray:?}");
    }

    #[test]
    fn old_state_file_without_skip_deserializes_with_empty_skipped() {
        // Simulate a state file written by an old parser (no `skip:` lines).
        let tmp = TempDir::new().unwrap();
        let kit = RepoLayout::single(tmp.path());
        fs::create_dir_all(kit.worktree_state_dir()).unwrap();
        let orig_head = hash::hash(b"orig");
        let bad = hash::hash(b"bad");
        let good = hash::hash(b"good");
        // Write the old format manually (no skip: lines).
        let content = format!(
            "{}\n\n{}\n{}\n",
            hash::to_hex(&orig_head),
            hash::to_hex(&bad),
            hash::to_hex(&good)
        );
        fs::write(kit.bisect_file(), content.as_bytes()).unwrap();
        let read = read_state(&kit).unwrap();
        assert_eq!(read.orig_head, orig_head);
        assert_eq!(read.bad_hash, Some(bad));
        assert_eq!(read.good_hashes, vec![good]);
        assert!(
            read.skipped.is_empty(),
            "old files must deserialize with empty skipped"
        );
    }

    #[test]
    fn read_state_when_no_bisect_returns_error() {
        let tmp = TempDir::new().unwrap();
        let kit = RepoLayout::single(tmp.path());
        fs::create_dir_all(kit.worktree_state_dir()).unwrap();
        let err = read_state(&kit).unwrap_err();
        assert!(matches!(err, BisectError::NoBisectInProgress));
    }

    #[test]
    fn read_state_rejects_empty_file() {
        let tmp = TempDir::new().unwrap();
        let kit = RepoLayout::single(tmp.path());
        fs::create_dir_all(kit.worktree_state_dir()).unwrap();
        fs::write(kit.bisect_file(), b"").unwrap();
        let err = read_state(&kit).unwrap_err();
        assert!(matches!(err, BisectError::InvalidBisectState));
    }

    #[test]
    fn is_bisect_in_progress_detection() {
        let tmp = TempDir::new().unwrap();
        let kit = RepoLayout::single(tmp.path());
        fs::create_dir_all(kit.worktree_state_dir()).unwrap();
        assert!(!is_bisect_in_progress(&kit));
        fs::write(kit.bisect_file(), b"placeholder").unwrap();
        assert!(is_bisect_in_progress(&kit));
    }

    #[test]
    fn cleanup_removes_state_file() {
        let tmp = TempDir::new().unwrap();
        let kit = RepoLayout::single(tmp.path());
        fs::create_dir_all(kit.worktree_state_dir()).unwrap();
        fs::write(kit.bisect_file(), b"x\n").unwrap();
        cleanup_bisect(&kit).unwrap();
        assert!(!is_bisect_in_progress(&kit));
    }

    #[test]
    fn cleanup_on_missing_file_is_noop() {
        let tmp = TempDir::new().unwrap();
        let kit = RepoLayout::single(tmp.path());
        fs::create_dir_all(kit.worktree_state_dir()).unwrap();
        cleanup_bisect(&kit).unwrap();
    }

    #[test]
    fn pick_midpoint_returns_middle_element() {
        let c1 = hash::hash(b"c1");
        let c2 = hash::hash(b"c2");
        let c3 = hash::hash(b"c3");
        let c4 = hash::hash(b"c4");
        let c5 = hash::hash(b"c5");
        // len=5, 5/2=2 → c3
        assert_eq!(pick_midpoint(&[c1, c2, c3, c4, c5]), c3);
        // len=4, 4/2=2 → c3
        assert_eq!(pick_midpoint(&[c1, c2, c3, c4]), c3);
        assert_eq!(pick_midpoint(&[c1]), c1);
    }

    #[test]
    fn pick_midpoint_empty_returns_zero() {
        assert_eq!(pick_midpoint(&[]), ZERO);
    }

    #[test]
    fn the_bisect_walks_reach_a_million_commits() {
        assert_eq!(crate::ops::merge::MAX_STRICT_WALK_COMMITS, 1_000_000);
        assert!(GOOD_ANCESTOR_LIMIT.starts_with("1,000,000-commit"));
        assert!(CANDIDATE_LIMIT.starts_with("1,000,000-commit"));
    }

    #[test]
    fn a_good_commit_with_ancestors_over_the_cap_fails() {
        let (_d, store) = fresh_store();
        let blob = put_blob(&store, b"data");
        let tree = put_tree(&store, "f.txt", blob);
        let c1 = put_commit(&store, tree, vec![], 1);
        let c2 = put_commit(&store, tree, vec![c1], 2);
        let c3 = put_commit(&store, tree, vec![c2], 3);
        let c4 = put_commit(&store, tree, vec![c3], 4);
        let err =
            enumerate_range_with_cap(&store, &crate::shallow::Boundary::default(), c4, &[c3], 2)
                .unwrap_err();
        assert!(
            matches!(&err, BisectError::History(e) if names_limit(e, GOOD_ANCESTOR_LIMIT)),
            "{err:?}"
        );
        assert!(err.to_string().contains(GOOD_ANCESTOR_LIMIT), "{err}");
        assert_eq!(
            enumerate_range_with_cap(&store, &crate::shallow::Boundary::default(), c4, &[c3], 3)
                .unwrap(),
            [c4]
        );
    }

    #[test]
    fn a_range_with_candidates_over_the_cap_fails() {
        let (_d, store) = fresh_store();
        let blob = put_blob(&store, b"data");
        let tree = put_tree(&store, "f.txt", blob);
        let c1 = put_commit(&store, tree, vec![], 1);
        let c2 = put_commit(&store, tree, vec![c1], 2);
        let c3 = put_commit(&store, tree, vec![c2], 3);
        let c4 = put_commit(&store, tree, vec![c3], 4);
        // Three candidates above c1: c4, c3 and c2.
        let err =
            enumerate_range_with_cap(&store, &crate::shallow::Boundary::default(), c4, &[c1], 2)
                .unwrap_err();
        assert!(
            matches!(&err, BisectError::History(e) if names_limit(e, CANDIDATE_LIMIT)),
            "{err:?}"
        );
        assert!(err.to_string().contains(CANDIDATE_LIMIT), "{err}");
        assert_eq!(
            enumerate_range_with_cap(&store, &crate::shallow::Boundary::default(), c4, &[c1], 3)
                .unwrap(),
            [c4, c3, c2]
        );
    }

    /// The loose object file of `h`.
    fn object_path(dir: &TempDir, h: &Hash) -> PathBuf {
        let hex = hash::to_hex(h);
        RepoLayout::single(dir.path())
            .objects_dir()
            .join(&hex[..2])
            .join(&hex[2..])
    }

    /// root - fork - mid - good, and fork - side; bad = merge(side, good).
    /// Returns the store and [root, fork, mid, good, side, bad].
    fn range_fixture() -> (TempDir, ObjectStore, [Hash; 6]) {
        let (dir, store) = fresh_store();
        let blob = put_blob(&store, b"data");
        let tree = put_tree(&store, "f.txt", blob);
        let root = put_commit(&store, tree, vec![], 1);
        let fork = put_commit(&store, tree, vec![root], 2);
        let mid = put_commit(&store, tree, vec![fork], 3);
        let good = put_commit(&store, tree, vec![mid], 4);
        let side = put_commit(&store, tree, vec![fork], 5);
        let bad = put_commit(&store, tree, vec![side, good], 6);
        (dir, store, [root, fork, mid, good, side, bad])
    }

    /// Assert that the range fails and names `culprit`.
    fn assert_fails_naming(store: &ObjectStore, bad: Hash, good: Hash, culprit: &Hash) {
        let err = enumerate_range(store, bad, &[good]).unwrap_err();
        assert!(
            matches!(&err, BisectError::History(e) if names_commit(e, culprit)),
            "{err:?}"
        );
        assert!(err.to_string().contains(&hash::to_hex(culprit)), "{err}");
    }

    #[test]
    fn an_unreadable_commit_fails_the_range_and_never_returns_a_part() {
        let (_d, store, [_, _, _, good, side, bad]) = range_fixture();
        assert_eq!(enumerate_range(&store, bad, &[good]).unwrap(), [bad, side]);

        // A missing commit of the good side: the good set would lack fork
        // and root, and the range would offer them although they are known
        // good.
        let (dir, store, [_, _, mid, good, _, bad]) = range_fixture();
        fs::remove_file(object_path(&dir, &mid)).unwrap();
        assert_fails_naming(&store, bad, good, &mid);

        // A missing commit of the bad side: the range would end there and
        // miss every candidate below it.
        let (dir, store, [root, _, _, _, side, bad]) = range_fixture();
        fs::remove_file(object_path(&dir, &side)).unwrap();
        assert_fails_naming(&store, bad, root, &side);

        // A corrupt commit on either side: flip one byte of it.
        let corrupt = |dir: &TempDir, h: &Hash| {
            let path = object_path(dir, h);
            let mut bytes = fs::read(&path).unwrap();
            let last = bytes.len() - 1;
            bytes[last] ^= 0xff;
            fs::write(&path, &bytes).unwrap();
        };
        let (dir, store, [root, _, _, _, side, bad]) = range_fixture();
        corrupt(&dir, &side);
        assert_fails_naming(&store, bad, root, &side);
        let (dir, store, [_, _, mid, good, _, bad]) = range_fixture();
        corrupt(&dir, &mid);
        assert_fails_naming(&store, bad, good, &mid);

        // A parent that is not a commit, on either side.
        let (_d, store, [root, ..]) = range_fixture();
        let blob = put_blob(&store, b"data");
        let tree = put_tree(&store, "f.txt", blob);
        let above_tree = put_commit(&store, tree, vec![tree], 7);
        let top = put_commit(&store, tree, vec![above_tree], 8);
        assert_fails_naming(&store, top, root, &tree);
        assert_fails_naming(&store, top, above_tree, &tree);

        // An object whose bytes match its id but do not decode, on either
        // side.
        let (_d, store, [root, ..]) = range_fixture();
        let tree = put_tree(&store, "f.txt", put_blob(&store, b"data"));
        let junk = store.write(b"bytes that do not decode").unwrap();
        let above_junk = put_commit(&store, tree, vec![junk], 9);
        let top = put_commit(&store, tree, vec![above_junk], 10);
        assert_fails_naming(&store, top, root, &junk);
        assert_fails_naming(&store, top, above_junk, &junk);
    }

    /// The range as a lenient walk enumerates it: a commit it cannot read
    /// ends its path on either side. On a healthy history the strict walk
    /// has to return the same list in the same order.
    fn lenient_range(store: &ObjectStore, bad: Hash, good_hashes: &[Hash]) -> Vec<Hash> {
        let mut good_set: HashSet<Hash> = HashSet::new();
        for g in good_hashes {
            crate::ops::graph::collect_history_with_cap(
                store,
                *g,
                &mut good_set,
                usize::MAX,
                "test walk",
            )
            .unwrap();
        }
        let mut visited: HashSet<Hash> = HashSet::new();
        let mut candidates: Vec<Hash> = Vec::new();
        let mut queue: Vec<Hash> = vec![bad];
        let mut head = 0usize;
        while head < queue.len() {
            let current = queue[head];
            head += 1;
            if !visited.insert(current) || good_set.contains(&current) {
                continue;
            }
            candidates.push(current);
            if let Ok(Object::Commit(commit)) = store.read_object(&current) {
                queue.extend(commit.parents);
            }
        }
        candidates
    }

    #[test]
    fn the_range_of_a_healthy_history_matches_a_lenient_walk() {
        for seed in 1..=60u64 {
            let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let mut below = |n: usize| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                usize::try_from(state >> 33).unwrap() % n
            };
            let (_d, store) = fresh_store();
            let blob = put_blob(&store, b"data");
            let tree = put_tree(&store, "f.txt", blob);
            // Chains, merges of two or three parents, jumps back and roots.
            let n = 1 + below(40);
            let mut hashes: Vec<Hash> = Vec::new();
            for i in 0..n {
                let mut parents = Vec::new();
                if i > 0 && below(20) != 0 {
                    match below(10) {
                        0 => {
                            for _ in 0..2 + below(2) {
                                parents.push(hashes[below(i)]);
                            }
                        }
                        1 => parents.push(hashes[below(i)]),
                        _ => parents.push(hashes[i - 1]),
                    }
                }
                hashes.push(put_commit(&store, tree, parents, i as u64));
            }
            let bad = hashes[below(n)];
            let goods: Vec<Hash> = (0..=below(2)).map(|_| hashes[below(n)]).collect();
            assert_eq!(
                enumerate_range(&store, bad, &goods).unwrap(),
                lenient_range(&store, bad, &goods),
                "seed {seed}"
            );
        }
    }

    #[test]
    fn enumerate_range_on_linear_chain() {
        let (_d, store) = fresh_store();
        let blob = put_blob(&store, b"data");
        let tree = put_tree(&store, "f.txt", blob);
        let mut commits = Vec::new();
        commits.push(put_commit(&store, tree, vec![], 1));
        for i in 1..8 {
            let parent = commits[i - 1];
            commits.push(put_commit(&store, tree, vec![parent], (i + 1) as u64));
        }
        // bad=c8 (index 7), good=[c2 (index 1)]
        // Candidates should be c3..c8 (6 commits), starting BFS from c8.
        let cands = enumerate_range(&store, commits[7], &[commits[1]]).unwrap();
        assert_eq!(cands.len(), 6);
        assert_eq!(cands[0], commits[7]);
    }

    #[test]
    fn enumerate_range_with_diamond_merge() {
        let (_d, store) = fresh_store();
        let blob = put_blob(&store, b"d");
        let tree = put_tree(&store, "f.txt", blob);
        let c1 = put_commit(&store, tree, vec![], 1);
        let c2 = put_commit(&store, tree, vec![c1], 2);
        let c3 = put_commit(&store, tree, vec![c1], 3);
        let c4 = put_commit(&store, tree, vec![c2, c3], 4);
        let cands = enumerate_range(&store, c4, &[c1]).unwrap();
        assert_eq!(cands.len(), 3);
        assert_eq!(cands[0], c4);
    }

    #[test]
    fn enumerate_range_same_good_and_bad_yields_empty() {
        let (_d, store) = fresh_store();
        let blob = put_blob(&store, b"d");
        let tree = put_tree(&store, "f.txt", blob);
        let c1 = put_commit(&store, tree, vec![], 1);
        let cands = enumerate_range(&store, c1, &[c1]).unwrap();
        assert!(cands.is_empty());
    }

    #[test]
    fn next_step_need_more_when_no_bad() {
        let (_d, store) = fresh_store();
        let state = BisectState {
            orig_head: ZERO,
            orig_branch: None,
            bad_hash: None,
            good_hashes: vec![hash::hash(b"x")],
            skipped: BTreeSet::new(),
        };
        assert_eq!(next_step(&store, &state).unwrap(), BisectStep::NeedMore);
    }

    #[test]
    fn next_step_drives_bisect_to_completion() {
        // good < midpoint < bad → midpoint selection.
        let (_d, store) = fresh_store();
        let blob = put_blob(&store, b"data");
        let tree = put_tree(&store, "f.txt", blob);
        let mut commits = Vec::new();
        commits.push(put_commit(&store, tree, vec![], 1));
        for i in 1..6 {
            let parent = commits[i - 1];
            commits.push(put_commit(&store, tree, vec![parent], (i + 1) as u64));
        }
        // bad = c6 (index 5), good = [c1 (index 0)]
        let mut state = BisectState {
            orig_head: commits[5],
            orig_branch: None,
            bad_hash: Some(commits[5]),
            good_hashes: vec![commits[0]],
            skipped: BTreeSet::new(),
        };
        // Drive the bisect, simulating a "first-bad = c4" scenario:
        // c1 good; c2..c5 unknown; c6 bad. Truth = c4 (index 3) is first bad.
        let truth = commits[3];

        let mut iters = 0;
        loop {
            assert!(iters < 8, "bisect should converge within 8 iterations");
            iters += 1;
            match next_step(&store, &state).unwrap() {
                BisectStep::Found(h) => {
                    assert_eq!(h, truth);
                    break;
                }
                BisectStep::Testing { hash, .. } => {
                    // Test: anything older than truth is good, truth and
                    // newer is bad.
                    let idx = commits.iter().position(|c| *c == hash).unwrap();
                    let truth_idx = commits.iter().position(|c| *c == truth).unwrap();
                    if idx < truth_idx {
                        state.good_hashes.push(hash);
                    } else {
                        state.bad_hash = Some(hash);
                    }
                }
                BisectStep::NeedMore => panic!("unexpected NeedMore"),
                BisectStep::Ambiguous { .. } => panic!("unexpected ambiguous"),
            }
        }
    }

    #[test]
    fn skip_advances_midpoint_to_neighbor() {
        // Linear chain: c1 < c2 < c3 < c4 < c5 < c6
        // good=c1, bad=c6, natural midpoint=c3 (index 2 of candidates c2..c6).
        // Skip c3 → should pick neighbor (c2 or c4).
        let (_d, store) = fresh_store();
        let blob = put_blob(&store, b"data");
        let tree = put_tree(&store, "f.txt", blob);
        let mut commits = Vec::new();
        commits.push(put_commit(&store, tree, vec![], 1)); // c1 = index 0
        for i in 1..6 {
            let parent = commits[i - 1];
            commits.push(put_commit(&store, tree, vec![parent], (i + 1) as u64));
        }
        // Enumerate range first to know what the natural midpoint would be.
        let cands = enumerate_range(&store, commits[5], &[commits[0]]).unwrap();
        // Natural midpoint without skip.
        let natural_mid = pick_midpoint(&cands);
        assert_ne!(natural_mid, ZERO, "should have a natural midpoint");

        // Now skip the natural midpoint.
        let mut skipped = BTreeSet::new();
        skipped.insert(natural_mid);

        let skipped_mid = pick_midpoint_skip(&cands, &skipped);
        assert_ne!(
            skipped_mid, ZERO,
            "should find a neighbor when mid is skipped"
        );
        assert_ne!(
            skipped_mid, natural_mid,
            "skip must advance past the natural midpoint"
        );
        assert!(
            !skipped.contains(&skipped_mid),
            "returned hash must not be in skipped set"
        );
    }

    #[test]
    fn next_step_skip_advances_then_finds() {
        // 5-commit chain: c1 good, c6 bad, truth = c4 (index 3).
        // Skip a good-side commit (c2) far from the truth: it is bypassed as
        // `good` advances, so bisect still converges definitively (a skip
        // that STRANDED the truth next to `bad` would instead be ambiguous —
        // covered by the CLI `bisect run` tests).
        let (_d, store) = fresh_store();
        let blob = put_blob(&store, b"data");
        let tree = put_tree(&store, "f.txt", blob);
        let mut commits = Vec::new();
        commits.push(put_commit(&store, tree, vec![], 1));
        for i in 1..6 {
            let p = commits[i - 1];
            commits.push(put_commit(&store, tree, vec![p], (i + 1) as u64));
        }
        let truth = commits[3]; // c4

        let mut skipped = BTreeSet::new();
        skipped.insert(commits[1]); // skip c2, a good-side commit

        let mut state = BisectState {
            orig_head: commits[5],
            orig_branch: None,
            bad_hash: Some(commits[5]),
            good_hashes: vec![commits[0]],
            skipped,
        };

        let mut iters = 0;
        loop {
            assert!(iters < 10, "bisect with skip should converge");
            iters += 1;
            match next_step(&store, &state).unwrap() {
                BisectStep::Found(_) => break,
                BisectStep::Testing { hash, .. } => {
                    let idx = commits.iter().position(|c| *c == hash).unwrap();
                    let truth_idx = commits.iter().position(|c| *c == truth).unwrap();
                    if idx < truth_idx {
                        state.good_hashes.push(hash);
                    } else {
                        state.bad_hash = Some(hash);
                    }
                }
                BisectStep::NeedMore => panic!("unexpected NeedMore"),
                BisectStep::Ambiguous { .. } => panic!("unexpected ambiguous"),
            }
        }
    }

    #[test]
    fn pick_midpoint_skip_all_skipped_returns_zero() {
        let c1 = hash::hash(b"c1");
        let c2 = hash::hash(b"c2");
        let c3 = hash::hash(b"c3");
        let mut skipped = BTreeSet::new();
        skipped.insert(c1);
        skipped.insert(c2);
        skipped.insert(c3);
        assert_eq!(pick_midpoint_skip(&[c1, c2, c3], &skipped), ZERO);
    }

    #[test]
    fn read_state_rejects_an_oversize_file() {
        let dir = TempDir::new().unwrap();
        let layout = RepoLayout::single(dir.path());
        fs::create_dir_all(dir.path().join(".kit")).unwrap();
        let big = vec![b'a'; usize::try_from(MAX_BISECT_FILE_BYTES).unwrap() + 1];
        fs::write(layout.bisect_file(), big).unwrap();
        assert!(matches!(
            read_state(&layout),
            Err(BisectError::InvalidBisectState)
        ));
    }

    #[test]
    fn read_state_reports_a_missing_file() {
        let dir = TempDir::new().unwrap();
        let layout = RepoLayout::single(dir.path());
        assert!(matches!(
            read_state(&layout),
            Err(BisectError::NoBisectInProgress)
        ));
    }
}
