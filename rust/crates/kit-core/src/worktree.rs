//! Worktree → tree-object builder.
//!
//! Walks a directory, applies `.kitignore`, hashes each file as a
//! [`Blob`](crate::object::Blob), recurses on subdirectories, validates
//! symlink targets against path-traversal, and writes a single root
//! [`Tree`] into the supplied [`ObjectStore`].
//!
//! Notes:
//!
//! - Files at or below [`CHUNK_THRESHOLD`] are stored as a single
//!   [`Blob`](crate::object::Blob). Files above the threshold are
//!   chunked with [`crate::chunker::FastCdc::v1`]; each chunk is
//!   stored as a `Blob` and the file is represented by a
//!   [`ChunkedBlob`] manifest whose hash
//!   is what lands in the parent tree.
//! - We never follow symlinks while walking. Linux/macOS `read_link`
//!   reports the target verbatim and we hash it as a blob.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::chunker::{ChunkReader, Chunker};
use crate::hash::Hash;
use crate::ignore::{self, IgnoreList};
use crate::index::{self, Index};
use crate::object::{ChunkedBlob, EntryMode, Object, Tree, TreeEntry};
use crate::serialize;
use crate::store::{ChunkOrigin, HashedChunk, ObjectSink, ObjectStore};

/// Files larger than this go through the chunker (1 MiB).
pub const CHUNK_THRESHOLD: u64 = 1024 * 1024;

/// Cap on a file that kit reads from the worktree or holds whole in
/// memory (1 GiB). A stored `ChunkedBlob` may be larger, up to
/// [`serialize::MAX_CHUNKED_TOTAL_SIZE`]; a reader that would hold such a
/// file whole refuses it with [`WorktreeError::ContentTooLarge`].
pub const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;

/// Errors returned by this module.
#[derive(Debug, thiserror::Error)]
pub enum WorktreeError {
    /// `read_link` returned a target that fails [`validate_symlink_target`].
    #[error("symlink target '{0}' is invalid (absolute or contains '..')")]
    InvalidSymlinkTarget(String),
    /// A file is larger than `limit`: [`MAX_FILE_BYTES`] for a reader that holds
    /// the whole file, [`serialize::MAX_CHUNKED_TOTAL_SIZE`] for ingest.
    #[error("file '{}' exceeds the {limit} byte limit", path.display())]
    FileTooLarge {
        /// The file that exceeded the limit.
        path: PathBuf,
        /// The limit that applied, in bytes.
        limit: u64,
    },
    /// A stored file's content is larger than [`MAX_FILE_BYTES`], so a
    /// reader that holds the whole file in memory refuses it.
    #[error("stored content of {size} bytes exceeds the {MAX_FILE_BYTES} byte in-memory limit")]
    ContentTooLarge {
        /// The content's size from its manifest.
        size: u64,
    },
    /// Path component had non-UTF-8 bytes; tree entry names must be UTF-8.
    #[error("path component is not valid UTF-8")]
    InvalidUtf8,
    /// Underlying I/O failure.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// Error encoding/serialising an object on its way into the store.
    #[error(transparent)]
    Object(#[from] crate::object::KitError),
    /// Error returned by the object store.
    #[error(transparent)]
    Store(#[from] crate::store::StoreError),
    /// A `hash_chunks` callback passed to
    /// [`store_large_file_streaming_with`]/[`hash_file_with_metadata_with`]
    /// returned a different number of hashes than the batch it was given —
    /// a contract violation by the caller (see those functions' docs),
    /// never a normal runtime condition. Reported as a typed error rather
    /// than a panic since the caller here is `kit-bin`, a
    /// long(er)-running process where a hard panic is a worse failure mode
    /// than a clean, exit-coded error.
    #[error("hash_chunks callback returned {actual} hashes for a {expected}-chunk batch")]
    ChunkBatchLengthMismatch { expected: usize, actual: usize },
}

/// Result alias used throughout this module.
pub type WorktreeResult<T> = Result<T, WorktreeError>;

mod blob;
pub use blob::{
    LoadedBlob, content_eq, content_eq_bytes, content_eq_reader, content_fingerprint, read_blob,
    write_blob,
};

/// Validate a symlink target: non-empty, relative, and free of `..`
/// segments. The rule is the same on every platform, so it also rejects
/// `\`, `:` and NUL, which Windows reads as separators, drive prefixes
/// or stream markers.
#[must_use]
pub fn validate_symlink_target(target: &str) -> bool {
    if target.is_empty() || target.starts_with('/') {
        return false;
    }
    if target.bytes().any(|b| matches!(b, 0 | b'\\' | b':')) {
        return false;
    }
    target.split('/').all(|part| part != "..")
}

/// A hash-time stat observation: while building a tree we re-hashed
/// `path` (its cache was absent or racy-smudged) and the result equals
/// the staging index's hash — so the stat captured from the OPENED file
/// descriptor *before* its content was read proves the entry clean.
/// `status` consumes these to heal the stat cache without ever pairing
/// a post-verification stat with a pre-verification hash (the unsound
/// verify-then-stat order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatObservation {
    /// Repo-relative path, `/`-separated (index path form).
    pub path: String,
    /// The content hash the re-hash produced (== the index entry's).
    pub object_hash: Hash,
    /// Stat fields captured from the opened fd before the read, in
    /// [`stat_cache_fields`] order.
    pub mtime_ns: u64,
    pub size: u64,
    pub ino: u64,
    pub ctime_ns: u64,
}

/// Build a tree object for `dir` and its subdirectories. Honours the
/// `.gitignore` + `.kitignore` ignore files loaded from `dir`.
///
/// Ignore rules only exclude **untracked** content: a path that is tracked
/// (or whose subtree holds tracked content) is always included even if it
/// matches an ignore rule, so a tracked file matching `.gitignore` is never
/// dropped from the worktree snapshot (which would misreport it as a deletion
/// in status/diff). The staging index at `<dir>/.kit/index` provides the
/// tracked set; an absent index means nothing is tracked.
///
/// # Errors
/// See [`WorktreeError`].
pub fn build_tree<S: ObjectSink + Sync + ?Sized>(sink: &S, dir: &Path) -> WorktreeResult<Hash> {
    build_tree_filtered(sink, dir, None)
}

/// Like [`build_tree`], but the caller supplies the authoritative tracked
/// set (`index`). Callers that seed their index from `HEAD` when no index
/// file exists yet (status, restore safety) MUST pass it here so a tracked
/// file that matches an ignore rule is not dropped right after a checkout.
/// `None` falls back to the on-disk `<dir>/.kit/index` (empty if absent).
///
/// # Errors
/// See [`WorktreeError`].
pub fn build_tree_filtered<S: ObjectSink + Sync + ?Sized>(
    sink: &S,
    dir: &Path,
    index: Option<&Index>,
) -> WorktreeResult<Hash> {
    build_tree_filtered_observed(sink, dir, index, &mut Vec::new())
}

/// [`build_tree_filtered`] that additionally reports every
/// [`StatObservation`] (file re-hashed to a hash matching its index
/// entry) into `observations`, so callers can heal the stat cache from
/// hash-time stats.
///
/// # Errors
/// See [`WorktreeError`].
pub fn build_tree_filtered_observed<S: ObjectSink + Sync + ?Sized>(
    sink: &S,
    dir: &Path,
    index: Option<&Index>,
    observations: &mut Vec<StatObservation>,
) -> WorktreeResult<Hash> {
    build_tree_snapshot(sink, None, dir, index, observations, false, None)
}

/// Build a snapshot with read access to newly written and indexed objects.
/// On a cache miss, equal bytes preserve the staged object identity even when
/// the current chunker would choose a different representation.
///
/// # Errors
/// See [`WorktreeError`]; unreadable staged content is an error.
pub fn build_tree_filtered_observed_with_source<S: ObjectSink + Sync + ?Sized>(
    sink: &S,
    source: &(dyn crate::store::ObjectSource + Sync),
    dir: &Path,
    index: Option<&Index>,
    observations: &mut Vec<StatObservation>,
) -> WorktreeResult<Hash> {
    build_tree_snapshot(sink, Some(source), dir, index, observations, false, None)
}

/// [`build_tree_filtered_observed_with_source`] that also records, in
/// `listings`, what the walk read of each directory it entered. A caller that
/// must list those directories again can read them from `listings` and spare
/// the second pass over the disk.
///
/// # Errors
/// See [`build_tree_filtered_observed_with_source`].
pub fn build_tree_filtered_listed_with_source<S: ObjectSink + Sync + ?Sized>(
    sink: &S,
    source: &(dyn crate::store::ObjectSource + Sync),
    dir: &Path,
    index: Option<&Index>,
    listings: &mut DirListings,
) -> WorktreeResult<Hash> {
    build_tree_snapshot(
        sink,
        Some(source),
        dir,
        index,
        &mut Vec::new(),
        false,
        Some(listings),
    )
}

// Status hides interrupted restore artifacts. Restore safety checks use
// the complete snapshot so they can still protect a conflicting entry.
pub(crate) fn build_tree_snapshot<S: ObjectSink + Sync + ?Sized>(
    sink: &S,
    source: Option<&(dyn crate::store::ObjectSource + Sync)>,
    dir: &Path,
    index: Option<&Index>,
    observations: &mut Vec<StatObservation>,
    for_status: bool,
    listings: Option<&mut DirListings>,
) -> WorktreeResult<Hash> {
    let ignores = load_ignores(dir)?;
    snapshot_with_ignores(
        sink,
        source,
        dir,
        index,
        observations,
        for_status,
        listings,
        &ignores,
    )
}

/// Like [`build_tree_filtered`], but untracked files that the ignore rules
/// match are kept too. Only `.kit` and `.git` are left out, at any depth, and
/// no ignore file is read. This is the snapshot of `stash push --all`.
///
/// # Errors
/// See [`WorktreeError`].
pub fn build_tree_including_ignored<S: ObjectSink + Sync + ?Sized>(
    sink: &S,
    dir: &Path,
    index: Option<&Index>,
) -> WorktreeResult<Hash> {
    snapshot_with_ignores(
        sink,
        None,
        dir,
        index,
        &mut Vec::new(),
        false,
        None,
        &IgnoreList::new(),
    )
}

fn load_ignores(dir: &Path) -> WorktreeResult<IgnoreList> {
    ignore::load(dir).map_err(|e| match e {
        crate::ignore::IgnoreError::Io(io) => WorktreeError::Io(io),
        crate::ignore::IgnoreError::FileTooLarge => {
            WorktreeError::Io(io::Error::other("ignore file exceeds 1 MiB"))
        }
        limit @ (crate::ignore::IgnoreError::TooManyPatterns
        | crate::ignore::IgnoreError::PatternTooLong) => {
            WorktreeError::Io(io::Error::other(limit.to_string()))
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn snapshot_with_ignores<S: ObjectSink + Sync + ?Sized>(
    sink: &S,
    source: Option<&(dyn crate::store::ObjectSource + Sync)>,
    dir: &Path,
    index: Option<&Index>,
    observations: &mut Vec<StatObservation>,
    for_status: bool,
    listings: Option<&mut DirListings>,
    ignores: &IgnoreList,
) -> WorktreeResult<Hash> {
    // Tracked set for ignore exemption: the caller's index if given, else the
    // on-disk index (missing/unreadable = empty = nothing tracked).
    let loaded;
    let index = if let Some(i) = index {
        i
    } else {
        // Single-layout assumption: `dir` is treated as a classic
        // single-worktree root. Linked-worktree callers (for example a linked worktree)
        // must pass `Some(index)` or this fallback reads the wrong
        // index; the CLI always passes the discovered layout's index.
        loaded = index::read_index(&crate::layout::RepoLayout::single(dir))
            .map_err(|e| WorktreeError::Io(io::Error::other(e)))?;
        &loaded
    };
    // O(1) per-file entry lookups; `Index::find_entry` is a linear scan
    // and the walk consults it once per regular file.
    let by_path: std::collections::HashMap<&str, &crate::index::IndexEntry> =
        index.entries.iter().map(|e| (e.path.as_str(), e)).collect();
    let stats = TrackedStats::collect(dir, index);
    let mut misses = Vec::new();
    let pending = build_tree_inner(
        sink,
        dir,
        "",
        ignores,
        index,
        &by_path,
        &stats,
        false,
        for_status,
        &mut misses,
        listings,
    )?;
    let mut hashed = vec![
        TreeEntry {
            name: Vec::new(),
            mode: EntryMode::Blob,
            object_hash: crate::hash::ZERO
        };
        misses.len()
    ];
    hash_pending_files(
        sink,
        source,
        &misses,
        &mut hashed,
        observations,
        available_threads(),
        for_status,
    )?;
    pending.write(sink, &hashed)
}

fn retained_content_hash(
    source: Option<&(dyn crate::store::ObjectSource + Sync)>,
    indexed: Option<&crate::index::IndexEntry>,
    fresh: Hash,
) -> WorktreeResult<Hash> {
    if let (Some(entry), Some(source)) = (indexed, source)
        && entry.status != crate::index::EntryStatus::Removed
        && content_eq(source, &entry.object_hash, &fresh)?
    {
        return Ok(entry.object_hash);
    }
    Ok(fresh)
}

fn directory_ignores<'a>(
    dir: &Path,
    inherited: &'a IgnoreList,
    keep_inherited: bool,
) -> WorktreeResult<std::borrow::Cow<'a, IgnoreList>> {
    if keep_inherited {
        Ok(std::borrow::Cow::Borrowed(inherited))
    } else {
        inherited
            .load_directory(dir)
            .map(std::borrow::Cow::Owned)
            .map_err(|e| WorktreeError::Io(io::Error::other(e)))
    }
}

/// The `lstat` of `path`, which is `rel_path` from the root: the stat pass's if
/// it took one, else a fresh one, which does not follow symlinks. A path the
/// pass could not stat is stat'ed here, so its error surfaces where the walk
/// reaches it.
fn stat_of<'a>(
    stats: &'a TrackedStats,
    rel_path: &str,
    path: &Path,
) -> io::Result<std::borrow::Cow<'a, fs::Metadata>> {
    match stats.get(rel_path) {
        Some(meta) => Ok(std::borrow::Cow::Borrowed(meta)),
        None => path.symlink_metadata().map(std::borrow::Cow::Owned),
    }
}

/// Add the regular file `name`, whose stat is `meta`, to the tree being built.
///
/// Stat cache: when the staging index proves this file's content via
/// mtime+size+ino+ctime (+exec class), reuse the staged hash without opening
/// the file — O(stat) instead of O(content) for unchanged files. The object was
/// stored at `add` time, so the tree reference stays resolvable. Any other
/// file is a miss, to be hashed once the walk is done.
#[allow(clippy::too_many_arguments)]
fn push_file<'e>(
    entries: &mut Vec<TreeEntry>,
    files: &mut Vec<(usize, usize)>,
    misses: &mut Vec<PendingFileHash<'e>>,
    indexed: Option<&'e crate::index::IndexEntry>,
    meta: &fs::Metadata,
    name: String,
    abs_path: PathBuf,
    rel_path: String,
) {
    if let Some(e) = indexed.filter(|e| stat_matches(e, meta)) {
        entries.push(TreeEntry {
            name: name.into_bytes(),
            mode: entry_mode_from_file_metadata(meta),
            object_hash: e.object_hash,
        });
        return;
    }
    // Placeholder, overwritten by `hash_pending_files` below once every miss
    // in this directory has been hashed — its slot is this entry's fixed
    // position in `entries`.
    let slot = entries.len();
    entries.push(TreeEntry {
        name: name.into_bytes(),
        mode: EntryMode::Blob,
        object_hash: crate::hash::ZERO,
    });
    files.push((slot, misses.len()));
    misses.push(PendingFileHash {
        slot: misses.len(),
        abs_path,
        rel_path,
        indexed,
        #[cfg(not(target_arch = "wasm32"))]
        size: meta.len(),
    });
}

/// `rel_dir` is the path of `dir` relative to the repo root (empty at the
/// root), so ignore patterns can be matched against full repo-relative paths
/// rather than bare basenames. `parent_ignored` carries down whether an
/// ancestor directory is ignored (git "everything under an excluded dir is
/// excluded"); `index` is the tracked set used to exempt tracked content.
#[allow(clippy::too_many_arguments)]
fn build_tree_inner<'e, S: ObjectSink + Sync + ?Sized>(
    sink: &S,
    dir: &Path,
    rel_dir: &str,
    ignores: &IgnoreList,
    index: &Index,
    by_path: &std::collections::HashMap<&str, &'e crate::index::IndexEntry>,
    stats: &TrackedStats,
    parent_ignored: bool,
    for_status: bool,
    misses: &mut Vec<PendingFileHash<'e>>,
    mut listings: Option<&mut DirListings>,
) -> WorktreeResult<PendingTree> {
    let scoped = directory_ignores(dir, ignores, rel_dir.is_empty() || parent_ignored)?;
    let ignores = scoped.as_ref();
    let mut entries: Vec<TreeEntry> = Vec::new();
    let mut files = Vec::new();
    let mut children = Vec::new();
    let mut listing = listings.is_some().then(Vec::new);

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let name_str = file_name
            .to_str()
            .ok_or(WorktreeError::InvalidUtf8)?
            .to_string();
        let rel_path = if rel_dir.is_empty() {
            name_str.clone()
        } else {
            format!("{rel_dir}/{name_str}")
        };
        let stat = stat_of(stats, &rel_path, &entry.path())?;
        let meta: &fs::Metadata = &stat;
        let is_dir = meta.is_dir();
        if let Some(listing) = &mut listing {
            listing.push((name_str.clone(), is_dir));
        }
        // A historical entry, including a staged deletion, still has a path
        // of its own. A scratch file cannot take the place of a tracked directory.
        if for_status
            && !is_dir
            && crate::ops::restore::is_restore_temp_name(&name_str)
            && !by_path.contains_key(rel_path.as_str())
        {
            continue;
        }
        // Exclude ignored content, but only when it is UNTRACKED — a tracked
        // path (or a dir holding tracked content) is always kept so status/
        // diff see it. An ignored dir with tracked content is descended into
        // (carrying the ignored bit) so its untracked children stay excluded.
        let entry_ignored = parent_ignored || ignores.is_ignored(&rel_path, is_dir);
        if entry_ignored && !index.tracks_path_or_descendant(&rel_path) {
            continue;
        }

        let name_bytes = name_str.as_bytes();
        if !TreeEntry::validate_name(name_bytes) {
            return Err(WorktreeError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid tree entry name: {name_str:?}"),
            )));
        }

        if meta.file_type().is_file() {
            push_file(
                &mut entries,
                &mut files,
                misses,
                by_path.get(rel_path.as_str()).copied(),
                meta,
                name_str,
                entry.path(),
                rel_path,
            );
        } else if meta.file_type().is_dir() {
            // A directory on disk at a path tracked as a *file* shadows that
            // tracked entry. git reports only the tracked-side deletion and
            // suppresses the directory's contents as untracked; mirror
            // that by leaving the whole subtree out of the snapshot, so the
            // tracked file reads as deleted and nothing inside surfaces.
            if index.has_tracked_file_at(&rel_path) {
                continue;
            }
            let h = build_tree_inner(
                sink,
                &entry.path(),
                &rel_path,
                ignores,
                index,
                by_path,
                stats,
                entry_ignored,
                for_status,
                misses,
                listings.as_deref_mut(),
            )?;
            children.push((entries.len(), h));
            entries.push(TreeEntry {
                name: name_str.into_bytes(),
                mode: EntryMode::Tree,
                object_hash: crate::hash::ZERO,
            });
        } else if meta.file_type().is_symlink() {
            entries.push(symlink_entry(sink, &entry.path(), name_str.into_bytes())?);
        } else {
            // Block / char / fifo / socket — silently skip.
        }
    }

    if let (Some(listings), Some(listing)) = (listings, listing) {
        listings.dirs.insert(rel_dir.to_owned(), listing);
    }
    Ok(PendingTree {
        entries,
        files,
        children,
    })
}

fn symlink_entry<S: ObjectSink + ?Sized>(
    sink: &S,
    path: &Path,
    name: Vec<u8>,
) -> WorktreeResult<TreeEntry> {
    let target = fs::read_link(path)?;
    let target_str = target.to_str().ok_or(WorktreeError::InvalidUtf8)?;
    if !validate_symlink_target(target_str) {
        return Err(WorktreeError::InvalidSymlinkTarget(target_str.to_owned()));
    }
    let target_bytes = target_str.as_bytes();
    let prologue = serialize::blob_prologue(target_bytes.len())?;
    Ok(TreeEntry {
        name,
        mode: EntryMode::Symlink,
        object_hash: sink.put_parts(&[&prologue, target_bytes])?,
    })
}

/// Below this many tracked entries a walk stats each file as it reaches it:
/// the dispatch to the thread pool costs more than the stats it spreads. A
/// `lstat` of a cached path is a few microseconds, so about 500 of them cost
/// as much as waking the pool.
#[cfg(not(target_arch = "wasm32"))]
const STAT_PASS_MIN_ENTRIES: usize = 512;

/// The `lstat` of the files an index tracks, taken on the thread pool before
/// a walk of the worktree that will ask for almost every one of them.
///
/// It is a cache the walk consults, never a replacement for the walk. The
/// walk looks a path up only after it found the name in a directory it read,
/// so a path behind a symlink or inside a directory the walk does not enter
/// is never asked for, though `lstat("link/x")` would follow the link. A path
/// the pass could not stat, because the file is gone or unreadable, has no
/// entry: the walk stats it itself, so the error and its place in the walk
/// stay what they were. Entries are looked up by path, so the order the pool
/// finished them in changes nothing.
///
/// A file that changes between the pass and the walk is judged as it was at
/// the pass, as git's `preloadindex` does; an edit made while the command
/// runs has no defined side of it either way.
#[derive(Debug, Default)]
pub struct TrackedStats {
    stats: std::collections::HashMap<String, fs::Metadata>,
}

/// Whether the stat pass is worth its fork: more than one thread to run it
/// on, and at least [`STAT_PASS_MIN_ENTRIES`] tracked entries to stat.
#[cfg(not(target_arch = "wasm32"))]
fn stat_pass_runs(threads: usize, entries: usize) -> bool {
    threads > 1 && entries >= STAT_PASS_MIN_ENTRIES
}

impl TrackedStats {
    /// Stat every entry of `index` that is not a deletion, under `root`.
    /// Below 512 entries, on one thread, and on wasm,
    /// it takes none and leaves every stat to the walk.
    #[must_use]
    pub fn collect(root: &Path, index: &Index) -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        if stat_pass_runs(available_threads(), index.entries.len()) {
            use rayon::prelude::*;
            let stats = index
                .entries
                .par_iter()
                .filter(|entry| entry.status != index::EntryStatus::Removed)
                .filter_map(|entry| {
                    let meta = fs::symlink_metadata(root.join(&entry.path)).ok()?;
                    Some((entry.path.clone(), meta))
                })
                .collect();
            return Self { stats };
        }
        let _ = (root, index);
        Self::default()
    }

    /// The stat the pass took of the tracked path `path`, if it took one.
    #[must_use]
    pub fn get(&self, path: &str) -> Option<&fs::Metadata> {
        self.stats.get(path)
    }
}

/// What a walk read of each directory it entered: every name that is valid
/// UTF-8 and whether it is a directory (not a symlink to one), in the order the
/// file system listed them, under the directory's path from the root.
///
/// The directories a walk leaves out, as it does an ignored one, are not in
/// it, so a caller reads those from the disk.
#[derive(Debug, Default)]
pub struct DirListings {
    dirs: std::collections::HashMap<String, Vec<(String, bool)>>,
}

impl DirListings {
    /// The listing of the directory `rel_dir` (empty for the root), if the
    /// walk read it.
    #[must_use]
    pub fn get(&self, rel_dir: &str) -> Option<&[(String, bool)]> {
        self.dirs.get(rel_dir).map(Vec::as_slice)
    }
}

/// Directory entries retain their walk slots until every file has been hashed.
struct PendingTree {
    entries: Vec<TreeEntry>,
    files: Vec<(usize, usize)>,
    children: Vec<(usize, PendingTree)>,
}

impl PendingTree {
    fn write<S: ObjectSink + ?Sized>(
        mut self,
        sink: &S,
        hashed: &[TreeEntry],
    ) -> WorktreeResult<Hash> {
        for (slot, file) in self.files {
            self.entries[slot].object_hash = hashed[file].object_hash;
            self.entries[slot].mode = hashed[file].mode;
        }
        for (slot, child) in self.children {
            self.entries[slot].object_hash = child.write(sink, hashed)?;
        }
        self.entries.sort_by(|a, b| a.name.cmp(&b.name));
        let bytes = serialize::serialize(&Object::Tree(Tree {
            entries: self.entries,
        }))?;
        Ok(sink.put(&bytes)?)
    }
}

/// One cache-miss regular file discovered by [`build_tree_inner`]'s walk
/// (its stat cache was absent or racy-smudged): still needs
/// [`hash_file_with_metadata`], off the main walk thread once there's
/// enough of them across the walk to amortize the dispatch. `'e`
/// borrows from the same [`Index`] `by_path` does.
struct PendingFileHash<'e> {
    /// This miss's fixed position in the global hashed-file slots —
    /// stable regardless of how the batch below is chunked or ordered,
    /// so results always land back on the right entry.
    slot: usize,
    abs_path: PathBuf,
    rel_path: String,
    indexed: Option<&'e crate::index::IndexEntry>,
    #[cfg(not(target_arch = "wasm32"))]
    size: u64,
}

/// Below this many cache-miss files per available thread, hashing them
/// in [`build_tree_inner`]'s own loop wins over thread-spawn overhead —
/// same crossover shape as [`probe_staged_objects`]. The value borrows
/// `kit-bin`'s `commands::add::HASH_FANOUT_FILES_PER_THREAD`
/// (measured by benchmark): both fan out the exact same
/// per-item cost, `hash_file_with_metadata`'s open+read+BLAKE3, so the
/// same crossover point applies here. `worktree_walk_fanout` is this
/// path's own regression guard, not a from-scratch tuning.
#[cfg(not(target_arch = "wasm32"))]
const FILE_HASH_MISSES_PER_THREAD: usize = 8;

type HashedFile = (Hash, EntryMode, Option<StatObservation>);

/// Hash every cache-miss file in `misses` (see [`PendingFileHash`]),
/// filling in `entries[slot]` and pushing a [`StatObservation`] for each
/// one whose fresh hash proves the stat cache healable. Sequential
/// below a thread-count-scaled threshold, fanned out across shared
/// workers at or above it. Native workers share Rayon's global pool
/// with input-level BLAKE3 hashing; wasm uses the sequential path. Every file's
/// hash result is written back to `entries`/`observations` in `misses`'
/// original directory-walk order regardless of which thread computed
/// it, so the output is byte-identical to the old fully-sequential
/// loop; the first error in slot order wins, independent of worker completion.
/// Input-level hashing shares the same pool, including files that grow
/// after their stat was read.
fn hash_pending_files<S: ObjectSink + Sync + ?Sized>(
    sink: &S,
    source: Option<&(dyn crate::store::ObjectSource + Sync)>,
    misses: &[PendingFileHash<'_>],
    entries: &mut [TreeEntry],
    observations: &mut Vec<StatObservation>,
    threads: usize,
    for_status: bool,
) -> WorktreeResult<()> {
    // Status reports an untracked file's id but never reads its contents
    // back. Hash it with the usual limits and errors, without retaining its
    // chunks. Tracked files can need a byte comparison across layouts.
    let hash = |m: &PendingFileHash<'_>, parallel| {
        if for_status && m.indexed.is_none() {
            hash_one_pending_file(&crate::store::HashOnlySink::new(), None, m, parallel)
        } else {
            hash_one_pending_file(sink, source, m, parallel)
        }
    };
    #[cfg(target_arch = "wasm32")]
    let _ = threads;
    #[cfg(not(target_arch = "wasm32"))]
    {
        if threads > 1 && misses.len() >= FILE_HASH_MISSES_PER_THREAD.saturating_mul(threads) {
            let results = hash_pending_files_parallel(misses, hash)?;
            apply_hash_results(misses, results, entries, observations);
            return Ok(());
        }
    }
    let results = misses
        .iter()
        .map(|m| hash(m, false))
        .collect::<WorktreeResult<Vec<_>>>()?;
    apply_hash_results(misses, results, entries, observations);
    Ok(())
}

/// Hash one [`PendingFileHash`]: pure function of `sink`/`source` and
/// the miss itself, safe to call concurrently across a batch — shared
/// by [`hash_pending_files`]'s sequential loop and
/// [`hash_pending_files_parallel`]'s worker threads.
fn hash_one_pending_file<S: ObjectSink + ?Sized>(
    sink: &S,
    source: Option<&(dyn crate::store::ObjectSource + Sync)>,
    m: &PendingFileHash<'_>,
    parallel_files: bool,
) -> WorktreeResult<HashedFile> {
    let (mut h, opened_meta) = if parallel_files {
        hash_file_with_metadata_using(sink, &m.abs_path, |sink, reader, path| {
            let chunker = ChunkReader::with_threads(sink.chunker().cdc(), reader, 1);
            store_large_file_chunks(sink, chunker, path, CHECKPOINT_CHUNKS)
        })?
    } else {
        hash_file_with_metadata(sink, &m.abs_path)?
    };
    h = retained_content_hash(source, m.indexed, h)?;
    // Cache miss that re-hashed back to the staged hash: report the
    // observation (stat captured from the opened fd BEFORE the content
    // read) so callers can heal the racy-smudged cache soundly.
    let observation = if let Some(e) = m.indexed
        && e.object_hash == h
    {
        let (mtime_ns, size, ino, ctime_ns) = stat_cache_fields(&opened_meta);
        Some(StatObservation {
            path: m.rel_path.clone(),
            object_hash: h,
            mtime_ns,
            size,
            ino,
            ctime_ns,
        })
    } else {
        None
    };
    Ok((h, entry_mode_from_file_metadata(&opened_meta), observation))
}

/// Parallel branch of [`hash_pending_files`]: an indexed parallel map
/// over `misses`, hashing each one via [`hash_one_pending_file`].
#[cfg(not(target_arch = "wasm32"))]
fn hash_pending_files_parallel(
    misses: &[PendingFileHash<'_>],
    hash: impl Fn(&PendingFileHash<'_>, bool) -> WorktreeResult<HashedFile> + Sync,
) -> WorktreeResult<Vec<HashedFile>> {
    use rayon::prelude::*;
    // Indexed collection preserves slot order, including the first error.
    // Nested BLAKE3 parallelism uses this same global pool.
    let results: Vec<_> = misses
        .par_iter()
        .map(|m| (m.size <= CHUNK_THRESHOLD).then(|| hash(m, true)))
        .collect();
    // Large files use their normal cutter threads after the file pool has
    // quiesced. A small file that grows still gets one cutter in its worker.
    results
        .into_iter()
        .zip(misses)
        .map(|(result, miss)| result.unwrap_or_else(|| hash(miss, false)))
        .collect()
}

/// Write [`hash_pending_files`]'s per-miss results back into `entries`
/// and `observations`, in `misses`' original directory-walk order.
fn apply_hash_results(
    misses: &[PendingFileHash<'_>],
    results: Vec<HashedFile>,
    entries: &mut [TreeEntry],
    observations: &mut Vec<StatObservation>,
) {
    for (m, (hash, mode, observation)) in misses.iter().zip(results) {
        entries[m.slot].object_hash = hash;
        entries[m.slot].mode = mode;
        if let Some(obs) = observation {
            observations.push(obs);
        }
    }
}

/// Build a tree object from an [`Index`] (the staging area).
///
/// Walks the flat list of entries, groups them by directory, and
/// recursively materialises sub-tree objects so the on-disk shape
/// matches what [`build_tree`] would produce for the same set of
/// paths. Entries with [`crate::index::EntryStatus::Removed`] are
/// excluded; everything else maps to an [`EntryMode`] one-to-one.
///
/// A file entry (Blob/Executable) may address either a single
/// [`Blob`](crate::object::Blob) or, for content above
/// [`CHUNK_THRESHOLD`], a [`ChunkedBlob`]
/// manifest — exactly the two shapes `store_file_object` (and hence
/// `add`/`hash_file`/`build_tree`) can produce. Symlink entries must be
/// a single `Blob`. Any other object kind under a file entry is rejected.
///
/// # Errors
/// - [`WorktreeError::Io`] on a [`crate::object::TreeEntry::validate_name`]
///   failure (the path's leaf segment is reserved or alias-prone), or
///   when a file entry points at a non-blob/non-chunked-blob object.
/// - Wraps [`crate::KitError`] surfaced by `serialize` / `store.write`.
pub fn build_tree_from_index(
    store: &ObjectStore,
    index: &crate::index::Index,
) -> WorktreeResult<Hash> {
    // The convenience wrapper publishes a durable tree (commit/merge/
    // rebase/…), so it integrity-verifies staged objects by default.
    build_tree_from_index_with(store, store, index, true)
}

/// [`build_tree_from_index`] writing tree objects through `sink` —
/// pass a [`WriteBatch`](crate::batch::WriteBatch) to amortise the
/// flush cost of all materialised trees into the batch's single commit.
/// `store` is still needed read-only to validate that staged hashes
/// point at blob-shaped objects (a sink cannot read).
///
/// `verify` selects the staged-object integrity check. With `verify =
/// true` (a path that publishes a durable tree) each referenced
/// object is read and re-hashed before the tree is materialised, so a
/// corrupt staged object can never be published. With `verify = false`
/// (ephemeral status/diff snapshots that publish nothing durable) only
/// the 6-byte prologue is read for the blob-shape check — the read path
/// still integrity-verifies the object whenever it is actually used.
///
/// # Errors
/// See [`build_tree_from_index`].
pub fn build_tree_from_index_with<S: ObjectSink + ?Sized>(
    store: &ObjectStore,
    sink: &S,
    index: &crate::index::Index,
    verify: bool,
) -> WorktreeResult<Hash> {
    build_tree_from_index_against(store, sink, index, verify, None)
}

/// [`build_tree_from_index_with`] that checks only the staged objects that
/// differ from the tree `base`, the tree the index is expected to match:
/// the tree of `HEAD` for status, commit and a plain checkout.
///
/// An entry with the same path, mode and object id as in `base` is not
/// opened: `base` already names that object there, so the new tree adds no
/// reference the repository did not have. Such an object that is damaged or
/// missing goes unnoticed here. `closure verify`, which re-hashes a whole
/// closure, a push that sends the object, and any read that uses it still
/// check it.
///
/// The comparison goes by directory. A directory whose tree id equals the
/// one in `base`, and whose object file in the store has the length of its
/// tree object, costs one hash compare and one `stat`, and its tree object
/// is not written again. A tree of `base` that is missing, has another
/// length or cannot be read counts as different: every entry under it is
/// checked and its tree object is written. With `base = None` every entry is
/// checked, as [`build_tree_from_index_with`] does.
///
/// Reads through `sink` must see what `store` holds: a skipped directory is
/// one `store` holds.
/// A skipped tree needs no flush either: `base` names it, and a tree is
/// durable before any ref names it.
///
/// # Errors
/// See [`build_tree_from_index`]. An entry equal to `base` is not checked,
/// so its object raises no error.
pub fn build_tree_from_index_against<S: ObjectSink + ?Sized>(
    store: &ObjectStore,
    sink: &S,
    index: &crate::index::Index,
    verify: bool,
    base: Option<Hash>,
) -> WorktreeResult<Hash> {
    use crate::index::EntryStatus;

    let mut seen_paths = std::collections::HashSet::with_capacity(index.entries.len());

    // Pass 1: validate paths/status and collect the surviving entries'
    // (path, mode, staged hash) — cheap, pure-CPU work, no store access.
    // A path/status problem here defers its error via
    // `deferred_status_err` and stops collecting instead of returning
    // immediately, so pass 3 below still gets a chance to surface a
    // staged-object problem among the entries collected before the
    // stopping point: the earlier of the two in index order wins.
    // Entries at or after the stopping point are never checked.
    let mut kept: Vec<(&str, EntryMode, Hash)> = Vec::with_capacity(index.entries.len());
    let mut deferred_status_err: Option<WorktreeError> = None;
    for entry in &index.entries {
        if !seen_paths.insert(entry.path.as_str()) {
            deferred_status_err = Some(WorktreeError::Io(io::Error::other(format!(
                "duplicate index path: '{}'",
                entry.path
            ))));
            break;
        }
        if entry.status == EntryStatus::Removed {
            continue;
        }
        let mode = match entry.status {
            EntryStatus::Blob => EntryMode::Blob,
            EntryStatus::Executable => EntryMode::Executable,
            EntryStatus::Symlink => EntryMode::Symlink,
            EntryStatus::Tree => {
                // Reserved-but-unused per SPEC-INDEX §3. Reject for
                // now; if a subtree-staging design lands later it
                // can populate this branch.
                deferred_status_err = Some(WorktreeError::Io(io::Error::other(
                    "index entry uses reserved Tree status (subtree staging not implemented)",
                )));
                break;
            }
            EntryStatus::Removed => unreachable!("filtered above"),
        };
        kept.push((entry.path.as_str(), mode, entry.object_hash));
    }

    // Pass 2: lay the kept entries out as directories and compute each
    // directory's tree id — pure CPU, nothing is written yet. A layout
    // error (path conflict, bad name) waits until pass 3 has checked
    // every kept entry, so a staged-object problem wins over it.
    let mut laid_out = IndexDir::lay_out(&kept).and_then(|mut root| {
        root.seal()?;
        Ok(root)
    });

    // Pass 3: one batched staged-object check (fetch the type, then the
    // blob-shape check) for every kept entry that differs from `base`,
    // or for every kept entry when there is no base or pass 2 failed.
    // `probe_staged_objects` fans this out across threads once there's
    // enough work to amortize it (native builds only). Its sequential
    // (default) path short-circuits on the first failing entry in
    // `kept`'s (index) order.
    match (&mut laid_out, base) {
        (Ok(root), Some(base)) => {
            let mut differing = std::collections::HashSet::new();
            root.collect_differing(store, Some(base), "", &mut differing);
            let to_check: Vec<(&str, EntryMode, Hash)> = kept
                .iter()
                .copied()
                .filter(|(path, _, _)| differing.contains(*path))
                .collect();
            probe_staged_objects(store, &to_check, verify)?;
        }
        _ => probe_staged_objects(store, &kept, verify)?,
    }
    if let Some(err) = deferred_status_err {
        return Err(err);
    }
    let root = laid_out?;
    root.write(sink)?;
    Ok(root.id)
}

/// One directory of the tree [`build_tree_from_index_against`] builds.
#[derive(Default)]
struct IndexDir {
    /// Subdirectory name → child directory.
    children: std::collections::BTreeMap<String, IndexDir>,
    /// Leaf entries directly under this directory: name → (mode, hash).
    leaves: std::collections::BTreeMap<String, (EntryMode, Hash)>,
    /// The tree id, set by [`IndexDir::seal`].
    id: Hash,
    /// The serialized tree object, set by [`IndexDir::seal`].
    bytes: Vec<u8>,
    /// The base tree holds this directory as it is, so its tree object is
    /// already stored and is not written.
    in_base: bool,
}

impl IndexDir {
    /// Lay out the validated `(path, mode, hash)` entries as directories.
    fn lay_out(kept: &[(&str, EntryMode, Hash)]) -> WorktreeResult<Self> {
        let mut root = Self::default();
        for &(path, mode, object_hash) in kept {
            // Split "a/b/c.txt" into ["a", "b"] + "c.txt".
            let segments: Vec<&str> = path.split('/').collect();
            let Some((leaf, dirs)) = segments.split_last() else {
                return Err(WorktreeError::Io(io::Error::other("empty index path")));
            };
            if leaf.is_empty() {
                return Err(WorktreeError::Io(io::Error::other(
                    "trailing slash in index path",
                )));
            }

            let mut node = &mut root;
            let mut walked = String::new();
            for seg in dirs {
                if seg.is_empty() {
                    return Err(WorktreeError::Io(io::Error::other(
                        "empty path segment in index",
                    )));
                }
                // Collision: this segment was previously staged as a blob
                // (e.g. earlier index entry was `a` as a file, this one
                // is `a/b`). Tree object format requires unique entry
                // names per directory; emitting both would produce an
                // invalid tree the deserializer rejects under its strict
                // ascending-name rule.
                if node.leaves.contains_key(*seg) {
                    let conflicting = if walked.is_empty() {
                        (*seg).to_string()
                    } else {
                        format!("{walked}/{seg}")
                    };
                    return Err(WorktreeError::Io(io::Error::other(format!(
                        "index path conflict: '{conflicting}' is staged as both a file and a directory"
                    ))));
                }
                walked = if walked.is_empty() {
                    (*seg).to_string()
                } else {
                    format!("{walked}/{seg}")
                };
                node = node.children.entry((*seg).to_string()).or_default();
            }
            // The reverse collision: this entry's leaf name already exists
            // as a child directory under the same parent (an earlier
            // entry staged `a/b` and now this one stages `a` as a file).
            if node.children.contains_key(*leaf) {
                let conflicting = if walked.is_empty() {
                    (*leaf).to_string()
                } else {
                    format!("{walked}/{leaf}")
                };
                return Err(WorktreeError::Io(io::Error::other(format!(
                    "index path conflict: '{conflicting}' is staged as both a file and a directory"
                ))));
            }
            if node
                .leaves
                .insert((*leaf).to_string(), (mode, object_hash))
                .is_some()
            {
                let duplicate = if walked.is_empty() {
                    (*leaf).to_string()
                } else {
                    format!("{walked}/{leaf}")
                };
                return Err(WorktreeError::Io(io::Error::other(format!(
                    "duplicate index path: '{duplicate}'"
                ))));
            }
        }
        Ok(root)
    }

    /// Serialize this directory's tree object and compute its id. The
    /// children must be sealed.
    fn seal_one(&mut self) -> WorktreeResult<()> {
        let mut entries: Vec<TreeEntry> =
            Vec::with_capacity(self.children.len() + self.leaves.len());
        let named = self
            .children
            .iter()
            .map(|(name, child)| (name, EntryMode::Tree, child.id))
            .chain(
                self.leaves
                    .iter()
                    .map(|(name, (mode, hash))| (name, *mode, *hash)),
            );
        for (name, mode, object_hash) in named {
            let bytes = name.as_bytes().to_vec();
            if !TreeEntry::validate_name(&bytes) {
                return Err(WorktreeError::Io(io::Error::other(format!(
                    "invalid tree entry name: {name:?}"
                ))));
            }
            entries.push(TreeEntry {
                name: bytes,
                mode,
                object_hash,
            });
        }
        // Tree-entry order is name-ascending per SPEC-OBJECTS §4.
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let tree = Object::Tree(Tree { entries });
        self.bytes = serialize::serialize(&tree)?;
        self.id = crate::object::id_from_object(&tree, &self.bytes);
        Ok(())
    }

    /// Serialize the tree object of this directory and every one below it,
    /// and compute their ids.
    fn seal(&mut self) -> WorktreeResult<()> {
        for child in self.children.values_mut() {
            child.seal()?;
        }
        self.seal_one()
    }

    /// Collect into `differing` the path of every leaf below this directory
    /// that the tree `base` does not hold with the same mode and object id,
    /// and mark each directory equal to its tree in `base`, which adds
    /// nothing. `prefix` is this directory's path.
    fn collect_differing(
        &mut self,
        store: &ObjectStore,
        base: Option<Hash>,
        prefix: &str,
        differing: &mut std::collections::HashSet<String>,
    ) {
        // The store holds this tree as it is when its object file has the
        // tree's length, the rule a `WriteBatch` dedups by. Otherwise the
        // tree is checked and written, whatever `base` says.
        if base == Some(self.id)
            && store
                .cached_object_size(&self.id)
                .is_ok_and(|size| u64::try_from(self.bytes.len()) == Ok(size))
        {
            self.in_base = true;
            return;
        }
        // A base tree that cannot be read counts as absent: every entry
        // under it is checked.
        let base_entries = match base.map(|h| store.read_object(&h)) {
            Some(Ok(Object::Tree(tree))) => tree.entries,
            _ => Vec::new(),
        };
        let base_hash = |name: &str, mode: EntryMode| {
            base_entries
                .binary_search_by(|e| e.name.as_slice().cmp(name.as_bytes()))
                .ok()
                .map(|i| &base_entries[i])
                .filter(|e| e.mode == mode)
                .map(|e| e.object_hash)
        };
        let join = |name: &str| {
            if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            }
        };
        for (name, child) in &mut self.children {
            child.collect_differing(
                store,
                base_hash(name, EntryMode::Tree),
                &join(name),
                differing,
            );
        }
        for (name, (mode, hash)) in &self.leaves {
            if base_hash(name, *mode) != Some(*hash) {
                differing.insert(join(name));
            }
        }
    }

    /// Write this directory's tree object and every one below it that the
    /// base does not hold, children first.
    fn write<S: ObjectSink + ?Sized>(&self, sink: &S) -> WorktreeResult<()> {
        if self.in_base {
            return Ok(());
        }
        for child in self.children.values() {
            child.write(sink)?;
        }
        if sink.put(&self.bytes)? != self.id {
            return Err(WorktreeError::Io(io::Error::other(
                "the sink stored a tree under another id",
            )));
        }
        Ok(())
    }
}

/// `std::thread::available_parallelism()`, cached process-wide — the
/// core count never changes during a process's lifetime, so every
/// native fan-out crossover check in this module (there are several,
/// and the tree walker recurses once per directory) shares one
/// syscall instead of paying it again at every call site/recursion.
/// Always returns at least one worker, including on Wasm.
fn available_threads() -> usize {
    #[cfg(not(target_arch = "wasm32"))]
    {
        static THREADS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        *THREADS.get_or_init(|| {
            std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
        })
    }
    #[cfg(target_arch = "wasm32")]
    {
        1
    }
}

/// Shared chunk+scoped-thread+join scaffolding behind this module's two
/// order-preserving, short-circuit-on-first-error native fan-outs
/// ([`probe_staged_objects_parallel`]):
/// split `items` into `threads` contiguous chunks, run each chunk's
/// items through `f` sequentially on its own scoped thread, and join.
/// `std::thread::scope` (not a persistent pool) keeps `kit-core`
/// wasm-clean.
///
/// (`pack::stage_raw_entries_parallel` looks similar but isn't folded
/// in here: it *defers* rather than short-circuits on an item error, via
/// a `first_failure` atomic shared across every chunk so a later pack
/// position can still be skipped once an earlier one fails — genuinely
/// different result semantics from this helper's per-chunk
/// short-circuit, not just a different call shape.)
///
/// Every item's `f` output lands in the returned `Vec` at that item's
/// original index in `items`, regardless of which thread computed it.
/// A chunk stops calling `f` on its own remaining items as soon as one
/// of them errors, but a concurrently-running chunk is not signalled to
/// stop early; on any error, which chunk's is the one returned is
/// unspecified — the same accepted nondeterminism
/// `probe_staged_objects_parallel` had before this helper existed.
///
/// # Panics
/// Propagates a worker thread's panic once `std::thread::scope` joins
/// it, rather than swallowing it.
#[cfg(not(target_arch = "wasm32"))]
fn chunked_scoped_map<T, U, E>(
    items: &[T],
    threads: usize,
    f: impl Fn(&T) -> Result<U, E> + Sync,
) -> Result<Vec<U>, E>
where
    T: Sync,
    U: Send,
    E: Send,
{
    let chunk_size = items.len().div_ceil(threads).max(1);
    let mut out: Vec<Option<U>> = (0..items.len()).map(|_| None).collect();
    let mut first_err: Option<E> = None;

    std::thread::scope(|scope| {
        let f = &f;
        let handles: Vec<_> = items
            .chunks(chunk_size)
            .enumerate()
            .map(|(chunk_idx, chunk)| {
                let base = chunk_idx * chunk_size;
                scope.spawn(move || {
                    let mut results = Vec::with_capacity(chunk.len());
                    for it in chunk {
                        match f(it) {
                            Ok(u) => results.push(u),
                            Err(e) => return (base, results, Some(e)),
                        }
                    }
                    (base, results, None)
                })
            })
            .collect();
        for handle in handles {
            let (base, results, err) = handle
                .join()
                .expect("chunked fan-out worker thread panicked");
            for (i, u) in results.into_iter().enumerate() {
                out[base + i] = Some(u);
            }
            if let Some(e) = err
                && first_err.is_none()
            {
                first_err = Some(e);
            }
        }
    });

    match first_err {
        Some(e) => Err(e),
        None => Ok(out
            .into_iter()
            .map(|o| o.expect("every slot filled when no error was reported"))
            .collect()),
    }
}

/// Staged-object check for every `(path, mode, hash)` triple in
/// `entries`, in order — [`build_tree_from_index_against`]'s batched pass-3
/// step. Below a small-batch threshold this runs a plain sequential
/// loop (short-circuiting on `entries`' first failure, same as a plain
/// `for` loop would); at or above it (native builds only — wasm32 has
/// no threads) fans out across a scoped thread pool sized to the
/// machine, same shape as [`crate::pack`]'s
/// `stage_raw_entries`/`stage_raw_entries_parallel`: each check is one
/// `open`+`read`(+`close`) syscall triplet on an independent loose
/// object file, so the calls parallelize with none of the ordering or
/// shared-mutable-state concerns a write path has to account for.
fn probe_staged_objects(
    store: &ObjectStore,
    entries: &[(&str, EntryMode, Hash)],
    verify: bool,
) -> WorktreeResult<()> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        // Below this many entries per available thread, thread-spawn
        // overhead isn't worth it — same crossover shape as
        // `pack::stage_raw_entries`, tuned here by the
        // `status_snapshot` bench.
        const ENTRIES_PER_THREAD: usize = 32;
        let threads = available_threads();
        if threads > 1 && entries.len() >= ENTRIES_PER_THREAD.saturating_mul(threads) {
            return probe_staged_objects_parallel(store, entries, verify, threads);
        }
    }
    entries.iter().try_for_each(|&(path, mode, hash)| {
        check_one_staged_object(store, path, mode, hash, verify)
    })
}

/// Parallel branch of [`probe_staged_objects`]: [`chunked_scoped_map`]
/// over `entries`, checking each one via [`check_one_staged_object`] and
/// discarding its (unit) results — only whether any entry errored
/// matters here.
///
/// On an index with more than one entry pointing at a missing,
/// malformed, or wrong-shape object, the specific error surfaced here
/// depends on chunk/thread scheduling, not index position —
/// `chunked_scoped_map`'s accepted nondeterminism. The tree build is
/// rejected either way; only which error is reported can vary between
/// runs.
#[cfg(not(target_arch = "wasm32"))]
fn probe_staged_objects_parallel(
    store: &ObjectStore,
    entries: &[(&str, EntryMode, Hash)],
    verify: bool,
    threads: usize,
) -> WorktreeResult<()> {
    chunked_scoped_map(entries, threads, |&(path, mode, hash)| {
        check_one_staged_object(store, path, mode, hash, verify)
    })
    .map(|_: Vec<()>| ())
}

// Pure per-entry step shared by both branches of
// `probe_staged_objects`: fetch `hash`'s object-type tag —
// `verify_object_type` (full read + rehash) when `verify`, else the
// cheap prologue-only `object_type` — then run the blob-shape check.
//
// A regular file (Blob/Executable) may be stored as a single Blob or,
// for content above CHUNK_THRESHOLD, a ChunkedBlob manifest —
// `add`/`hash_file`/`build_tree` all route through
// `store_file_object`. A Symlink is always a single Blob (its target
// path). Accept both blob shapes for file entries so the commit/index
// path agrees with the worktree-hashing path; a tree/commit/etc.
// under a file entry is still rejected. Publishing paths (`verify`)
// read + re-hash each staged object they check, so a tree never adds a
// reference to a corrupt blob; the read path's hash check is the same
// one `add` passed, so this only catches post-`add` corruption.
// Ephemeral status/diff snapshots skip it — re-reading every staged
// blob on every status dominates large repos of small files, and they
// publish nothing durable.
fn check_one_staged_object(
    store: &ObjectStore,
    path: &str,
    mode: EntryMode,
    hash: Hash,
    verify: bool,
) -> WorktreeResult<()> {
    let object_type = if verify {
        store.verify_object_type(&hash)?
    } else {
        store.object_type(&hash)?
    };
    match object_type {
        crate::object::ObjectType::Blob => Ok(()),
        crate::object::ObjectType::ChunkedBlob if mode != EntryMode::Symlink => Ok(()),
        other => Err(WorktreeError::Io(io::Error::other(format!(
            "index entry '{path}' points to a non-blob object (got {})",
            other.name()
        )))),
    }
}

/// Read a file from disk, hash it, store it, and return the
/// content-address of the resulting object.
///
/// Files at or below [`CHUNK_THRESHOLD`] become a single
/// [`Blob`](crate::object::Blob). Files above the threshold are split
/// with the sink's chunker ([`ObjectSink::chunker`]); each chunk is stored as a `Blob`, and the
/// file is represented by a [`ChunkedBlob`]
/// manifest whose hash is returned and lands in the parent tree. See
/// `SPEC-FASTCDC.md` and `SPEC-OBJECTS.md` §7.
///
/// # Errors
/// See [`WorktreeError`].
pub fn hash_file<S: ObjectSink + ?Sized>(sink: &S, path: &Path) -> WorktreeResult<Hash> {
    hash_file_with_metadata(sink, path).map(|(hash, _)| hash)
}

/// [`WorktreeError::FileTooLarge`] for `path` against `limit`.
fn file_too_large(path: &Path, limit: u64) -> WorktreeError {
    WorktreeError::FileTooLarge {
        path: path.to_path_buf(),
        limit,
    }
}

/// `total` plus one more chunk of `len` bytes, refused when the file would
/// pass [`serialize::MAX_CHUNKED_TOTAL_SIZE`].
fn add_within_chunked_bound(total: u64, len: usize, path: &Path) -> WorktreeResult<u64> {
    u64::try_from(len)
        .ok()
        .and_then(|len| total.checked_add(len))
        .filter(|&sum| sum <= serialize::MAX_CHUNKED_TOTAL_SIZE)
        .ok_or_else(|| file_too_large(path, serialize::MAX_CHUNKED_TOTAL_SIZE))
}

/// Refuse a file of `len` bytes above `limit`.
fn ensure_within(len: u64, limit: u64, path: &Path) -> WorktreeResult<()> {
    if len > limit {
        Err(file_too_large(path, limit))
    } else {
        Ok(())
    }
}

/// Read the whole of `reader`, which `declared` bytes were reported to hold,
/// refusing more than `limit`. `declared` is checked before the first read, and
/// the bytes read are checked again, since a file can grow between the two.
fn read_whole(
    mut reader: impl Read,
    declared: u64,
    limit: u64,
    path: &Path,
) -> WorktreeResult<Vec<u8>> {
    ensure_within(declared, limit, path)?;
    let initial_capacity =
        usize::try_from(declared.min(CHUNK_THRESHOLD)).map_err(|_| file_too_large(path, limit))?;
    let mut data = Vec::with_capacity(initial_capacity);
    reader.by_ref().take(limit + 1).read_to_end(&mut data)?;
    ensure_within(u64::try_from(data.len()).unwrap_or(u64::MAX), limit, path)?;
    Ok(data)
}

/// Read a regular file without following the final path component on
/// Unix, enforcing [`MAX_FILE_BYTES`] against both the opened handle's
/// metadata and the actual bytes read.
pub fn read_regular_file_bounded(path: &Path) -> WorktreeResult<(fs::Metadata, Vec<u8>)> {
    let file = open_regular_file(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(WorktreeError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        )));
    }
    let data = read_whole(file, meta.len(), MAX_FILE_BYTES, path)?;
    Ok((meta, data))
}

/// Compare the regular file at `path` with the stored content of `object`,
/// reading both one chunk at a time. Returns the metadata observed when the
/// file was opened and whether the contents are equal. The final component of
/// `path` is not followed if it is a symlink.
///
/// # Errors
/// [`WorktreeError::Io`] if `path` cannot be opened or is not a regular file;
/// [`WorktreeError::Store`] if the stored content cannot be read.
pub fn file_content_eq(
    store: &ObjectStore,
    object: &Hash,
    path: &Path,
) -> WorktreeResult<(fs::Metadata, bool)> {
    let mut file = open_regular_file(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(WorktreeError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        )));
    }
    let equal = blob::content_eq_reader(store, object, &mut file)?;
    Ok((meta, equal))
}

/// Hash and store a regular file, returning its content-address and the
/// [`fs::Metadata`] observed when it was opened (for stat-cache use by
/// callers like `kit add`).
///
/// Files at or below [`CHUNK_THRESHOLD`] are read fully into memory — a
/// single [`Blob`](crate::object::Blob) needs its bytes contiguous
/// anyway, and the threshold keeps this small (1 MiB). The first MiB plus one
/// byte is read whatever the file's size at stat time, and the stored form
/// follows from what was read. Content above the threshold is then streamed
/// chunk-by-chunk, those bytes first and the rest from the open file handle,
/// instead of first buffering the whole file: ingest memory is bounded by one
/// `FastCdc` window plus that first read, regardless of the file's total size.
///
/// # Errors
/// See [`WorktreeError`].
pub fn hash_file_with_metadata<S: ObjectSink + ?Sized>(
    sink: &S,
    path: &Path,
) -> WorktreeResult<(Hash, fs::Metadata)> {
    hash_file_with_metadata_using(sink, path, store_large_file_streaming)
}

/// [`hash_file_with_metadata`], but with an explicit `hash_chunks` batch
/// callback in place of the built-in sequential loop over
/// [`store_chunk_blob`] — see [`store_large_file_streaming_with`], which
/// this delegates to for files above [`CHUNK_THRESHOLD`].
///
/// # Errors
/// See [`WorktreeError`].
pub fn hash_file_with_metadata_with<S: ObjectSink + ?Sized>(
    sink: &S,
    path: &Path,
    hash_chunks: impl FnMut(&S, &[Vec<u8>]) -> WorktreeResult<Vec<Hash>>,
) -> WorktreeResult<(Hash, fs::Metadata)> {
    hash_file_with_metadata_using(sink, path, |sink, reader, path| {
        store_large_file_streaming_with(sink, reader, path, hash_chunks)
    })
}

/// Share file opening, size checks, and metadata capture between sequential
/// and batched ingest. Only the large-file streaming strategy differs.
fn hash_file_with_metadata_using<S: ObjectSink + ?Sized>(
    sink: &S,
    path: &Path,
    stream: impl FnOnce(&S, StreamedFile<fs::File>, &Path) -> WorktreeResult<Hash>,
) -> WorktreeResult<(Hash, fs::Metadata)> {
    let file = open_regular_file(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(WorktreeError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        )));
    }
    ensure_within(meta.len(), serialize::MAX_CHUNKED_TOTAL_SIZE, path)?;
    let hash = hash_reader_using(sink, file, path, stream)?;
    Ok((hash, meta))
}

/// What a streaming strategy reads: the bytes already taken from the file,
/// then the rest of it, bounded by [`serialize::MAX_CHUNKED_TOTAL_SIZE`] plus
/// one byte so that a longer file is seen as too large.
type StreamedFile<R> = io::Take<io::Chain<io::Cursor<Vec<u8>>, R>>;

/// Store the content of `reader`. The stored form depends only on the bytes
/// read, never on the size the file had at stat time: a file can grow or
/// shrink between its stat and its read. Content of at most
/// [`CHUNK_THRESHOLD`] bytes is one blob. Anything longer goes to `stream`.
fn hash_reader_using<S: ObjectSink + ?Sized, R: Read>(
    sink: &S,
    mut reader: R,
    path: &Path,
    stream: impl FnOnce(&S, StreamedFile<R>, &Path) -> WorktreeResult<Hash>,
) -> WorktreeResult<Hash> {
    // One byte past the threshold tells content that is longer than a single
    // blob from content that is not.
    let mut head = Vec::new();
    reader
        .by_ref()
        .take(CHUNK_THRESHOLD + 1)
        .read_to_end(&mut head)?;
    if u64::try_from(head.len()).unwrap_or(u64::MAX) <= CHUNK_THRESHOLD {
        return store_chunk_blob_at(sink, &head, ChunkOrigin { path, offset: 0 });
    }
    // Hand the bytes already read, then the rest of the file, to the chunked
    // path.
    let rest = io::Cursor::new(head).chain(reader);
    stream(sink, rest.take(serialize::MAX_CHUNKED_TOTAL_SIZE + 1), path)
}

/// Number of chunks [`store_large_file_streaming_with`] buffers before
/// handing a batch to its `hash_chunks` callback. Bounds the extra
/// memory a fan-out `hash_chunks` needs to hold resident to at most
/// `STREAM_HASH_BATCH * chunker::MAX_SIZE` (16 MiB at the current 256
/// KiB `MAX_SIZE`) regardless of the file's total size — the same
/// "independent of file size" bound that the streaming
/// reader itself gives, just sized for a batch instead of one chunk.
pub const STREAM_HASH_BATCH: usize = 64;

/// Number of chunks a large file stages before its sink makes them durable
/// and visible with [`ObjectSink::checkpoint`]. A sink that stages a file per
/// object then holds at most this many staged chunks of one file, whatever the
/// file's size. A chunk in an open local pack stays invisible until the pack
/// seals or the batch commits. 4096 chunks are 256 MiB of file on average (64 KiB per chunk).
const CHECKPOINT_CHUNKS: usize = 4096;

/// Whether a file's chunk count passed a checkpoint boundary when it grew from
/// `before` to `after` chunks.
fn checkpoint_due(before: usize, after: usize, window: usize) -> bool {
    before / window != after / window
}

/// Store one already-cut chunk as a canonical Blob object, returning its
/// content address. The per-chunk unit [`store_large_file_streaming_with`]
/// fans out over — hashing (BLAKE3, via `put_parts`) and staging a temp
/// file are both independent of every other chunk once boundaries are
/// known.
///
/// # Errors
/// See [`WorktreeError`].
pub fn store_chunk_blob<S: ObjectSink + ?Sized>(sink: &S, chunk: &[u8]) -> WorktreeResult<Hash> {
    let prologue = serialize::blob_prologue(chunk.len())?;
    Ok(sink.put_parts(&[&prologue, chunk])?)
}

/// Hash one chunk into the token of [`ObjectSink::put_hashed_chunk`]. It is the
/// per-chunk unit a caller fans out over, for a sink whose
/// [`ObjectSink::orders_chunks`] is true.
///
/// # Errors
/// See [`WorktreeError`].
pub fn hash_chunk(chunk: &[u8]) -> WorktreeResult<HashedChunk<'_>> {
    Ok(HashedChunk::new(chunk)?)
}

/// Hand hashed chunks to `sink` one by one, in order.
///
/// # Errors
/// See [`WorktreeError`].
pub fn put_hashed_chunks<S: ObjectSink + ?Sized>(
    sink: &S,
    chunks: &[HashedChunk<'_>],
) -> WorktreeResult<Vec<Hash>> {
    let mut ids = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        ids.push(sink.put_hashed_chunk(chunk)?);
    }
    Ok(ids)
}

/// Store a blob with its worktree location. An inline file is one blob at
/// offset zero.
fn store_chunk_blob_at<S: ObjectSink + ?Sized>(
    sink: &S,
    chunk: &[u8],
    origin: ChunkOrigin<'_>,
) -> WorktreeResult<Hash> {
    let prologue = serialize::blob_prologue(chunk.len())?;
    Ok(sink.put_chunk_parts(&[&prologue, chunk], origin)?)
}

/// Sequential ingest borrows each chunk directly from the reader window.
/// It does not allocate owned chunks or retain a batch between writes.
fn store_large_file_streaming<S: ObjectSink + ?Sized, R: Read>(
    sink: &S,
    reader: R,
    path: &Path,
) -> WorktreeResult<Hash> {
    store_large_file_streaming_windowed(sink, reader, path, CHECKPOINT_CHUNKS)
}

/// [`store_large_file_streaming`] with the checkpoint window in chunks.
fn store_large_file_streaming_windowed<S: ObjectSink + ?Sized, R: Read>(
    sink: &S,
    reader: R,
    path: &Path,
    window: usize,
) -> WorktreeResult<Hash> {
    store_large_file_chunks(
        sink,
        ChunkReader::new(sink.chunker().cdc(), reader),
        path,
        window,
    )
}

fn store_large_file_chunks<S: ObjectSink + ?Sized, R: Read>(
    sink: &S,
    mut chunker: ChunkReader<R>,
    path: &Path,
    window: usize,
) -> WorktreeResult<Hash> {
    let mut chunks = ChunkList::default();
    let mut total_size: u64 = 0;
    // A sink that wants ordered chunks gets each one hashed once, as a token.
    // Any other sink keeps its own hashing and sees no token.
    let ordered = sink.orders_chunks();
    while let Some(chunk) = chunker.next_chunk_ref()? {
        let origin = ChunkOrigin {
            path,
            offset: total_size,
        };
        total_size = add_within_chunked_bound(total_size, chunk.len(), path)?;
        let before = chunks.len();
        let id = if ordered {
            sink.put_hashed_chunk(&HashedChunk::new(chunk)?.at(origin))?
        } else {
            store_chunk_blob_at(sink, chunk, origin)?
        };
        chunks.ids.push(id);
        chunks.ends.push(total_size);
        if checkpoint_due(before, chunks.len(), window) {
            sink.checkpoint()?;
        }
    }
    store_chunk_manifest(sink, total_size, chunks)
}

/// The chunk ids and end offsets of a file being chunked, in two lists, so
/// the manifest takes them over without a copy.
#[derive(Default)]
struct ChunkList {
    ids: Vec<Hash>,
    ends: Vec<u64>,
}

impl ChunkList {
    fn len(&self) -> usize {
        self.ids.len()
    }

    /// Append one hashed batch, each hash with the end offset of its chunk.
    fn extend(&mut self, hashes: Vec<Hash>, batch: &[Vec<u8>]) {
        let mut end = self.ends.last().copied().unwrap_or(0);
        for (hash, chunk) in hashes.into_iter().zip(batch) {
            end += chunk.len() as u64;
            self.ids.push(hash);
            self.ends.push(end);
        }
    }
}

/// Both streaming strategies use the same canonical manifest encoding.
fn store_chunk_manifest<S: ObjectSink + ?Sized>(
    sink: &S,
    total_size: u64,
    chunks: ChunkList,
) -> WorktreeResult<Hash> {
    // The chunk_size field names the sink's chunker (SPEC-OBJECTS §7).
    let manifest = Object::ChunkedBlob(ChunkedBlob::from_parts(
        total_size,
        sink.chunker().chunk_size(),
        chunks.ids,
        chunks.ends,
    )?);
    let manifest_bytes = serialize::serialize(&manifest)?;
    // Free the id list before the sink stores the bytes, so the typed list and
    // the serialized bytes are not held together with the sink's own copies.
    drop(manifest);
    Ok(sink.put(&manifest_bytes)?)
}

/// Call `hash_chunks(sink, batch)` and enforce its documented contract —
/// exactly one [`Hash`](tyalias@Hash) per input chunk — before the caller ever sees the
/// result, returning [`WorktreeError::ChunkBatchLengthMismatch`] instead of
/// silently letting a short/long result desync the manifest's `chunks`
/// list from the file's actual chunk sequence. [`store_large_file_streaming_with`]'s
/// only caller of `hash_chunks`; kept as a thin wrapper so the check lives
/// in exactly one place rather than being repeated at both call sites.
fn checked_hash_chunks<S: ObjectSink + ?Sized>(
    hash_chunks: &mut impl FnMut(&S, &[Vec<u8>]) -> WorktreeResult<Vec<Hash>>,
    sink: &S,
    batch: &[Vec<u8>],
) -> WorktreeResult<Vec<Hash>> {
    let hashes = hash_chunks(sink, batch)?;
    if hashes.len() == batch.len() {
        Ok(hashes)
    } else {
        Err(WorktreeError::ChunkBatchLengthMismatch {
            expected: batch.len(),
            actual: hashes.len(),
        })
    }
}

/// Store a large (> [`CHUNK_THRESHOLD`]) file's content as a
/// [`ChunkedBlob`] manifest, streaming chunks directly from `reader`
/// instead of requiring the whole file resident in memory first.
/// Bounds ingest memory to one fixed `ChunkReader` window
/// (1 MiB to 16 MiB, by cutter thread count), an owned batch of at most 64 chunks (16 MiB), and the
/// growing lists of chunk ids and ends (40 bytes/chunk). The reader and batch stay
/// bounded independently of total file size.
///
/// `path` is used only to name the file in a [`WorktreeError::FileTooLarge`]
/// error if `reader` yields more than [`serialize::MAX_CHUNKED_TOTAL_SIZE`].
///
/// Takes an explicit `hash_chunks` batch callback in place of a built-in
/// sequential loop over [`store_chunk_blob`]. The caller chooses the
/// scheduling policy, including a sequential callback on wasm targets
/// without OS threads. This follows [`crate::transfer::plan_pack_with`]'s
/// `encode_deltas` callback.
/// `ChunkReader` cuts each window on several threads; once a batch of up to
/// `STREAM_HASH_BATCH` chunks is in hand, hashing and storing each one
/// is independent of every other chunk in the batch — `kit-bin`'s
/// native, rayon-backed `add` path passes a parallel `hash_chunks`
/// (mirroring the pack-compression/signature-verification/delta-encoding
/// fan-outs already in `kit-bin`). [`hash_file_with_metadata`] uses a
/// separate sequential path that borrows chunks without batching.
///
/// `hash_chunks` receives each batch in file order and MUST return
/// exactly one [`Hash`](tyalias@Hash) per input chunk, in the same order — the
/// manifest's chunk list, and therefore the file's content address,
/// depends on that order.
///
/// Cutting *batch N+1* has no data
/// dependency on *hashing batch N* — only on the reader position, which
/// the cutter alone advances. Native builds (see
/// `store_large_file_streaming_pipelined`) overlap the two phases
/// across a scoped worker thread instead of running them strictly one
/// after the other; wasm32 (no threads) falls back to
/// `store_large_file_streaming_batched`, the original phase-serial
/// loop. (Both are private, cfg-gated to exactly one of the two
/// targets, so neither is a valid intra-doc link here — a native `cargo
/// doc` build never sees `store_large_file_streaming_batched` at all,
/// and vice versa on wasm32.)
///
/// # Errors
/// See [`WorktreeError`].
pub fn store_large_file_streaming_with<S: ObjectSink + ?Sized, R: Read + Send>(
    sink: &S,
    reader: R,
    path: &Path,
    mut hash_chunks: impl FnMut(&S, &[Vec<u8>]) -> WorktreeResult<Vec<Hash>>,
) -> WorktreeResult<Hash> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        store_large_file_streaming_pipelined(
            sink,
            reader,
            path,
            &mut hash_chunks,
            CHECKPOINT_CHUNKS,
        )
    }
    #[cfg(target_arch = "wasm32")]
    {
        store_large_file_streaming_batched(sink, reader, path, &mut hash_chunks, CHECKPOINT_CHUNKS)
    }
}

/// Original phase-serial implementation of
/// [`store_large_file_streaming_with`]: cut one batch, then hash it via
/// `hash_chunks`, then cut the next. wasm32 (no threads to pipeline
/// across) uses this directly; native builds use
/// `store_large_file_streaming_pipelined` instead (native-only; not a
/// valid intra-doc link from a wasm32 doc build).
#[cfg(any(target_arch = "wasm32", test))]
fn store_large_file_streaming_batched<S: ObjectSink + ?Sized, R: Read>(
    sink: &S,
    reader: R,
    path: &Path,
    hash_chunks: &mut impl FnMut(&S, &[Vec<u8>]) -> WorktreeResult<Vec<Hash>>,
    window: usize,
) -> WorktreeResult<Hash> {
    let mut chunker = ChunkReader::new(sink.chunker().cdc(), reader);
    let mut chunks = ChunkList::default();
    let mut total_size: u64 = 0;
    let mut batch: Vec<Vec<u8>> = Vec::with_capacity(STREAM_HASH_BATCH);
    while let Some(chunk) = chunker.next_chunk()? {
        total_size = add_within_chunked_bound(total_size, chunk.len(), path)?;
        batch.push(chunk);
        if batch.len() == STREAM_HASH_BATCH {
            let before = chunks.len();
            let hashes = checked_hash_chunks(hash_chunks, sink, &batch)?;
            chunks.extend(hashes, &batch);
            if checkpoint_due(before, chunks.len(), window) {
                sink.checkpoint()?;
            }
            batch.clear();
        }
    }
    if !batch.is_empty() {
        let hashes = checked_hash_chunks(hash_chunks, sink, &batch)?;
        chunks.extend(hashes, &batch);
    }

    store_chunk_manifest(sink, total_size, chunks)
}

/// Pipelined implementation of [`store_large_file_streaming_with`]: a
/// scoped worker thread runs `reader` through the `FastCdc` cutter and
/// hands off each full [`STREAM_HASH_BATCH`]-sized batch (plus the final
/// partial one) over a rendezvous (zero-capacity) channel, while this
/// (the calling) thread receives batches and runs `hash_chunks` on them
/// — so cutting batch N+1 overlaps hashing batch N instead of waiting
/// for it. A zero-capacity channel's `send` blocks until the matching
/// `recv`, so the cutter can have at most one batch *fully built* ahead
/// of the one currently being hashed (held on its own stack, blocked on
/// send) — never two, the way a buffered channel would allow by letting
/// it dequeue immediately and start a third batch. That caps the extra
/// memory this adds at one more `STREAM_HASH_BATCH` (matching this
/// module's existing "independent of file size" bound) while still
/// overlapping the two phases fully: the blocked send/recv handshake
/// itself is a single unblocked pair of syscalls, not a wait for work.
///
/// The cutter thread performs the exact same running-total overflow
/// check `store_large_file_streaming_batched` (wasm32-only; not a valid
/// intra-doc link here) does, so an oversized
/// file is still rejected as soon as the cutter itself detects it
/// (before hashing catches up) rather than only once every chunk has
/// been received; the receiving thread separately sums each received
/// chunk's length into `total_size` for the final manifest, which is
/// always consistent with the cutter's own total since it receives
/// every chunk the cutter decided to keep.
///
/// If `hash_chunks` (or the overflow check) errors, this thread returns
/// early and drops its end of the channel; the cutter's next blocked
/// [`std::sync::mpsc::SyncSender::send`] then fails and it exits — no
/// deadlock, no unjoined thread (`std::thread::scope` joins it before
/// returning). If the cutter itself panics, `std::thread::scope`
/// resumes that panic here once joined, the same behavior
/// [`crate::pack::PackReader::read`]'s own scoped fan-out relies on.
#[cfg(not(target_arch = "wasm32"))]
fn store_large_file_streaming_pipelined<S: ObjectSink + ?Sized, R: Read + Send>(
    sink: &S,
    reader: R,
    path: &Path,
    hash_chunks: &mut impl FnMut(&S, &[Vec<u8>]) -> WorktreeResult<Vec<Hash>>,
    window: usize,
) -> WorktreeResult<Hash> {
    use std::sync::mpsc;

    let (tx, rx) = mpsc::sync_channel::<WorktreeResult<Vec<Vec<u8>>>>(0);
    // A sink that lends buffers gets the windows and chunks of a file back for
    // the next one, so a sequence of large files holds one set. The reader is
    // built here, not on the cutter's thread, so the windows are not allocated
    // from the arena of a thread that ends with the file.
    let buffers = sink.chunk_buffers();
    let chunker = match buffers {
        Some(buffers) => ChunkReader::with_buffers(sink.chunker().cdc(), reader, buffers),
        None => ChunkReader::new(sink.chunker().cdc(), reader),
    };

    let (chunks, total_size) = std::thread::scope(|scope| -> WorktreeResult<(ChunkList, u64)> {
        scope.spawn(move || {
            let mut chunker = chunker;
            let mut batch: Vec<Vec<u8>> = Vec::with_capacity(STREAM_HASH_BATCH);
            let mut running_total: u64 = 0;
            loop {
                let chunk = match chunker.next_chunk_ref() {
                    Ok(Some(chunk)) => {
                        let mut owned = buffers
                            .map(crate::chunker::ChunkBuffers::chunk)
                            .unwrap_or_default();
                        owned.extend_from_slice(chunk);
                        owned
                    }
                    Ok(None) => {
                        if !batch.is_empty() {
                            let _ = tx.send(Ok(batch));
                        }
                        if let Some(buffers) = buffers {
                            chunker.recycle(buffers);
                        }
                        return;
                    }
                    Err(e) => {
                        let _ = tx.send(Err(WorktreeError::from(e)));
                        return;
                    }
                };
                running_total = match add_within_chunked_bound(running_total, chunk.len(), path) {
                    Ok(total) => total,
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        return;
                    }
                };
                batch.push(chunk);
                if batch.len() == STREAM_HASH_BATCH {
                    let full = std::mem::replace(&mut batch, Vec::with_capacity(STREAM_HASH_BATCH));
                    if tx.send(Ok(full)).is_err() {
                        return;
                    }
                }
            }
        });

        // On any error, keep draining (discarding) the channel instead of
        // returning immediately: with a rendezvous channel the cutter's
        // *next* `send` — for a batch already cut, or one it hasn't
        // finished cutting yet — has no buffer to land in and blocks
        // until a matching `recv`, so an early return here that stops
        // calling `recv` would deadlock `thread::scope`'s join waiting
        // for a cutter that is itself waiting for a `recv` that will
        // never come. Draining lets every future send succeed (or the
        // cutter hits its own error/EOF and exits on its own), so the
        // channel always disconnects and this loop always terminates.
        let mut chunks = ChunkList::default();
        let mut total_size: u64 = 0;
        let mut first_err: Option<WorktreeError> = None;
        while let Ok(received) = rx.recv() {
            if first_err.is_some() {
                continue;
            }
            match received.and_then(|batch| {
                for chunk in &batch {
                    total_size += chunk.len() as u64;
                }
                checked_hash_chunks(hash_chunks, sink, &batch).map(|hashes| (hashes, batch))
            }) {
                Ok((hashes, batch)) => {
                    let before = chunks.len();
                    chunks.extend(hashes, &batch);
                    if let Some(buffers) = buffers {
                        buffers.give_chunks(batch);
                    }
                    if checkpoint_due(before, chunks.len(), window)
                        && let Err(e) = sink.checkpoint()
                    {
                        first_err = Some(e.into());
                    }
                }
                Err(e) => first_err = Some(e),
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok((chunks, total_size)),
        }
    })?;

    store_chunk_manifest(sink, total_size, chunks)
}

/// Store a regular file's bytes as the canonical object and return its
/// content-address.
///
/// This is the single source of truth for how file content maps to an
/// object hash, shared by [`hash_file`], [`build_tree`], and `kit add`
/// so all three agree on the representation:
///
/// - At or below [`CHUNK_THRESHOLD`]: a single
///   [`Blob`](crate::object::Blob).
/// - Above the threshold: chunks cut with the sink's
///   [`ObjectSink::chunker`], each stored as a `Blob`, addressed by a
///   [`ChunkedBlob`] manifest that names the chunker.
///
/// # Errors
/// See [`WorktreeError`].
pub fn store_file_object<S: ObjectSink + ?Sized>(sink: &S, data: &[u8]) -> WorktreeResult<Hash> {
    store_file_object_with(sink, data, sink.chunker())
}

/// [`store_file_object`] with an explicit `chunker` for files above
/// [`CHUNK_THRESHOLD`]. The manifest names the chunker in its
/// `chunk_size` field. Two chunkers give the same bytes different object
/// ids.
///
/// # Errors
/// See [`WorktreeError`].
pub fn store_file_object_with<S: ObjectSink + ?Sized>(
    sink: &S,
    data: &[u8],
    chunker: Chunker,
) -> WorktreeResult<Hash> {
    if u64::try_from(data.len()).unwrap_or(u64::MAX) <= CHUNK_THRESHOLD {
        // Zero-copy: the canonical Blob bytes are `prologue ‖ data`
        // (pinned to serialize() by proptest), so the sink can hash and
        // write straight from the source buffer.
        let prologue = serialize::blob_prologue(data.len())?;
        return Ok(sink.put_parts(&[&prologue, data])?);
    }

    // Large file: split with the chunker, store each chunk as a Blob, and
    // assemble a ChunkedBlob manifest. `data` is in memory, so it is far
    // below serialize::MAX_CHUNKED_TOTAL_SIZE, and its chunk count is far
    // below serialize::MAX_CHUNKS.
    let total_size = data.len() as u64;
    let mut end = 0u64;
    let chunks: Vec<(Hash, u64)> = chunk_slices(data, chunker)
        .map(|chunk| {
            let prologue = serialize::blob_prologue(chunk.len())?;
            end += chunk.len() as u64;
            Ok::<_, WorktreeError>((sink.put_parts(&[&prologue, chunk])?, end))
        })
        .collect::<Result<_, _>>()?;

    // Names the content-defined chunker per SPEC-OBJECTS §7: 0 for v1.
    let manifest = Object::ChunkedBlob(ChunkedBlob::new(total_size, chunker.chunk_size(), chunks)?);
    let manifest_bytes = serialize::serialize(&manifest)?;
    // Free the id list before the sink stores the bytes, so the typed list and
    // the serialized bytes are not held together with the sink's own copies.
    drop(manifest);
    Ok(sink.put(&manifest_bytes)?)
}

/// `data` split into its `chunker` chunks, in order. The cut points
/// come from [`FastCdc::chunk_ends`], which cuts on several threads and
/// matches [`crate::chunker::ChunkIterator`] exactly.
fn chunk_slices(data: &[u8], chunker: Chunker) -> impl Iterator<Item = &[u8]> {
    let mut start = 0;
    chunker.cdc().chunk_ends(data).into_iter().map(move |end| {
        let chunk = &data[start..end];
        start = end;
        chunk
    })
}

/// Build the canonical [`ChunkedBlob`] manifest for `data`: split with
/// [`FastCdc::v1`](crate::chunker::FastCdc::v1), address each chunk by its **Blob object id** — the hash of
/// the chunk's canonical Blob bytes (`blob_prologue ‖ chunk`), i.e. the id the
/// chunk Blob is stored under — and set `chunk_size = 0` (content-defined).
///
/// This is the single source of the manifest recipe: [`hash_file_object`]
/// (read-only change detection) and a wasm32 encoder both build through
/// it, and [`store_file_object`] in a v1 store writes the chunk Blobs
/// under these same ids, so every v1 path agrees on the manifest — and thus on
/// its merkle root. [`chunked_blob_from_bytes_with`] is the recipe for another
/// chunker.
///
/// # Errors
/// [`WorktreeError::Object`] if a chunk length exceeds the wire-format cap,
/// or the manifest breaks the header rules of SPEC-OBJECTS §7 (more than
/// [`serialize::MAX_CHUNKS`] chunks, or a size above the chunked bound).
pub fn chunked_blob_from_bytes(data: &[u8]) -> WorktreeResult<ChunkedBlob> {
    chunked_blob_from_bytes_with(data, Chunker::FastCdcV1)
}

/// [`chunked_blob_from_bytes`] with an explicit `chunker`, matching
/// [`store_file_object_with`].
///
/// # Errors
/// [`WorktreeError::Object`] if a chunk length exceeds the wire-format cap,
/// or the manifest breaks the header rules of SPEC-OBJECTS §7.
pub fn chunked_blob_from_bytes_with(data: &[u8], chunker: Chunker) -> WorktreeResult<ChunkedBlob> {
    let mut end = 0u64;
    let chunks: Vec<(Hash, u64)> = chunk_slices(data, chunker)
        .map(|chunk| {
            // Blob object id = BLAKE3(blob_prologue ‖ chunk) — the id
            // store_file_object writes this chunk Blob under (the prologue ‖
            // payload split is pinned to serialize(Blob) by proptest).
            let prologue = serialize::blob_prologue(chunk.len())?;
            let mut hasher = crate::hash::Hasher::new();
            hasher.update(&prologue);
            hasher.update(chunk);
            end += chunk.len() as u64;
            Ok::<_, WorktreeError>((hasher.finalize(), end))
        })
        .collect::<Result<_, _>>()?;
    Ok(ChunkedBlob::new(
        data.len() as u64,
        chunker.chunk_size(),
        chunks,
    )?)
}

/// Content-address `data` exactly as [`store_file_object`] would into a
/// `FastCDC` v1 sink, **without storing anything**. Backs change detection (`status`, `rm`,
/// restore safety checks) where only the answer "would this file hash to X?"
/// is needed — writing objects there would turn a read-only query into store
/// mutation. Equivalence with `store_file_object` is pinned by test.
///
/// # Errors
/// [`WorktreeError::Object`] if a length exceeds the wire-format cap.
pub fn hash_file_object(data: &[u8]) -> WorktreeResult<Hash> {
    if u64::try_from(data.len()).unwrap_or(u64::MAX) <= CHUNK_THRESHOLD {
        let prologue = serialize::blob_prologue(data.len())?;
        let mut hasher = crate::hash::Hasher::new();
        hasher.update(&prologue);
        hasher.update(data);
        return Ok(hasher.finalize());
    }
    // A ChunkedBlob is addressed by its merkle BMT root, matching what the
    // sink stores it under. This read-only mirror must agree with the write
    // path or change detection breaks.
    Ok(crate::merkle::compute_chunked_id(&chunked_blob_from_bytes(
        data,
    )?))
}

/// A file's mtime as nanoseconds since the Unix epoch, saturating; `0`
/// (the "no cache" sentinel) when the mtime is unavailable or predates
/// the epoch.
#[must_use]
pub fn mtime_nanos(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// The full stat-cache observation for `meta`, in index-entry field
/// order: `(mtime_ns, size, ino, ctime_ns)`. The single producer-side
/// dual of [`stat_matches`] — every site that records the cache uses
/// this so the recorded and compared field sets can never drift.
/// `ino`/`ctime_ns` are 0 (= don't check) on platforms without them.
#[must_use]
pub fn stat_cache_fields(meta: &fs::Metadata) -> (u64, u64, u64, u64) {
    #[cfg(unix)]
    let (ino, ctime_ns) = {
        use std::os::unix::fs::MetadataExt;
        let ctime_ns = u64::try_from(meta.ctime())
            .ok()
            .and_then(|s| s.checked_mul(1_000_000_000))
            .and_then(|ns| ns.checked_add(u64::try_from(meta.ctime_nsec()).unwrap_or(0)))
            .unwrap_or(0);
        (meta.ino(), ctime_ns)
    };
    #[cfg(not(unix))]
    let (ino, ctime_ns) = (0u64, 0u64);
    (mtime_nanos(meta), meta.len(), ino, ctime_ns)
}

/// True iff `meta` proves the worktree file behind `entry` is
/// byte-identical to `entry.object_hash` without reading it: the cached
/// mtime is nonzero (cache present, not racy-smudged) and equal, the
/// size is equal, the inode and ctime match when recorded (catching
/// replace-by-rename and `touch -r`-style timestamp restoration —
/// ctime cannot be set from userspace), and the live mode's exec class
/// matches the staged status. Symlink entries never stat-match — the
/// target re-read is cheap and `meta` semantics differ.
#[must_use]
pub fn stat_matches(entry: &crate::index::IndexEntry, meta: &fs::Metadata) -> bool {
    use crate::index::EntryStatus;
    if entry.mtime_ns == 0 || !meta.is_file() {
        return false;
    }
    let (mtime_ns, size, ino, ctime_ns) = stat_cache_fields(meta);
    if size != entry.size || mtime_ns != entry.mtime_ns {
        return false;
    }
    // ino/ctime: compare only when both sides have a value — a v2 entry
    // recorded on a platform without them (0) stays usable elsewhere.
    if entry.ino != 0 && ino != 0 && ino != entry.ino {
        return false;
    }
    if entry.ctime_ns != 0 && ctime_ns != 0 && ctime_ns != entry.ctime_ns {
        return false;
    }
    match entry.status {
        // On non-unix the exec bit is not observable in the filesystem
        // mode, so the recorded status is the source of truth — both
        // classes stat-match (previously Executable entries could never
        // match there, silently defeating the cache).
        #[cfg(not(unix))]
        EntryStatus::Blob | EntryStatus::Executable => true,
        #[cfg(unix)]
        EntryStatus::Blob => entry_mode_from_file_metadata(meta) == EntryMode::Blob,
        #[cfg(unix)]
        EntryStatus::Executable => entry_mode_from_file_metadata(meta) == EntryMode::Executable,
        EntryStatus::Symlink | EntryStatus::Removed | EntryStatus::Tree => false,
    }
}

#[cfg(unix)]
pub(crate) fn open_regular_file(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    fs::OpenOptions::new()
        .read(true)
        // A path can become a FIFO before open. Reach the type check
        // without waiting for a writer.
        .custom_flags(std::ops::BitOr::bitor(libc::O_NOFOLLOW, libc::O_NONBLOCK))
        .open(path)
}

#[cfg(not(unix))]
pub(crate) fn open_regular_file(path: &Path) -> io::Result<fs::File> {
    // Best-effort direct-symlink rejection on platforms without the
    // Unix O_NOFOLLOW path. This does not close the swap race, but it
    // keeps normal symlinks from being treated as regular files.
    let meta = path.symlink_metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    fs::File::open(path)
}

#[cfg(unix)]
pub(crate) fn entry_mode_from_file_metadata(meta: &fs::Metadata) -> EntryMode {
    use std::os::unix::fs::PermissionsExt;

    if meta.permissions().mode() & 0o111 != 0 {
        EntryMode::Executable
    } else {
        EntryMode::Blob
    }
}

#[cfg(not(unix))]
pub(crate) fn entry_mode_from_file_metadata(_meta: &fs::Metadata) -> EntryMode {
    EntryMode::Blob
}

/// How a repo-relative path stands under the worktree root.
enum PathWalk {
    /// Every ancestor is a real directory (or the path has no ancestor).
    Real(PathBuf),
    /// An ancestor does not exist yet.
    Missing(PathBuf),
    /// An ancestor is a symlink or not a directory, or a component is the
    /// `.kit` entry under another spelling.
    Unsafe,
}

fn walk_path(root: &Path, rel: &str) -> io::Result<PathWalk> {
    let mut cur = root.to_path_buf();
    let mut missing = false;
    let mut parts = rel.split('/').peekable();
    while let Some(part) = parts.next() {
        // A part that is empty, `.` or `..` would leave `root` or name it.
        if matches!(part, "" | "." | "..") {
            return Ok(PathWalk::Unsafe);
        }
        let parent = cur.clone();
        cur.push(part);
        // The Kelvin sign lowercases to `k`, so that spelling is refused
        // whether or not a `.kit` exists beside it yet. Any other fold the
        // filesystem applies shows as the same entry as the `.kit` beside it.
        if !part.is_ascii()
            && (part.to_lowercase() == ".kit" || names_repository_dir(&parent, &cur))
        {
            return Ok(PathWalk::Unsafe);
        }
        if missing || parts.peek().is_none() {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Ok(PathWalk::Unsafe),
            Err(e) if e.kind() == io::ErrorKind::NotFound => missing = true,
            Err(e) => return Err(e),
        }
    }
    Ok(if missing {
        PathWalk::Missing(cur)
    } else {
        PathWalk::Real(cur)
    })
}

/// The absolute path of the repo-relative `rel` under `root` for a removal,
/// when every ancestor of it is a real directory and no component names the
/// repository directory under another spelling. `None` when an ancestor is
/// missing, is a symlink or is not a directory: a removal must then leave
/// the path alone, since a restore that came first may have put a symlink in
/// place of a tracked directory and the path would resolve through it.
/// `None` too for a component that is the same entry as the `.kit` beside
/// it, which a filesystem that folds Unicode (APFS: the Kelvin sign for `K`)
/// lets a tree or an index name without the ASCII spelling that is refused.
/// A caller that removes a worktree path calls this first.
///
/// # Errors
/// An I/O error other than a missing ancestor.
pub fn path_under_real_dirs(root: &Path, rel: &str) -> io::Result<Option<PathBuf>> {
    Ok(match walk_path(root, rel)? {
        PathWalk::Real(path) => Some(path),
        PathWalk::Missing(_) | PathWalk::Unsafe => None,
    })
}

/// The absolute path of the repo-relative `rel` under `root` for a write.
/// As [`path_under_real_dirs`], except that an ancestor that does not exist
/// yet is fine: the caller creates it. `None` when an existing ancestor is a
/// symlink or not a directory, or a component names the repository directory
/// under another spelling.
///
/// # Errors
/// An I/O error other than a missing ancestor.
pub fn path_for_write(root: &Path, rel: &str) -> io::Result<Option<PathBuf>> {
    Ok(match walk_path(root, rel)? {
        PathWalk::Real(path) | PathWalk::Missing(path) => Some(path),
        PathWalk::Unsafe => None,
    })
}

/// Whether `entry` is the same filesystem entry as the `.kit` in `parent`.
#[cfg(unix)]
pub(crate) fn names_repository_dir(parent: &Path, entry: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    let identity = |path: &Path| {
        fs::symlink_metadata(path)
            .ok()
            .map(|meta| (meta.dev(), meta.ino()))
    };
    identity(entry).is_some() && identity(entry) == identity(&parent.join(".kit"))
}

#[cfg(not(unix))]
pub(crate) fn names_repository_dir(_: &Path, _: &Path) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::ObjectType;
    use tempfile::TempDir;

    fn fresh_store() -> (TempDir, ObjectStore) {
        let dir = TempDir::new().unwrap();
        let store = ObjectStore::init(&crate::layout::RepoLayout::single(dir.path())).unwrap();
        (dir, store)
    }

    #[test]
    fn status_keeps_untracked_ids_without_retaining_file_objects() {
        let (_dir, store) = fresh_store();
        let work = TempDir::new().unwrap();
        fs::write(work.path().join("small"), b"new").unwrap();
        fs::write(work.path().join("large"), vec![7; 2 << 20]).unwrap();
        let overlay = crate::store::EphemeralSink::new(&store);
        let tree = build_tree_snapshot(
            &overlay,
            Some(&overlay),
            work.path(),
            None,
            &mut Vec::new(),
            true,
            None,
        )
        .unwrap();
        assert!(overlay.has(&tree));
        let full = crate::store::EphemeralSink::new(&store);
        assert_eq!(tree, build_tree(&full, work.path()).unwrap());
        for name in ["small", "large"] {
            let (id, _) = hash_file_with_metadata(&full, &work.path().join(name)).unwrap();
            assert!(full.has(&id));
            assert!(!overlay.has(&id));
        }
    }

    #[test]
    fn validate_symlink_targets() {
        assert!(validate_symlink_target("hello"));
        assert!(validate_symlink_target("sub/dir/file"));
        assert!(!validate_symlink_target(""));
        assert!(!validate_symlink_target("/etc/passwd"));
        assert!(!validate_symlink_target("../escape"));
        assert!(!validate_symlink_target("a/../b"));
        assert!(!validate_symlink_target("..\\..\\x"));
        assert!(!validate_symlink_target("a\\b"));
        assert!(!validate_symlink_target("C:\\Users"));
        assert!(!validate_symlink_target("C:x"));
        assert!(!validate_symlink_target("a\0b"));
        assert!(!validate_symlink_target("\\\\server\\share"));
    }

    #[test]
    fn build_tree_from_empty_dir() {
        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        let h = build_tree(&store, work.path()).unwrap();
        let obj = store.read_object(&h).unwrap();
        match obj {
            Object::Tree(t) => assert_eq!(t.entries.len(), 0),
            other => panic!("expected tree, got {other:?}"),
        }
    }

    #[test]
    fn build_tree_with_single_file() {
        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        fs::write(work.path().join("hello.txt"), b"hello world").unwrap();
        let h = build_tree(&store, work.path()).unwrap();
        let obj = store.read_object(&h).unwrap();
        let Object::Tree(t) = obj else {
            panic!("expected tree");
        };
        assert_eq!(t.entries.len(), 1);
        assert_eq!(t.entries[0].name.as_slice(), b"hello.txt");
        assert_eq!(t.entries[0].mode, EntryMode::Blob);
        let blob_obj = store.read_object(&t.entries[0].object_hash).unwrap();
        let Object::Blob(b) = blob_obj else {
            panic!("expected blob");
        };
        assert_eq!(b.data, b"hello world");
    }

    #[cfg(unix)]
    #[test]
    fn build_tree_marks_executable_regular_files() {
        use std::os::unix::fs::PermissionsExt;

        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        let script = work.path().join("run.sh");
        fs::write(&script, b"#!/bin/sh\n").unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(perms.mode() | 0o111);
        fs::set_permissions(&script, perms).unwrap();

        let h = build_tree(&store, work.path()).unwrap();
        let Object::Tree(t) = store.read_object(&h).unwrap() else {
            panic!("expected tree");
        };
        assert_eq!(t.entries[0].name.as_slice(), b"run.sh");
        assert_eq!(t.entries[0].mode, EntryMode::Executable);
    }

    #[cfg(unix)]
    #[test]
    fn build_tree_rejects_invalid_entry_name_before_writing_tree() {
        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        fs::write(work.path().join("bad."), b"bad name").unwrap();

        let err = build_tree(&store, work.path()).unwrap_err();
        assert!(matches!(err, WorktreeError::Io(_)));
    }

    #[cfg(unix)]
    #[test]
    fn hash_file_rejects_final_component_symlink() {
        use std::os::unix::fs::symlink;

        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        fs::write(work.path().join("target.txt"), b"target").unwrap();
        symlink("target.txt", work.path().join("link.txt")).unwrap();

        let err = hash_file(&store, &work.path().join("link.txt")).unwrap_err();
        assert!(matches!(err, WorktreeError::Io(_)));
    }

    #[test]
    fn build_tree_with_nested_directories() {
        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        fs::write(work.path().join("a.txt"), b"file a").unwrap();
        fs::create_dir(work.path().join("subdir")).unwrap();
        fs::write(work.path().join("subdir/b.txt"), b"file b").unwrap();
        let h = build_tree(&store, work.path()).unwrap();
        let obj = store.read_object(&h).unwrap();
        let Object::Tree(t) = obj else {
            panic!("expected tree");
        };
        assert_eq!(t.entries.len(), 2);
        // Sorted lex: a.txt first, subdir second.
        assert_eq!(t.entries[0].name.as_slice(), b"a.txt");
        assert_eq!(t.entries[1].name.as_slice(), b"subdir");
        assert_eq!(t.entries[1].mode, EntryMode::Tree);
        let sub = store.read_object(&t.entries[1].object_hash).unwrap();
        let Object::Tree(st) = sub else {
            panic!("expected tree");
        };
        assert_eq!(st.entries.len(), 1);
        assert_eq!(st.entries[0].name.as_slice(), b"b.txt");
    }

    #[test]
    fn build_tree_skips_kit_directory() {
        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        fs::create_dir(work.path().join(".kit")).unwrap();
        fs::write(work.path().join(".kit/should_skip"), b"").unwrap();
        fs::write(work.path().join("keep.txt"), b"kept").unwrap();
        let h = build_tree(&store, work.path()).unwrap();
        let obj = store.read_object(&h).unwrap();
        let Object::Tree(t) = obj else {
            panic!("expected tree");
        };
        assert_eq!(t.entries.len(), 1);
        assert_eq!(t.entries[0].name.as_slice(), b"keep.txt");
    }

    #[test]
    fn build_tree_is_deterministic() {
        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        fs::write(work.path().join("z.txt"), b"z").unwrap();
        fs::write(work.path().join("a.txt"), b"a").unwrap();
        let h1 = build_tree(&store, work.path()).unwrap();
        let h2 = build_tree(&store, work.path()).unwrap();
        assert_eq!(h1, h2);
    }

    #[test]
    fn build_tree_respects_kitignore() {
        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        fs::write(work.path().join(".kitignore"), b"*.log\n").unwrap();
        fs::write(work.path().join("keep.txt"), b"kept").unwrap();
        fs::write(work.path().join("debug.log"), b"ignored").unwrap();
        let h = build_tree(&store, work.path()).unwrap();
        let obj = store.read_object(&h).unwrap();
        let Object::Tree(t) = obj else {
            panic!("expected tree");
        };
        // .kitignore + keep.txt, but not debug.log.
        assert_eq!(t.entries.len(), 2);
        assert_eq!(t.entries[0].name.as_slice(), b".kitignore");
        assert_eq!(t.entries[1].name.as_slice(), b"keep.txt");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_invalid_symlink_targets() {
        use std::os::unix::fs::symlink;
        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        symlink("/etc/passwd", work.path().join("bad-link")).unwrap();
        let err = build_tree(&store, work.path()).unwrap_err();
        assert!(matches!(err, WorktreeError::InvalidSymlinkTarget(_)));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_dotdot_symlink_targets() {
        use std::os::unix::fs::symlink;
        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        symlink("../../etc/passwd", work.path().join("bad-link")).unwrap();
        let err = build_tree(&store, work.path()).unwrap_err();
        assert!(matches!(err, WorktreeError::InvalidSymlinkTarget(_)));
    }

    #[test]
    fn small_file_stays_as_regular_blob() {
        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        fs::write(work.path().join("small.txt"), b"hello world").unwrap();
        let h = build_tree(&store, work.path()).unwrap();
        let obj = store.read_object(&h).unwrap();
        let Object::Tree(t) = obj else {
            panic!("expected tree");
        };
        let entry = store.read_object(&t.entries[0].object_hash).unwrap();
        assert_eq!(entry.object_type(), ObjectType::Blob);
    }

    #[test]
    fn large_file_becomes_chunked_blob() {
        // File > CHUNK_THRESHOLD should land as a ChunkedBlob manifest
        // pointing at one Blob per FastCDC chunk. We pseudo-randomize
        // the buffer so FastCDC sees real boundary candidates instead
        // of running the entire file as one max-sized chunk.
        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        let n = usize::try_from(CHUNK_THRESHOLD).unwrap() + 256 * 1024;
        let mut big = Vec::with_capacity(n);
        let mut state: u64 = 0x00C0_FFEE;
        for _ in 0..n {
            // splitmix64-ish; same construction as the gear table seed.
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            big.push((z & 0xFF) as u8);
        }
        fs::write(work.path().join("big.bin"), &big).unwrap();

        let tree_hash = build_tree(&store, work.path()).unwrap();
        let Object::Tree(t) = store.read_object(&tree_hash).unwrap() else {
            panic!("expected tree");
        };
        assert_eq!(t.entries.len(), 1);

        let entry_hash = t.entries[0].object_hash;
        let entry = store.read_object(&entry_hash).unwrap();
        let Object::ChunkedBlob(manifest) = entry else {
            panic!("expected chunked_blob, got {entry:?}");
        };

        assert_eq!(manifest.total_size(), n as u64);
        assert_eq!(manifest.chunk_size(), 0, "0 = content-defined (FastCDC)");
        assert!(!manifest.chunks().is_empty());
        // Every chunk hash must resolve to a Blob in the store, and
        // the concatenation must reproduce the original file bytes.
        let mut reassembled: Vec<u8> = Vec::with_capacity(n);
        for h in manifest.chunks() {
            let Object::Blob(b) = store.read_object(h).unwrap() else {
                panic!("chunk did not resolve to a Blob");
            };
            reassembled.extend_from_slice(&b.data);
        }
        assert_eq!(reassembled, big, "chunks must round-trip the source");
    }

    #[test]
    fn hash_file_with_metadata_streaming_matches_store_file_object_in_memory() {
        // The streaming disk path must be content-address
        // equivalent to the original whole-buffer path for the same
        // bytes — same test data/PRNG shape as `large_file_becomes_chunked_blob`.
        let work = TempDir::new().unwrap();
        let n = usize::try_from(CHUNK_THRESHOLD).unwrap() + 700 * 1024;
        let mut big = Vec::with_capacity(n);
        let mut state: u64 = 0xFACE_FEED;
        for _ in 0..n {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            big.push((z & 0xFF) as u8);
        }
        let path = work.path().join("big.bin");
        fs::write(&path, &big).unwrap();

        let (_sd1, store1) = fresh_store();
        let (streamed_hash, meta) = hash_file_with_metadata(&store1, &path).unwrap();
        assert_eq!(meta.len(), n as u64);

        let (_sd2, store2) = fresh_store();
        let in_memory_hash = store_file_object(&store2, &big).unwrap();

        assert_eq!(
            streamed_hash, in_memory_hash,
            "streaming a file from disk must produce the same content-address \
             as chunking the fully-buffered bytes"
        );

        // And the objects it actually wrote must round-trip.
        let Object::ChunkedBlob(manifest) = store1.read_object(&streamed_hash).unwrap() else {
            panic!("expected chunked_blob");
        };
        let mut reassembled = Vec::with_capacity(n);
        for h in manifest.chunks() {
            let Object::Blob(b) = store1.read_object(h).unwrap() else {
                panic!("chunk did not resolve to a Blob");
            };
            reassembled.extend_from_slice(&b.data);
        }
        assert_eq!(reassembled, big);
    }

    #[test]
    fn streaming_rejects_miscounted_hashes_in_full_and_partial_batches() {
        for size in [
            crate::chunker::MAX_SIZE,
            STREAM_HASH_BATCH * crate::chunker::MAX_SIZE + 1,
        ] {
            let (_dir, sink) = fresh_store();
            let data = vec![0u8; size];
            let mut expected = 0;
            let err = store_large_file_streaming_with(
                &sink,
                io::Cursor::new(data),
                Path::new("batch.bin"),
                |_sink, batch| {
                    expected = batch.len();
                    Ok(Vec::new())
                },
            )
            .unwrap_err();
            assert!(expected > 0);
            assert!(matches!(err, WorktreeError::ChunkBatchLengthMismatch {
                expected: n, actual: 0
            } if n == expected));
        }
    }

    #[test]
    fn streaming_pipeline_errors_promptly_when_hash_chunks_fails_on_an_early_batch() {
        // Regression test for a real deadlock in the native pipelined
        // path (`store_large_file_streaming_pipelined`): on a rendezvous
        // channel, if the receiving side stops calling `recv` as soon as
        // it sees an error, the cutter thread's *next* `send` — for a
        // batch it already cut, or is about to — has no buffer to land
        // in and blocks forever waiting for a `recv` that will never
        // come, hanging `thread::scope`'s join on that thread. Three
        // full batches (well beyond `STREAM_HASH_BATCH`) ensures the
        // cutter still has more batches to send after the one that
        // triggers the very first error. Runs the call on its own
        // thread with a bounded `recv_timeout` so a regression fails
        // this test instead of hanging the whole suite.
        let size = 3 * STREAM_HASH_BATCH * crate::chunker::MAX_SIZE;
        let (_dir, sink) = fresh_store();
        let data = vec![0u8; size];

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = store_large_file_streaming_with(
                &sink,
                io::Cursor::new(data),
                Path::new("batch.bin"),
                |_sink, _batch| Err(WorktreeError::InvalidUtf8),
            );
            let _ = done_tx.send(matches!(result, Err(WorktreeError::InvalidUtf8)));
        });

        let errored_correctly = done_rx
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect(
                "store_large_file_streaming_with deadlocked instead of \
                 returning promptly after an early hash_chunks error",
            );
        assert!(errored_correctly);
    }

    fn pseudo_random(n: usize, seed: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        let mut state = seed;
        for _ in 0..n {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            out.push((z & 0xFF) as u8);
        }
        out
    }

    /// A sink over a write batch that counts the objects stored between
    /// checkpoints.
    struct WindowSink<'a> {
        batch: crate::batch::WriteBatch<'a>,
        since_checkpoint: std::cell::Cell<usize>,
        most_between_checkpoints: std::cell::Cell<usize>,
        checkpoints: std::cell::Cell<usize>,
    }

    impl<'a> WindowSink<'a> {
        fn new(store: &'a ObjectStore) -> Self {
            Self {
                batch: store.batch(),
                since_checkpoint: std::cell::Cell::new(0),
                most_between_checkpoints: std::cell::Cell::new(0),
                checkpoints: std::cell::Cell::new(0),
            }
        }
    }

    impl ObjectSink for WindowSink<'_> {
        fn put(&self, bytes: &[u8]) -> crate::store::StoreResult<Hash> {
            self.put_parts(&[bytes])
        }

        fn put_parts(&self, parts: &[&[u8]]) -> crate::store::StoreResult<Hash> {
            let n = self.since_checkpoint.get() + 1;
            self.since_checkpoint.set(n);
            self.most_between_checkpoints
                .set(self.most_between_checkpoints.get().max(n));
            self.batch.write_parts(parts)
        }

        fn has(&self, h: &Hash) -> bool {
            self.batch.contains(h)
        }

        fn checkpoint(&self) -> crate::store::StoreResult<()> {
            self.since_checkpoint.set(0);
            self.checkpoints.set(self.checkpoints.get() + 1);
            self.batch.checkpoint()
        }
    }

    #[test]
    fn sequential_streaming_checkpoints_each_window_and_keeps_the_id() {
        let data = pseudo_random(4 * 1024 * 1024, 0x51DE);
        let (_dir, store) = fresh_store();
        let expected = store_file_object(&store, &data).unwrap();
        let Object::ChunkedBlob(manifest) = store.read_object(&expected).unwrap() else {
            panic!("expected a chunked blob");
        };
        assert!(manifest.chunks().len() > 32, "the file has many chunks");

        let window = 8;
        let sink = WindowSink::new(&store);
        let streamed = store_large_file_streaming_windowed(
            &sink,
            io::Cursor::new(&data),
            Path::new("windowed.bin"),
            window,
        )
        .unwrap();
        assert_eq!(streamed, expected, "windows do not change the id");
        assert_eq!(sink.checkpoints.get(), manifest.chunks().len() / window);
        // One window of chunks, and then the manifest after the last window.
        assert!(sink.most_between_checkpoints.get() <= window + 1);
        sink.batch.commit().unwrap();
        assert_eq!(read_blob(&store, &streamed).unwrap(), data);
    }

    #[test]
    fn batched_streaming_checkpoints_each_batch_and_keeps_the_id() {
        let data = pseudo_random(10 * 1024 * 1024, 0xBA7C);
        let (_dir, store) = fresh_store();
        let expected = store_file_object(&store, &data).unwrap();
        let Object::ChunkedBlob(manifest) = store.read_object(&expected).unwrap() else {
            panic!("expected a chunked blob");
        };
        assert!(manifest.chunks().len() > 2 * STREAM_HASH_BATCH);

        let sink = WindowSink::new(&store);
        let streamed = store_large_file_streaming_batched(
            &sink,
            io::Cursor::new(&data),
            Path::new("windowed.bin"),
            &mut |sink, batch| {
                batch
                    .iter()
                    .map(|chunk| store_chunk_blob(sink, chunk))
                    .collect()
            },
            8,
        )
        .unwrap();
        assert_eq!(streamed, expected);
        assert_eq!(
            sink.checkpoints.get(),
            manifest.chunks().len() / STREAM_HASH_BATCH
        );
        assert!(sink.most_between_checkpoints.get() <= STREAM_HASH_BATCH + 1);
        sink.batch.commit().unwrap();
        assert_eq!(read_blob(&store, &streamed).unwrap(), data);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn pipelined_streaming_checkpoints_each_batch_and_keeps_the_id() {
        let data = pseudo_random(10 * 1024 * 1024, 0xBA7C);
        let (_dir, store) = fresh_store();
        let expected = store_file_object(&store, &data).unwrap();
        let Object::ChunkedBlob(manifest) = store.read_object(&expected).unwrap() else {
            panic!("expected a chunked blob");
        };
        assert!(manifest.chunks().len() > 2 * STREAM_HASH_BATCH);

        let sink = WindowSink::new(&store);
        let streamed = store_large_file_streaming_pipelined(
            &sink,
            io::Cursor::new(&data),
            Path::new("windowed.bin"),
            &mut |sink, batch| {
                batch
                    .iter()
                    .map(|chunk| store_chunk_blob(sink, chunk))
                    .collect()
            },
            8,
        )
        .unwrap();
        assert_eq!(streamed, expected);
        assert!(sink.checkpoints.get() >= 2);
        // A batch is the unit of the pipelined path, so a window ends on a
        // batch boundary.
        assert!(sink.most_between_checkpoints.get() <= STREAM_HASH_BATCH + 1);
        assert!(sink.most_between_checkpoints.get() < manifest.chunks().len());
        sink.batch.commit().unwrap();
        assert_eq!(read_blob(&store, &streamed).unwrap(), data);
    }

    #[test]
    fn a_checkpointed_chunk_is_visible_before_the_commit_in_a_loose_store() {
        let data = pseudo_random(2 * 1024 * 1024, 0xC0DE);
        let expected = chunked_blob_from_bytes(&data).unwrap();
        assert!(expected.chunks().len() > 8, "the file has several windows");
        // A shared guard held elsewhere makes the one try at the packed marker
        // miss, so this batch stays loose.
        let (dir, _init) = fresh_store();
        let layout = crate::layout::RepoLayout::single(dir.path());
        fs::write(layout.format_file(), b"bmt-v2\n").unwrap();
        let holder = ObjectStore::open(&layout).unwrap();
        let _guard = holder.prune_guard().unwrap();
        let store = ObjectStore::open(&layout).unwrap();
        drop(holder);
        let batch = store.batch();
        let h = store_large_file_streaming_windowed(
            &batch,
            io::Cursor::new(&data),
            Path::new("windowed.bin"),
            4,
        )
        .unwrap();
        // No explicit checkpoint yet: the full windows are visible, and the
        // chunks and manifest after the last window are still staged.
        assert!(store.contains(&expected.chunks()[0]));
        assert!(store.contains(&expected.chunks()[3]));
        assert!(!store.contains(&h));
        batch.commit().unwrap();
        assert_eq!(read_blob(&store, &h).unwrap(), data);
    }

    #[test]
    fn a_checkpoint_keeps_the_chunks_of_an_open_pack_invisible_until_the_commit() {
        let data = pseudo_random(2 * 1024 * 1024, 0xC0DE);
        let expected = chunked_blob_from_bytes(&data).unwrap();
        let (_dir, store) = fresh_store();
        let batch = store.batch();
        let h = store_large_file_streaming_windowed(
            &batch,
            io::Cursor::new(&data),
            Path::new("windowed.bin"),
            4,
        )
        .unwrap();
        // The chunks are in the open pack and the manifest is staged, so none
        // is visible, and the manifest cannot be visible before its chunks.
        assert!(!store.contains(&expected.chunks()[0]));
        assert!(!store.contains(&h));
        batch.commit().unwrap();
        assert!(store.contains(&expected.chunks()[0]));
        assert_eq!(read_blob(&store, &h).unwrap(), data);
    }

    #[test]
    fn a_batch_lends_its_buffers_to_each_large_file_and_the_ids_do_not_change() {
        // The second file is shorter, so it starts in windows and chunk
        // buffers that still hold the first file's bytes.
        let first = pseudo_random(5 * 1024 * 1024, 0xB0F1);
        let second = pseudo_random(3 * 1024 * 1024 + 17, 0xB0F2);
        let (_dir, store) = fresh_store();
        let batch = store.batch();
        assert!(batch.chunk_buffers().is_some());
        let ids: Vec<Hash> = [&first, &second, &first]
            .into_iter()
            .map(|data| {
                store_large_file_streaming_with(
                    &batch,
                    io::Cursor::new(data.clone()),
                    Path::new("lent.bin"),
                    |sink, chunks| {
                        chunks
                            .iter()
                            .map(|chunk| store_chunk_blob(sink, chunk))
                            .collect()
                    },
                )
                .unwrap()
            })
            .collect();
        // Both windows and the chunk buffers of the last batches came back.
        let (windows, chunks) = batch.chunk_buffers().unwrap().spare_counts();
        assert_eq!(windows, 2);
        assert!(chunks > 0, "no chunk buffer came back");
        batch.commit().unwrap();

        let (_plain_dir, plain) = fresh_store();
        assert!(plain.chunk_buffers().is_none());
        assert_eq!(ids[0], store_file_object(&plain, &first).unwrap());
        assert_eq!(ids[1], store_file_object(&plain, &second).unwrap());
        assert_eq!(ids[0], ids[2]);
        assert_eq!(read_blob(&store, &ids[0]).unwrap(), first);
        assert_eq!(read_blob(&store, &ids[1]).unwrap(), second);
    }

    #[test]
    fn file_content_eq_compares_a_file_with_stored_content() {
        let data = pseudo_random(2 * 1024 * 1024, 0xF11E);
        let (dir, store) = fresh_store();
        let stored = store_file_object(&store, &data).unwrap();
        let path = dir.path().join("file.bin");
        fs::write(&path, &data).unwrap();
        let (meta, equal) = file_content_eq(&store, &stored, &path).unwrap();
        assert!(equal);
        assert_eq!(meta.len(), data.len() as u64);

        let mut changed = data.clone();
        changed[data.len() / 2] ^= 1;
        fs::write(&path, &changed).unwrap();
        assert!(!file_content_eq(&store, &stored, &path).unwrap().1);

        fs::write(&path, &data[..data.len() - 1]).unwrap();
        assert!(!file_content_eq(&store, &stored, &path).unwrap().1);

        assert!(file_content_eq(&store, &stored, &dir.path().join("gone")).is_err());
        assert!(file_content_eq(&store, &stored, dir.path()).is_err());
    }

    #[test]
    fn small_files_never_checkpoint() {
        let data = pseudo_random(usize::try_from(CHUNK_THRESHOLD).unwrap() / 2, 0x5A11);
        let (dir, store) = fresh_store();
        let path = dir.path().join("small.bin");
        fs::write(&path, &data).unwrap();
        let sink = WindowSink::new(&store);
        let (h, _) = hash_file_with_metadata(&sink, &path).unwrap();
        assert_eq!(sink.checkpoints.get(), 0);
        sink.batch.commit().unwrap();
        assert_eq!(read_blob(&store, &h).unwrap(), data);
    }

    #[test]
    fn hash_file_with_metadata_with_batch_fanout_matches_sequential() {
        // A `hash_chunks` callback that reorders its own work internally
        // (simulating a rayon fan-out that hashes a batch out of order)
        // must still produce the same content-address as the sequential
        // default, as long as it returns results in input order — this
        // pins the `_with` contract `hash_pending` (kit-bin) relies on.
        // Large enough for several `STREAM_HASH_BATCH`-sized (64-chunk)
        // batches at the ~64 KiB average chunk size.
        let n = usize::try_from(CHUNK_THRESHOLD).unwrap() + 6 * 1024 * 1024;
        let mut big = Vec::with_capacity(n);
        let mut state: u64 = 0xABCD_EF01;
        for _ in 0..n {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            big.push((z & 0xFF) as u8);
        }
        let work = TempDir::new().unwrap();
        let path = work.path().join("big.bin");
        fs::write(&path, &big).unwrap();

        let (_sd1, sequential_store) = fresh_store();
        let (sequential_hash, _) = hash_file_with_metadata(&sequential_store, &path).unwrap();

        let (_sd2, fanout_store) = fresh_store();
        let (fanout_hash, _) = hash_file_with_metadata_with(&fanout_store, &path, |sink, batch| {
            // Hash in reverse, then un-reverse before returning — proves
            // the contract cares about the *returned* order, not the
            // order chunks are actually processed in.
            let mut out: Vec<Hash> = batch
                .iter()
                .rev()
                .map(|chunk| store_chunk_blob(sink, chunk))
                .collect::<WorktreeResult<_>>()?;
            out.reverse();
            Ok(out)
        })
        .unwrap();

        assert_eq!(
            sequential_hash, fanout_hash,
            "an out-of-order-processing hash_chunks callback must still match \
             the sequential default when it returns results in input order"
        );
    }

    // ---- build_tree_from_index — the staging-area path -------------

    use crate::index::{EntryStatus, Index, IndexEntry};

    fn write_blob(store: &ObjectStore, bytes: &[u8]) -> Hash {
        let blob = Object::Blob(crate::object::Blob {
            data: bytes.to_vec(),
        });
        let body = serialize::serialize(&blob).unwrap();
        store.write(&body).unwrap()
    }

    #[test]
    fn from_index_empty_returns_empty_tree() {
        let (_sd, store) = fresh_store();
        let idx = Index::new();
        let h = build_tree_from_index(&store, &idx).unwrap();
        let Object::Tree(t) = store.read_object(&h).unwrap() else {
            panic!("expected tree");
        };
        assert!(t.entries.is_empty());
    }

    #[test]
    fn from_index_single_file_at_root() {
        let (_sd, store) = fresh_store();
        let blob_hash = write_blob(&store, b"hello world");
        let mut idx = Index::new();
        idx.entries.push(IndexEntry {
            path: "hello.txt".into(),
            status: EntryStatus::Blob,
            object_hash: blob_hash,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        let h = build_tree_from_index(&store, &idx).unwrap();
        let Object::Tree(t) = store.read_object(&h).unwrap() else {
            panic!();
        };
        assert_eq!(t.entries.len(), 1);
        assert_eq!(t.entries[0].name, b"hello.txt");
        assert_eq!(t.entries[0].mode, EntryMode::Blob);
        assert_eq!(t.entries[0].object_hash, blob_hash);
    }

    #[test]
    fn from_index_nested_paths_build_subtrees() {
        let (_sd, store) = fresh_store();
        let a = write_blob(&store, b"file a");
        let b = write_blob(&store, b"file b");
        let mut idx = Index::new();
        idx.entries.push(IndexEntry {
            path: "a.txt".into(),
            status: EntryStatus::Blob,
            object_hash: a,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        idx.entries.push(IndexEntry {
            path: "subdir/b.txt".into(),
            status: EntryStatus::Blob,
            object_hash: b,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        let root_hash = build_tree_from_index(&store, &idx).unwrap();
        let Object::Tree(root) = store.read_object(&root_hash).unwrap() else {
            panic!();
        };
        assert_eq!(root.entries.len(), 2);
        assert_eq!(root.entries[0].name, b"a.txt");
        assert_eq!(root.entries[0].mode, EntryMode::Blob);
        assert_eq!(root.entries[1].name, b"subdir");
        assert_eq!(root.entries[1].mode, EntryMode::Tree);

        let Object::Tree(sub) = store.read_object(&root.entries[1].object_hash).unwrap() else {
            panic!();
        };
        assert_eq!(sub.entries.len(), 1);
        assert_eq!(sub.entries[0].name, b"b.txt");
        assert_eq!(sub.entries[0].object_hash, b);
    }

    #[test]
    fn from_index_removed_entries_are_skipped() {
        let (_sd, store) = fresh_store();
        let a = write_blob(&store, b"keep me");
        let mut idx = Index::new();
        idx.entries.push(IndexEntry {
            path: "keep.txt".into(),
            status: EntryStatus::Blob,
            object_hash: a,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        idx.entries.push(IndexEntry {
            path: "drop.txt".into(),
            status: EntryStatus::Removed,
            object_hash: [0; 32],
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        let h = build_tree_from_index(&store, &idx).unwrap();
        let Object::Tree(t) = store.read_object(&h).unwrap() else {
            panic!();
        };
        assert_eq!(t.entries.len(), 1);
        assert_eq!(t.entries[0].name, b"keep.txt");
    }

    #[test]
    fn from_index_executable_and_symlink_modes_pass_through() {
        let (_sd, store) = fresh_store();
        let exec = write_blob(&store, b"#!/bin/sh");
        let link = write_blob(&store, b"target.txt");
        let mut idx = Index::new();
        idx.entries.push(IndexEntry {
            path: "run.sh".into(),
            status: EntryStatus::Executable,
            object_hash: exec,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        idx.entries.push(IndexEntry {
            path: "link".into(),
            status: EntryStatus::Symlink,
            object_hash: link,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        let h = build_tree_from_index(&store, &idx).unwrap();
        let Object::Tree(t) = store.read_object(&h).unwrap() else {
            panic!();
        };
        let by_name: std::collections::HashMap<&[u8], &TreeEntry> =
            t.entries.iter().map(|e| (e.name.as_slice(), e)).collect();
        assert_eq!(by_name[&b"run.sh"[..]].mode, EntryMode::Executable);
        assert_eq!(by_name[&b"link"[..]].mode, EntryMode::Symlink);
    }

    #[test]
    fn from_index_entries_are_sorted_by_name() {
        let (_sd, store) = fresh_store();
        let a = write_blob(&store, b"x");
        let mut idx = Index::new();
        // Insert out-of-order; the on-disk Tree must still be sorted
        // (SPEC-OBJECTS §4 normative).
        idx.entries.push(IndexEntry {
            path: "z.txt".into(),
            status: EntryStatus::Blob,
            object_hash: a,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        idx.entries.push(IndexEntry {
            path: "a.txt".into(),
            status: EntryStatus::Blob,
            object_hash: a,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        idx.entries.push(IndexEntry {
            path: "m.txt".into(),
            status: EntryStatus::Blob,
            object_hash: a,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        let h = build_tree_from_index(&store, &idx).unwrap();
        let Object::Tree(t) = store.read_object(&h).unwrap() else {
            panic!();
        };
        let names: Vec<&[u8]> = t.entries.iter().map(|e| e.name.as_slice()).collect();
        assert_eq!(names, vec![&b"a.txt"[..], b"m.txt", b"z.txt"]);
    }

    #[test]
    fn from_index_rejects_trailing_slash() {
        let (_sd, store) = fresh_store();
        let h = write_blob(&store, b"x");
        let mut idx = Index::new();
        idx.entries.push(IndexEntry {
            path: "dir/".into(),
            status: EntryStatus::Blob,
            object_hash: h,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        let err = build_tree_from_index(&store, &idx).unwrap_err();
        assert!(matches!(err, WorktreeError::Io(_)));
    }

    #[test]
    fn from_index_rejects_empty_segment() {
        let (_sd, store) = fresh_store();
        let h = write_blob(&store, b"x");
        let mut idx = Index::new();
        idx.entries.push(IndexEntry {
            path: "a//b.txt".into(),
            status: EntryStatus::Blob,
            object_hash: h,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        let err = build_tree_from_index(&store, &idx).unwrap_err();
        assert!(matches!(err, WorktreeError::Io(_)));
    }

    #[test]
    fn from_index_rejects_reserved_name() {
        let (_sd, store) = fresh_store();
        let h = write_blob(&store, b"x");
        let mut idx = Index::new();
        // ".kit" is rejected by TreeEntry::validate_name as repo
        // metadata aliasing.
        idx.entries.push(IndexEntry {
            path: ".kit".into(),
            status: EntryStatus::Blob,
            object_hash: h,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        let err = build_tree_from_index(&store, &idx).unwrap_err();
        assert!(matches!(err, WorktreeError::Io(_)));
    }

    /// The most important invariant: for a worktree whose contents
    /// match the index entry-for-entry, `build_tree` and
    /// `build_tree_from_index` MUST produce the identical root hash.
    /// If this drifts, attestations signed under one path won't
    /// verify against trees built under the other.
    #[test]
    fn from_index_matches_build_tree_for_equivalent_worktree() {
        let (_sd, store) = fresh_store();

        // Build the same content two ways:
        //   1. drop files on disk, call build_tree.
        //   2. write blobs to the store directly, populate an index,
        //      call build_tree_from_index.
        let work = TempDir::new().unwrap();
        fs::write(work.path().join("a.txt"), b"alpha").unwrap();
        fs::create_dir(work.path().join("dir")).unwrap();
        fs::write(work.path().join("dir/b.txt"), b"beta").unwrap();
        fs::write(work.path().join("dir/c.txt"), b"gamma").unwrap();
        let worktree_root = build_tree(&store, work.path()).unwrap();

        let a = write_blob(&store, b"alpha");
        let b = write_blob(&store, b"beta");
        let c = write_blob(&store, b"gamma");
        let mut idx = Index::new();
        idx.entries.push(IndexEntry {
            path: "a.txt".into(),
            status: EntryStatus::Blob,
            object_hash: a,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        idx.entries.push(IndexEntry {
            path: "dir/b.txt".into(),
            status: EntryStatus::Blob,
            object_hash: b,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        idx.entries.push(IndexEntry {
            path: "dir/c.txt".into(),
            status: EntryStatus::Blob,
            object_hash: c,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        let index_root = build_tree_from_index(&store, &idx).unwrap();

        assert_eq!(
            worktree_root, index_root,
            "build_tree_from_index must produce the same root hash as build_tree for equivalent contents"
        );
    }

    #[test]
    fn from_index_deeply_nested_paths_build_chain_of_subtrees() {
        let (_sd, store) = fresh_store();
        let h = write_blob(&store, b"deep");
        let mut idx = Index::new();
        idx.entries.push(IndexEntry {
            path: "a/b/c/d/e.txt".into(),
            status: EntryStatus::Blob,
            object_hash: h,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        let root = build_tree_from_index(&store, &idx).unwrap();
        let Object::Tree(t) = store.read_object(&root).unwrap() else {
            panic!();
        };
        assert_eq!(t.entries.len(), 1);
        assert_eq!(t.entries[0].name, b"a");
        assert_eq!(t.entries[0].mode, EntryMode::Tree);
        // Walk down to the leaf.
        let mut cursor = t.entries[0].object_hash;
        for seg in [b"b" as &[u8], b"c", b"d"] {
            let Object::Tree(t) = store.read_object(&cursor).unwrap() else {
                panic!();
            };
            assert_eq!(t.entries.len(), 1);
            assert_eq!(t.entries[0].name, seg);
            cursor = t.entries[0].object_hash;
        }
        let Object::Tree(t) = store.read_object(&cursor).unwrap() else {
            panic!();
        };
        assert_eq!(t.entries[0].name, b"e.txt");
        assert_eq!(t.entries[0].object_hash, h);
    }

    /// Path-collision: an index that stakes the same name as both a
    /// blob and a directory MUST be rejected. Without the check the
    /// builder would happily emit two `TreeEntries` with name `a`
    /// (one Blob, one Tree), which the deserializer rejects under
    /// its strict ascending-name rule. We catch it earlier with a
    /// clearer error so the user knows which path needs unstaging.
    /// (Regression: a blob then a subdirectory with the same name.)
    #[test]
    fn from_index_rejects_blob_then_subdir_collision() {
        let (_sd, store) = fresh_store();
        let h = write_blob(&store, b"x");
        let mut idx = Index::new();
        idx.entries.push(IndexEntry {
            path: "a".into(),
            status: EntryStatus::Blob,
            object_hash: h,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        idx.entries.push(IndexEntry {
            path: "a/b".into(),
            status: EntryStatus::Blob,
            object_hash: h,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        let err = build_tree_from_index(&store, &idx).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("conflict") || msg.contains("collision") || msg.contains("'a'"),
            "expected collision error mentioning the path, got: {msg}"
        );
    }

    /// Same collision in the opposite stage order: subdir entry
    /// staged first, then a blob at the parent.
    #[test]
    fn from_index_rejects_subdir_then_blob_collision() {
        let (_sd, store) = fresh_store();
        let h = write_blob(&store, b"x");
        let mut idx = Index::new();
        idx.entries.push(IndexEntry {
            path: "a/b".into(),
            status: EntryStatus::Blob,
            object_hash: h,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        idx.entries.push(IndexEntry {
            path: "a".into(),
            status: EntryStatus::Blob,
            object_hash: h,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        assert!(build_tree_from_index(&store, &idx).is_err());
    }

    #[test]
    fn from_index_rejects_duplicate_exact_path() {
        let (_sd, store) = fresh_store();
        let a = write_blob(&store, b"a");
        let b = write_blob(&store, b"b");
        let mut idx = Index::new();
        idx.entries.push(IndexEntry {
            path: "same.txt".into(),
            status: EntryStatus::Blob,
            object_hash: a,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        idx.entries.push(IndexEntry {
            path: "same.txt".into(),
            status: EntryStatus::Blob,
            object_hash: b,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });

        let err = build_tree_from_index(&store, &idx).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("duplicate index path"), "got: {msg}");
    }

    #[test]
    fn from_index_rejects_duplicate_removed_and_live_path() {
        let (_sd, store) = fresh_store();
        let h = write_blob(&store, b"live");
        let mut idx = Index::new();
        idx.entries.push(IndexEntry {
            path: "same.txt".into(),
            status: EntryStatus::Removed,
            object_hash: [0; 32],
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        idx.entries.push(IndexEntry {
            path: "same.txt".into(),
            status: EntryStatus::Blob,
            object_hash: h,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });

        let err = build_tree_from_index(&store, &idx).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("duplicate index path"), "got: {msg}");
    }

    /// All-Removed index → empty root tree, NOT an error.
    /// `staged_count()` excludes
    /// Removed entries by design; the tree builder does too. The
    /// resulting empty tree is a valid commit target — applying a
    /// removals-only changeset to a tree that previously contained
    /// those paths produces an empty root.
    #[test]
    fn from_index_all_removed_produces_empty_tree() {
        let (_sd, store) = fresh_store();
        let mut idx = Index::new();
        idx.entries.push(IndexEntry {
            path: "gone.txt".into(),
            status: EntryStatus::Removed,
            object_hash: [0; 32],
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        let h = build_tree_from_index(&store, &idx).unwrap();
        let Object::Tree(t) = store.read_object(&h).unwrap() else {
            panic!();
        };
        assert!(t.entries.is_empty());
    }

    /// Sanity: `ObjectType::Tree` is what we materialise. Pin so a
    /// future enum reshuffle catches us.
    #[test]
    fn from_index_root_is_a_tree_object() {
        let (_sd, store) = fresh_store();
        let idx = Index::new();
        let h = build_tree_from_index(&store, &idx).unwrap();
        let obj = store.read_object(&h).unwrap();
        assert_eq!(obj.object_type(), ObjectType::Tree);
    }

    #[test]
    fn from_index_rejects_missing_blob_object() {
        let (_sd, store) = fresh_store();
        let mut idx = Index::new();
        idx.entries.push(IndexEntry {
            path: "missing.txt".into(),
            status: EntryStatus::Blob,
            object_hash: [42; 32],
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });

        let err = build_tree_from_index(&store, &idx).unwrap_err();
        assert!(matches!(err, WorktreeError::Store(_)));
    }

    #[test]
    fn from_index_rejects_non_blob_object_for_blob_status() {
        let (_sd, store) = fresh_store();
        let tree = Object::Tree(Tree { entries: vec![] });
        let body = serialize::serialize(&tree).unwrap();
        let tree_hash = store.write(&body).unwrap();
        let mut idx = Index::new();
        idx.entries.push(IndexEntry {
            path: "not-a-blob.txt".into(),
            status: EntryStatus::Blob,
            object_hash: tree_hash,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });

        let err = build_tree_from_index(&store, &idx).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("non-blob"),
            "expected non-blob index object error, got: {msg}"
        );
    }

    /// A file entry whose object is a `ChunkedBlob` (the canonical
    /// representation for > `CHUNK_THRESHOLD` content) is accepted by the
    /// commit/index tree builder, NOT rejected as "non-blob". The
    /// resulting tree carries an `EntryMode::Blob` pointing at the
    /// manifest, exactly as `build_tree` produces for a large worktree
    /// file.
    #[test]
    fn from_index_accepts_chunked_blob_for_file_entry() {
        let (_sd, store) = fresh_store();
        // Build a > CHUNK_THRESHOLD file's content and store it via the
        // shared object path (lands as a ChunkedBlob).
        let n = usize::try_from(CHUNK_THRESHOLD).unwrap() + 256 * 1024;
        let mut big = Vec::with_capacity(n);
        let mut state: u64 = 0x00C0_FFEE;
        for _ in 0..n {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            big.push((z & 0xFF) as u8);
        }
        let chunked_hash = store_file_object(&store, &big).unwrap();
        assert!(
            matches!(
                store.read_object(&chunked_hash).unwrap(),
                Object::ChunkedBlob(_)
            ),
            "fixture must be a ChunkedBlob"
        );

        let mut idx = Index::new();
        idx.entries.push(IndexEntry {
            path: "big.bin".into(),
            status: EntryStatus::Blob,
            object_hash: chunked_hash,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        let root = build_tree_from_index(&store, &idx).unwrap();
        let Object::Tree(t) = store.read_object(&root).unwrap() else {
            panic!("expected tree");
        };
        assert_eq!(t.entries.len(), 1);
        assert_eq!(t.entries[0].name, b"big.bin");
        assert_eq!(t.entries[0].mode, EntryMode::Blob);
        assert_eq!(t.entries[0].object_hash, chunked_hash);
        // Reassembly via the shared helper round-trips the source bytes.
        assert_eq!(read_blob(&store, &chunked_hash).unwrap(), big);
    }

    /// SPEC-OBJECTS §7: every chunk holds exactly its committed span, and the
    /// spans end at `total_size`. A manifest whose chunk is shorter than its
    /// span must fail reassembly, not silently return wrong-length content.
    #[test]
    fn read_blob_rejects_a_chunk_that_is_not_its_span() {
        let (_sd, store) = fresh_store();
        let chunk = serialize::serialize(&Object::Blob(crate::object::Blob {
            data: b"twelve bytes".to_vec(),
        }))
        .unwrap();
        let chunk_hash = store.write(&chunk).unwrap();
        let manifest = Object::ChunkedBlob(
            crate::object::ChunkedBlob::new(999, 0, [(chunk_hash, 999)]).unwrap(),
        );
        let h = store
            .write(&serialize::serialize(&manifest).unwrap())
            .unwrap();
        let err = read_blob(&store, &h).unwrap_err();
        assert!(
            matches!(
                err,
                WorktreeError::Object(crate::object::KitError::ChunkLengthMismatch {
                    index: 0,
                    expected: 999,
                    actual: 12,
                })
            ),
            "expected ChunkLengthMismatch, got {err:?}"
        );
    }

    /// A symlink entry MUST still address a single `Blob` (its target
    /// path); a `ChunkedBlob` under a symlink entry is rejected.
    #[test]
    fn from_index_rejects_chunked_blob_for_symlink_entry() {
        let (_sd, store) = fresh_store();
        let n = usize::try_from(CHUNK_THRESHOLD).unwrap() + 256 * 1024;
        let big = vec![0xABu8; n];
        let chunked_hash = store_file_object(&store, &big).unwrap();
        let mut idx = Index::new();
        idx.entries.push(IndexEntry {
            path: "link".into(),
            status: EntryStatus::Symlink,
            object_hash: chunked_hash,
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        let err = build_tree_from_index(&store, &idx).unwrap_err();
        assert!(format!("{err}").contains("non-blob"));
    }

    // ---- batched / zero-copy ingest ----------------------------------

    /// Same chunked input through a batch and through the plain store
    /// must produce the identical manifest hash and identical readable
    /// bytes — this transitively pins the zero-copy `put_parts` chunk
    /// path to the golden `ChunkedBlob` vectors.
    #[test]
    fn store_file_object_via_batch_equals_via_store() {
        // 3 MiB of varied bytes: above CHUNK_THRESHOLD, multiple chunks.
        let data: Vec<u8> = (0..3 * 1024 * 1024u32)
            .map(|i| u8::try_from((i.wrapping_mul(2_654_435_761)) % 251).unwrap())
            .collect();

        let (_d1, store1) = fresh_store();
        let h_store = store_file_object(&store1, &data).unwrap();

        let (_d2, store2) = fresh_store();
        let batch = store2.batch();
        let h_batch = store_file_object(&batch, &data).unwrap();
        batch.commit().unwrap();

        assert_eq!(h_store, h_batch, "sink choice must not change hashes");
        assert_eq!(
            read_blob(&store1, &h_store).unwrap(),
            read_blob(&store2, &h_batch).unwrap(),
        );

        // Small (single-blob) shape too.
        let small = b"under the chunk threshold";
        let h1 = store_file_object(&store1, small).unwrap();
        let batch2 = store2.batch();
        let h2 = store_file_object(&batch2, small).unwrap();
        batch2.commit().unwrap();
        assert_eq!(h1, h2);
    }

    /// The default store path is the v1 path, byte for byte. A v2 store
    /// names its chunker in the manifest, gets another id for the same
    /// bytes, reads back the same bytes, and matches the read-only
    /// manifest builder.
    #[test]
    fn store_file_object_with_chunker_v1_is_default_and_v2_is_distinct() {
        let mut data = vec![0u8; 3 * 1024 * 1024];
        let mut state = 0x0BAD_5EEDu64;
        for byte in &mut data {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = state.to_le_bytes()[7];
        }
        let (_d, store) = fresh_store();
        let v1 = store_file_object(&store, &data).unwrap();
        assert_eq!(
            store_file_object_with(&store, &data, Chunker::FastCdcV1).unwrap(),
            v1
        );
        assert_eq!(hash_file_object(&data).unwrap(), v1);
        let v2 = store_file_object_with(&store, &data, Chunker::FastCdcV2).unwrap();
        assert_ne!(v1, v2);
        assert_eq!(read_blob(&store, &v2).unwrap(), data);
        let Object::ChunkedBlob(manifest) = store.read_object(&v2).unwrap() else {
            panic!("v2 store must write a chunked blob");
        };
        assert_eq!(manifest.chunk_size(), crate::chunker::CHUNK_SIZE_FASTCDC_V2);
        let built = chunked_blob_from_bytes_with(&data, Chunker::FastCdcV2).unwrap();
        assert_eq!(manifest, built);
        assert_eq!(crate::merkle::compute_chunked_id(&built), v2);
        let Object::ChunkedBlob(old) = store.read_object(&v1).unwrap() else {
            panic!("v1 store must write a chunked blob");
        };
        assert_eq!(old.chunk_size(), 0);
        assert_ne!(old.chunks(), manifest.chunks());
    }

    /// A store set to `FastCDC` v2 makes every writer cut with v2: in-memory
    /// files, each streaming strategy, a batch, a hash-only sink, and the
    /// store reopened from disk.
    #[test]
    fn a_v2_repository_cuts_with_v2_on_every_write_path() {
        let mut data = vec![0u8; 3 * 1024 * 1024];
        let mut state = 0x5EED_0002u64;
        for byte in &mut data {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = state.to_le_bytes()[7];
        }
        let work = TempDir::new().unwrap();
        let path = work.path().join("big.bin");
        fs::write(&path, &data).unwrap();
        let dir = TempDir::new().unwrap();
        let layout = crate::layout::RepoLayout::single(dir.path());
        let mut store = ObjectStore::init(&layout).unwrap();
        assert_eq!(ObjectSink::chunker(&store), Chunker::FastCdcV1);
        let v1 = store_file_object(&store, &data).unwrap();
        store.set_chunker(&layout, Chunker::FastCdcV2).unwrap();

        let v2 = crate::merkle::compute_chunked_id(
            &chunked_blob_from_bytes_with(&data, Chunker::FastCdcV2).unwrap(),
        );
        assert_ne!(v1, v2);
        assert_eq!(store_file_object(&store, &data).unwrap(), v2);
        assert_eq!(hash_file(&store, &path).unwrap(), v2);
        let (fanout, _) = hash_file_with_metadata_with(&store, &path, |sink, batch| {
            batch
                .iter()
                .map(|chunk| store_chunk_blob(sink, chunk))
                .collect()
        })
        .unwrap();
        assert_eq!(fanout, v2);
        let hash_only = crate::store::HashOnlySink::with_chunker(Chunker::FastCdcV2);
        assert_eq!(hash_file(&hash_only, &path).unwrap(), v2);

        let reopened = ObjectStore::open(&layout).unwrap();
        assert_eq!(reopened.chunker(), Chunker::FastCdcV2);
        let batch = reopened.batch();
        assert_eq!(hash_file(&batch, &path).unwrap(), v2);
        batch.commit().unwrap();
        assert_eq!(read_blob(&reopened, &v2).unwrap(), data);
        assert_eq!(read_blob(&reopened, &v1).unwrap(), data);
    }

    /// Committing a staged index must cost exactly one full flush no
    /// matter how many tree objects it materialises.
    #[test]
    fn build_tree_from_index_with_batch_single_flush() {
        use crate::batch::testing::{Ev, RecordingSyncer};
        use crate::index::{EntryStatus, Index, IndexEntry};
        use std::sync::Arc;

        let (_sd, mut store) = fresh_store();
        // Add 20 files across nested dirs (many tree objects).
        let mut idx = Index::default();
        for i in 0..20 {
            let blob = Object::Blob(crate::object::Blob {
                data: format!("file {i}").into_bytes(),
            });
            let bytes = serialize::serialize(&blob).unwrap();
            let h = store.write(&bytes).unwrap();
            idx.entries.push(IndexEntry {
                status: EntryStatus::Blob,
                object_hash: h,
                path: format!("d{}/sub/f{i}.txt", i % 5),
                mtime_ns: 0,
                size: 0,
                ino: 0,
                ctime_ns: 0,
            });
        }

        let rec = Arc::new(RecordingSyncer::default());
        store.set_syncer(rec.clone());

        let batch = store.batch();
        let tree_h = build_tree_from_index_with(&store, &batch, &idx, true).unwrap();
        batch.commit().unwrap();

        let fulls = rec
            .events()
            .iter()
            .filter(|e| matches!(e, Ev::Full(_)))
            .count();
        assert_eq!(fulls, 2, "tree materialisation flush cost must be constant");
        assert!(store.read_object(&tree_h).is_ok());

        // Equivalence: the per-object path yields the same root hash.
        let (_sd2, store2) = fresh_store();
        for i in 0..20 {
            let blob = Object::Blob(crate::object::Blob {
                data: format!("file {i}").into_bytes(),
            });
            store2.write(&serialize::serialize(&blob).unwrap()).unwrap();
        }
        assert_eq!(tree_h, build_tree_from_index(&store2, &idx).unwrap());
    }

    /// A staged object corrupted after `add` must NOT be publishable: the
    /// verifying path (commit and friends) rejects it, while the cheap
    /// non-verifying path (status/diff snapshots) still accepts the shape.
    #[test]
    fn build_tree_from_index_verify_rejects_corrupt_staged_object() {
        use crate::index::{EntryStatus, Index, IndexEntry};

        let (_sd, store) = fresh_store();
        let blob = Object::Blob(crate::object::Blob {
            data: b"hello".to_vec(),
        });
        let h = store.write(&serialize::serialize(&blob).unwrap()).unwrap();
        let mut idx = Index::default();
        idx.entries.push(IndexEntry {
            status: EntryStatus::Blob,
            object_hash: h,
            path: "a.txt".to_string(),
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });

        // Clean object: both paths succeed and agree.
        assert!(build_tree_from_index_with(&store, &store, &idx, true).is_ok());
        assert!(build_tree_from_index_with(&store, &store, &idx, false).is_ok());

        // Corrupt a payload byte past the 6-byte prologue (the prologue
        // shape stays valid, so only a re-hash can catch it).
        let path = store.path_for(&h);
        let mut bytes = std::fs::read(&path).unwrap();
        let i = bytes.len() - 1;
        bytes[i] ^= 0xFF;
        std::fs::write(&path, &bytes).unwrap();

        // Verifying path refuses to publish the corrupt object…
        assert!(
            build_tree_from_index_with(&store, &store, &idx, true).is_err(),
            "commit-path tree build must reject a corrupt staged object"
        );
        // …but the cheap snapshot path still passes the prologue shape check.
        assert!(
            build_tree_from_index_with(&store, &store, &idx, false).is_ok(),
            "status/diff snapshot path keeps the cheap prologue-only check"
        );
    }

    /// An index entry with no stat cache.
    fn staged(path: &str, status: crate::index::EntryStatus, h: Hash) -> crate::index::IndexEntry {
        crate::index::IndexEntry {
            status,
            object_hash: h,
            path: path.to_string(),
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        }
    }

    /// An index holding `entries` in order.
    fn index_of(entries: &[(&str, crate::index::EntryStatus, Hash)]) -> crate::index::Index {
        let mut idx = crate::index::Index::default();
        idx.entries = entries
            .iter()
            .map(|&(path, status, h)| staged(path, status, h))
            .collect();
        idx
    }

    /// A sink that stores into another sink and counts the objects put.
    struct CountingSink<'a>(&'a dyn ObjectSink, std::cell::Cell<usize>);

    impl ObjectSink for CountingSink<'_> {
        fn put(&self, bytes: &[u8]) -> crate::store::StoreResult<Hash> {
            self.1.set(self.1.get() + 1);
            self.0.put(bytes)
        }
        fn put_parts(&self, parts: &[&[u8]]) -> crate::store::StoreResult<Hash> {
            self.1.set(self.1.get() + 1);
            self.0.put_parts(parts)
        }
        fn has(&self, h: &Hash) -> bool {
            self.0.has(h)
        }
    }

    /// A sink that claims to store every object under the zero id.
    struct ZeroIdSink;

    impl ObjectSink for ZeroIdSink {
        fn put(&self, _: &[u8]) -> crate::store::StoreResult<Hash> {
            Ok(crate::hash::ZERO)
        }
        fn put_parts(&self, _: &[&[u8]]) -> crate::store::StoreResult<Hash> {
            Ok(crate::hash::ZERO)
        }
        fn has(&self, _: &Hash) -> bool {
            false
        }
    }

    fn is_not_found(result: &WorktreeResult<Hash>) -> bool {
        matches!(
            result,
            Err(WorktreeError::Store(
                crate::store::StoreError::ObjectNotFound(_)
            ))
        )
    }

    /// The id of the directory `name` in the tree `tree`.
    fn subtree(store: &ObjectStore, tree: Hash, name: &[u8]) -> Hash {
        let Object::Tree(root) = store.read_object(&tree).unwrap() else {
            panic!("not a tree");
        };
        root.entries
            .iter()
            .find(|e| e.name == name)
            .unwrap()
            .object_hash
    }

    /// Against a base tree, only the directories that differ from it are
    /// written, and a directory the store lost is written again.
    #[test]
    fn build_tree_from_index_against_writes_only_directories_that_differ() {
        use crate::index::EntryStatus::Blob;

        let (_sd, store) = fresh_store();
        let put = |data: &[u8]| {
            let blob = Object::Blob(crate::object::Blob {
                data: data.to_vec(),
            });
            store.write(&serialize::serialize(&blob).unwrap()).unwrap()
        };
        let (a, c, e) = (put(b"a"), put(b"c"), put(b"e"));
        let with_b = |b| {
            index_of(&[
                ("a.txt", Blob, a),
                ("d/b.txt", Blob, b),
                ("d/c.txt", Blob, c),
                ("e/f.txt", Blob, e),
            ])
        };
        let base_index = with_b(put(b"b"));
        let base = build_tree_from_index(&store, &base_index).unwrap();
        let build = |idx| {
            let sink = CountingSink(&store, std::cell::Cell::new(0));
            let tree = build_tree_from_index_against(&store, &sink, idx, true, Some(base));
            (tree.unwrap(), sink.1.get())
        };

        // The index equals the base: nothing is written.
        assert_eq!(build(&base_index), (base, 0));
        // One file changed: the root and `d`, not `e`.
        let edited = with_b(put(b"b2"));
        let expected = build_tree_from_index(&store, &edited).unwrap();
        assert_eq!(build(&edited), (expected, 2));
        // The store lost the tree of `e`: it is written again.
        let e_tree = subtree(&store, base, b"e");
        std::fs::remove_file(store.path_for(&e_tree)).unwrap();
        assert_eq!(build(&edited), (expected, 3));
        assert!(store.contains(&e_tree));
        // A truncated or a longer tree of `e` is written again too, and a
        // commit's batch replaces it.
        let e_path = store.path_for(&e_tree);
        let e_bytes = std::fs::read(&e_path).unwrap();
        let mut longer = e_bytes.clone();
        longer.push(0);
        for damaged in [&e_bytes[..e_bytes.len() - 1], &longer[..]] {
            std::fs::write(&e_path, damaged).unwrap();
            let batch = store.batch();
            let sink = CountingSink(&batch, std::cell::Cell::new(0));
            let tree = build_tree_from_index_against(&store, &sink, &edited, true, Some(base));
            assert_eq!((tree.unwrap(), sink.1.get()), (expected, 3));
            batch.commit().unwrap();
            assert_eq!(std::fs::read(&e_path).unwrap(), e_bytes);
        }

        // A sink that stores a tree under another id is refused.
        let err = build_tree_from_index_against(&store, &ZeroIdSink, &edited, true, Some(base))
            .unwrap_err();
        assert!(err.to_string().contains("another id"), "got: {err}");

        // A changed entry is still verified against a base: a flipped byte
        // in its object fails the re-hash, and passes the shape-only check.
        let b2 = edited.entries[1].object_hash;
        let b2_path = store.path_for(&b2);
        let mut bytes = std::fs::read(&b2_path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        std::fs::write(&b2_path, &bytes).unwrap();
        let checked =
            |verify| build_tree_from_index_against(&store, &store, &edited, verify, Some(base));
        assert!(matches!(
            checked(true),
            Err(WorktreeError::Store(
                crate::store::StoreError::HashMismatch { .. }
            ))
        ));
        assert_eq!(checked(false).unwrap(), expected);
    }

    /// Against a base tree, only entries that differ from it open their
    /// object: a missing object the base holds at the same path with the same
    /// mode passes, while any other entry that names it is refused, in both
    /// the verifying and the shape-only check.
    #[test]
    fn build_tree_from_index_against_checks_only_entries_that_differ_from_base() {
        use crate::index::EntryStatus::{Blob, Executable, Removed, Symlink};

        let (_sd, store) = fresh_store();
        let put = |data: &[u8]| {
            let blob = Object::Blob(crate::object::Blob {
                data: data.to_vec(),
            });
            store.write(&serialize::serialize(&blob).unwrap()).unwrap()
        };
        let (a, b, c, d) = (put(b"a"), put(b"b"), put(b"c"), put(b"d"));
        let base_entries = [
            ("a.txt", Blob, a),
            ("d/b.txt", Blob, b),
            ("d/c.txt", Blob, c),
        ];
        let base = build_tree_from_index(&store, &index_of(&base_entries)).unwrap();
        let d_tree = subtree(&store, base, b"d");
        let edited = index_of(&[
            ("a.txt", Blob, a),
            ("d/b.txt", Blob, d),
            ("d/c.txt", Blob, c),
        ]);
        let edited_tree = build_tree_from_index(&store, &edited).unwrap();
        let without_c = build_tree_from_index(
            &store,
            &index_of(&[("a.txt", Blob, a), ("d/b.txt", Blob, b)]),
        )
        .unwrap();

        // The objects the base holds are gone; only `d` is left.
        for h in [a, b, c] {
            std::fs::remove_file(store.path_for(&h)).unwrap();
        }
        for verify in [true, false] {
            let build = |idx: &crate::index::Index| {
                build_tree_from_index_against(&store, &store, idx, verify, Some(base))
            };
            // The same index, one that changes one file and one that only
            // removes a file build the same trees as before without opening
            // a missing object.
            assert_eq!(build(&index_of(&base_entries)).unwrap(), base);
            assert_eq!(build(&edited).unwrap(), edited_tree);
            let mut removed = index_of(&base_entries);
            removed.entries[2].status = Removed;
            assert_eq!(build(&removed).unwrap(), without_c);
            // With no base, every entry is opened.
            assert!(is_not_found(&build_tree_from_index_against(
                &store, &store, &edited, verify, None
            )));
            // A missing object under a path or mode the base does not hold
            // is opened and refused: a mode-only change, a symlink, a
            // case-only rename and a move to another directory.
            for changed in [
                ("a.txt", Executable, a),
                ("a.txt", Symlink, a),
                ("A.txt", Blob, a),
                ("e/b.txt", Blob, b),
            ] {
                let mut entries = vec![changed];
                entries.extend(base_entries.iter().copied().filter(|e| e.0 != "a.txt"));
                entries.sort_by(|x, y| x.0.cmp(y.0));
                assert!(
                    is_not_found(&build(&index_of(&entries))),
                    "{changed:?} must open its object (verify = {verify})"
                );
            }
            // A file that names the tree the base holds at its path is a
            // non-blob.
            let err = build(&index_of(&[("a.txt", Blob, a), ("d", Blob, d_tree)])).unwrap_err();
            assert!(err.to_string().contains("non-blob"), "got: {err}");
            // A layout error checks every entry first, so the missing object
            // of an entry the base holds is what is reported.
            assert!(is_not_found(&build(&index_of(&[
                ("a.txt", Blob, a),
                ("a.txt/x", Blob, d),
            ]))));
            // A duplicate after an entry the base holds still refuses.
            let err = build(&index_of(&[("a.txt", Blob, a), ("a.txt", Blob, a)])).unwrap_err();
            assert!(
                err.to_string().contains("duplicate index path"),
                "got: {err}"
            );
        }

        // A base tree that cannot be read counts as different: the files
        // under it are opened.
        std::fs::remove_file(store.path_for(&d_tree)).unwrap();
        assert!(is_not_found(&build_tree_from_index_against(
            &store,
            &store,
            &edited,
            true,
            Some(base)
        )));
    }

    /// The batched pass-3 staged-object check (`probe_staged_objects`)
    /// must not change *which* error an index with more than one kind
    /// of problem reports — the sequential (default, non-parallel)
    /// path surfaces the error of whichever entry comes first in
    /// index order, checked dup-path, then status, then staged-object
    /// shape, in that sub-order. Here entry 0's staged hash was never
    /// written (fails the staged-object check) while entry 1 uses the
    /// reserved `Tree` status (fails the pass-1 status check) — entry
    /// 0 comes first, so its error must win even though pass 1 alone
    /// would reach entry 1's problem without ever touching the store.
    #[test]
    fn build_tree_from_index_earlier_object_error_wins_over_later_status_error() {
        use crate::index::{EntryStatus, Index, IndexEntry};

        let (_sd, store) = fresh_store();
        let mut idx = Index::default();
        idx.entries.push(IndexEntry {
            status: EntryStatus::Blob,
            object_hash: [0xAB; 32],
            path: "a.txt".to_string(),
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });
        idx.entries.push(IndexEntry {
            status: EntryStatus::Tree,
            object_hash: [0; 32],
            path: "b".to_string(),
            mtime_ns: 0,
            size: 0,
            ino: 0,
            ctime_ns: 0,
        });

        let err = build_tree_from_index_with(&store, &store, &idx, false)
            .expect_err("index has no valid entries");
        let msg = err.to_string();
        assert!(
            msg.contains("ab") || msg.to_lowercase().contains("not found"),
            "expected entry 0's missing-object error, got: {msg}"
        );
        assert!(
            !msg.contains("reserved Tree status"),
            "entry 1's status error must not preempt entry 0's earlier object error, got: {msg}"
        );
    }

    // ---- pure hashing + stat cache ------------------------------------

    /// `hash_file_object` must agree with `store_file_object` on every
    /// input shape (single blob, chunked) without touching any store.
    #[test]
    fn hash_file_object_equals_store_file_object() {
        let threshold = usize::try_from(CHUNK_THRESHOLD).unwrap();
        for len in [0usize, 1, 1024, threshold, 3 * 1024 * 1024] {
            let data: Vec<u8> = (0..len)
                .map(|i| u8::try_from((i * 31 + 7) % 251).unwrap())
                .collect();
            let (_sd, store) = fresh_store();
            let stored = store_file_object(&store, &data).unwrap();
            let pure = hash_file_object(&data).unwrap();
            assert_eq!(stored, pure, "len {len}: pure hash must match stored hash");
        }
    }

    #[test]
    fn hash_file_object_writes_nothing() {
        let (_sd, store) = fresh_store();
        let data = vec![0xAB; 2 * 1024 * 1024]; // chunked shape
        let _ = hash_file_object(&data).unwrap();
        assert!(
            store.iter_object_hashes().unwrap().is_empty(),
            "pure hashing must not create objects"
        );
    }

    fn meta_of(p: &Path) -> fs::Metadata {
        p.symlink_metadata().unwrap()
    }

    #[test]
    fn stat_matches_requires_nonzero_mtime_and_equal_fields() {
        let work = TempDir::new().unwrap();
        let f = work.path().join("a.txt");
        fs::write(&f, b"hello").unwrap();
        let meta = meta_of(&f);
        let entry = crate::index::IndexEntry {
            path: "a.txt".into(),
            status: crate::index::EntryStatus::Blob,
            object_hash: crate::hash::hash(b"irrelevant"),
            mtime_ns: mtime_nanos(&meta),
            size: meta.len(),
            ino: 0,
            ctime_ns: 0,
        };
        assert!(stat_matches(&entry, &meta));

        // Zero mtime sentinel: never matches.
        let mut zeroed = entry.clone();
        zeroed.mtime_ns = 0;
        assert!(!stat_matches(&zeroed, &meta), "zero sentinel must re-hash");

        // Size mismatch.
        let mut wrong_size = entry.clone();
        wrong_size.size += 1;
        assert!(!stat_matches(&wrong_size, &meta));

        // Mtime mismatch.
        let mut wrong_time = entry.clone();
        wrong_time.mtime_ns ^= 1;
        assert!(!stat_matches(&wrong_time, &meta));
    }

    #[cfg(unix)]
    #[test]
    fn stat_matches_detects_exec_bit_flip() {
        use std::os::unix::fs::PermissionsExt;
        let work = TempDir::new().unwrap();
        let f = work.path().join("run.sh");
        fs::write(&f, b"#!/bin/sh\n").unwrap();
        let meta = meta_of(&f);
        let entry = crate::index::IndexEntry {
            path: "run.sh".into(),
            status: crate::index::EntryStatus::Blob,
            object_hash: crate::hash::hash(b"x"),
            mtime_ns: mtime_nanos(&meta),
            size: meta.len(),
            ino: 0,
            ctime_ns: 0,
        };
        assert!(stat_matches(&entry, &meta));
        // chmod +x without touching content, then restore the mtime so
        // ONLY the mode differs — the exec-class check must still fire.
        let mtime = meta.modified().unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
        let f_handle = fs::File::options().write(true).open(&f).unwrap();
        f_handle
            .set_times(fs::FileTimes::new().set_modified(mtime))
            .unwrap();
        drop(f_handle);
        let meta2 = meta_of(&f);
        assert_eq!(mtime_nanos(&meta2), entry.mtime_ns, "mtime restored");
        assert!(
            !stat_matches(&entry, &meta2),
            "exec-bit flip must invalidate a Blob-status cache hit"
        );
    }

    /// The killer observable: a stat-matched file is NEVER opened. With
    /// the file made unreadable (chmod 000), the tree build still
    /// succeeds and reuses the staged hash.
    #[cfg(unix)]
    #[test]
    fn build_tree_reuses_hash_on_stat_match_without_reading_file() {
        use std::os::unix::fs::PermissionsExt;
        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        let f = work.path().join("locked.txt");
        fs::write(&f, b"cached content").unwrap();

        let staged_hash = store_file_object(&store, b"cached content").unwrap();
        let meta = meta_of(&f);
        let idx = crate::index::Index::from_entries(vec![crate::index::IndexEntry {
            path: "locked.txt".into(),
            status: crate::index::EntryStatus::Blob,
            object_hash: staged_hash,
            mtime_ns: mtime_nanos(&meta),
            size: meta.len(),
            ino: 0,
            ctime_ns: 0,
        }]);

        // Make any read attempt error out.
        fs::set_permissions(&f, fs::Permissions::from_mode(0o000)).unwrap();
        let result = build_tree_filtered(&store, work.path(), Some(&idx));
        fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
        let tree_h = result.expect("stat match must skip the file read");

        let Object::Tree(t) = store.read_object(&tree_h).unwrap() else {
            panic!("expected tree");
        };
        assert_eq!(t.entries.len(), 1);
        assert_eq!(t.entries[0].object_hash, staged_hash);

        // Same content hashed normally yields the identical tree.
        let (_sd2, store2) = fresh_store();
        let f2_dir = TempDir::new().unwrap();
        fs::write(f2_dir.path().join("locked.txt"), b"cached content").unwrap();
        let plain = build_tree(&store2, f2_dir.path()).unwrap();
        assert_eq!(plain, tree_h, "cache hit must not change tree hashes");
    }

    #[test]
    fn available_threads_always_has_a_worker() {
        assert!(available_threads() > 0);
        #[cfg(not(target_arch = "wasm32"))]
        assert_eq!(
            available_threads(),
            std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
        );
        #[cfg(target_arch = "wasm32")]
        assert_eq!(available_threads(), 1);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[derive(Default)]
    struct HashThreads {
        sink: crate::store::HashOnlySink,
        small: std::sync::Mutex<std::collections::HashSet<std::thread::ThreadId>>,
        large: std::sync::Mutex<std::collections::HashSet<std::thread::ThreadId>>,
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl ObjectSink for HashThreads {
        fn put(&self, bytes: &[u8]) -> crate::store::StoreResult<Hash> {
            self.sink.put(bytes)
        }
        fn put_parts(&self, parts: &[&[u8]]) -> crate::store::StoreResult<Hash> {
            if let Some(data) = parts.get(1) {
                let threads = if data.first() == Some(&17) {
                    &self.large
                } else {
                    &self.small
                };
                threads.lock().unwrap().insert(std::thread::current().id());
            }
            self.sink.put_parts(parts)
        }
        fn has(&self, hash: &Hash) -> bool {
            self.sink.has(hash)
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl HashThreads {
        fn clear(&self) {
            self.small.lock().unwrap().clear();
            self.large.lock().unwrap().clear();
        }
        fn assert_small(&self, pool: bool) {
            let threads = self.small.lock().unwrap();
            assert!(!threads.is_empty());
            let main = std::thread::current().id();
            if pool {
                assert!(!threads.contains(&main));
            } else {
                assert_eq!(*threads, std::collections::HashSet::from([main]));
            }
        }
        fn assert_large_outside_pool(&self) {
            assert_eq!(
                *self.large.lock().unwrap(),
                std::collections::HashSet::from([std::thread::current().id()])
            );
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn whole_walk_hashing_uses_workers_and_keeps_large_files_outside_the_pool() {
        let work = TempDir::new().unwrap();
        let count = FILE_HASH_MISSES_PER_THREAD * available_threads().max(2);
        let mut paths = Vec::new();
        for i in 0..count {
            let dir = work.path().join(format!("d{i}"));
            fs::create_dir(&dir).unwrap();
            let path = dir.join("file");
            fs::write(&path, b"small").unwrap();
            paths.push(path);
        }
        let large = work.path().join("large");
        fs::write(&large, vec![17; 2 * 1024 * 1024]).unwrap();
        paths.push(large);
        let sink = HashThreads::default();
        build_tree(&sink, work.path()).unwrap();
        sink.assert_small(available_threads() > 1);
        sink.assert_large_outside_pool();

        let misses: Vec<_> = paths
            .into_iter()
            .enumerate()
            .map(|(slot, abs_path)| PendingFileHash {
                slot,
                size: fs::metadata(&abs_path).unwrap().len(),
                abs_path,
                rel_path: slot.to_string(),
                indexed: None,
            })
            .collect();
        let mut entries = vec![
            TreeEntry {
                name: Vec::new(),
                mode: EntryMode::Blob,
                object_hash: crate::hash::ZERO
            };
            misses.len()
        ];
        for (length, threads, pool) in [
            (1, 2, false),
            (FILE_HASH_MISSES_PER_THREAD * 2 - 1, 2, false),
            (FILE_HASH_MISSES_PER_THREAD * 2, 2, true),
            (misses.len(), 1, false),
            (misses.len(), 2, true),
        ] {
            sink.clear();
            hash_pending_files(
                &sink,
                None,
                &misses[..length],
                &mut entries,
                &mut Vec::new(),
                threads,
                false,
            )
            .unwrap();
            sink.assert_small(pool);
            if length == misses.len() {
                sink.assert_large_outside_pool();
            }
        }
    }

    #[test]
    fn file_slots_survive_hashing_across_many_directories() {
        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        for d in 0..32 {
            let dir = work.path().join(format!("d{d:02}"));
            fs::create_dir(&dir).unwrap();
            for f in 0..32 {
                fs::write(dir.join(format!("f{f:02}")), format!("{d}/{f}")).unwrap();
            }
        }
        fs::write(work.path().join("root-file"), b"root").unwrap();
        fs::write(work.path().join("zz-big"), vec![17; 2 * 1024 * 1024]).unwrap();
        let hash = build_tree(&store, work.path()).unwrap();
        let Object::Tree(root) = store.read_object(&hash).unwrap() else {
            panic!("tree")
        };
        assert_eq!(root.entries.len(), 34);
        let expected = hash_file_with_metadata(&store, &work.path().join("zz-big"))
            .unwrap()
            .0;
        assert_eq!(root.entries.last().unwrap().object_hash, expected);
        for (d, entry) in root.entries.iter().take(32).enumerate() {
            let Object::Tree(tree) = store.read_object(&entry.object_hash).unwrap() else {
                panic!("tree")
            };
            assert_eq!(tree.entries.len(), 32);
            for (f, entry) in tree.entries.iter().enumerate() {
                let bytes = serialize::serialize(&Object::Blob(crate::object::Blob {
                    data: format!("{d}/{f}").into_bytes(),
                }))
                .unwrap();
                assert_eq!(entry.object_hash, crate::hash::hash(&bytes));
            }
        }
    }

    /// `hash_pending_files_parallel`'s fan-out branch only fires once a
    /// whole walk has at least `FILE_HASH_MISSES_PER_THREAD *`
    /// the machine's thread count worth of cache-miss files — every
    /// other `build_tree` test in this module stays well under that, so
    /// none of them ever exercise it. 4096 distinct-content files is
    /// comfortably above that threshold on any real machine (including
    /// CI runners with far more than 4 cores), forcing the parallel
    /// branch to run rather than just its sequential fallback.
    ///
    /// Every file's expected content is unique and includes its index,
    /// so a slot/result misalignment in the parallel path (a chunk's
    /// results landing at the wrong base offset, or `entries`/`misses`
    /// getting out of step) would surface here as an entry whose hash
    /// belongs to a different file than its name says.
    #[test]
    fn build_tree_parallel_fanout_assigns_each_hash_to_the_right_file() {
        const N: usize = 4096;

        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        for i in 0..N {
            fs::write(
                work.path().join(format!("f{i:04}.txt")),
                format!("content {i}"),
            )
            .unwrap();
        }

        // No index passed: every file is untracked, so every one is a
        // cache miss (never a stat-match short-circuit) regardless of
        // stat-cache behavior.
        let h = build_tree(&store, work.path()).unwrap();
        let Object::Tree(t) = store.read_object(&h).unwrap() else {
            panic!("expected tree");
        };
        assert_eq!(t.entries.len(), N);

        let mut seen_hashes = std::collections::HashSet::with_capacity(N);
        for (i, entry) in t.entries.iter().enumerate() {
            // Tree entries are sorted by name, and zero-padded decimal
            // names sort in the same order as their numeric index.
            let expected_name = format!("f{i:04}.txt");
            assert_eq!(
                entry.name,
                expected_name.as_bytes(),
                "entry {i} out of order"
            );

            let expected_content = format!("content {i}");
            let expected_hash = hash_file_object(expected_content.as_bytes()).unwrap();
            assert_eq!(
                entry.object_hash, expected_hash,
                "entry {i} ({expected_name}) has the wrong hash — parallel slot misalignment?"
            );
            assert!(
                seen_hashes.insert(entry.object_hash),
                "entry {i} repeats another entry's hash (or the ZERO placeholder)"
            );
        }
    }

    /// Replace-by-rename with preserved mtime+size must be caught by
    /// the inode check: the replacement file has a different ino.
    #[cfg(unix)]
    #[test]
    fn stat_mismatch_on_inode_rehashes() {
        let work = TempDir::new().unwrap();
        let f = work.path().join("swap.txt");
        fs::write(&f, b"original").unwrap();
        let meta = meta_of(&f);
        let (mtime_ns, size, ino, ctime_ns) = stat_cache_fields(&meta);
        let entry = crate::index::IndexEntry {
            path: "swap.txt".into(),
            status: crate::index::EntryStatus::Blob,
            object_hash: crate::hash::hash(b"original"),
            mtime_ns,
            size,
            ino,
            ctime_ns,
        };
        assert!(stat_matches(&entry, &meta));

        // Same-size replacement via rename with timestamps restored —
        // the tar -x / rsync -t / mv-of-prepared-file shape.
        let staging = work.path().join(".swap.new");
        fs::write(&staging, b"REPLACED").unwrap(); // same 8-byte size
        let fh = fs::File::options().write(true).open(&staging).unwrap();
        fh.set_times(fs::FileTimes::new().set_modified(meta.modified().unwrap()))
            .unwrap();
        drop(fh);
        fs::rename(&staging, &f).unwrap();
        let meta2 = meta_of(&f);
        assert_eq!(meta2.len(), entry.size, "size preserved by the swap");
        assert!(
            !stat_matches(&entry, &meta2),
            "a renamed-in replacement must not stat-match (ino differs)"
        );
    }

    /// A recorded ctime that disagrees with the live one must miss —
    /// ctime cannot be restored from userspace, so `touch -r` after an
    /// in-place edit is caught even when mtime+size+ino all match.
    #[test]
    fn stat_mismatch_on_ctime_rehashes() {
        let work = TempDir::new().unwrap();
        let f = work.path().join("touched.txt");
        fs::write(&f, b"content").unwrap();
        let meta = meta_of(&f);
        let (mtime_ns, size, ino, ctime_ns) = stat_cache_fields(&meta);
        if ctime_ns == 0 {
            return; // platform without ctime — check not applicable
        }
        let entry = crate::index::IndexEntry {
            path: "touched.txt".into(),
            status: crate::index::EntryStatus::Blob,
            object_hash: crate::hash::hash(b"content"),
            mtime_ns,
            size,
            ino,
            ctime_ns: ctime_ns ^ 1,
        };
        assert!(
            !stat_matches(&entry, &meta),
            "ctime disagreement must invalidate the cache"
        );
    }

    /// The worktree walk must report hash-time observations for entries
    /// whose cache was absent but whose content re-hashed to the staged
    /// hash — and the observation must carry the fd-stat, enabling the
    /// status command to heal the cache soundly.
    #[test]
    fn build_tree_observed_reports_clean_rehashes() {
        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        fs::write(work.path().join("clean.txt"), b"clean bytes").unwrap();
        fs::write(work.path().join("dirty.txt"), b"new content").unwrap();

        let clean_hash = store_file_object(&store, b"clean bytes").unwrap();
        let stale_hash = crate::hash::hash(b"old content");
        let idx = crate::index::Index::from_entries(vec![
            crate::index::IndexEntry {
                path: "clean.txt".into(),
                status: crate::index::EntryStatus::Blob,
                object_hash: clean_hash,
                mtime_ns: 0, // racy-smudged: forces a re-hash
                size: 0,
                ino: 0,
                ctime_ns: 0,
            },
            crate::index::IndexEntry {
                path: "dirty.txt".into(),
                status: crate::index::EntryStatus::Blob,
                object_hash: stale_hash,
                mtime_ns: 0,
                size: 0,
                ino: 0,
                ctime_ns: 0,
            },
        ]);
        let mut obs = Vec::new();
        build_tree_filtered_observed(&store, work.path(), Some(&idx), &mut obs).unwrap();

        assert_eq!(obs.len(), 1, "only the verified-clean entry is observed");
        let o = &obs[0];
        assert_eq!(o.path, "clean.txt");
        assert_eq!(o.object_hash, clean_hash);
        let meta = meta_of(&work.path().join("clean.txt"));
        let (mtime_ns, size, _ino, _ctime) = stat_cache_fields(&meta);
        assert_eq!(o.mtime_ns, mtime_ns, "observation carries the fd stat");
        assert_eq!(o.size, size);
    }

    /// A stat MISMATCH must fall back to re-hashing the live content.
    #[test]
    fn build_tree_rehashes_on_stat_mismatch() {
        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        let f = work.path().join("changed.txt");
        fs::write(&f, b"new content").unwrap();
        let stale_hash = crate::hash::hash(b"not the real object");
        let meta = meta_of(&f);
        let idx = crate::index::Index::from_entries(vec![crate::index::IndexEntry {
            path: "changed.txt".into(),
            status: crate::index::EntryStatus::Blob,
            object_hash: stale_hash,
            // size deliberately wrong → mismatch → re-hash.
            mtime_ns: mtime_nanos(&meta),
            size: meta.len() + 1,
            ino: 0,
            ctime_ns: 0,
        }]);
        let tree_h = build_tree_filtered(&store, work.path(), Some(&idx)).unwrap();
        let Object::Tree(t) = store.read_object(&tree_h).unwrap() else {
            panic!("expected tree");
        };
        assert_ne!(
            t.entries[0].object_hash, stale_hash,
            "mismatched stat must not reuse the stale hash"
        );
        assert_eq!(
            t.entries[0].object_hash,
            store_file_object(&store, b"new content").unwrap()
        );
    }

    // ---- size limits of the whole-file reader and the ingest ------------------

    /// A reader that fails the test when it is read.
    struct NeverRead;

    impl Read for NeverRead {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("the reader was read");
        }
    }

    fn limit_of<T>(result: &WorktreeResult<T>) -> Option<u64> {
        match result {
            Err(WorktreeError::FileTooLarge { limit, .. }) => Some(*limit),
            _ => None,
        }
    }

    #[test]
    fn the_chunked_total_may_reach_the_bound_and_not_pass_it() {
        let path = Path::new("f");
        let bound = serialize::MAX_CHUNKED_TOTAL_SIZE;
        assert_eq!(add_within_chunked_bound(0, 0, path).unwrap(), 0);
        assert_eq!(add_within_chunked_bound(bound - 5, 5, path).unwrap(), bound);
        for (total, len) in [(bound - 5, 6), (bound, 1), (u64::MAX, 1)] {
            assert_eq!(
                limit_of(&add_within_chunked_bound(total, len, path)),
                Some(bound)
            );
        }
    }

    #[test]
    fn ensure_within_refuses_only_above_the_limit() {
        let path = Path::new("f");
        assert!(ensure_within(9, 10, path).is_ok());
        assert!(ensure_within(10, 10, path).is_ok());
        assert!(matches!(
            ensure_within(11, 10, path),
            Err(WorktreeError::FileTooLarge { limit: 10, .. })
        ));
    }

    #[test]
    fn read_whole_reads_a_file_of_exactly_the_limit() {
        let path = Path::new("f");
        let data = vec![7u8; 40];
        assert_eq!(read_whole(&data[..], 40, 40, path).unwrap(), data);
        assert_eq!(read_whole(&data[..], 40, 41, path).unwrap(), data);
        assert!(read_whole(&data[..0], 0, 40, path).unwrap().is_empty());
    }

    #[test]
    fn read_whole_refuses_a_declared_size_above_the_limit_before_it_reads() {
        let path = Path::new("f");
        assert_eq!(limit_of(&read_whole(NeverRead, 41, 40, path)), Some(40));
    }

    #[test]
    fn read_whole_refuses_a_file_that_grew_past_the_limit() {
        let path = Path::new("f");
        let grown = [7u8; 60];
        assert_eq!(limit_of(&read_whole(&grown[..], 10, 40, path)), Some(40));
        let one_over = [7u8; 41];
        assert_eq!(limit_of(&read_whole(&one_over[..], 10, 40, path)), Some(40));
    }

    #[test]
    fn ingest_reads_at_most_the_chunked_bound_plus_one_byte() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("big.bin");
        fs::write(
            &file,
            vec![3u8; usize::try_from(CHUNK_THRESHOLD).unwrap() + 1],
        )
        .unwrap();
        let store = ObjectStore::init(&crate::layout::RepoLayout::single(dir.path())).unwrap();
        let stub: Hash = [9u8; 32];
        let (hash, _) = hash_file_with_metadata_using(&store, &file, |_, reader, _| {
            assert_eq!(reader.limit(), serialize::MAX_CHUNKED_TOTAL_SIZE + 1);
            Ok(stub)
        })
        .unwrap();
        assert_eq!(hash, stub);
    }

    /// A file that was at most the threshold at stat time and is longer when
    /// it is read is stored chunked, as the same bytes are when they are in
    /// a file of that length to begin with.
    #[test]
    fn a_small_file_that_grows_past_the_threshold_while_read_is_stored_chunked() {
        let (_dir, store) = fresh_store();
        let grown: Vec<u8> = (0..usize::try_from(CHUNK_THRESHOLD).unwrap() + 700 * 1024)
            .map(|i| u8::try_from(i.wrapping_mul(2_654_435_761) >> 13 & 0xff).unwrap())
            .collect();
        let id = hash_reader_using(
            &store,
            &grown[..],
            Path::new("f"),
            store_large_file_streaming,
        )
        .unwrap();
        assert_eq!(id, store_file_object(&store, &grown).unwrap());
        assert!(matches!(
            store.read_object(&id).unwrap(),
            crate::object::Object::ChunkedBlob(_)
        ));
        // One byte past the threshold is the smallest chunked file.
        let just_over = &grown[..=usize::try_from(CHUNK_THRESHOLD).unwrap()];
        let id = hash_reader_using(
            &store,
            just_over,
            Path::new("f"),
            store_large_file_streaming,
        )
        .unwrap();
        assert_eq!(id, store_file_object(&store, just_over).unwrap());
        // Exactly the threshold is still one blob.
        let exact = &grown[..usize::try_from(CHUNK_THRESHOLD).unwrap()];
        let id = hash_reader_using(&store, exact, Path::new("f"), |_, _, _| {
            panic!("one blob does not stream")
        })
        .unwrap();
        assert!(matches!(
            store.read_object(&id).unwrap(),
            crate::object::Object::Blob(_)
        ));
    }

    /// A file that was above the threshold at stat time and is at most the
    /// threshold when it is read is one blob, as the same bytes are when they
    /// are in a file of that length to begin with.
    #[test]
    fn a_large_file_that_shrinks_to_the_threshold_while_read_is_one_blob() {
        let (_dir, store) = fresh_store();
        let small = vec![7u8; 4096];
        let id = hash_reader_using(&store, &small[..], Path::new("f"), |_, _, _| {
            panic!("one blob does not stream")
        })
        .unwrap();
        assert!(
            matches!(
                store.read_object(&id).unwrap(),
                crate::object::Object::Blob(_)
            ),
            "4,096 bytes were stored as {:?}",
            store.object_type(&id).unwrap()
        );
        assert_eq!(id, store_file_object(&store, &small).unwrap());
    }

    #[test]
    fn a_file_of_exactly_the_chunk_threshold_is_one_blob() {
        let (dir, store) = fresh_store();
        let data = vec![5u8; usize::try_from(CHUNK_THRESHOLD).unwrap()];
        let file = dir.path().join("edge.bin");
        fs::write(&file, &data).unwrap();
        let (id, _) = hash_file_with_metadata(&store, &file).unwrap();
        assert_eq!(id, store_file_object(&store, &data).unwrap());
        assert!(matches!(
            store.read_object(&id).unwrap(),
            crate::object::Object::Blob(_)
        ));
        let above = dir.path().join("above.bin");
        fs::write(&above, vec![5u8; data.len() + 1]).unwrap();
        let (id, _) = hash_file_with_metadata(&store, &above).unwrap();
        assert!(matches!(
            store.read_object(&id).unwrap(),
            crate::object::Object::ChunkedBlob(_)
        ));
    }

    /// `n` tracked files under eight directories, each with a stat cache that
    /// matches, and an index holding them.
    fn tracked_files(work: &Path, n: usize) -> Index {
        let mut idx = Index::new();
        for i in 0..n {
            let rel = format!("d{:02}/f{i:04}.txt", i % 8);
            let path = work.join(&rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let content = format!("content {i}");
            fs::write(&path, &content).unwrap();
            let (mtime_ns, size, ino, ctime_ns) =
                stat_cache_fields(&fs::symlink_metadata(&path).unwrap());
            idx.upsert_entry(crate::index::IndexEntry {
                path: rel,
                status: crate::index::EntryStatus::Blob,
                object_hash: hash_file_object(content.as_bytes()).unwrap(),
                mtime_ns,
                size,
                ino,
                ctime_ns,
            });
        }
        idx
    }

    /// Past the size the stat pass starts at, the walk builds the tree it
    /// builds without the index: a changed file is hashed, an unchanged one
    /// is not read, an untracked one is found.
    #[test]
    fn the_stat_pass_leaves_the_tree_the_walk_builds_as_it_was() {
        let (_sd, store) = fresh_store();
        let snapshot = crate::store::EphemeralSink::new(&store);
        let work = TempDir::new().unwrap();
        let idx = tracked_files(work.path(), 700);
        fs::write(work.path().join("untracked.txt"), b"new").unwrap();
        fs::write(work.path().join("d00/f0000.txt"), b"a longer, changed file").unwrap();
        fs::remove_file(work.path().join("d01/f0001.txt")).unwrap();
        let mut observed = Vec::new();
        let with_index =
            build_tree_filtered_observed(&snapshot, work.path(), Some(&idx), &mut observed)
                .unwrap();
        assert_eq!(with_index, build_tree(&snapshot, work.path()).unwrap());
    }

    /// The pass runs only with a second thread and at least the minimum of entries.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn the_stat_pass_runs_only_with_threads_to_spare_and_enough_entries() {
        assert!(!stat_pass_runs(1, STAT_PASS_MIN_ENTRIES));
        assert!(!stat_pass_runs(1, 100_000));
        assert!(!stat_pass_runs(8, STAT_PASS_MIN_ENTRIES - 1));
        assert!(!stat_pass_runs(8, 0));
        assert!(stat_pass_runs(2, STAT_PASS_MIN_ENTRIES));
        assert!(stat_pass_runs(8, STAT_PASS_MIN_ENTRIES + 1));
    }

    /// The pass takes the `lstat` of each tracked file that is there, none for
    /// a deletion or a file that is gone, and none below its size.
    #[test]
    fn the_stat_pass_stats_each_tracked_file_that_is_there() {
        let work = TempDir::new().unwrap();
        let mut idx = tracked_files(work.path(), STAT_PASS_MIN_ENTRIES);
        let gone = "d00/f0000.txt";
        fs::remove_file(work.path().join(gone)).unwrap();
        let removed = "d01/f0001.txt";
        let pos = idx.find_entry(removed).unwrap();
        idx.entries[pos].status = crate::index::EntryStatus::Removed;
        let stats = TrackedStats::collect(work.path(), &idx);
        if available_threads() == 1 {
            assert!(stats.get("d02/f0002.txt").is_none(), "one thread: no pass");
            return;
        }
        for entry in &idx.entries {
            let expected = fs::symlink_metadata(work.path().join(&entry.path)).ok();
            let expected = expected.filter(|_| entry.path != removed);
            assert_eq!(
                stats.get(&entry.path).map(stat_cache_fields),
                expected.as_ref().map(stat_cache_fields),
                "{}",
                entry.path
            );
        }
        let small = Index::new();
        assert!(
            TrackedStats::collect(work.path(), &small)
                .get(gone)
                .is_none()
        );
    }

    /// A directory replaced by a symlink to a directory with the same names is
    /// a symlink to the walk, whatever `lstat("link/name")` finds through it.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_directory_is_not_entered_after_the_stat_pass() {
        use crate::store::ObjectSource as _;
        let (_sd, store) = fresh_store();
        let snapshot = crate::store::EphemeralSink::new(&store);
        let work = TempDir::new().unwrap();
        let idx = tracked_files(work.path(), 700);
        fs::rename(work.path().join("d03"), work.path().join("real")).unwrap();
        std::os::unix::fs::symlink("real", work.path().join("d03")).unwrap();
        let mut observed = Vec::new();
        let with_index =
            build_tree_filtered_observed(&snapshot, work.path(), Some(&idx), &mut observed)
                .unwrap();
        assert_eq!(with_index, build_tree(&snapshot, work.path()).unwrap());
        let Object::Tree(root) = snapshot.read_object(&with_index).unwrap() else {
            panic!("expected tree");
        };
        let link = root.entries.iter().find(|e| e.name == b"d03").unwrap();
        assert_eq!(link.mode, EntryMode::Symlink);
    }

    /// The walk keeps what it read of each directory it enters, in listing
    /// order, with whether each name is a directory, and nothing of one it
    /// leaves out.
    #[test]
    fn the_walk_keeps_a_listing_of_each_directory_it_enters() {
        let (_sd, store) = fresh_store();
        let work = TempDir::new().unwrap();
        fs::create_dir_all(work.path().join("a/b")).unwrap();
        fs::create_dir_all(work.path().join("skip")).unwrap();
        fs::write(work.path().join(".gitignore"), "skip/\n*.log\n").unwrap();
        fs::write(work.path().join("a/b/f"), b"f").unwrap();
        fs::write(work.path().join("a/x.log"), b"x").unwrap();
        fs::write(work.path().join("skip/k"), b"k").unwrap();
        let mut listings = DirListings::default();
        build_tree_filtered_listed_with_source(
            &crate::store::EphemeralSink::new(&store),
            &crate::store::EphemeralSink::new(&store),
            work.path(),
            None,
            &mut listings,
        )
        .unwrap();
        let sorted = |dir: &str| {
            let mut names = listings.get(dir).unwrap().to_vec();
            names.sort();
            names
        };
        assert_eq!(
            sorted(""),
            vec![
                (".gitignore".to_owned(), false),
                ("a".to_owned(), true),
                ("skip".to_owned(), true),
            ]
        );
        // The ignored file is listed, though the tree leaves it out.
        assert_eq!(
            sorted("a"),
            vec![("b".to_owned(), true), ("x.log".to_owned(), false)]
        );
        assert_eq!(sorted("a/b"), vec![("f".to_owned(), false)]);
        assert!(listings.get("skip").is_none());
    }
}
