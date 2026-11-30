//! Batched-durability object writes.
//!
//! [`WriteBatch`] amortises the cost of crash durability across every
//! object written by one logical command (an `add`, a `commit`, a pack
//! unpack): objects are staged as barrier-synced temp files and become
//! durable *and visible together* at [`WriteBatch::commit`], with **one**
//! full flush per batch instead of two per object.
//!
//! # Durability contract
//!
//! The invariant the store actually needs is not "every object is
//! durable the moment it is written" — it is:
//!
//! > A ref or index file is only ever written after every object it
//! > references is durable, and a crash never produces a visible object
//! > that fails the read-time hash check.
//!
//! `WriteBatch` preserves both halves:
//!
//! * Staged objects are **invisible** until `commit()` — renames are
//!   deferred until after the batch's full flush, so another process's
//!   `contains()` dedup can never observe (and then reference) an
//!   object whose bytes are not yet durable.
//! * `commit()` returns only after one full flush, every rename, and a
//!   deduplicated flush of each touched shard directory. Callers MUST
//!   order their ref/index writes after `commit()`.
//! * A dropped (never committed) batch unlinks its temp files and
//!   leaves the store untouched — aborting is free.
//!
//! # How the single flush is enough
//!
//! This is git's `core.fsyncMethod=batch` design (bulk-checkin) and
//! `SQLite`'s macOS sync strategy:
//!
//! Every staged file gets a real per-file writeback before the batch's
//! full flush — Apple `fsync(2)`, Linux `fdatasync`,
//! Windows `FlushFileBuffers`. Each barrier is issued from a background
//! worker pool as soon as its file is staged, so device latency overlaps
//! the caller's chunking and hashing and runs at queue depth, not
//! latency×objects; `commit` joins the pool before flushing. The trailing constant-count full flushes
//! (`F_FULLFSYNC` on Apple) cover ordering and the dirent updates.
//! This holds on every filesystem; it does not depend on ext4
//! ordered-data journaling.
//!
//! # Batches of small objects on Linux
//!
//! On ext4, the `fdatasync` of a newly written file waits for a journal
//! commit, and concurrent calls share one commit. A clone or an add of
//! many small files therefore runs at the pace of the barrier pool:
//! the more barriers wait at once, the fewer commits the batch costs.
//! On Linux, the barrier of a small object (at most 16 KiB, header
//! included) may grow the pool from 64 to 256 workers, and a batch that
//! stages at least 64 small objects renames them on a pool of 64
//! threads. Every flush is still per file, so the batch waits for its
//! own files only, not for other programs' writes to the same
//! filesystem. A large object never grows the pool past 64 workers, and
//! a batch of large objects renames them on one thread. Other platforms
//! use the 64-worker pool and serial renames for every batch.
//!
//! Workloads that prefer the historical schedule can select
//! [`SyncPolicy::PerObject`] (config key `durability.objects =
//! per-object`), which flushes each new object as it is written.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, RwLock};
use std::thread::JoinHandle;

use tempfile::TempPath;

use crate::durable::Group;
use crate::hash::Hash;
use crate::store::{
    ChunkOrigin, HashedChunk, LocalPackWriter, MAX_RAW_OBJECT_SIZE, ObjectSink, ObjectStore,
    PackCatalog, PruneGuard, SealJob, StoreError, StoreResult,
};

/// When object writes become durable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SyncPolicy {
    /// Historical behaviour: full flush + dir flush per object, object
    /// visible immediately. O(objects) full flushes.
    PerObject,
    /// Stage now, make durable + visible together at
    /// [`WriteBatch::commit`]. O(1) full flushes per batch. Default.
    ///
    /// (There is deliberately no "no flushes" policy: a visible object
    /// MUST be durable — SPEC-OBJECTS §10.1 — because every writer's
    /// content-addressed dedup trusts visibility. Ephemeral snapshots
    /// belong in [`crate::store::EphemeralSink`], which never touches
    /// the store.)
    #[default]
    Batch,
}

/// Flush/rename primitive seam between the store and the OS.
///
/// Production code uses [`RealSyncer`]; unit tests inject a recording
/// double to assert flush *ordering* and *counts* — the tests in this
/// module are the proof (and CI regression guard) of the O(1) full
/// flushes per batch claim. Distinct from [`SyncPolicy`], which is a
/// production knob deciding *whether* to flush; the syncer decides
/// *how*.
///
/// A **writeout** hands a file's or a directory's dirty data to the drive
/// and waits for the call to return. A **flush** (a `full` flush of one
/// file, or [`Syncer::flush`] of a device) also empties the drive's volatile
/// cache. [`crate::durable`] builds its pointer writes and its [`Group`]
/// on these calls.
///
/// [`Group`]: crate::durable::Group
pub(crate) trait Syncer: Send + Sync + fmt::Debug {
    /// Writeout of one staged file. Must guarantee the file's bytes reach
    /// the device before any later [`Syncer::full`] or [`Syncer::flush`]
    /// completes, without forcing a device cache flush.
    fn writeout(&self, file: &File, path: &Path) -> io::Result<()>;
    /// Full durable flush (device cache included) of `file`.
    fn full(&self, file: &File, path: &Path) -> io::Result<()>;
    /// Atomically rename a staged temp file into its final path,
    /// replacing any existing file.
    fn rename(&self, tmp: TempPath, final_path: &Path) -> io::Result<()>;
    /// Rename a staged temp file into its final path unless the path
    /// exists. `Ok(false)` leaves the existing file and drops the temp
    /// file.
    fn rename_new(&self, tmp: TempPath, final_path: &Path) -> io::Result<bool> {
        match tmp.persist_noclobber(final_path) {
            Ok(()) => Ok(true),
            Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e.error),
        }
    }
    /// Durably flush the directory entry updates of `dir` — the per-object
    /// schedule ([`SyncPolicy::PerObject`] and
    /// `ObjectStore::write`).
    fn dir_sync(&self, dir: &Path) -> io::Result<()>;
    /// Writeout of the dirent updates of `dir`, without forcing a device
    /// cache flush. Must guarantee the dirents reach the device before a
    /// later [`Syncer::flush`] completes. Batched schedule only; needs the
    /// trailing `flush` to be durable.
    fn dir_writeout(&self, dir: &Path) -> io::Result<()>;
    /// Terminal full flush of the device write cache, anchored at the
    /// directory `anchor` (the store's `objects/` root for a batch). Makes
    /// everything previously written out on that device (file data and
    /// dirents alike) durable.
    fn flush(&self, anchor: &Path) -> io::Result<()>;
    /// Whether a writeout needs a later [`Syncer::flush`] to be durable.
    /// False where every writeout is durable on its own (Linux, Windows), so
    /// a [`Group`] makes no flush call there.
    ///
    /// [`Group`]: crate::durable::Group
    fn writeouts_need_flush(&self) -> bool;
    /// The device that holds the open `file`, which lives in `dir`: the device
    /// its writeout went to, whatever happens to its directory meanwhile. A
    /// file that cannot be inspected is on device zero, which no flush anchor
    /// matches, so the flush that needs it fails.
    fn device_of_file(&self, file: &File, _dir: &Path) -> Option<u64> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            Some(file.metadata().map_or(0, |meta| meta.dev()))
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            Some(0)
        }
    }
    /// The device that holds the directory `dir`, or `None` when it is gone.
    /// A [`Group`] flushes once for each device it wrote to. Zero where the
    /// platform has no device numbers.
    ///
    /// [`Group`]: crate::durable::Group
    fn device_of(&self, dir: &Path) -> Option<u64> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            match fs::metadata(dir) {
                Ok(meta) => Some(meta.dev()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                // A directory that cannot be inspected is not one that is gone:
                // keep it in the flush, which then fails for it.
                Err(_) => Some(0),
            }
        }
        #[cfg(not(unix))]
        {
            dir.exists().then_some(0)
        }
    }
}

/// Production [`Syncer`].
#[derive(Debug)]
pub(crate) struct RealSyncer;

impl RealSyncer {
    /// Per-file writeback: send this file's bytes to the drive ahead of the
    /// batch's terminal device flush.
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    fn file_barrier(file: &File) -> io::Result<()> {
        // Apple: `File::sync_data()`/`sync_all()` both map to
        // `fcntl(F_FULLFSYNC)`, a full device-cache flush. `fsync(2)` is the
        // writeout: it hands the file's bytes to the drive and does not flush
        // the drive's cache. The single terminal `flush` (one
        // F_FULLFSYNC) drains that cache and makes every earlier writeout of
        // the batch durable, so the per-file step is a writeout and not N
        // full flushes. A `F_BARRIERFSYNC` per file costs as much as a full
        // flush on an Apple SSD and adds nothing here, because a full flush
        // always follows before a ref or the index names the objects.
        match rustix::fs::fsync(file) {
            Ok(()) => Ok(()),
            // Some filesystems reject it: fall back to the full flush rather
            // than weaken durability.
            Err(rustix::io::Errno::INVAL | rustix::io::Errno::NOTSUP) => file.sync_data(),
            Err(error) => Err(error.into()),
        }
    }

    /// Linux: `fdatasync`. Windows: `FlushFileBuffers` (requires the
    /// write-capable handle the commit path now opens).
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    fn file_barrier(file: &File) -> io::Result<()> {
        file.sync_data()
    }

    /// Writeout of the dirents of `dir`, without a device cache flush.
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    // Linux does not compile this implementation.
    #[cfg_attr(false, mutants::skip)]
    fn dir_barrier(dir: &Path) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;

        match File::open(dir) {
            Ok(shard) => {
                // The terminal F_FULLFSYNC runs on the objects root.
                // A shard on another volume needs its own full flush.
                let same_volume = dir.parent().is_some_and(|root| {
                    shard
                        .metadata()
                        .ok()
                        .zip(fs::metadata(root).ok())
                        .is_some_and(|(shard, root)| shard.dev() == root.dev())
                });
                // Complete directory writeback to the drive. The terminal
                // full flush drains its cache after every shard finishes.
                if same_volume {
                    match rustix::fs::fsync(&shard) {
                        Ok(()) => return Ok(()),
                        Err(rustix::io::Errno::INVAL | rustix::io::Errno::NOTSUP) => {}
                        Err(error) => return Err(error.into()),
                    }
                }
                shard.sync_data().or_else(|_| shard.sync_all())
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    fn dir_barrier(dir: &Path) -> io::Result<()> {
        // Linux: the directory fsync IS the durability mechanism (the
        // journal commit orders ordered-mode file data ahead of the
        // dirents), so the "barrier" must stay a real fsync. Windows:
        // no directory flush primitive — no-op, the flush
        // covers what the OS exposes.
        crate::durable::flush_dir(dir)
    }
}

impl Syncer for RealSyncer {
    fn writeout(&self, file: &File, path: &Path) -> io::Result<()> {
        // Per-file writeback on EVERY platform — Apple: fsync(2) (writeout,
        // no device-cache flush); Linux: fdatasync; Windows: FlushFileBuffers. This is
        // what makes a committed batch durable on all filesystems, not
        // just metadata-journaling ones in ordered-data mode — XFS,
        // btrfs, ext4 data=writeback, and NTFS get the same guarantee.
        // The cost is bounded: writeouts are issued concurrently from a
        // background pool while the batch is staged, so wall-clock is
        // latency/queue-depth, overlapped with the caller's work.
        Self::file_barrier(file)?;
        crate::durable::note_writeout(path);
        Ok(())
    }

    fn full(&self, file: &File, path: &Path) -> io::Result<()> {
        crate::durable::flush_file(file, path)
    }

    fn rename(&self, tmp: TempPath, final_path: &Path) -> io::Result<()> {
        // Cross-platform atomic replace: rename(2) on Unix, MoveFileExW
        // with MOVEFILE_REPLACE_EXISTING on Windows.
        tmp.persist(final_path).map_err(|e| e.error)?;
        Ok(())
    }

    fn dir_sync(&self, dir: &Path) -> io::Result<()> {
        crate::durable::flush_dir(dir)
    }

    fn dir_writeout(&self, dir: &Path) -> io::Result<()> {
        Self::dir_barrier(dir)?;
        crate::durable::note_writeout(dir);
        Ok(())
    }

    #[cfg(unix)]
    fn flush(&self, anchor: &Path) -> io::Result<()> {
        // macOS: sync_all on any fd is F_FULLFSYNC — flushes the whole
        // device write cache, making every prior writeout durable.
        // Linux: fsync of the anchor; cheap insurance on top of
        // the per-dir fsyncs above.
        match File::open(anchor) {
            Ok(d) => crate::durable::flush_file(&d, anchor),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    #[cfg(not(unix))]
    #[allow(clippy::unnecessary_wraps)]
    fn flush(&self, _anchor: &Path) -> io::Result<()> {
        Ok(())
    }

    fn writeouts_need_flush(&self) -> bool {
        cfg!(any(target_os = "macos", target_os = "ios"))
    }
}

#[derive(Debug, Default)]
struct BatchState {
    /// hash → staged-but-invisible temp file, insertion-deduped. The
    /// final path is derived from the hash at commit (`path_for`) — a
    /// single source of truth for the layout. Handles are closed
    /// (`TempPath`) so a large batch does not exhaust the fd limit;
    /// deletion-on-drop is retained for abort cleanup.
    staged: HashMap<Hash, TempPath>,
    /// How many of `staged` hold at most [`SMALL_OBJECT_BYTES`]. Picks
    /// the rename schedule at the next checkpoint.
    small_staged: usize,
    /// Shard directories whose dirents this batch must flush at commit.
    /// Includes dedup hits: an object made visible by another process
    /// may not have a durable dirent yet, and our commit is about to
    /// reference it.
    touched_shards: HashSet<PathBuf>,
    reused_pack: bool,
    /// Whether a staged loose object is anything but a plain blob, so it may
    /// name objects of the open local pack. Cleared when the staged set is
    /// taken.
    names_objects: bool,
    /// Shard directories this batch has already `create_dir_all`'d —
    /// at most 256 exist, so memoizing saves ~one mkdir syscall per
    /// object on large ingests.
    created_shards: HashSet<PathBuf>,
}

/// A set of object writes that become durable and visible together.
/// Created by [`ObjectStore::batch`]. See the module docs for the
/// durability contract.
#[derive(Debug)]
pub struct WriteBatch<'s> {
    store: &'s ObjectStore,
    policy: SyncPolicy,
    // Declared before `inner` so a dropped batch joins its barrier
    // workers before the staged temp files are unlinked.
    early: EarlyBarriers,
    // Interior mutability so `&self` writes work and a future parallel
    // ingest can share one batch across worker threads.
    inner: Mutex<BatchState>,
    // The open local pack. Declared before `pack_catalog`, which holds the
    // prune guard its writer was checked against, so the writer drops first.
    pack: Mutex<Option<LocalPackWriter<'s>>>,
    // The seal of the last full pack, running off the writing threads. Also
    // declared before `pack_catalog`: a dropped batch joins it while the
    // guard its pack was checked against is still held.
    sealing: Sealing,
    // The shared guard keeps the discovered pairs in place until their
    // directory has been flushed. Callers hold the worktree lock through
    // publication, as with loose reuse.
    pack_catalog: OnceLock<Option<(PruneGuard, Arc<PackCatalog>)>>,
    // Every write holds the read side while it stages an object. A
    // checkpoint holds the write side, so it sees no half-staged object.
    gate: RwLock<()>,
    // Set when a checkpoint fails. The objects it took are gone, so the batch
    // can no longer promise that a hash it returned is durable. Every later
    // write, checkpoint and commit fails.
    failed: AtomicBool,
    // How many new small blobs the batch has been given as inline files. Past
    // `SMALL_PACK_AFTER`, the next ones go to the local pack sink.
    small_files: AtomicUsize,
    // Windows and chunk buffers that each large file of this batch reuses.
    chunk_buffers: crate::chunker::ChunkBuffers,
}

impl<'s> WriteBatch<'s> {
    pub(crate) fn new(store: &'s ObjectStore, policy: SyncPolicy) -> Self {
        Self {
            store,
            policy,
            early: EarlyBarriers::new(store.syncer().clone()),
            inner: Mutex::new(BatchState::default()),
            pack: Mutex::new(None),
            sealing: Sealing::default(),
            pack_catalog: OnceLock::new(),
            gate: RwLock::new(()),
            failed: AtomicBool::new(false),
            small_files: AtomicUsize::new(0),
            chunk_buffers: crate::chunker::ChunkBuffers::default(),
        }
    }

    /// Hash `bytes`, dedup against staged and on-disk objects, and
    /// stage (policy `Batch`) or durably write (policy `PerObject`) the
    /// object. Returns the BLAKE3 hash either way.
    pub fn write(&self, bytes: &[u8]) -> StoreResult<Hash> {
        self.write_parts(&[bytes])
    }

    /// [`Self::write`] for an object whose bytes are the concatenation
    /// of `parts`, hashed and written streaming — no concatenated
    /// buffer is materialised.
    ///
    /// # Panics
    ///
    /// Panics only if the internal hash-to-path mapping produces a path
    /// without a parent directory (impossible by construction) or if a
    /// previous write panicked while holding the batch mutex.
    pub fn write_parts(&self, parts: &[&[u8]]) -> StoreResult<Hash> {
        let mut total: usize = 0;
        for p in parts {
            total = total
                .checked_add(p.len())
                .ok_or(StoreError::ObjectTooLarge)?;
        }
        if total > MAX_RAW_OBJECT_SIZE {
            return Err(StoreError::ObjectTooLarge);
        }
        // One id dispatch shared by every part-wise sink: a merkle type
        // buffers + uses its BMT root, a byte-hashed type streams.
        self.write_prehashed(crate::object::object_id_from_parts(parts), parts)
    }

    /// Stage `parts` under the caller-supplied content hash, skipping
    /// the BLAKE3 pass. `pub(crate)` and reserved for callers that have
    /// PROVABLY just hashed the same bytes (pack unpack hashes every
    /// entry to build its report; re-hashing in the batch doubled the
    /// CPU of every clone/fetch). A wrong hash here would corrupt the
    /// content addressing — never expose this publicly.
    pub(crate) fn write_prehashed(&self, h: Hash, parts: &[&[u8]]) -> StoreResult<Hash> {
        self.stage_prehashed(h, parts, true)
    }

    /// Stage fetched bytes even if the loose path already holds a copy.
    ///
    /// # Errors
    /// An oversized object or a local write error.
    #[doc(hidden)]
    pub fn write_fetched(&self, bytes: &[u8]) -> StoreResult<Hash> {
        if bytes.len() > crate::store::MAX_RAW_OBJECT_SIZE {
            return Err(StoreError::ObjectTooLarge);
        }
        self.stage_prehashed(crate::object::object_id_from_bytes(bytes), &[bytes], false)
    }

    /// Stage the loose entries of a verified fetch window, then join every
    /// worker before returning. The caller commits the batch.
    ///
    /// # Errors
    /// An error reading or staging an entry.
    #[doc(hidden)]
    pub fn stage_fetched<T: Sync>(
        &self,
        entries: &[T],
        read: impl Fn(&T) -> StoreResult<Vec<u8>> + Sync,
    ) -> StoreResult<()> {
        crate::pack::stage_independent(entries, |entry| {
            let bytes = read(entry)?;
            self.write_fetched(&bytes).map(drop)
        })
        .into_iter()
        .collect()
    }

    /// Stage the object `h`, whose bytes are in the temporary file `tmp`, as a
    /// loose file, even where the loose path already holds a copy. The caller
    /// has hashed the bytes it wrote and derived `h` from them, so they are
    /// neither read nor hashed again. `tmp` must be in the shard directory of
    /// `h`. The caller commits the batch.
    ///
    /// # Errors
    /// A local flush or rename error.
    ///
    /// # Panics
    /// If `h` has no parent directory in the store, or a previous write
    /// panicked while holding the batch mutex.
    #[doc(hidden)]
    pub fn stage_temp(&self, h: Hash, tmp: TempPath, len: u64) -> StoreResult<()> {
        let _gate = self.gate.read().expect("batch gate poisoned");
        self.check_not_failed()?;
        self.store.ensure_packed_once()?;
        let final_path = self.store.path_for(&h);
        let shard_dir = final_path
            .parent()
            .expect("object path always has a 2-hex parent")
            .to_path_buf();
        debug_assert_eq!(tmp.parent(), Some(shard_dir.as_path()));
        match self.policy {
            SyncPolicy::PerObject => {
                let syncer = self.store.syncer();
                syncer.full(&OpenOptions::new().write(true).open(&tmp)?, &tmp)?;
                syncer.rename(tmp, &final_path)?;
                syncer.dir_sync(&shard_dir)?;
                let mut st = self.inner.lock().expect("batch state mutex poisoned");
                st.created_shards.insert(shard_dir);
            }
            // The type of a spooled object is not known here, so it may name others.
            SyncPolicy::Batch => {
                self.queue_temp(h, tmp, shard_dir, len <= SMALL_OBJECT_BYTES, true);
            }
        }
        Ok(())
    }

    /// Queue the temporary file `path` of the object `h` for the commit,
    /// starting its barrier on a background worker. `names_objects` is false
    /// only for a plain blob, which names no other object.
    fn queue_temp(
        &self,
        h: Hash,
        path: TempPath,
        shard_dir: PathBuf,
        small: bool,
        names_objects: bool,
    ) {
        // No flush on this thread: the barrier is queued to the
        // background pool below — sequential per-file barriers
        // would re-serialise the batch on device latency
        // (measured ~4.6ms per full flush on Apple SSDs,
        // ~8s for a 100 MiB ingest).
        let mut guard = self.inner.lock().expect("batch state mutex poisoned");
        let st = &mut *guard;
        st.names_objects |= names_objects;
        // Lost race against a concurrent writer of the same
        // object within this batch: keep theirs, drop our tmp
        // (content-addressed — byte-identical by construction).
        let staged_path = match st.staged.entry(h) {
            std::collections::hash_map::Entry::Occupied(_) => None,
            std::collections::hash_map::Entry::Vacant(slot) => {
                if small {
                    st.small_staged += 1;
                }
                let owned = path.to_path_buf();
                slot.insert(path);
                Some(owned)
            }
        };
        st.touched_shards.insert(shard_dir.clone());
        st.created_shards.insert(shard_dir);
        drop(guard);
        // Start this file's barrier now, on a background
        // worker, so its device latency overlaps the caller's
        // chunking and hashing instead of piling up at commit.
        if let Some(path) = staged_path {
            self.early.submit(path, small);
        }
    }

    fn stage_prehashed(&self, h: Hash, parts: &[&[u8]], reuse_existing: bool) -> StoreResult<Hash> {
        let _gate = self.gate.read().expect("batch gate poisoned");
        self.check_not_failed()?;
        // The first staged write activates the store, always before the pack
        // catalog below, which is fixed for the life of the batch.
        self.store.ensure_packed_once()?;
        let final_path = self.store.path_for(&h);
        let shard_dir = final_path
            .parent()
            .expect("object path always has a 2-hex parent")
            .to_path_buf();

        // Short lock: staged-dedup check + mkdir memoization decision.
        // The file I/O below runs OUTSIDE the lock so concurrent
        // writers sharing one batch don't convoy on each other's
        // write_all calls.
        let need_mkdir = {
            let st = self.inner.lock().expect("batch state mutex poisoned");
            if st.staged.contains_key(&h) {
                return Ok(h);
            }
            !st.created_shards.contains(&shard_dir)
        };
        let total_len: u64 = parts.iter().map(|p| p.len() as u64).sum();
        if reuse_existing && fs::metadata(&final_path).is_ok_and(|m| m.len() == total_len) {
            // Dedup hit: the object is visible, but if another process
            // renamed it and has not yet flushed the dirent, it may not
            // be durable. We are about to reference it, so flush its
            // shard dir at commit. The `mtime` is left alone (see
            // `store::refresh_mtime`). A file of any other length is
            // damaged, so it falls through and the rename replaces it.
            self.inner
                .lock()
                .expect("batch state mutex poisoned")
                .touched_shards
                .insert(shard_dir);
            return Ok(h);
        }
        if reuse_existing
            && let Some((_, catalog)) = self
                .pack_catalog
                .get_or_init(|| self.store.discover_write_packs())
            && self.store.has_packed_size(catalog, &h, total_len)
        {
            self.inner
                .lock()
                .expect("batch state mutex poisoned")
                .reused_pack = true;
            return Ok(h);
        }
        if need_mkdir {
            fs::create_dir_all(&shard_dir)?;
        }
        let mut tmp = crate::durable::temp_file_in(&shard_dir)?;
        for p in parts {
            #[cfg(feature = "fault-injection")]
            crate::fault::check(crate::fault::Site::Store)?;
            tmp.as_file_mut().write_all(p)?;
        }
        let syncer = self.store.syncer();
        match self.policy {
            SyncPolicy::PerObject => {
                // Historical write path, immediately durable + visible.
                syncer.full(tmp.as_file(), tmp.path())?;
                syncer.rename(tmp.into_temp_path(), &final_path)?;
                syncer.dir_sync(&shard_dir)?;
                // A shard made by this batch is an entry of `objects/`, as in
                // `ObjectStore::write`.
                if need_mkdir {
                    syncer.dir_sync(self.store.objects_root())?;
                }
                let mut st = self.inner.lock().expect("batch state mutex poisoned");
                st.created_shards.insert(shard_dir);
            }
            SyncPolicy::Batch => {
                let names_objects = parts
                    .first()
                    .and_then(|part| part.first())
                    .is_none_or(|kind| *kind != crate::object::ObjectType::Blob as u8);
                self.queue_temp(
                    h,
                    tmp.into_temp_path(),
                    shard_dir,
                    total_len <= SMALL_OBJECT_BYTES,
                    names_objects,
                );
            }
        }
        Ok(h)
    }

    /// The prune guard of this batch when it packs the chunks it is given:
    /// the policy is `Batch`, the batch has not failed and the store is
    /// packed. The first call activates the store and freezes the catalog,
    /// before any object is staged. A failed activation answers `None`, and
    /// the batch's next write returns the same error.
    fn pack_guard(&self) -> Option<&PruneGuard> {
        if self.policy != SyncPolicy::Batch || self.failed.load(Ordering::Relaxed) {
            return None;
        }
        self.store.ensure_packed_once().ok()?;
        self.pack_catalog
            .get_or_init(|| self.store.discover_write_packs())
            .as_ref()
            .map(|(guard, _)| guard)
    }

    fn pack_holds(&self, h: &Hash) -> bool {
        self.pack
            .lock()
            .expect("batch pack mutex poisoned")
            .as_ref()
            .is_some_and(|writer| writer.holds(h))
    }

    /// Store a chunk whose id is already computed. A batch that packs appends
    /// it to the open local pack unless a copy exists; any other batch stages
    /// it as a loose object.
    ///
    /// A full pack seals on a worker thread, one at a time, while writes go
    /// on into the next pack.
    ///
    /// # Errors
    /// An error of the write, or of the seal of the previous full pack, which
    /// a later call, checkpoint or commit returns, not the call that filled
    /// the pack. A pack error fails the whole batch.
    ///
    /// # Panics
    ///
    /// Panics only if a previous write panicked while holding a batch lock,
    /// or if the seal worker panicked.
    pub fn put_hashed_chunk(&self, chunk: &HashedChunk<'_>) -> StoreResult<Hash> {
        let id = chunk.id();
        let parts = chunk.parts();
        // A chunk of the chunker's size or less fits any pack. A larger one
        // is not a chunk of a cut file, so it takes the checked loose path.
        if chunk.len() > crate::chunker::MAX_SIZE + crate::serialize::BLOB_PROLOGUE_LEN {
            return self.write_parts(&parts);
        }
        let Some(guard) = self.pack_guard() else {
            return self.write_prehashed(id, &parts);
        };
        let _gate = self.gate.read().expect("batch gate poisoned");
        self.check_not_failed()?;
        if self.pack_holds(&id) || self.copy_exists(&id, chunk.len() as u64) {
            return Ok(id);
        }
        // From here an error, or a panic, leaves a writer in an unknown state.
        let mut fail = FailUnlessDisarmed::new(&self.failed);
        let (full, result) = {
            let mut open = self.pack.lock().expect("batch pack mutex poisoned");
            let full = match open.as_ref() {
                Some(writer) if writer.holds(&id) || writer.has_room(chunk.len()) => None,
                Some(_) => open.replace(LocalPackWriter::for_batch(self.store, guard)?),
                None => {
                    *open = Some(LocalPackWriter::for_batch(self.store, guard)?);
                    None
                }
            };
            let writer = open.as_mut().expect("an open pack");
            (full, writer.write_hashed(id, &parts))
        };
        result?;
        // The full pack seals on a worker while the gate's read side is held
        // only to start it, so writers go on into the new pack. At most one
        // seal runs: a second full pack waits for the first, and a
        // checkpoint that shows a non-blob and the commit wait for it.
        if let Some(full) = full {
            self.sealing.start(full.detach())?;
        }
        fail.disarm();
        Ok(id)
    }

    /// Store a small file's blob in a batch that packs. A blob the store
    /// already holds is reused and does not count. A new one counts toward
    /// `SMALL_PACK_AFTER`: the first ones are staged loose and the rest go to
    /// the open local pack, so a batch with few new blobs opens no pack.
    fn put_small_blob(&self, chunk: &HashedChunk<'_>) -> StoreResult<Hash> {
        let id = chunk.id();
        let parts = chunk.parts();
        let held = {
            let _gate = self.gate.read().expect("batch gate poisoned");
            self.check_not_failed()?;
            self.pack_holds(&id) || self.copy_exists(&id, chunk.len() as u64)
        };
        if held {
            return Ok(id);
        }
        if self.small_files.fetch_add(1, Ordering::Relaxed) >= SMALL_PACK_AFTER {
            return WriteBatch::put_hashed_chunk(self, chunk);
        }
        self.write_prehashed(id, &parts)
    }

    /// Whether an object of exactly `len` bytes is already staged, loose or in
    /// a pack the batch discovered. A loose copy or a packed one is reused as
    /// by [`Self::write_parts`]: its shard or the pack directory is flushed at
    /// the next checkpoint, since another process may not have made the dirent
    /// durable.
    fn copy_exists(&self, id: &Hash, len: u64) -> bool {
        if self.is_staged(id) {
            return true;
        }
        let path = self.store.path_for(id);
        if fs::metadata(&path).is_ok_and(|meta| meta.len() == len) {
            if let Some(shard) = path.parent() {
                self.inner
                    .lock()
                    .expect("batch state mutex poisoned")
                    .touched_shards
                    .insert(shard.to_path_buf());
            }
            return true;
        }
        let packed = self
            .pack_catalog
            .get()
            .and_then(Option::as_ref)
            .is_some_and(|(_, catalog)| self.store.has_packed_size(catalog, id, len));
        if packed {
            self.inner
                .lock()
                .expect("batch state mutex poisoned")
                .reused_pack = true;
        }
        packed
    }

    /// True when `h` is staged in this batch or already in the store.
    ///
    /// # Panics
    ///
    /// Panics only if a previous write panicked while holding the batch
    /// mutex.
    #[must_use]
    pub fn contains(&self, h: &Hash) -> bool {
        self.is_staged(h) || self.pack_holds(h) || self.store.contains(h)
    }

    fn is_staged(&self, h: &Hash) -> bool {
        self.inner
            .lock()
            .expect("batch state mutex poisoned")
            .staged
            .contains_key(h)
    }

    /// Make every staged object durable and visible: one full flush,
    /// then all renames, then deduplicated shard-directory flushes.
    ///
    /// After `commit()` returns `Ok`, every hash returned by
    /// [`Self::write`], [`Self::write_parts`], [`Self::put_hashed_chunk`] and
    /// `put_chunk_parts` is
    /// durable AND visible. It publishes the open local pack first.
    /// Callers MUST call this before reading any object written by this
    /// batch and before writing any ref/index that references one.
    ///
    /// If `commit()` fails partway, already-renamed objects remain
    /// visible (content-addressing makes re-running the command
    /// idempotent) and not-yet-renamed temp files are unlinked on drop.
    ///
    /// # Errors
    /// A failed barrier, flush or rename.
    pub fn commit(self) -> StoreResult<()> {
        self.flush(true, None)
    }

    /// [`Self::commit`] on the flushes of `group`, with the names left
    /// pending: the objects are renamed into place and their directories are
    /// written out, but no flush follows. The caller flushes `group` (one
    /// ordering point) before it publishes anything that names these objects,
    /// and may stage more writes of its own first, so they share that flush.
    ///
    /// The caller stages the temp files that must be durable before the
    /// objects become visible, for example a ref's, before this call: the
    /// one flush it makes covers them with the objects' bytes. A batch with no
    /// staged object makes no flush and no rename. An open local pack is
    /// published first, with its own flushes, so loose objects that name its
    /// chunks stay behind it.
    ///
    /// On `Ok` every hash this batch returned is visible. It is durable
    /// after the caller's next `group.flush()`. After `Err`, or a failed
    /// flush, the group is poisoned or the batch is: no hash it returned may
    /// be named by a pointer.
    ///
    /// # Errors
    /// As [`Self::commit`]. A failed flush of the group poisons the group.
    pub fn commit_in(self, group: &mut Group) -> StoreResult<()> {
        self.flush(true, Some(group))
    }

    /// [`Self::commit`] for the objects staged so far, keeping the batch
    /// open. The batch then stages new objects from empty, so a caller that
    /// writes many objects bounds the batch by checkpointing in windows.
    ///
    /// A checkpoint leaves the open local pack open, so the chunks in it stay
    /// invisible until the pack seals or the batch commits. It seals the pack
    /// first when a staged loose object is not a plain blob, after the seal of
    /// an earlier full pack finishes, so a manifest, tree or commit is never
    /// visible before the chunks it names.
    ///
    /// The objects a checkpoint makes visible are not yet named by any ref or
    /// index. A crash leaves them unreferenced, which gc collects. The caller
    /// still orders its ref and index writes after the last checkpoint or
    /// commit, as for [`Self::commit`].
    ///
    /// Writes from other threads wait while a checkpoint runs.
    ///
    /// # Errors
    /// As [`Self::commit`].
    ///
    /// # Panics
    ///
    /// Panics only if a previous write panicked while holding a batch lock.
    pub fn checkpoint(&self) -> StoreResult<()> {
        self.flush(false, None)
    }

    /// [`Self::checkpoint`], or the flush of [`Self::commit`] when
    /// `seal_pack` is set, which always seals the open local pack.
    fn flush(&self, seal_pack: bool, group: Option<&mut Group>) -> StoreResult<()> {
        let _gate = self.gate.write().expect("batch gate poisoned");
        self.check_not_failed()?;
        let result = self.flush_staged(seal_pack, group);
        if result.is_err() {
            self.failed.store(true, Ordering::Relaxed);
        }
        result
    }

    fn check_not_failed(&self) -> StoreResult<()> {
        if self.failed.load(Ordering::Relaxed) {
            return Err(StoreError::Io(io::Error::other(
                "an earlier write or checkpoint of this batch failed",
            )));
        }
        Ok(())
    }

    /// The flush of [`Self::checkpoint`], with the gate held.
    fn flush_staged(&self, seal_pack: bool, group: Option<&mut Group>) -> StoreResult<()> {
        // A pack seals before the loose objects become visible when they may
        // name its chunks: a manifest, tree or commit is never visible before
        // the chunks it names. Chunks are loose-invisible-safe on their own,
        // so a checkpoint of plain blobs leaves the pack open.
        let names_objects = self
            .inner
            .lock()
            .expect("batch state mutex poisoned")
            .names_objects;
        if seal_pack || names_objects {
            self.sealing.wait()?;
            let open = self.pack.lock().expect("batch pack mutex poisoned").take();
            if let Some(writer) = open {
                writer.publish()?;
            }
        }
        // Join the background barrier workers first: every barrier
        // they took has completed once this returns. Paths no worker
        // reached (none could be spawned) come back to be barriered
        // here.
        let leftover = self.early.quiesce()?;
        let (staged, small_staged, mut touched_shards, reused_pack) = {
            let mut st = self.inner.lock().expect("batch state mutex poisoned");
            st.names_objects = false;
            (
                std::mem::take(&mut st.staged),
                std::mem::take(&mut st.small_staged),
                std::mem::take(&mut st.touched_shards),
                std::mem::take(&mut st.reused_pack),
            )
        };
        let store = self.store;
        let syncer = store.syncer();
        let sync_pack_parent = reused_pack && store.pack_parent_needs_sync();
        if reused_pack {
            touched_shards.insert(store.pack_dir());
        }
        if sync_pack_parent {
            touched_shards.insert(store.objects_root().to_path_buf());
        }
        if let Some(group) = group {
            return self.flush_in_group(group, &leftover, staged, small_staged, touched_shards);
        }
        match self.policy {
            // New loose objects are already durable.
            SyncPolicy::PerObject => {}
            SyncPolicy::Batch => {
                let staged: Vec<(Hash, TempPath)> = staged.into_iter().collect();
                // 1. Barrier every staged file. Each barrier initiates
                //    writeback for its file and orders it ahead of the
                //    full flush below. Most were issued in the
                //    background as the files were written (see
                //    `EarlyBarriers`); any left over run here,
                //    concurrently. All barriers complete (joined)
                //    before the flush is issued.
                parallel_io(leftover.len(), |i| {
                    barrier_path(syncer.as_ref(), &leftover[i])
                })?;
                // 2. One full flush — any staged file serves as the
                //    anchor; the barriers ordered every staged write
                //    ahead of it (see module docs). Pure-dedup batches
                //    (nothing staged) skip it: the objects were made
                //    durable by whoever renamed them into visibility.
                if let Some((_, tmp)) = staged.first() {
                    // Write-capable handle for the same Windows reason as
                    // the barrier above (`sync_all` → `FlushFileBuffers`).
                    let f = OpenOptions::new().write(true).open(tmp)?;
                    syncer.full(&f, tmp)?;
                }
                // 3. Renames: objects become visible only now, after
                //    their bytes are durable — another process's dedup
                //    can never reference a non-durable object. Final
                //    paths derive from the hashes (single layout rule).
                //    The renames are independent of each other, so a
                //    batch of many small objects runs them on a pool;
                //    the pool is joined before step 4 either way.
                if parallel_renames(small_staged) {
                    rename_parallel(store, syncer.as_ref(), staged)?;
                } else {
                    for (h, tmp) in staged {
                        syncer.rename(tmp, &store.path_for(&h))?;
                    }
                }
            }
        }
        // 4-5. Dirent barriers, then the terminal device flush. Per-object
        // batches only need this for existing locations they reused.
        flush_dirents(store, touched_shards)?;
        if sync_pack_parent {
            store.mark_pack_parent_synced();
        }
        Ok(())
    }

    /// The flush of [`Self::commit_in`]: one flush of `group` for the bytes,
    /// the renames, and the directories written out, with the names pending.
    /// The batch's own early writeouts and the caller's staged temp files
    /// share that flush.
    fn flush_in_group(
        &self,
        group: &mut Group,
        leftover: &[PathBuf],
        staged: HashMap<Hash, TempPath>,
        small_staged: usize,
        touched: HashSet<PathBuf>,
    ) -> StoreResult<()> {
        let store = self.store;
        let syncer = store.syncer();
        let mut touched = touched;
        if self.policy == SyncPolicy::Batch {
            let staged: Vec<(Hash, TempPath)> = staged.into_iter().collect();
            // Every staged file is written out before the flush: the early
            // workers did most, the rest are done here.
            parallel_io(leftover.len(), |i| {
                barrier_path(syncer.as_ref(), &leftover[i])
            })?;
            if !staged.is_empty() {
                // The bytes of the objects and of what the caller staged are
                // durable before any object is named.
                group.note_written(store.objects_root());
                let _bytes_durable = group.flush()?;
                if parallel_renames(small_staged) {
                    rename_parallel(store, syncer.as_ref(), staged)?;
                } else {
                    for (h, tmp) in staged {
                        syncer.rename(tmp, &store.path_for(&h))?;
                    }
                }
                group.note_renamed();
            }
        }
        // The names and every location this batch reused are written out;
        // the caller's flush makes them durable. `objects/` is written out
        // whenever a shard or `pack/` was touched, so a shard that another
        // process made and has not flushed is covered too.
        if !touched.is_empty() {
            touched.insert(store.objects_root().to_path_buf());
            write_out_dirents(store, touched)?;
            group.note_written(store.objects_root());
        }
        Ok(())
    }
}

/// The seal of one full local pack, run on a worker thread. At most one runs
/// at a time: a writer that fills another pack waits for it, and each such
/// writer holds one full pack meanwhile, so the packs a batch holds are
/// bounded by its writer threads.
#[derive(Debug, Default)]
struct Sealing {
    worker: Mutex<Option<JoinHandle<StoreResult<()>>>>,
}

impl Sealing {
    /// Seal `job` on a worker, after the seal in flight finishes. A thread
    /// that cannot be spawned (wasm, resource limits) seals on this one.
    ///
    /// # Errors
    /// The seal in flight failed, or, without a worker, this one did.
    fn start(&self, job: SealJob) -> StoreResult<()> {
        self.start_with(job, SealJob::publish)
    }

    fn start_with<J: Send + 'static>(
        &self,
        job: J,
        run: impl FnOnce(J) -> StoreResult<()> + Send + 'static,
    ) -> StoreResult<()> {
        self.start_via(job, run, |work| {
            std::thread::Builder::new()
                .name("kit-seal".into())
                .spawn(work)
        })
    }

    fn start_via<J: Send + 'static, F: FnOnce(J) -> StoreResult<()> + Send + 'static>(
        &self,
        job: J,
        run: F,
        spawn: impl FnOnce(
            Box<dyn FnOnce() -> StoreResult<()> + Send>,
        ) -> io::Result<JoinHandle<StoreResult<()>>>,
    ) -> StoreResult<()> {
        let mut worker = self.worker.lock().unwrap_or_else(PoisonError::into_inner);
        Self::reap(&mut worker)?;
        // The job stays reachable if the thread never starts.
        let work = Arc::new(Mutex::new(Some((job, run))));
        let handed = Arc::clone(&work);
        let take = move || {
            handed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
                .expect("a seal job runs once")
        };
        let again = take.clone();
        let started = spawn(Box::new(move || {
            let (job, run) = take();
            run(job)
        }));
        if let Ok(handle) = started {
            *worker = Some(handle);
            Ok(())
        } else {
            let (job, run) = again();
            run(job)
        }
    }

    /// Wait for the seal in flight and return its error. A panic of the worker
    /// resumes here.
    ///
    /// # Errors
    /// The seal failed.
    fn wait(&self) -> StoreResult<()> {
        let mut worker = self.worker.lock().unwrap_or_else(PoisonError::into_inner);
        Self::reap(&mut worker)
    }

    fn reap(worker: &mut Option<JoinHandle<StoreResult<()>>>) -> StoreResult<()> {
        match worker.take().map(JoinHandle::join) {
            None | Some(Ok(Ok(()))) => Ok(()),
            Some(Ok(Err(error))) => Err(error),
            Some(Err(panic)) => std::panic::resume_unwind(panic),
        }
    }
}

impl Drop for Sealing {
    fn drop(&mut self) {
        // An aborted batch: the pack being sealed must not outlive the guard
        // that keeps its directory in place.
        let worker = self
            .worker
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(handle) = worker.take() {
            let _ = handle.join();
        }
    }
}

/// Make the dirents of `shards` durable: one barrier per shard directory,
/// run concurrently (sorted first so the work list is deterministic), then
/// one terminal device flush, which makes the dirent barriers (and, on
/// platforms where a batch's full flush was barrier-anchored, everything)
/// durable. No shards, no flush.
pub(crate) fn flush_dirents(
    store: &ObjectStore,
    shards: impl IntoIterator<Item = PathBuf>,
) -> io::Result<()> {
    let syncer = store.syncer();
    let mut shards: Vec<PathBuf> = shards.into_iter().collect();
    if shards.is_empty() {
        return Ok(());
    }
    shards.sort();
    write_out_sorted(syncer.as_ref(), &shards)?;
    syncer.flush(store.objects_root())?;
    #[cfg(feature = "fault-injection")]
    crate::fault::sync_step(|| {
        crate::fault::SyncStep::DeviceFlush(store.objects_root().to_path_buf())
    });
    Ok(())
}

/// Write out the dirents of `shards`, concurrently, with no flush.
fn write_out_dirents(
    store: &ObjectStore,
    shards: impl IntoIterator<Item = PathBuf>,
) -> io::Result<()> {
    let mut shards: Vec<PathBuf> = shards.into_iter().collect();
    shards.sort();
    write_out_sorted(store.syncer().as_ref(), &shards)
}

fn write_out_sorted(syncer: &dyn Syncer, shards: &[PathBuf]) -> io::Result<()> {
    parallel_io(shards.len(), |i| {
        syncer.dir_writeout(&shards[i])?;
        #[cfg(feature = "fault-injection")]
        crate::fault::sync_step(|| crate::fault::SyncStep::DirBarrier(shards[i].clone()));
        Ok(())
    })
}

/// Whether a checkpoint that took `small_staged` small objects renames
/// them on a pool. Linux only, the platform the gain was measured on;
/// other platforms rename on one thread.
fn parallel_renames(small_staged: usize) -> bool {
    cfg!(target_os = "linux") && small_staged >= PARALLEL_RENAME_MIN
}

/// Rename every staged file into its final path on up to
/// [`MAX_SYNC_WORKERS`] threads, and return once all of them are done.
///
/// The caller has made every staged byte durable first, so each rename
/// publishes durable bytes and the order among them does not matter.
/// After the first error no worker takes another file, as the serial
/// loop stops at its first error; renames already in flight finish. The
/// files no worker took are dropped with the queue, which unlinks them.
fn rename_parallel(
    store: &ObjectStore,
    syncer: &dyn Syncer,
    staged: Vec<(Hash, TempPath)>,
) -> io::Result<()> {
    let count = staged.len();
    let queue = Mutex::new(staged.into_iter());
    let stop = AtomicBool::new(false);
    parallel_io(count, |_| {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let next = queue.lock().expect("rename queue poisoned").next();
        let Some((h, tmp)) = next else {
            return Ok(());
        };
        let result = syncer.rename(tmp, &store.path_for(&h));
        if result.is_err() {
            stop.store(true, Ordering::Relaxed);
        }
        result
    })
}

/// Open a staged temp file and issue its write barrier.
fn barrier_path(syncer: &dyn Syncer, path: &Path) -> io::Result<()> {
    // Write-capable handle: the barrier maps to `FlushFileBuffers` on
    // Windows, which rejects a read-only handle. `write(true)` opens the
    // existing temp without truncating it.
    let f = OpenOptions::new().write(true).open(path)?;
    syncer.writeout(&f, path)
}

/// Background pool that issues each staged file's write barrier as soon
/// as the file is written, instead of all of them at [`WriteBatch::commit`].
///
/// A barrier spends almost all its time blocked on the device. Issued
/// early, that wait overlaps the caller's chunking and hashing. The
/// durability contract holds: `commit` joins every worker (so every
/// barrier has completed) before the full flush, the renames come after
/// the flush, and a barrier error fails the commit.
///
/// Workers are spawned lazily, one more whenever a path is queued and
/// none is idle, up to [`MAX_SYNC_WORKERS`], so a small batch costs one
/// thread or none. The barrier of a small object may grow the pool up to
/// [`small_object_sync_workers`] instead (Linux only; see the module
/// docs). Workers stay until the next checkpoint and take any queued
/// file, small or large. If a thread cannot be spawned (wasm, resource
/// limits), queued paths are handed back to `commit`, which barriers
/// them itself.
#[derive(Debug)]
struct EarlyBarriers {
    shared: Arc<EarlyShared>,
    // `submit` takes `&self` (one batch is shared by reference across
    // ingest threads), so the handle list needs its own lock.
    workers: Mutex<Vec<JoinHandle<()>>>,
}

#[derive(Debug)]
struct EarlyShared {
    syncer: Arc<dyn Syncer>,
    state: Mutex<EarlyState>,
    wake: Condvar,
}

#[derive(Debug, Default)]
struct EarlyState {
    queue: std::collections::VecDeque<PathBuf>,
    idle: usize,
    closed: bool,
    error: Option<io::Error>,
}

impl EarlyBarriers {
    fn new(syncer: Arc<dyn Syncer>) -> Self {
        Self {
            shared: Arc::new(EarlyShared {
                syncer,
                state: Mutex::new(EarlyState::default()),
                wake: Condvar::new(),
            }),
            workers: Mutex::new(Vec::new()),
        }
    }

    /// Queue `path` for a barrier, spawning a worker if none is idle.
    /// `small` says the file holds at most [`SMALL_OBJECT_BYTES`], which
    /// raises the worker cap on Linux.
    fn submit(&self, path: PathBuf, small: bool) {
        let mut st = self.shared.state.lock().expect("barrier queue poisoned");
        st.queue.push_back(path);
        let want_worker = st.idle == 0;
        drop(st);
        if want_worker {
            let mut workers = self.workers.lock().expect("barrier workers poisoned");
            let cap = if small {
                small_object_sync_workers()
            } else {
                MAX_SYNC_WORKERS
            };
            if workers.len() < cap {
                let shared = Arc::clone(&self.shared);
                // A failed spawn is not an error: the path stays queued
                // and `finish` hands it back to `commit`.
                if let Ok(h) = std::thread::Builder::new()
                    .name("kit-barrier".into())
                    .spawn(move || barrier_worker(&shared))
                {
                    workers.push(h);
                }
            }
        } else {
            self.shared.wake.notify_one();
        }
    }

    /// Join every worker and return the paths no worker reached, then accept
    /// work again. Fails with the first barrier error, if any. The caller
    /// holds the batch gate, so no write races the join.
    fn quiesce(&self) -> io::Result<Vec<PathBuf>> {
        let (queue, error) = self.shutdown();
        self.shared
            .state
            .lock()
            .expect("barrier queue poisoned")
            .closed = false;
        match error {
            Some(e) => Err(e),
            None => Ok(queue),
        }
    }

    fn shutdown(&self) -> (Vec<PathBuf>, Option<io::Error>) {
        self.shared
            .state
            .lock()
            .expect("barrier queue poisoned")
            .closed = true;
        self.shared.wake.notify_all();
        let workers = std::mem::take(&mut *self.workers.lock().expect("barrier workers poisoned"));
        for h in workers {
            // A panicking worker has dropped its path without a barrier;
            // surface that as an error rather than a silent skip.
            if h.join().is_err() {
                let mut st = self.shared.state.lock().expect("barrier queue poisoned");
                st.error
                    .get_or_insert_with(|| io::Error::other("barrier worker panicked"));
            }
        }
        let mut st = self.shared.state.lock().expect("barrier queue poisoned");
        (st.queue.drain(..).collect(), st.error.take())
    }
}

impl Drop for EarlyBarriers {
    fn drop(&mut self) {
        // An aborted batch: wait for in-flight barriers so no worker is
        // still holding a temp file when the batch unlinks it.
        let _ = self.shutdown();
    }
}

/// Worker loop: barrier queued paths until the pool is closed and the
/// queue is empty. After the first error the rest of the queue is
/// skipped, since `commit` will fail anyway.
fn barrier_worker(shared: &EarlyShared) {
    loop {
        let mut st = shared.state.lock().expect("barrier queue poisoned");
        let path = loop {
            if st.error.is_some() {
                st.queue.clear();
            }
            if let Some(p) = st.queue.pop_front() {
                break p;
            }
            if st.closed {
                return;
            }
            st.idle += 1;
            st = shared.wake.wait(st).expect("barrier queue poisoned");
            st.idle -= 1;
        };
        drop(st);
        if let Err(e) = barrier_path(shared.syncer.as_ref(), &path) {
            let mut st = shared.state.lock().expect("barrier queue poisoned");
            st.error.get_or_insert(e);
        }
    }
}

/// Worker-pool cap for [`parallel_io`] and [`EarlyBarriers`]. Deliberately NOT
/// `std::thread::available_parallelism()`: a worker here spends nearly
/// all its time blocked in the kernel on a barrier/fsync-class syscall,
/// not consuming CPU, so CPU core count is the wrong resource to size
/// against (the classic pool-sizing formula — thread count scaling with
/// `1 + wait/compute`, not compute alone — puts this workload's ideal
/// count far above core count; `tokio::task::spawn_blocking`'s default
/// pool of 512 threads exists for the identical reason).
///
/// 64 is chosen from a benchmark sweep (16/32/64/128 workers, 1000-object
/// batches) on macOS/APFS, repeated with 25-sample mean/
/// stddev tracking after an initial small-sample pass overstated its
/// confidence in the 128 result. The 16-vs-64 comparison is robust and
/// reproduced across three independent runs: 64 is consistently ~20-30%
/// faster than 16 with visibly tighter variance (stddev in the 10-30ms
/// range vs 16's 25-40ms, non-overlapping in every run). 32 and 128,
/// by contrast, showed high run-to-run variance (stddev over 100ms) and
/// no reliably-ordered result against 64 — plausibly 128 threads hitting
/// real scheduling contention on a 16-core machine, but not confidently
/// distinguishable from noise at the sample sizes tested here. Treat
/// "64" as validated; treat any specific claim about 32 or 128 as
/// unresolved, not as "128 regresses." fsync concurrency is ultimately
/// gated by filesystem journal serialization, not raw device queue
/// depth, so diminishing (and possibly reversing) returns somewhere
/// past 64 is expected in principle even if this data can't yet pin
/// down exactly where.
///
/// On Linux/ext4, a pool of 256 was no faster than 64 for objects of
/// 64 KiB and up, which the disk bandwidth limits, so large objects stay
/// at 64. Small objects use [`SMALL_OBJECT_SYNC_WORKERS`].
const MAX_SYNC_WORKERS: usize = 64;

/// Objects of at most this many bytes, header included, are small, and
/// their barriers may use the larger pool on Linux. It is the chunker's
/// minimum chunk size ([`crate::chunker::MIN_SIZE`]). A chunk object is
/// at least that many content bytes plus its header, so no chunk of a
/// large file but its last counts as small. A plain file counts as small
/// up to 16,374 bytes.
///
/// Measured on Linux/ext4 with adds of 2,000 files (median of 4 runs),
/// with a 256-worker pool for every object against the 64-worker pool:
/// files of 4 KiB and 16 KiB were 14% and 20% faster, and files of
/// 64 KiB and 256 KiB were level, within 0.2%.
const SMALL_OBJECT_BYTES: u64 = crate::chunker::MIN_SIZE as u64;

/// How many new small files a batch writes loose before it packs the rest. A
/// file whose blob the store already holds does not count.
///
/// A pack costs a fixed set of syncs and a read-back at seal, about 5 to 8 ms
/// on Linux/ext4, which the syncs and files it saves repay from about 35
/// files. Below this count a batch keeps the loose path and its cost is
/// unchanged; the first file past it pays that fixed cost, so the worst case
/// is a batch of one more file, which measured at most 8 ms over loose (adds
/// of 1 to 10,000 files of 1 to 4 KiB, median of 7 runs, against all-loose).
const SMALL_PACK_AFTER: usize = 64;

/// The data of `parts` when they are one canonical blob of at most
/// [`SMALL_OBJECT_BYTES`] serialized bytes: a prologue that names the data's
/// length, then the data. Anything else is not packed by the small-file
/// route.
fn small_blob<'a>(parts: &[&'a [u8]]) -> Option<&'a [u8]> {
    let [prologue, data] = parts else {
        return None;
    };
    let total = prologue.len().checked_add(data.len())?;
    if u64::try_from(total).ok()? > SMALL_OBJECT_BYTES {
        return None;
    }
    (crate::serialize::blob_prologue(data.len()).ok()?.as_slice() == *prologue).then_some(*data)
}

/// Worker cap for the barriers of small objects on Linux, before the
/// open-file limit (see [`small_object_sync_workers`]).
///
/// Measured on Linux/ext4 with 10k files of 1 KiB (median of 4 runs):
/// with 64 workers and serial renames, a clone took 1.04 s and an add
/// 0.91 s. With renames on a pool, 128 workers took 0.80 s and 0.64 s,
/// 256 took 0.72 s and 0.51 s, and 512 took 0.62 s and 0.51 s. 1,024
/// workers ran out of descriptors under the default soft limit of
/// 1,024. 256 takes most of the gain and holds at most a quarter of that
/// limit open.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // Linux-only cap; keep its documentation on every platform.
const SMALL_OBJECT_SYNC_WORKERS: usize = 256;

/// A checkpoint that took at least this many small objects renames
/// them on a pool (Linux only). It is one rename per thread of the pool;
/// below it, spawning the threads is estimated to cost more than the
/// renames save (not measured).
const PARALLEL_RENAME_MIN: usize = 64;

/// The worker cap for the barriers of small objects.
///
/// Each busy worker holds one open file, so the pool stays within a
/// quarter of the process's soft open-file limit (see
/// [`cap_for_soft_limit`]). The limit is read once per process. The cap
/// holds per batch, so a process that runs several batches at once can
/// hold that many files open for each. Off Linux, or when the limit
/// cannot be read, it is [`MAX_SYNC_WORKERS`].
fn small_object_sync_workers() -> usize {
    #[cfg(target_os = "linux")]
    {
        static CAP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        *CAP.get_or_init(|| soft_open_file_limit().map_or(MAX_SYNC_WORKERS, cap_for_soft_limit))
    }
    #[cfg(not(target_os = "linux"))]
    {
        MAX_SYNC_WORKERS
    }
}

/// A quarter of the soft open-file limit `soft`, held between
/// [`MAX_SYNC_WORKERS`] and [`SMALL_OBJECT_SYNC_WORKERS`].
#[cfg(any(target_os = "linux", test))]
fn cap_for_soft_limit(soft: u64) -> usize {
    usize::try_from(soft / 4)
        .unwrap_or(usize::MAX)
        .clamp(MAX_SYNC_WORKERS, SMALL_OBJECT_SYNC_WORKERS)
}

/// The process's soft limit on open files, `RLIM_INFINITY` (`u64::MAX`)
/// when there is none.
#[cfg(unix)]
pub(crate) fn soft_open_file_limit() -> Option<u64> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit(2)` writes one `struct rlimit` through its
    // pointer argument and reads no other memory. The pointer is to a
    // live, writable local of exactly that type, borrowed for the call.
    #[allow(unsafe_code)]
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) };
    (rc == 0).then_some(limit.rlim_cur)
}

/// Run `op(0..count)` across a pool of up to [`MAX_SYNC_WORKERS`] scoped
/// threads, joining them all before returning. Concurrency overlaps
/// per-item device latency (~ms per flush primitive on Apple SSDs) that
/// would otherwise serialise a batch; correctness only needs *all*
/// items complete before the caller proceeds, which the join
/// guarantees. Returns the first error observed, if any.
fn parallel_io(count: usize, op: impl Fn(usize) -> io::Result<()> + Sync) -> io::Result<()> {
    if count == 0 {
        return Ok(());
    }
    let workers = MAX_SYNC_WORKERS.min(count);
    if workers == 1 {
        return (0..count).try_for_each(op);
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut results: Vec<io::Result<()>> = Vec::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let next = &next;
                let op = &op;
                scope.spawn(move || -> io::Result<()> {
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if i >= count {
                            return Ok(());
                        }
                        op(i)?;
                    }
                })
            })
            .collect();
        for h in handles {
            results.push(h.join().expect("parallel io worker panicked"));
        }
    });
    results.into_iter().collect()
}

impl ObjectSink for WriteBatch<'_> {
    fn put(&self, bytes: &[u8]) -> StoreResult<Hash> {
        self.write(bytes)
    }

    fn put_parts(&self, parts: &[&[u8]]) -> StoreResult<Hash> {
        self.write_parts(parts)
    }

    fn put_chunk_parts(&self, parts: &[&[u8]], origin: ChunkOrigin<'_>) -> StoreResult<Hash> {
        if let Some(data) = small_blob(parts)
            && self.pack_guard().is_some()
            && let Ok(chunk) = HashedChunk::new(data)
        {
            return self.put_small_blob(&chunk.at(origin));
        }
        self.write_parts(parts)
    }

    fn put_hashed_chunk(&self, chunk: &HashedChunk<'_>) -> StoreResult<Hash> {
        WriteBatch::put_hashed_chunk(self, chunk)
    }

    fn chunker(&self) -> crate::chunker::Chunker {
        self.store.chunker()
    }

    fn orders_chunks(&self) -> bool {
        self.pack_guard().is_some()
    }

    fn chunk_buffers(&self) -> Option<&crate::chunker::ChunkBuffers> {
        Some(&self.chunk_buffers)
    }

    fn has(&self, h: &Hash) -> bool {
        self.is_staged(h) || self.pack_holds(h) || self.store.known_object(h)
    }

    fn checkpoint(&self) -> StoreResult<()> {
        WriteBatch::checkpoint(self)
    }
}

/// Sets a flag when dropped, unless it was disarmed first. A guard over a
/// step that must not be abandoned halfway, so a panic fails the batch like an
/// error does.
struct FailUnlessDisarmed<'a> {
    flag: &'a AtomicBool,
    armed: bool,
}

impl<'a> FailUnlessDisarmed<'a> {
    fn new(flag: &'a AtomicBool) -> Self {
        Self { flag, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for FailUnlessDisarmed<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.flag.store(true, Ordering::Relaxed);
        }
    }
}

/// Test doubles shared with other modules' sync-behaviour tests
/// (`pack.rs` asserts unpack costs one flush; later, `worktree.rs` and
/// `ops/diff.rs` assert their flush budgets).
#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// Every Syncer call, in order. `Rename` records the temp path so
    /// tests can pair a rename with the `Barrier` that staged it. The
    /// terminal device flush is recorded as `Full` so "full flush
    /// count" stays the single number the O(1) tests bound.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum Ev {
        Barrier(PathBuf),
        Full(PathBuf),
        Rename { tmp: PathBuf, dst: PathBuf },
        DirSync(PathBuf),
        DirBarrier(PathBuf),
    }

    /// Recording double: logs ordering, performs renames for real (so
    /// the store stays functional under test), skips actual flushes
    /// (they have no observable filesystem effect).
    #[derive(Debug, Default)]
    pub(crate) struct RecordingSyncer {
        events: Mutex<Vec<Ev>>,
        fail_barriers: std::sync::atomic::AtomicBool,
        fail_flushes: std::sync::atomic::AtomicBool,
        /// Writeouts that are durable on their own, as on Linux.
        durable_writeouts: std::sync::atomic::AtomicBool,
        /// Directories under a path prefix, with the device each one reports.
        devices: Mutex<Vec<(PathBuf, u64)>>,
        /// Renames still allowed to succeed; `None` allows every one.
        renames_left: Mutex<Option<usize>>,
        /// A directory to move after the next writeout, with its new name.
        move_after_writeout: Mutex<Option<(PathBuf, PathBuf)>>,
        /// Remove the anchor of the next flush once it has been recorded.
        remove_anchor_in_next_flush: std::sync::atomic::AtomicBool,
    }

    impl RecordingSyncer {
        pub(crate) fn events(&self) -> Vec<Ev> {
            self.events.lock().unwrap().clone()
        }

        /// Make every later [`Syncer::writeout`] call fail.
        pub(crate) fn fail_barriers(&self) {
            self.fail_barriers
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }

        /// Report writeouts as durable on their own, so a group flushes never.
        pub(crate) fn durable_writeouts(&self) {
            self.durable_writeouts
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }

        /// Report every directory under `prefix` as on device `device`.
        pub(crate) fn set_device(&self, prefix: &Path, device: u64) {
            self.devices
                .lock()
                .unwrap()
                .push((prefix.to_path_buf(), device));
        }

        /// Make every later [`Syncer::flush`] call fail, after it is recorded.
        pub(crate) fn fail_flushes(&self) {
            self.fail_flushes
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }

        /// Rename the directory `from` to `to` right after the next writeout
        /// of a file or a directory.
        pub(crate) fn move_after_writeout(&self, from: &Path, to: &Path) {
            *self.move_after_writeout.lock().unwrap() =
                Some((from.to_path_buf(), to.to_path_buf()));
        }

        /// Make the next [`Syncer::flush`] remove its anchor directory after
        /// it is recorded, and succeed: the open of a gone anchor does.
        pub(crate) fn remove_anchor_in_next_flush(&self) {
            self.remove_anchor_in_next_flush
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }

        fn run_move(&self) {
            if let Some((from, to)) = self.move_after_writeout.lock().unwrap().take() {
                fs::rename(from, to).unwrap();
            }
        }

        /// Let `n` more renames succeed, then fail every later one: a
        /// crash in the middle of the renames, seen from the store.
        pub(crate) fn fail_renames_after(&self, n: usize) {
            *self.renames_left.lock().unwrap() = Some(n);
        }
    }

    impl Syncer for RecordingSyncer {
        fn writeout(&self, _file: &File, path: &Path) -> io::Result<()> {
            if self.fail_barriers.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(io::Error::other("injected barrier failure"));
            }
            self.events
                .lock()
                .unwrap()
                .push(Ev::Barrier(path.to_path_buf()));
            self.run_move();
            Ok(())
        }

        fn full(&self, _file: &File, path: &Path) -> io::Result<()> {
            self.events
                .lock()
                .unwrap()
                .push(Ev::Full(path.to_path_buf()));
            Ok(())
        }

        fn rename(&self, tmp: TempPath, final_path: &Path) -> io::Result<()> {
            if let Some(left) = self.renames_left.lock().unwrap().as_mut() {
                if *left == 0 {
                    return Err(io::Error::other("injected rename failure"));
                }
                *left -= 1;
            }
            self.events.lock().unwrap().push(Ev::Rename {
                tmp: tmp.to_path_buf(),
                dst: final_path.to_path_buf(),
            });
            tmp.persist(final_path).map_err(|e| e.error)?;
            Ok(())
        }

        fn dir_sync(&self, dir: &Path) -> io::Result<()> {
            self.events
                .lock()
                .unwrap()
                .push(Ev::DirSync(dir.to_path_buf()));
            Ok(())
        }

        fn dir_writeout(&self, dir: &Path) -> io::Result<()> {
            self.events
                .lock()
                .unwrap()
                .push(Ev::DirBarrier(dir.to_path_buf()));
            self.run_move();
            Ok(())
        }

        fn flush(&self, anchor: &Path) -> io::Result<()> {
            self.events
                .lock()
                .unwrap()
                .push(Ev::Full(anchor.to_path_buf()));
            if self.fail_flushes.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(io::Error::other("injected flush failure"));
            }
            if self
                .remove_anchor_in_next_flush
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                fs::remove_dir(anchor).unwrap();
            }
            Ok(())
        }

        fn writeouts_need_flush(&self) -> bool {
            !self
                .durable_writeouts
                .load(std::sync::atomic::Ordering::SeqCst)
        }

        fn device_of_file(&self, file: &File, dir: &Path) -> Option<u64> {
            let devices = self.devices.lock().unwrap();
            match devices.iter().find(|(prefix, _)| dir.starts_with(prefix)) {
                Some((_, device)) => Some(*device),
                None => RealSyncer.device_of_file(file, dir),
            }
        }

        fn device_of(&self, dir: &Path) -> Option<u64> {
            let devices = self.devices.lock().unwrap();
            match devices.iter().find(|(prefix, _)| dir.starts_with(prefix)) {
                Some((_, device)) => Some(*device),
                None => RealSyncer.device_of(dir),
            }
        }

        fn rename_new(&self, tmp: TempPath, final_path: &Path) -> io::Result<bool> {
            self.events.lock().unwrap().push(Ev::Rename {
                tmp: tmp.to_path_buf(),
                dst: final_path.to_path_buf(),
            });
            match tmp.persist_noclobber(final_path) {
                Ok(()) => Ok(true),
                Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
                Err(e) => Err(e.error),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{Ev, RecordingSyncer};
    use super::*;
    use crate::hash;
    use proptest::prelude::*;
    use std::sync::Arc;
    use tempfile::TempDir;

    fn fresh_store() -> (TempDir, ObjectStore) {
        let dir = TempDir::new().expect("tempdir");
        let store =
            ObjectStore::init(&crate::layout::RepoLayout::single(dir.path())).expect("init");
        (dir, store)
    }

    /// The real syncer makes the full flushes the batch is pinned to: one for
    /// a file and one for the objects root, none for a store that is not there.
    #[cfg(feature = "fault-injection")]
    #[test]
    fn the_real_syncer_makes_counted_full_flushes() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("f");
        let file = File::create(&path).expect("create");
        let before = crate::fault::flushes();
        RealSyncer.full(&file, &path).expect("full");
        assert_eq!(crate::fault::flushes(), before + 1);
        #[cfg(unix)]
        {
            RealSyncer.flush(dir.path()).expect("device flush");
            assert_eq!(crate::fault::flushes(), before + 2);
            RealSyncer
                .flush(&dir.path().join("missing"))
                .expect("a store that is not there");
            assert_eq!(crate::fault::flushes(), before + 2);
        }
    }

    /// Store with a shared `RecordingSyncer` injected.
    fn recording_store() -> (TempDir, ObjectStore, Arc<RecordingSyncer>) {
        let (dir, mut store) = fresh_store();
        let rec = Arc::new(RecordingSyncer::default());
        store.set_syncer(rec.clone());
        (dir, store, rec)
    }

    /// Count object files (62-hex names) under `objects/`, recursively.
    fn object_file_count(store: &ObjectStore) -> usize {
        store.iter_object_hashes().unwrap().len()
    }

    /// Count ALL files under `objects/` including temp files.
    fn any_file_count(store: &ObjectStore) -> usize {
        fn walk(dir: &Path, n: &mut usize) {
            if let Ok(rd) = fs::read_dir(dir) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        walk(&p, n);
                    } else {
                        *n += 1;
                    }
                }
            }
        }
        let mut n = 0;
        walk(store.objects_root(), &mut n);
        n
    }

    // ---- Cycle 1: staging invisibility --------------------------------

    #[test]
    fn staged_object_is_invisible_until_commit() {
        let (dir, store) = fresh_store();
        let batch = store.batch();
        let h = batch.write(b"staged bytes").unwrap();

        // A second, independent handle must not see the object yet.
        let other = ObjectStore::open(&crate::layout::RepoLayout::single(dir.path())).unwrap();
        assert!(
            !other.contains(&h),
            "staged object must be invisible before commit"
        );
        assert!(other.read(&h).is_err());

        batch.commit().unwrap();
        assert!(other.contains(&h), "committed object must be visible");
        assert_eq!(other.read(&h).unwrap(), b"staged bytes");
    }

    #[test]
    fn checkpoint_publishes_staged_objects_and_keeps_the_batch_open() {
        let (dir, store) = fresh_store();
        let other = ObjectStore::open(&crate::layout::RepoLayout::single(dir.path())).unwrap();
        let batch = store.batch();
        let first = batch.write(b"before the checkpoint").unwrap();
        assert!(!other.contains(&first));

        batch.checkpoint().unwrap();
        assert!(other.contains(&first), "a checkpoint publishes");
        assert!(
            batch.inner.lock().unwrap().staged.is_empty(),
            "a checkpoint leaves nothing staged"
        );

        let second = batch.write(b"after the checkpoint").unwrap();
        assert!(!other.contains(&second), "later writes stage again");
        batch.commit().unwrap();
        assert!(other.contains(&second));
        assert_eq!(other.read(&first).unwrap(), b"before the checkpoint");
    }

    #[test]
    fn checkpoints_bound_the_staged_set_and_cost_two_flushes_each() {
        let (_dir, store, rec) = recording_store();
        let batch = store.batch();
        let mut most_staged = 0;
        for i in 0u32..40 {
            batch
                .write(format!("windowed object {i}").as_bytes())
                .unwrap();
            most_staged = most_staged.max(batch.inner.lock().unwrap().staged.len());
            if (i + 1) % 10 == 0 {
                batch.checkpoint().unwrap();
            }
        }
        batch.commit().unwrap();
        assert_eq!(most_staged, 10, "no more than one window stays staged");
        assert_eq!(object_file_count(&store), 40);
        let fulls = rec
            .events()
            .iter()
            .filter(|e| matches!(e, Ev::Full(_)))
            .count();
        // Four windows, each with a data flush and a terminal flush, and a
        // final commit that stages nothing.
        assert_eq!(fulls, 8);
    }

    #[test]
    fn checkpoint_beside_concurrent_writers_loses_no_object() {
        let (_dir, store) = fresh_store();
        let batch = store.batch();
        let hashes = std::thread::scope(|scope| {
            let writers: Vec<_> = (0..4u32)
                .map(|t| {
                    let batch = &batch;
                    scope.spawn(move || {
                        (0..50u32)
                            .map(|i| {
                                batch
                                    .write(format!("writer {t} object {i}").as_bytes())
                                    .unwrap()
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            // Checkpoint until every writer is done, so the two overlap.
            while writers.iter().any(|w| !w.is_finished()) {
                batch.checkpoint().unwrap();
            }
            writers
                .into_iter()
                .flat_map(|w| w.join().unwrap())
                .collect::<Vec<_>>()
        });
        batch.commit().unwrap();
        for h in &hashes {
            store.read(h).unwrap();
        }
        assert_eq!(object_file_count(&store), 200);
    }

    #[test]
    fn batch_contains_sees_staged_and_disk() {
        let (_dir, store) = fresh_store();
        let on_disk = store.write(b"already stored").unwrap();
        let batch = store.batch();
        let staged = batch.write(b"only staged").unwrap();

        assert!(batch.contains(&on_disk), "must see on-disk objects");
        assert!(batch.contains(&staged), "must see its own staged objects");
        let phony = hash::hash(b"never written");
        assert!(!batch.contains(&phony));
    }

    #[test]
    fn dropped_batch_leaves_no_tmp_files_and_no_objects() {
        let (_dir, store) = fresh_store();
        {
            let batch = store.batch();
            batch.write(b"abort me 1").unwrap();
            batch.write(b"abort me 2").unwrap();
            batch.write(b"abort me 3").unwrap();
            // dropped without commit
        }
        assert_eq!(object_file_count(&store), 0, "no objects may be visible");
        assert_eq!(
            any_file_count(&store),
            0,
            "no temp files may leak from an aborted batch"
        );
    }

    // ---- Cycle 2: flush ordering (the O(1) proof) ----------------------

    fn fifty_distinct_objects() -> Vec<Vec<u8>> {
        distinct_objects(50)
    }

    fn distinct_objects(count: u32) -> Vec<Vec<u8>> {
        (0..count)
            .map(|i| format!("object #{i}").into_bytes())
            .collect()
    }

    /// Object counts for the ordering tests: one batch below
    /// `PARALLEL_RENAME_MIN`, which renames serially, and one above it,
    /// which renames on a pool on Linux.
    const ORDERING_COUNTS: [u32; 2] = [50, 300];

    #[test]
    fn batch_commit_full_flush_count_is_constant() {
        // The O(1) proof: a committed batch costs exactly TWO full
        // flushes — one covering staged file data (pre-rename), one
        // terminal device flush covering the dirent updates —
        // regardless of how many objects it stages.
        for count in [3usize, 50] {
            let (_dir, store, rec) = recording_store();
            let batch = store.batch();
            for bytes in fifty_distinct_objects().into_iter().take(count) {
                batch.write(&bytes).unwrap();
            }
            // Duplicates must not add flushes either.
            batch.write(b"object 0").unwrap();
            batch.commit().unwrap();

            let fulls = rec
                .events()
                .iter()
                .filter(|e| matches!(e, Ev::Full(_)))
                .count();
            assert_eq!(
                fulls, 2,
                "a {count}-object batch must cost exactly two full flushes"
            );
        }
    }

    #[test]
    fn every_rename_is_preceded_by_its_barrier_and_the_full_flush() {
        for count in ORDERING_COUNTS {
            assert_renames_follow_barriers_and_full_flush(count);
        }
    }

    #[test]
    fn object_writes_use_short_sibling_temp_names() {
        let (_dir, store, rec) = recording_store();
        store.write(b"single object").unwrap();
        let batch = store.batch();
        batch.write(b"batched object").unwrap();
        batch.commit().unwrap();

        let mut renames = 0;
        for event in rec.events() {
            if let Ev::Rename { tmp, dst } = event {
                assert_eq!(tmp.parent(), dst.parent());
                assert!(
                    tmp.file_name()
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .starts_with(".kit.tmp.")
                );
                renames += 1;
            }
        }
        assert_eq!(renames, 2);
    }

    fn assert_renames_follow_barriers_and_full_flush(count: u32) {
        let (_dir, store, rec) = recording_store();
        let batch = store.batch();
        for bytes in distinct_objects(count) {
            batch.write(&bytes).unwrap();
        }
        batch.commit().unwrap();

        let evs = rec.events();
        let full_pos = evs
            .iter()
            .position(|e| matches!(e, Ev::Full(_)))
            .expect("one full flush");
        // Every barrier must complete before the full flush is issued —
        // the flush only covers writes the barriers pushed ahead of it.
        let last_barrier = evs
            .iter()
            .rposition(|e| matches!(e, Ev::Barrier(_)))
            .expect("barriers recorded");
        assert!(
            last_barrier < full_pos,
            "all barriers (last at {last_barrier}) must precede the full flush at {full_pos}"
        );
        for (i, ev) in evs.iter().enumerate() {
            if let Ev::Rename { tmp, .. } = ev {
                assert!(
                    i > full_pos,
                    "rename at {i} must come after the full flush at {full_pos}"
                );
                let barrier_pos = evs
                    .iter()
                    .position(|e| matches!(e, Ev::Barrier(p) if p == tmp))
                    .unwrap_or_else(|| panic!("no barrier recorded for {}", tmp.display()));
                assert!(
                    barrier_pos < i,
                    "barrier for {} must precede its rename",
                    tmp.display()
                );
            }
        }
    }

    #[test]
    fn dir_syncs_come_after_all_renames_and_are_deduped() {
        for count in ORDERING_COUNTS {
            assert_dir_syncs_follow_renames(count);
        }
    }

    fn assert_dir_syncs_follow_renames(count: u32) {
        let (_dir, store, rec) = recording_store();
        let batch = store.batch();
        let mut shards = HashSet::new();
        for bytes in distinct_objects(count) {
            let h = batch.write(&bytes).unwrap();
            shards.insert(store.path_for(&h).parent().unwrap().to_path_buf());
        }
        batch.commit().unwrap();

        let evs = rec.events();
        let last_rename = evs
            .iter()
            .rposition(|e| matches!(e, Ev::Rename { .. }))
            .expect("renames recorded");
        let dir_writeouts: Vec<(usize, &PathBuf)> = evs
            .iter()
            .enumerate()
            .filter_map(|(i, e)| match e {
                Ev::DirBarrier(p) => Some((i, p)),
                _ => None,
            })
            .collect();

        let synced: HashSet<PathBuf> = dir_writeouts.iter().map(|(_, p)| (*p).clone()).collect();
        assert_eq!(
            dir_writeouts.len(),
            synced.len(),
            "each shard dir must be flushed exactly once"
        );
        assert_eq!(synced, shards, "exactly the touched shards are flushed");
        for (i, p) in &dir_writeouts {
            assert!(
                *i > last_rename,
                "dir barrier of {} at {i} must come after the last rename at {last_rename}",
                p.display()
            );
        }
        // The terminal device flush makes the dirent barriers durable —
        // it must be the last sync event of the batch.
        let last_full = evs
            .iter()
            .rposition(|e| matches!(e, Ev::Full(_)))
            .expect("device flush recorded");
        let last_dir_writeout = dir_writeouts.last().expect("dir barriers recorded").0;
        assert!(
            last_full > last_dir_writeout,
            "device flush at {last_full} must follow the last dir barrier at {last_dir_writeout}"
        );
    }

    #[test]
    fn dedup_hit_still_dir_syncs_at_commit() {
        let (_dir, store, rec) = recording_store();
        // Pre-store the object (e.g. another process raced us there).
        let h = store.write(b"already present").unwrap();
        let shard = store.path_for(&h).parent().unwrap().to_path_buf();

        let batch = store.batch();
        let h2 = batch.write(b"already present").unwrap();
        assert_eq!(h, h2);
        let before = rec.events().len();
        batch.commit().unwrap();

        let evs = rec.events()[before..].to_vec();
        assert!(
            !evs.iter().any(|e| matches!(e, Ev::Rename { .. })),
            "dedup hit must not stage or rename anything"
        );
        assert!(
            evs.contains(&Ev::DirBarrier(shard)),
            "commit must still flush the dedup-hit shard dir: its dirent \
             may not be durable yet and we are about to reference it"
        );
        assert!(
            matches!(evs.last(), Some(Ev::Full(_))),
            "the dir barrier needs a trailing device flush to be durable"
        );
    }

    #[test]
    fn per_object_batch_flushes_a_reused_loose_shard() {
        let (_dir, store, recorder) = recording_store();
        let bytes = b"already present";
        let id = store.write(bytes).unwrap();
        let start = recorder.events().len();

        let batch = store.batch_with_policy(SyncPolicy::PerObject);
        assert_eq!(batch.write(bytes).unwrap(), id);
        batch.commit().unwrap();

        let shard = store.path_for(&id).parent().unwrap().to_path_buf();
        assert_eq!(
            recorder.events()[start..],
            [
                Ev::DirBarrier(shard),
                Ev::Full(store.objects_root().to_path_buf())
            ]
        );
    }

    #[test]
    fn sync_policy_per_object_matches_write_event_pattern() {
        // Write pattern = ObjectStore::write: Full(tmp), Rename, DirSync
        // per object, in that order, objects visible immediately.
        let (_dir, store, rec) = recording_store();
        let write_h = store.write(b"write path").unwrap();
        let written: Vec<Ev> = rec.events();

        let batch = store.batch_with_policy(SyncPolicy::PerObject);
        let h = batch.write(b"per object path").unwrap();
        assert!(
            store.contains(&h),
            "PerObject writes must be visible immediately, pre-commit"
        );
        let per_object: Vec<Ev> = rec.events()[written.len()..].to_vec();

        let kinds = |evs: &[Ev]| -> Vec<u8> {
            evs.iter()
                .map(|e| match e {
                    Ev::Barrier(_) => 0u8,
                    Ev::Full(_) => 1,
                    Ev::Rename { .. } => 2,
                    Ev::DirSync(_) => 3,
                    Ev::DirBarrier(_) => 4,
                })
                .collect()
        };
        assert_eq!(
            kinds(&per_object),
            kinds(&written),
            "PerObject batch must reproduce the per-write sync pattern"
        );
        // commit() of a PerObject batch is a no-op.
        let before = rec.events().len();
        batch.commit().unwrap();
        assert_eq!(rec.events().len(), before);
        let _ = write_h;
    }

    #[test]
    fn barriers_start_before_commit() {
        // Barriers are issued in the background as files are staged, so
        // their device latency overlaps the caller's work. Every staged
        // file must get its barrier without commit() being called.
        let (_dir, store, rec) = recording_store();
        let batch = store.batch();
        for bytes in fifty_distinct_objects() {
            batch.write(&bytes).unwrap();
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let barriers = || {
            rec.events()
                .iter()
                .filter(|e| matches!(e, Ev::Barrier(_)))
                .count()
        };
        while barriers() < 50 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(
            barriers(),
            50,
            "every staged file is barriered before commit"
        );
        assert!(
            !rec.events()
                .iter()
                .any(|e| matches!(e, Ev::Full(_) | Ev::Rename { .. })),
            "nothing is flushed or published before commit"
        );
        batch.commit().unwrap();
        let barriers_after = barriers();
        assert_eq!(barriers_after, 50, "commit must not barrier a file twice");
    }

    #[test]
    fn barrier_failure_fails_commit_and_publishes_nothing() {
        let (_dir, store, rec) = recording_store();
        rec.fail_barriers();
        let batch = store.batch();
        let hashes: Vec<Hash> = fifty_distinct_objects()
            .iter()
            .map(|b| batch.write(b).unwrap())
            .collect();
        assert!(
            batch.commit().is_err(),
            "a failed barrier must fail the commit"
        );
        assert!(
            hashes.iter().all(|h| !store.contains(h)),
            "no object may become visible after a failed barrier"
        );
        assert!(
            !rec.events().iter().any(|e| matches!(e, Ev::Rename { .. })),
            "nothing is renamed into place"
        );
        assert_eq!(any_file_count(&store), 0, "temp files are cleaned up");
    }

    #[test]
    fn a_failed_checkpoint_fails_the_batch_for_good() {
        let (_dir, store, rec) = recording_store();
        rec.fail_barriers();
        let batch = store.batch();
        let first = batch.write(b"staged before the failure").unwrap();
        assert!(batch.checkpoint().is_err());
        assert!(!store.contains(&first), "nothing becomes visible");
        // Later calls cannot hide the loss of the objects the failed
        // checkpoint took.
        assert!(batch.write(b"staged after the failure").is_err());
        assert!(batch.checkpoint().is_err());
        assert!(batch.commit().is_err());
        assert!(
            !rec.events().iter().any(|e| matches!(e, Ev::Rename { .. })),
            "nothing is renamed into place"
        );
    }

    /// Syncer whose barriers block while its gate is closed, so tests can
    /// hold barrier workers busy. Counts barriers started and finished.
    #[derive(Debug, Default)]
    struct GatedSyncer {
        closed: Mutex<bool>,
        opened: Condvar,
        started: std::sync::atomic::AtomicUsize,
        finished: std::sync::atomic::AtomicUsize,
    }

    impl GatedSyncer {
        fn set_closed(&self, closed: bool) {
            *self.closed.lock().unwrap() = closed;
            self.opened.notify_all();
        }

        fn started(&self) -> usize {
            self.started.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn finished(&self) -> usize {
            self.finished.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl Syncer for GatedSyncer {
        fn writeouts_need_flush(&self) -> bool {
            true
        }

        fn writeout(&self, _file: &File, _path: &Path) -> io::Result<()> {
            self.started
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut closed = self.closed.lock().unwrap();
            while *closed {
                closed = self.opened.wait(closed).unwrap();
            }
            self.finished
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        fn full(&self, _file: &File, _path: &Path) -> io::Result<()> {
            Ok(())
        }

        fn rename(&self, tmp: TempPath, final_path: &Path) -> io::Result<()> {
            tmp.persist(final_path).map_err(|e| e.error)?;
            Ok(())
        }

        fn dir_sync(&self, _dir: &Path) -> io::Result<()> {
            Ok(())
        }

        fn dir_writeout(&self, _dir: &Path) -> io::Result<()> {
            Ok(())
        }

        fn flush(&self, _anchor: &Path) -> io::Result<()> {
            Ok(())
        }
    }

    /// Poll `done` for up to ten seconds. Returns whether it became true.
    fn wait_for(done: impl Fn() -> bool) -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !done() {
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        true
    }

    /// `count` empty files in `dir`, for barriers to open.
    fn staged_files(dir: &Path, count: usize) -> Vec<PathBuf> {
        (0..count)
            .map(|i| {
                let path = dir.join(format!("staged-{i}"));
                File::create(&path).unwrap();
                path
            })
            .collect()
    }

    #[test]
    fn barrier_pool_never_exceeds_worker_cap() {
        // With every barrier blocked, each queued file finds no idle
        // worker and asks for a new one. The pool stops at the cap.
        let dir = TempDir::new().unwrap();
        let syncer = Arc::new(GatedSyncer::default());
        syncer.set_closed(true);
        let early = EarlyBarriers::new(syncer.clone());
        let count = MAX_SYNC_WORKERS + 16;
        for path in staged_files(dir.path(), count) {
            early.submit(path, false);
        }
        let spawned = early.workers.lock().unwrap().len();
        let all_busy = wait_for(|| syncer.started() >= spawned);
        syncer.set_closed(false);
        assert_eq!(spawned, MAX_SYNC_WORKERS);
        assert!(all_busy, "every worker took a file");
        assert!(early.quiesce().unwrap().is_empty());
        assert_eq!(syncer.finished(), count, "every file got its barrier");
    }

    #[test]
    fn small_object_barriers_grow_the_pool_to_the_small_cap() {
        // On Linux a small object's barrier may spawn workers past
        // MAX_SYNC_WORKERS, up to the small-object cap; elsewhere the two
        // caps are equal.
        let dir = TempDir::new().unwrap();
        let syncer = Arc::new(GatedSyncer::default());
        syncer.set_closed(true);
        let early = EarlyBarriers::new(syncer.clone());
        let cap = small_object_sync_workers();
        let count = cap + 16;
        for path in staged_files(dir.path(), count) {
            early.submit(path, true);
        }
        let spawned = early.workers.lock().unwrap().len();
        let all_busy = wait_for(|| syncer.started() >= spawned);
        syncer.set_closed(false);
        assert_eq!(spawned, cap);
        assert!(all_busy, "every worker took a file");
        assert!(early.quiesce().unwrap().is_empty());
        assert_eq!(syncer.finished(), count, "every file got its barrier");
        assert!((MAX_SYNC_WORKERS..=SMALL_OBJECT_SYNC_WORKERS).contains(&cap));
        if !cfg!(target_os = "linux") {
            assert_eq!(cap, MAX_SYNC_WORKERS);
        }
    }

    #[test]
    fn a_large_object_barrier_does_not_grow_the_pool_past_the_default_cap() {
        // Workers spawned for small objects stay, but a large object
        // never adds one past MAX_SYNC_WORKERS.
        let dir = TempDir::new().unwrap();
        let syncer = Arc::new(GatedSyncer::default());
        syncer.set_closed(true);
        let early = EarlyBarriers::new(syncer.clone());
        for path in staged_files(dir.path(), MAX_SYNC_WORKERS + 8) {
            early.submit(path, false);
        }
        let spawned = early.workers.lock().unwrap().len();
        syncer.set_closed(false);
        assert_eq!(spawned, MAX_SYNC_WORKERS);
        assert!(early.quiesce().unwrap().is_empty());
    }

    #[test]
    fn small_object_cap_is_a_quarter_of_the_open_file_limit() {
        assert_eq!(cap_for_soft_limit(0), MAX_SYNC_WORKERS);
        assert_eq!(cap_for_soft_limit(256), MAX_SYNC_WORKERS);
        assert_eq!(cap_for_soft_limit(600), 150);
        assert_eq!(cap_for_soft_limit(1024), SMALL_OBJECT_SYNC_WORKERS);
        assert_eq!(cap_for_soft_limit(u64::MAX), SMALL_OBJECT_SYNC_WORKERS);
    }

    #[cfg(unix)]
    #[test]
    fn the_open_file_limit_reads() {
        assert!(soft_open_file_limit().is_some_and(|soft| soft > 0));
    }

    #[test]
    fn only_a_batch_of_many_small_objects_renames_on_a_pool() {
        assert!(!parallel_renames(0));
        assert!(!parallel_renames(PARALLEL_RENAME_MIN - 1));
        assert_eq!(
            parallel_renames(PARALLEL_RENAME_MIN),
            cfg!(target_os = "linux")
        );

        // Objects above SMALL_OBJECT_BYTES (the chunks of a large file)
        // do not count toward the threshold.
        let (_dir, store) = fresh_store();
        let batch = store.batch();
        let big = usize::try_from(SMALL_OBJECT_BYTES).unwrap() + 1;
        for i in 0u8..3 {
            batch.write(&vec![i; big]).unwrap();
        }
        let at_limit = usize::try_from(SMALL_OBJECT_BYTES).unwrap();
        batch.write(&vec![7u8; at_limit]).unwrap();
        batch.write(b"small").unwrap();
        assert_eq!(batch.inner.lock().unwrap().small_staged, 2);
        batch.checkpoint().unwrap();
        assert_eq!(
            batch.inner.lock().unwrap().small_staged,
            0,
            "a checkpoint resets the count"
        );
        batch.commit().unwrap();
    }

    #[test]
    fn a_failure_in_the_middle_of_the_renames_publishes_only_durable_objects() {
        // A crash during the renames, injected as a rename failure after
        // 100 of 300: the batch has already flushed every staged file, so
        // each object that became visible reads back and passes the hash
        // check. No directory flush and no device flush follow, the
        // commit fails, so the caller writes no ref, and the files no
        // worker renamed are unlinked.
        let (_dir, store, rec) = recording_store();
        rec.fail_renames_after(100);
        let batch = store.batch();
        let objects = distinct_objects(300);
        let hashes: Vec<Hash> = objects.iter().map(|b| batch.write(b).unwrap()).collect();
        assert!(batch.commit().is_err(), "a failed rename fails the commit");

        let evs = rec.events();
        let full_pos = evs
            .iter()
            .position(|e| matches!(e, Ev::Full(_)))
            .expect("the data flush ran before the renames");
        let renames: Vec<usize> = evs
            .iter()
            .enumerate()
            .filter_map(|(i, e)| matches!(e, Ev::Rename { .. }).then_some(i))
            .collect();
        assert_eq!(renames.len(), 100);
        assert!(renames.iter().all(|&i| i > full_pos));
        assert_eq!(
            evs.iter().filter(|e| matches!(e, Ev::Full(_))).count(),
            1,
            "no terminal device flush after a failed rename"
        );
        assert!(!evs.iter().any(|e| matches!(e, Ev::DirBarrier(_))));

        let visible: Vec<(&Hash, &Vec<u8>)> = hashes
            .iter()
            .zip(&objects)
            .filter(|(h, _)| store.contains(h))
            .collect();
        assert_eq!(visible.len(), 100);
        for (h, bytes) in visible {
            assert_eq!(
                &store.read(h).unwrap(),
                bytes,
                "a visible object reads back"
            );
        }
        assert_eq!(any_file_count(&store), 100, "no temp file is left behind");
    }

    /// Syncer whose first rename fails at once and whose later renames
    /// each take 100 ms, so a pool that kept renaming after the failure
    /// would rename far more files than it has workers.
    #[derive(Debug, Default)]
    struct FirstRenameFails {
        calls: std::sync::atomic::AtomicUsize,
    }

    impl Syncer for FirstRenameFails {
        fn writeouts_need_flush(&self) -> bool {
            true
        }

        fn writeout(&self, _file: &File, _path: &Path) -> io::Result<()> {
            Ok(())
        }

        fn full(&self, _file: &File, _path: &Path) -> io::Result<()> {
            Ok(())
        }

        fn rename(&self, tmp: TempPath, final_path: &Path) -> io::Result<()> {
            if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                return Err(io::Error::other("injected rename failure"));
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            tmp.persist(final_path).map_err(|e| e.error)?;
            Ok(())
        }

        fn dir_sync(&self, _dir: &Path) -> io::Result<()> {
            Ok(())
        }

        fn dir_writeout(&self, _dir: &Path) -> io::Result<()> {
            Ok(())
        }

        fn flush(&self, _anchor: &Path) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_failed_rename_stops_the_renames_that_have_not_started() {
        // As in the serial loop, no worker takes a file after a rename
        // fails. Only renames already in flight finish: about one per
        // other worker. The bound allows a second round in case the
        // failing worker stalls before it sets the stop. Without the
        // stop, the pool would rename all but one of the 300 files.
        let (_dir, mut store) = fresh_store();
        let syncer = Arc::new(FirstRenameFails::default());
        store.set_syncer(syncer.clone());
        let batch = store.batch();
        let objects = distinct_objects(300);
        let hashes: Vec<Hash> = objects.iter().map(|b| batch.write(b).unwrap()).collect();
        assert!(batch.commit().is_err(), "a failed rename fails the commit");

        let visible: Vec<(&Hash, &Vec<u8>)> = hashes
            .iter()
            .zip(&objects)
            .filter(|(h, _)| store.contains(h))
            .collect();
        assert!(
            visible.len() < 2 * MAX_SYNC_WORKERS,
            "{} files renamed after the first rename failed",
            visible.len()
        );
        for (h, bytes) in &visible {
            assert_eq!(&store.read(h).unwrap(), *bytes);
        }
        assert_eq!(
            any_file_count(&store),
            visible.len(),
            "no temp file is left"
        );
    }

    #[test]
    fn woken_worker_is_no_longer_counted_idle() {
        // A worker that wakes for a file and blocks on its barrier is
        // busy. The next file must get a new worker instead of waiting
        // behind the busy one.
        let dir = TempDir::new().unwrap();
        let files = staged_files(dir.path(), 3);
        let syncer = Arc::new(GatedSyncer::default());
        let early = EarlyBarriers::new(syncer.clone());
        early.submit(files[0].clone(), false);
        assert!(wait_for(|| early.shared.state.lock().unwrap().idle == 1));
        syncer.set_closed(true);
        early.submit(files[1].clone(), false);
        assert!(wait_for(|| syncer.started() == 2));
        early.submit(files[2].clone(), false);
        let workers = early.workers.lock().unwrap().len();
        let overlapped = wait_for(|| syncer.started() == 3);
        syncer.set_closed(false);
        assert_eq!(workers, 2, "a second worker is spawned");
        assert!(overlapped, "the third barrier runs beside the blocked one");
        assert!(early.quiesce().unwrap().is_empty());
        assert_eq!(syncer.finished(), 3);
    }

    #[test]
    fn dropped_batch_waits_for_in_flight_barriers() {
        // An aborted batch joins its barrier workers before it returns,
        // so no worker still holds a temp file once it is unlinked.
        let (_dir, mut store) = fresh_store();
        let syncer = Arc::new(GatedSyncer::default());
        store.set_syncer(syncer.clone());
        syncer.set_closed(true);
        let batch = store.batch();
        batch.write(b"in flight at drop").unwrap();
        assert!(wait_for(|| syncer.started() == 1));
        let opener = {
            let syncer = syncer.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(100));
                syncer.set_closed(false);
            })
        };
        drop(batch);
        let finished = syncer.finished();
        opener.join().unwrap();
        assert_eq!(finished, 1, "drop returned before the barrier finished");
        assert_eq!(any_file_count(&store), 0, "temp files are cleaned up");
    }

    // ---- Cycle 3: equivalence & limits ---------------------------------

    #[test]
    fn idempotent_duplicate_writes_in_one_batch_stage_once() {
        let (_dir, store, rec) = recording_store();
        let batch = store.batch();
        let h1 = batch.write(b"twice staged").unwrap();
        let h2 = batch.write(b"twice staged").unwrap();
        assert_eq!(h1, h2);
        batch.commit().unwrap();

        let evs = rec.events();
        let barriers = evs.iter().filter(|e| matches!(e, Ev::Barrier(_))).count();
        let renames = evs
            .iter()
            .filter(|e| matches!(e, Ev::Rename { .. }))
            .count();
        assert_eq!(barriers, 1, "duplicate must not re-stage");
        assert_eq!(renames, 1, "duplicate must not re-rename");
    }

    #[test]
    fn batch_write_rejects_oversize() {
        // Mirrors store::tests::write_rejects_oversize: a REAL cap+1
        // body (lazily mapped zero pages via `alloc_zeroed`, so no RSS
        // cost) must be refused by the batch's size guard before any
        // hashing or staging.
        let (_dir, store) = fresh_store();
        let batch = store.batch();
        let oversize = vec![0u8; MAX_RAW_OBJECT_SIZE + 1];
        let err = batch.write(&oversize).unwrap_err();
        assert!(matches!(err, StoreError::ObjectTooLarge), "got {err:?}");
        drop(oversize);
        // The batch stays usable after the rejection.
        let h = batch.write(&[0u8; 16]).unwrap();
        batch.commit().unwrap();
        assert!(store.contains(&h));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn fetched_loose_entries_can_stage_concurrently() {
        let workers = std::thread::available_parallelism().unwrap().get();
        if workers < 2 {
            return;
        }
        let (_dir, store, _recorder) = recording_store();
        let batch = store.batch();
        let entries: Vec<_> = (0..workers * 8).map(usize::to_le_bytes).collect();
        let arrived = Mutex::new(0);
        let wake = std::sync::Condvar::new();
        batch
            .stage_fetched(&entries, |bytes| {
                if *bytes == entries[0] || *bytes == entries[8] {
                    let mut count = arrived.lock().unwrap();
                    *count += 1;
                    wake.notify_all();
                    let (count, _) = wake
                        .wait_timeout_while(count, std::time::Duration::from_secs(5), |n| *n < 2)
                        .unwrap();
                    assert_eq!(*count, 2, "both staging workers must reach the gate");
                }
                Ok(bytes.to_vec())
            })
            .unwrap();
        batch.commit().unwrap();
        for bytes in entries {
            assert_eq!(store.read(&hash::hash(&bytes)).unwrap(), bytes);
        }
    }

    #[test]
    fn a_fetched_loose_write_checks_the_size_limit_before_staging() {
        let (_dir, store, recorder) = recording_store();
        let batch = store.batch();
        batch.write(b"staged").unwrap();
        recorder.fail_renames_after(0);
        assert!(batch.checkpoint().is_err());

        // A failed batch lets the test reach the staging gate without writing a GiB.
        let padded = vec![0u8; MAX_RAW_OBJECT_SIZE + 1];
        assert!(matches!(
            batch.write_fetched(&padded[..MAX_RAW_OBJECT_SIZE]),
            Err(StoreError::Io(_))
        ));
        assert!(matches!(
            batch.write_fetched(&padded),
            Err(StoreError::ObjectTooLarge)
        ));
    }

    #[test]
    fn sync_shards_barriers_each_shard_once_then_flushes_the_device() {
        let dir = TempDir::new().unwrap();
        let mut store =
            ObjectStore::init_loose(&crate::layout::RepoLayout::single(dir.path())).unwrap();
        let rec = Arc::new(RecordingSyncer::default());
        store.set_syncer(rec.clone());
        let root = store.objects_root().to_path_buf();

        store.sync_shards([0xab, 0x01, 0xab]).unwrap();

        // The barriers run concurrently, so they may record in any order.
        let mut evs = rec.events();
        assert_eq!(evs.pop(), Some(Ev::Full(root.clone())));
        evs.sort_by_key(|e| format!("{e:?}"));
        assert_eq!(
            evs,
            [
                Ev::DirBarrier(root.join("01")),
                Ev::DirBarrier(root.join("ab")),
            ]
        );
        store.sync_shards([]).unwrap();
        assert_eq!(rec.events().len(), 3, "no shards, no flush");
    }

    #[test]
    fn sync_shards_barriers_the_pack_directory_for_a_packed_store() {
        let (_dir, store, rec) = recording_store();
        store.try_activate_local_packs().unwrap();
        let root = store.objects_root();

        store.sync_shards([]).unwrap();
        assert!(rec.events().is_empty());
        store.sync_shards([0xab]).unwrap();
        let mut events = rec.events();
        assert_eq!(events.pop(), Some(Ev::Full(root.to_path_buf())));
        events.sort_by_key(|event| format!("{event:?}"));
        assert_eq!(
            events,
            [
                Ev::DirBarrier(root.join("ab")),
                Ev::DirBarrier(root.join("pack")),
            ]
        );
    }

    fn publish_blob(store: &ObjectStore, data: &[u8]) -> (Hash, Vec<u8>) {
        let bytes =
            crate::serialize::serialize(&crate::object::Object::Blob(crate::object::Blob {
                data: data.to_vec(),
            }))
            .unwrap();
        let guard = store.prune_guard().unwrap();
        let mut pack = crate::store::LocalPackWriter::new(store, &guard).unwrap();
        let id = pack.write(&bytes).unwrap();
        pack.publish().unwrap();
        (id, bytes)
    }

    #[test]
    fn packed_reuse_flushes_the_pack_directory_before_publishing_a_ref() {
        for policy in [SyncPolicy::Batch, SyncPolicy::PerObject] {
            let (dir, publisher) = fresh_store();
            let layout = crate::layout::RepoLayout::single(dir.path());
            publisher.try_activate_local_packs().unwrap();
            let mut writer = ObjectStore::open(&layout).unwrap();
            let recorder = Arc::new(RecordingSyncer::default());
            writer.set_syncer(recorder.clone());

            let (id, bytes) = publish_blob(&publisher, b"published from another store");
            let batch = writer.batch_with_policy(policy);
            assert_eq!(batch.write(&bytes).unwrap(), id);
            batch.commit().unwrap();

            let root = writer.objects_root();
            let mut events = recorder.events();
            assert_eq!(events.pop(), Some(Ev::Full(root.to_path_buf())));
            assert!(events.contains(&Ev::DirBarrier(root.join("pack"))));
            assert!(events.contains(&Ev::DirBarrier(root.to_path_buf())));
            assert!(!writer.path_for(&id).exists());
            crate::refs::write_ref(&layout, "main", &id).unwrap();

            let start = recorder.events().len();
            let next = writer.batch_with_policy(policy);
            assert_eq!(next.write(&bytes).unwrap(), id);
            next.commit().unwrap();
            assert_eq!(
                recorder.events()[start..],
                [
                    Ev::DirBarrier(root.join("pack")),
                    Ev::Full(root.to_path_buf())
                ]
            );
        }
    }

    #[test]
    fn packed_reuse_discovers_once_per_batch() {
        let (dir, publisher) = fresh_store();
        let layout = crate::layout::RepoLayout::single(dir.path());
        publisher.try_activate_local_packs().unwrap();
        let (_, first) = publish_blob(&publisher, b"present for discovery");
        let writer = ObjectStore::open(&layout).unwrap();
        let batch = writer.batch();
        let first_id = batch.write(&first).unwrap();
        let exclusive = File::open(layout.format_file()).unwrap();
        assert!(exclusive.try_lock().is_err());

        let (second_id, second) = publish_blob(&publisher, b"published after discovery");
        assert_eq!(batch.write(&second).unwrap(), second_id);
        batch.commit().unwrap();
        exclusive.try_lock().unwrap();
        drop(exclusive);
        assert!(!writer.path_for(&first_id).exists());
        assert!(writer.path_for(&second_id).exists());

        fs::remove_file(writer.path_for(&second_id)).unwrap();
        let next = writer.batch();
        assert_eq!(next.write(&second).unwrap(), second_id);
        next.commit().unwrap();
        assert!(!writer.path_for(&second_id).exists());
    }

    #[test]
    fn packed_reuse_requires_exact_serialized_length() {
        let (_dir, store) = fresh_store();
        store.try_activate_local_packs().unwrap();
        let (id, bytes) = publish_blob(&store, b"length match");
        let (_guard, catalog) = store.discover_write_packs().unwrap();
        let size = bytes.len() as u64;
        let mut absent = id;
        absent[0] ^= 1;
        assert!(catalog.may_contain(&id));
        assert!(!catalog.may_contain(&absent));

        assert!(store.has_packed_size(&catalog, &id, size));
        assert!(!store.has_packed_size(&catalog, &id, size - 1));
        assert!(!store.has_packed_size(&catalog, &id, size + 1));
    }

    #[test]
    fn direct_packed_writes_flush_the_discovered_catalog_once() {
        let (dir, publisher) = fresh_store();
        let layout = crate::layout::RepoLayout::single(dir.path());
        publisher.try_activate_local_packs().unwrap();
        let (first_id, first) = publish_blob(&publisher, b"first pack");
        let (second_id, second) = publish_blob(&publisher, b"second pack");
        let mut writer = ObjectStore::open(&layout).unwrap();
        let recorder = Arc::new(RecordingSyncer::default());
        writer.set_syncer(recorder.clone());

        assert_eq!(writer.write(&first).unwrap(), first_id);
        assert_eq!(writer.clone().write(&second).unwrap(), second_id);
        assert!(!writer.path_for(&first_id).exists());
        assert!(!writer.path_for(&second_id).exists());
        let root = writer.objects_root();
        assert_eq!(
            recorder.events(),
            [
                Ev::DirSync(root.join("pack")),
                Ev::DirSync(root.to_path_buf())
            ]
        );
    }

    #[test]
    fn direct_packed_writes_fall_back_after_retirement_or_index_repair() {
        for retire in [true, false] {
            let (dir, publisher) = fresh_store();
            let layout = crate::layout::RepoLayout::single(dir.path());
            publisher.try_activate_local_packs().unwrap();
            let (id, bytes) = publish_blob(&publisher, b"published before discovery");
            let writer = ObjectStore::open(&layout).unwrap();
            assert_eq!(writer.write(&bytes).unwrap(), id);
            assert!(!writer.path_for(&id).exists());

            let exclusive = File::open(layout.format_file()).unwrap();
            exclusive.try_lock().unwrap();
            for entry in fs::read_dir(writer.pack_dir()).unwrap() {
                let path = entry.unwrap().path();
                if retire {
                    fs::remove_file(path).unwrap();
                } else if path.extension().is_some_and(|ext| ext == "idx") {
                    let mut index = fs::read(&path).unwrap();
                    *index.last_mut().unwrap() ^= 1;
                    fs::write(path, index).unwrap();
                }
            }
            drop(exclusive);
            if !retire {
                assert_eq!(publisher.check_local_packs(true).unwrap(), 1);
            }

            assert_eq!(writer.write(&bytes).unwrap(), id);
            assert_eq!(fs::read(writer.path_for(&id)).unwrap(), bytes);
        }
    }

    #[test]
    fn fetched_loose_objects_are_written_even_with_a_packed_copy() {
        let (_dir, store) = fresh_store();
        store.try_activate_local_packs().unwrap();
        let (id, bytes) = publish_blob(&store, b"fetched loose");
        assert_eq!(store.object_size(&id).unwrap(), bytes.len() as u64);
        let batch = store.batch();
        assert_eq!(batch.write_fetched(&bytes).unwrap(), id);
        batch.commit().unwrap();
        assert_eq!(fs::read(store.path_for(&id)).unwrap(), bytes);
    }

    #[test]
    fn a_spooled_object_counts_as_small_up_to_the_limit() {
        let (_dir, store) = fresh_store();
        let batch = store.batch();
        // The length is the caller's claim; only the count of small files
        // depends on it.
        for (fill, len, small) in [
            (1u8, SMALL_OBJECT_BYTES, 1),
            (2u8, SMALL_OBJECT_BYTES + 1, 1),
            (3u8, 1, 2),
        ] {
            let object = crate::object::Object::Blob(crate::object::Blob {
                data: vec![fill; 64],
            });
            let id = object.id().unwrap();
            let bytes = crate::serialize::serialize(&object).unwrap();
            let shard = store.path_for(&id).parent().unwrap().to_path_buf();
            fs::create_dir_all(&shard).unwrap();
            let mut file = crate::durable::temp_file_in(&shard).unwrap();
            file.as_file_mut().write_all(&bytes).unwrap();
            batch.stage_temp(id, file.into_temp_path(), len).unwrap();
            assert_eq!(batch.inner.lock().unwrap().small_staged, small, "{len}");
        }
        batch.commit().unwrap();
    }

    #[test]
    fn a_temporary_file_is_renamed_into_place_once_even_over_a_loose_copy() {
        let (_dir, store, rec) = recording_store();
        let batch = store.batch();
        for (size, fill) in [(300usize << 10, 1u8), (1 << 20, 2u8)] {
            let object = crate::object::Object::Blob(crate::object::Blob {
                data: vec![fill; size],
            });
            let id = object.id().unwrap();
            let bytes = crate::serialize::serialize(&object).unwrap();
            let path = store.path_for(&id);
            let shard = path.parent().unwrap();
            fs::create_dir_all(shard).unwrap();
            // A damaged copy is already there: the temporary file replaces it.
            fs::write(&path, b"damaged").unwrap();
            let staged = || {
                let mut file = crate::durable::temp_file_in(shard).unwrap();
                file.as_file_mut().write_all(&bytes).unwrap();
                file.into_temp_path()
            };
            let before = rec.events().len();

            // A repeat of the same object stays one staged file, and the
            // later temporary file is unlinked.
            batch.stage_temp(id, staged(), bytes.len() as u64).unwrap();
            batch.stage_temp(id, staged(), bytes.len() as u64).unwrap();
            batch.checkpoint().unwrap();

            let renames = rec.events()[before..]
                .iter()
                .filter(|event| matches!(event, Ev::Rename { dst, .. } if *dst == path))
                .count();
            assert_eq!(renames, 1, "{size}");
            assert_eq!(fs::read(&path).unwrap(), bytes);
            let names: Vec<_> = fs::read_dir(shard)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().len())
                .collect();
            assert_eq!(names, [62], "only the object is left in its shard");
        }
        batch.commit().unwrap();
    }

    #[test]
    fn dedup_hit_replaces_object_file_of_wrong_length() {
        let (_dir, store) = fresh_store();
        let bytes = vec![7u8; 64];
        let batch = store.batch();
        let h = batch.write(&bytes).unwrap();
        batch.commit().unwrap();
        let path = store.path_for(&h);
        std::fs::write(&path, &bytes[..10]).unwrap();
        assert!(store.read(&h).is_err());

        let batch = store.batch();
        batch.write(&bytes).unwrap();
        batch.commit().unwrap();
        assert_eq!(store.read(&h).unwrap(), bytes);
    }

    proptest! {
        #[test]
        fn batch_write_hash_equals_store_write_hash(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let (_dir, store) = fresh_store();
            let batch = store.batch();
            let h_batch = batch.write(&bytes).unwrap();
            batch.commit().unwrap();
            let on_disk_via_batch = store.read(&h_batch).unwrap();

            let (_dir2, store2) = fresh_store();
            let h_store = store2.write(&bytes).unwrap();
            prop_assert_eq!(h_batch, h_store, "batch and store writes must agree on the hash");
            prop_assert_eq!(on_disk_via_batch, bytes, "on-disk bytes must round-trip");
        }

        #[test]
        fn write_parts_equals_concatenated_write(
            parts in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..512), 0..8)
        ) {
            let (_dir, store) = fresh_store();
            let concatenated: Vec<u8> = parts.iter().flatten().copied().collect();

            let batch = store.batch();
            let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
            let h_parts = batch.write_parts(&slices).unwrap();
            let h_whole = batch.write(&concatenated).unwrap();
            batch.commit().unwrap();

            prop_assert_eq!(h_parts, h_whole, "parts and whole must hash identically");
            prop_assert_eq!(store.read(&h_parts).unwrap(), concatenated);
        }
    }
}

#[cfg(test)]
mod pack_sink_tests;

#[cfg(test)]
mod small_pack_tests;

#[cfg(test)]
mod commit_in_tests;
