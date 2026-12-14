//! Bounded attestation reads, isolated from object application and its caches.
use crate::{
    FetchReport, Observer, RemoteSource, SyncError, SyncEvent, SyncOptions,
    attestation_records::{self, NODE_BOUND, Record, RecordKind, WALK_BYTES, WALK_LIMIT},
    lock::{LockWait, wait_for_lock, wait_for_worktree_lock},
};
use kit_core::{
    durable::{Group, Parents},
    hash::Hash,
    layout::RepoLayout,
    protocol::{PACK_BODY_LIMIT, PackKey, PackSink, TransportError, TransportResult},
    refs::ATTESTMAP_REF,
    store::ObjectStore,
};
use std::{
    collections::{BTreeSet, VecDeque},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};

#[derive(Clone, Copy)]
pub(crate) enum Snapshot {
    Unavailable,
    Unsupported,
    Read(Option<Hash>),
}
impl Snapshot {
    pub(crate) fn head(self) -> Option<Hash> {
        match self {
            Self::Read(head) => head,
            Self::Unavailable | Self::Unsupported => None,
        }
    }
}

pub(crate) fn snapshot(
    source: &dyn RemoteSource,
    options: &SyncOptions,
    report: &mut FetchReport,
) -> Snapshot {
    if !options.attestations {
        return Snapshot::Read(None);
    }
    if !source.supports_attestations() {
        report
            .attestation_warnings
            .push("remote does not support attestations; skipped".into());
        return Snapshot::Unsupported;
    }
    match source.read_ref(ATTESTMAP_REF) {
        Ok(head) => Snapshot::Read(head),
        Err(error) => {
            report
                .attestation_warnings
                .push(format!("cannot read attestation log: {error}"));
            Snapshot::Unavailable
        }
    }
}

pub(crate) fn load_record(path: &Path) -> Record {
    kit_core::bounded_read::read_capped(path, 192 + 195 * WALK_LIMIT as u64)
        .ok()
        .and_then(|bytes| Record::decode(&bytes, RecordKind::Fetch))
        .unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run(
    store: &ObjectStore,
    layout: &RepoLayout,
    source: &dyn RemoteSource,
    observer: &dyn Observer<SyncEvent>,
    remote: &str,
    options: &SyncOptions,
    lock_wait: &LockWait,
    snapshot: Snapshot,
    report: &mut FetchReport,
) -> Result<bool, SyncError> {
    if !options.attestations {
        return Ok(true);
    }
    if matches!(snapshot, Snapshot::Unsupported) {
        return Ok(true);
    }
    let Snapshot::Read(head) = snapshot else {
        return Ok(false);
    };
    let result = process(
        store, layout, source, observer, remote, options, lock_wait, head, report,
    );
    match result {
        Ok(()) => Ok(true),
        // An interrupt ends the fetch as one, not as a success with a warning.
        Err(_) if observer.cancelled() => Err(SyncError::Interrupted),
        Err(error) => {
            report
                .attestation_warnings
                .push(format!("attestation fetch stopped: {error}"));
            Ok(false)
        }
    }
}

type Failure = Box<dyn std::error::Error + Send + Sync>;

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn process(
    store: &ObjectStore,
    layout: &RepoLayout,
    source: &dyn RemoteSource,
    observer: &dyn Observer<SyncEvent>,
    remote: &str,
    options: &SyncOptions,
    lock_wait: &LockWait,
    head: Option<Hash>,
    report: &mut FetchReport,
) -> Result<(), Failure> {
    let path = attestation_records::path(layout, source, remote, &options.remote_url, false);
    if options.refetch_attestations {
        match std::fs::remove_file(&path) {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
    }
    let mut record = load_record(&path);
    // A partial record can have no completed head. An absent remote log
    // still retires every pack of that interrupted walk.
    if head.is_none() && !record.ids.is_empty() {
        persist(&path, &Record::default())?;
        return Ok(());
    }
    let mut retry: BTreeSet<_> = record
        .pending
        .iter()
        .filter(|(_, subjects)| subjects.iter().any(|subject| store.contains(subject)))
        .map(|(pack, _)| *pack)
        .collect();
    if head == record.head && retry.is_empty() {
        return Ok(());
    }
    let mut packs = Vec::new();
    if head != record.head {
        match walk(source, observer, head, record.head) {
            Ok((new, baseline)) => {
                if baseline {
                    let listed: BTreeSet<_> = new.iter().copied().collect();
                    record.ids.retain(|id| listed.contains(id));
                    record.pending.retain(|id, _| listed.contains(id));
                    retry.retain(|id| listed.contains(id));
                }
                packs = new;
            }
            Err(error) => {
                if observer.cancelled()
                    || error.is::<std::io::Error>()
                    || error.downcast_ref::<crate::SourceError>().is_some_and(|e| {
                        !e.is_not_found() && !matches!(e, crate::SourceError::PayloadTooLarge(_))
                    })
                {
                    return Err(error);
                }
                report
                    .attestation_warnings
                    .push(format!("attestation chain skipped: {error}"));
                record.head = head;
                persist(&path, &record)?;
                return Ok(());
            }
        }
    }
    packs.extend(retry.iter().copied());
    let mut budget = kit_attest::pack::DecodeBudget::new(options.attestation_decode_bytes);
    let max = source
        .upload_limits()
        .max_pack_bytes
        .unwrap_or(PACK_BODY_LIMIT)
        .min(PACK_BODY_LIMIT);
    let mut deferred_compression = false;
    let mut pending_count: usize = record.pending.values().map(BTreeSet::len).sum();
    let mut visited = BTreeSet::new();
    packs.reverse();
    packs.retain(|key| visited.insert(*key) && (!record.ids.contains(key) || retry.contains(key)));
    drop(visited);
    let dir = store.spool_dir();
    let mut ready = VecDeque::new();
    let parallel = source.parallel_download_source();
    let mut serial = false;
    for (index, &key) in packs.iter().enumerate() {
        if observer.cancelled() {
            persist(&path, &record)?;
            return Err("interrupted".into());
        }
        let rejected_before = report.attestations_rejected;
        if ready.is_empty()
            && !serial
            && let Some(shared) = parallel
        {
            // Keep one decoder and one allowance. Avoid reading ahead near exhaustion.
            let width = (budget.remaining() / kit_attest::pack::MAX_PACK_DECODED_BYTES)
                .min(PARALLEL_READS) as usize;
            let count = width.min(packs.len() - index);
            if count > 1 {
                ready = download_batch(&dir, shared, &packs[index..index + count], max, observer);
            }
        }
        if !serial && matches!(ready.front(), Some(None)) {
            // Release later files before a full-size read, but keep errors
            // in order. A failed write must never trigger another attempt.
            for item in &mut ready {
                if matches!(item, Some(Ok(_))) {
                    *item = None;
                }
            }
            serial = true;
        }
        let mut result = ready.pop_front().flatten();
        if serial
            && result.is_none()
            && let Some(shared) = parallel
            && !observer.cancelled()
        {
            result = download_batch(&dir, shared, std::slice::from_ref(&key), max, observer)
                .pop_front()
                .flatten();
        }
        if observer.cancelled() {
            persist(&path, &record)?;
            return Err("interrupted".into());
        }
        let result = result
            .unwrap_or_else(|| download(&dir, source, key, max))
            .and_then(|pack| {
                process_pack(
                    store,
                    layout,
                    &pack,
                    observer,
                    lock_wait,
                    remote,
                    key,
                    max,
                    &mut budget,
                    report,
                )
            });
        match result {
            Ok(missing) => {
                let others = pending_count - record.pending.get(&key).map_or(0, BTreeSet::len);
                let mut missing = missing;
                if others + missing.len() > WALK_LIMIT {
                    if !report
                        .attestation_warnings
                        .iter()
                        .any(|w| w == "attestation pending subject limit; excess subjects rejected")
                    {
                        report.attestation_warnings.push(
                            "attestation pending subject limit; excess subjects rejected".into(),
                        );
                    }
                    if report.attestations_rejected == rejected_before {
                        report.attestations_rejected += 1;
                    }
                    while missing.len() > WALK_LIMIT - others {
                        missing.pop_last();
                    }
                }
                pending_count = others + missing.len();
                record.pending.remove(&key);
                if !missing.is_empty() {
                    record.pending.insert(key, missing);
                }
                record.ids.insert(key);
            }
            Err(error) => {
                // Only a rejected payload is disposable. Network, storage and
                // budget failures must be retried with a fresh allowance.
                if let Some(error) = error.downcast_ref::<kit_attest::pack::PackError>() {
                    if matches!(
                        error,
                        kit_attest::pack::PackError::Pack(
                            kit_core::pack::PackError::CompressionUnavailable
                        )
                    ) {
                        deferred_compression = true;
                        report.attestation_warnings.push(error.to_string());
                        continue;
                    }
                    if matches!(
                        error,
                        kit_attest::pack::PackError::FetchBudget
                            | kit_attest::pack::PackError::Io(_)
                    ) {
                        persist(&path, &record)?;
                        return Err(error.to_string().into());
                    }
                    report.attestations_rejected += 1;
                    report
                        .attestation_warnings
                        .push(format!("rejected attestation pack: {error}"));
                    pending_count -= record
                        .pending
                        .remove(&key)
                        .map_or(0, |subjects| subjects.len());
                    record.ids.insert(key);
                } else {
                    persist(&path, &record)?;
                    return Err(error);
                }
            }
        }
    }
    if !deferred_compression {
        record.head = head;
    }
    persist(&path, &record)?;
    if deferred_compression {
        return Err("compressed attestations deferred until pack-zstd is available".into());
    }
    Ok(())
}

fn walk(
    source: &dyn RemoteSource,
    observer: &dyn Observer<SyncEvent>,
    mut cursor: Option<Hash>,
    stop: Option<Hash>,
) -> Result<(Vec<Hash>, bool), Failure> {
    let mut nodes = BTreeSet::new();
    let mut packs = Vec::new();
    let mut remaining = WALK_BYTES;
    while let Some(key) = cursor {
        if Some(key) == stop {
            return Ok((packs, false));
        }
        if observer.cancelled() {
            return Err("interrupted".into());
        }
        if nodes.len() == WALK_LIMIT || !nodes.insert(key) {
            return Err("attestation node walk limit or cycle".into());
        }
        if remaining == 0 {
            return Err("attestation node byte budget".into());
        }
        let requested = PackKey::from_hash(key);
        let mut sink = kit_core::protocol::MemorySink::new(NODE_BOUND.min(remaining));
        source.download_pack(&requested, ATTESTMAP_REF, &mut sink)?;
        let bytes = sink.into_bytes()?;
        remaining = remaining
            .checked_sub(bytes.len() as u64)
            .ok_or("attestation node byte budget")?;
        requested.verify_bytes(&bytes)?;
        let node = kit_core::transfer::decode_packlist(&bytes)?;
        if packs.len() + node.packs.len() > WALK_LIMIT {
            return Err("attestation pack walk limit".into());
        }
        packs.extend(node.packs.into_iter().rev());
        cursor = node.prev;
    }
    Ok((packs, true))
}

fn persist(path: &Path, record: &Record) -> std::io::Result<()> {
    let mut bounded = record.clone();
    let excess = bounded.ids.len().saturating_sub(WALK_LIMIT);
    let removed: Vec<_> = bounded
        .ids
        .iter()
        .filter(|id| !bounded.pending.contains_key(*id))
        .take(excess)
        .copied()
        .collect();
    for id in removed {
        bounded.ids.remove(&id);
    }
    let record = &bounded;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    kit_core::durable::write_pointer(
        path,
        &record.encode(RecordKind::Fetch),
        kit_core::durable::Parents::Create,
    )
}

struct Reader<'a> {
    pack: &'a kit_core::pack::VerifiedPack,
    offset: u64,
}
impl Read for Reader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let len = usize::try_from(self.pack.len() - self.offset)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        self.pack.read_at(self.offset, &mut buf[..len])?;
        self.offset += len as u64;
        Ok(len)
    }
}

type Download = Result<kit_core::pack::VerifiedPack, Failure>;

const PARALLEL_READS: u64 = 4;

// None means the local batch limit requires a serial read. Never translate a
// server error, a bad length or a failed write into permission to try again.
struct BatchSink<'a> {
    spool: &'a mut kit_core::pack::PackSpool,
    stop: Arc<AtomicBool>,
    max: u64,
    limit: u64,
    deferred: bool,
}

impl PackSink for BatchSink<'_> {
    fn cancellation(&self) -> Option<Arc<AtomicBool>> {
        Some(self.stop.clone())
    }

    fn begin(&mut self, len: Option<u64>) -> TransportResult<()> {
        if self.failed().is_some() {
            return Err(TransportError::ProtocolError);
        }
        if self.limit < self.max && len.is_none_or(|n| n > self.limit && n <= self.max) {
            self.deferred = true;
            return Err(TransportError::ProtocolError);
        }
        PackSink::begin(self.spool, len)
    }

    fn write(&mut self, bytes: &[u8]) -> TransportResult<()> {
        if self.failed().is_some() {
            return Err(TransportError::ProtocolError);
        }
        PackSink::write(self.spool, bytes)
    }

    fn failed(&self) -> Option<io::ErrorKind> {
        self.spool.failed().or_else(|| {
            (self.deferred || self.stop.load(Ordering::Relaxed))
                .then_some(io::ErrorKind::Interrupted)
        })
    }
}

fn download_batch(
    dir: &Path,
    source: &(dyn RemoteSource + Sync),
    keys: &[Hash],
    max: u64,
    observer: &dyn Observer<SyncEvent>,
) -> VecDeque<Option<Download>> {
    let stop = Arc::new(AtomicBool::new(false));
    let limit = max.min(PACK_BODY_LIMIT / keys.len() as u64);
    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        // Observers need not be thread-safe. Keep polling on the calling
        // thread until the last worker drops its sender.
        let (done, waiting) = mpsc::channel::<()>();
        for &key in keys {
            let done = done.clone();
            let stop = stop.clone();
            let Ok(worker) = std::thread::Builder::new().spawn_scoped(scope, move || {
                let _done = done;
                let mut spool = match kit_core::pack::PackSpool::create(dir, limit) {
                    Ok(spool) => spool,
                    Err(error) => return Some(Err(error.into())),
                };
                let mut sink = BatchSink {
                    spool: &mut spool,
                    stop,
                    limit,
                    max,
                    deferred: false,
                };
                let result =
                    source.download_pack(&PackKey::from_hash(key), ATTESTMAP_REF, &mut sink);
                if sink.deferred {
                    return None;
                }
                Some(finish(spool, key, result))
            }) else {
                break;
            };
            workers.push(worker);
        }
        drop(done);
        while let Err(mpsc::RecvTimeoutError::Timeout) =
            waiting.recv_timeout(Duration::from_millis(10))
        {
            if observer.cancelled() {
                stop.store(true, Ordering::Relaxed);
                break;
            }
        }
        workers
            .into_iter()
            .map(|w| w.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    })
}

fn download(dir: &Path, source: &dyn RemoteSource, key: Hash, max: u64) -> Download {
    let mut spool = kit_core::pack::PackSpool::create(dir, max)?;
    let downloaded = source.download_pack(&PackKey::from_hash(key), ATTESTMAP_REF, &mut spool);
    finish(spool, key, downloaded)
}

fn finish(
    spool: kit_core::pack::PackSpool,
    key: Hash,
    downloaded: Result<(), crate::SourceError>,
) -> Download {
    if let Some(kind) = spool.failed() {
        return Err(std::io::Error::from(kind).into());
    }
    downloaded.map_err(|error| -> Failure {
        match error {
            error if error.is_not_found() => {
                kit_attest::pack::PackError::Invalid("listed pack is missing").into()
            }
            crate::SourceError::PayloadTooLarge(_) => {
                kit_attest::pack::PackError::Invalid("wire size limit").into()
            }
            other => other.into(),
        }
    })?;
    spool
        .finish(&PackKey::from_hash(key))
        .map_err(|error| -> Failure {
            match error {
                kit_core::pack::PackError::Io(error) => error.into(),
                kit_core::pack::PackError::UnexpectedEof => {
                    std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into()
                }
                other => kit_attest::pack::PackError::from(other).into(),
            }
        })
}

#[allow(clippy::too_many_arguments)]
fn process_pack(
    store: &ObjectStore,
    layout: &RepoLayout,
    pack: &kit_core::pack::VerifiedPack,
    observer: &dyn Observer<SyncEvent>,
    lock_wait: &LockWait,
    remote: &str,
    key: Hash,
    max: u64,
    budget: &mut kit_attest::pack::DecodeBudget,
    report: &mut FetchReport,
) -> Result<BTreeSet<Hash>, Failure> {
    // Keep small batches in memory until the full pack digest passes.
    // Larger batches spill to the same private spool directory.
    let mut staged = tempfile::spooled_tempfile_in(64 * 1024, store.spool_dir());
    let mut staging_error = None;
    kit_attest::pack::read(
        &mut io::BufReader::new(Reader { pack, offset: 0 }),
        pack.len(),
        max,
        key,
        budget,
        |subject, id, bytes| {
            if staging_error.is_none() {
                staging_error = (|| {
                    staged.write_all(&subject)?;
                    staged.write_all(&id)?;
                    staged.write_all(&(bytes.len() as u64).to_le_bytes())?;
                    staged.write_all(bytes)
                })()
                .err();
            }
        },
    )?;
    if let Some(error) = staging_error {
        return Err(error.into());
    }
    save_staged(
        &mut staged,
        store,
        layout,
        observer,
        lock_wait,
        remote,
        report,
    )
}

struct StagedEnvelope {
    subject: Hash,
    id: Hash,
    bytes: Vec<u8>,
}

fn read_staged(
    staged: &mut tempfile::SpooledTempFile,
    total: u64,
) -> Result<Option<StagedEnvelope>, Failure> {
    if staged.stream_position()? == total {
        return Ok(None);
    }
    let mut subject = [0; 32];
    let mut id = [0; 32];
    let mut len = [0; 8];
    staged.read_exact(&mut subject)?;
    staged.read_exact(&mut id)?;
    staged.read_exact(&mut len)?;
    let len = usize::try_from(u64::from_le_bytes(len))?;
    if len > kit_attest::store::MAX_ENVELOPE_SIZE {
        return Err("staged envelope size limit".into());
    }
    let mut bytes = vec![0; len];
    staged.read_exact(&mut bytes)?;
    Ok(Some(StagedEnvelope { subject, id, bytes }))
}

// Match the reader's pack-walk count and total decoded-byte allowances.
const SAVED_ENVELOPES: u64 = WALK_LIMIT as u64;
const SAVED_BYTES: u64 = kit_attest::pack::MAX_FETCH_DECODED_BYTES;

// A compact JSON reservation uses at most 160 bytes for a hash and length.
const USAGE_FILE_MAX: u64 = 128 + 160 * SAVED_ENVELOPES;
type Reservation = (Hash, u64);

#[derive(Default)]
struct SavedUsage {
    count: u64,
    bytes: u64,
}

impl SavedUsage {
    fn load(path: &Path, layout: &RepoLayout) -> Option<Self> {
        let raw = match kit_core::bounded_read::read_capped(path, USAGE_FILE_MAX) {
            Ok(raw) => raw,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Some(Self::default()),
            Err(_) => return None,
        };
        let (json, checksum) = raw.split_last_chunk::<32>()?;
        if kit_core::hash::hash(json) != *checksum {
            return None;
        }
        let ([count, bytes], reservations): ([u64; 2], Vec<Reservation>) =
            serde_json::from_slice(json).ok()?;
        if count > SAVED_ENVELOPES || bytes > SAVED_BYTES || reservations.len() as u64 > count {
            return None;
        }
        let mut usage = Self { count, bytes };
        if !reservations.is_empty() {
            // A prior attempt stopped while creating markers. Keep only the
            // charges with a marker, so retrying the batch spends each slot
            // once. Sync the surviving markers before forgetting the journal.
            for (id, len) in reservations {
                let marker = attestation_records::fetched_path(layout, &id);
                match std::fs::OpenOptions::new().write(true).open(marker) {
                    Ok(file) => file.sync_all().ok()?,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        usage.count = usage.count.checked_sub(1)?;
                        usage.bytes = usage.bytes.checked_sub(len)?;
                    }
                    Err(_) => return None,
                }
            }
            kit_core::durable::flush_dir(path.parent()?).ok()?;
        }
        Some(usage)
    }

    fn persist(&self, path: &Path, reservations: &[Reservation]) -> io::Result<()> {
        let mut raw = serde_json::to_vec(&([self.count, self.bytes], reservations))?;
        raw.extend(kit_core::hash::hash(&raw));
        kit_core::durable::write_pointer(path, &raw, kit_core::durable::Parents::Create)
    }

    fn fits(&self, bytes: u64) -> bool {
        self.count < SAVED_ENVELOPES && bytes <= SAVED_BYTES - self.bytes
    }
}

fn save_staged(
    staged: &mut tempfile::SpooledTempFile,
    store: &ObjectStore,
    layout: &RepoLayout,
    observer: &dyn Observer<SyncEvent>,
    lock_wait: &LockWait,
    remote: &str,
    report: &mut FetchReport,
) -> Result<BTreeSet<Hash>, Failure> {
    let total = staged.stream_position()?;
    if total == 0 {
        return Ok(BTreeSet::new());
    }
    staged.seek(SeekFrom::Start(0))?;
    let _lock = wait_for_worktree_lock(layout, observer, lock_wait)?;
    // A common lock serializes accounting and fetched writes across worktrees.
    // GC takes all the worktree locks and never takes this lock.
    let _usage_lock = wait_for_lock(
        layout.common_dir(),
        "attest-fetch.lock",
        observer,
        lock_wait,
    )?;
    let usage_path = layout.attestations_dir().join(".fetched").join(format!(
        "{}.usage",
        kit_core::hash::to_hex(&kit_core::hash::hash(remote.as_bytes()))
    ));
    let Some(mut usage) = SavedUsage::load(&usage_path, layout) else {
        let warning =
            format!("cannot read attestation storage usage for {remote:?}. Skipped new envelopes");
        if !report.attestation_warnings.contains(&warning) {
            report.attestation_warnings.push(warning);
        }
        return Ok(BTreeSet::new());
    };
    let mut reservations = Vec::new();
    let mut prepared = BTreeSet::new();
    let mut missing = BTreeSet::new();
    let mut overflow = false;
    let mut skipped_for_storage = false;
    while let Some(entry) = read_staged(staged, total)? {
        if observer.cancelled() {
            return Err("interrupted".into());
        }
        // Existing envelopes retain their provenance and require no writes.
        if prepared.contains(&entry.id)
            || kit_attest::store::envelope_path(layout, &entry.subject, &entry.id).try_exists()?
        {
            continue;
        }
        let bytes = entry.bytes.len() as u64;
        // A durable marker already has a reservation from its first fetch.
        let marked = attestation_records::fetched_path(layout, &entry.id).try_exists()?;
        if !marked && !usage.fits(bytes) {
            skipped_for_storage = true;
            continue;
        }
        if !store.contains(&entry.subject) {
            if missing.len() < WALK_LIMIT {
                missing.insert(entry.subject);
            } else if !missing.contains(&entry.subject) {
                if !overflow {
                    report.attestations_rejected += 1;
                    overflow = true;
                }
                if !report
                    .attestation_warnings
                    .iter()
                    .any(|w| w == "attestation pending subject limit; excess subjects rejected")
                {
                    report
                        .attestation_warnings
                        .push("attestation pending subject limit; excess subjects rejected".into());
                }
                continue;
            }
            report.attestations_dropped += 1;
            continue;
        }
        if !marked {
            usage.count += 1;
            usage.bytes += bytes;
            reservations.push((entry.id, bytes));
        }
        prepared.insert(entry.id);
    }
    if skipped_for_storage {
        let warning =
            format!("attestation storage limit reached for {remote:?}. Skipped excess envelopes");
        if !report.attestation_warnings.contains(&warning) {
            report.attestation_warnings.push(warning);
        }
    }
    if prepared.is_empty() {
        return Ok(missing);
    }
    // Reserve before writing markers. An interrupted batch can reconcile
    // against those markers before it tries to reserve again.
    if !reservations.is_empty() {
        usage.persist(&usage_path, &reservations)?;
    }
    persist_provenance(layout, &prepared)?;
    if !reservations.is_empty() {
        usage.persist(&usage_path, &[])?;
    }
    save_prepared(staged, total, layout, observer, prepared, report)?;
    Ok(missing)
}

fn save_prepared(
    staged: &mut tempfile::SpooledTempFile,
    total: u64,
    layout: &RepoLayout,
    observer: &dyn Observer<SyncEvent>,
    mut prepared: BTreeSet<Hash>,
    report: &mut FetchReport,
) -> Result<(), Failure> {
    // The pack is verified and its provenance is durable. Envelopes
    // are independent, so their renames can share a device flush.
    const BATCH: usize = 64;
    staged.seek(SeekFrom::Start(0))?;
    while !prepared.is_empty() {
        let mut group = Group::new();
        let mut files = Vec::with_capacity(BATCH);
        while files.len() < BATCH && !prepared.is_empty() {
            if observer.cancelled() {
                return Err("interrupted".into());
            }
            let entry = read_staged(staged, total)?.ok_or("missing staged envelope")?;
            if prepared.remove(&entry.id) {
                if kit_attest::envelope::attestation_id(&entry.bytes) != entry.id {
                    return Err("staged attestation changed".into());
                }
                let dest = kit_attest::store::envelope_path(layout, &entry.subject, &entry.id);
                files.push(group.stage(&dest, &entry.bytes, Parents::Create)?);
            }
        }
        let flushed = group.flush()?;
        let mut stored = 0;
        for file in files {
            if group.publish_new_sibling(file, &flushed)? {
                stored += 1;
            }
        }
        group.note_dir(&layout.attestations_dir())?;
        group.finish()?;
        report.attestations_stored += stored;
    }
    Ok(())
}

fn persist_provenance(layout: &RepoLayout, prepared: &BTreeSet<Hash>) -> io::Result<()> {
    let mut group = Group::new();
    for id in prepared {
        let marker = attestation_records::fetched_path(layout, id);
        match std::fs::File::create_new(&marker) {
            Ok(_) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                if !marker.symlink_metadata()?.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid provenance marker",
                    ));
                }
            }
            Err(error) => return Err(error),
        }
        group.note_file(&marker)?;
    }
    // Finish the markers and their directories before publishing any envelope.
    group.note_dir(&layout.attestations_dir().join(".fetched"))?;
    group.note_dir(&layout.attestations_dir())?;
    group.note_dir(layout.common_dir())?;
    group.finish()
}
