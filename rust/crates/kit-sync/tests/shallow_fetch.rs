//! Clone and fetch with a depth (SPEC-SHALLOW §8.4): the window lands in the
//! store, the record and the tracking refs follow it in that order, a deepen
//! only adds, an unshallow ends as a full clone, and the signature check stops
//! at the boundary.
#![allow(clippy::unwrap_used)] // unwrap is the assertion in test helpers

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;

use kit_core::hash::Hash;
use kit_core::layout::RepoLayout;
use kit_core::object::{Blob, Commit, EntryMode, Identity, Object, Tree, TreeEntry};
use kit_core::pack::PackWriter;
use kit_core::protocol::{
    PackBody, PackKey, PackSink, RefWriteCondition, Transport, TransportError, TransportResult,
    WindowRequest, WindowSink,
};
use kit_core::refs::{self, Ref};
use kit_core::serialize;
use kit_core::shallow;
use kit_core::sign::{self, KeyPair};
use kit_core::store::ObjectStore;
use kit_sync::{
    CloneRemote, Depth, NoopObserver, SyncError, SyncOptions, TransportSource, fetch,
    init_clone_dir, pull,
};
use kit_transport_memory::MemoryTransport;
use tempfile::TempDir;

/// A remote that builds windows from its object store, as `kit serve` and
/// the Connect service do. `main` is its one branch.
struct Server {
    _dir: TempDir,
    store: ObjectStore,
    key: KeyPair,
    heads: Mutex<BTreeMap<String, Hash>>,
    /// The commits in line order, oldest first.
    line: Mutex<Vec<Hash>>,
    /// An extra boundary commit the server lists, to break the check.
    lie: Mutex<Option<Hash>>,
    /// Every request the server answered.
    requests: Mutex<Vec<WindowRequest>>,
}

impl Server {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = ObjectStore::init(&RepoLayout::single(dir.path())).unwrap();
        Self {
            _dir: dir,
            store,
            key: KeyPair::generate().unwrap(),
            heads: Mutex::new(BTreeMap::new()),
            line: Mutex::new(Vec::new()),
            lie: Mutex::new(None),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn put(&self, object: &Object) -> Hash {
        self.store
            .write(&serialize::serialize(object).unwrap())
            .unwrap()
    }

    /// Add one commit on `main` with `f.txt` holding its number. `signed =
    /// false` leaves the signature zeroed.
    fn commit(&self, signed: bool) -> Hash {
        let n = self.line.lock().unwrap().len();
        let blob = self.put(&Object::Blob(Blob {
            data: format!("{n}\n").into_bytes(),
        }));
        let tree = self.put(&Object::Tree(Tree {
            entries: vec![TreeEntry {
                name: b"f.txt".to_vec(),
                mode: EntryMode::Blob,
                object_hash: blob,
            }],
        }));
        let mut commit = Commit::new_unannotated(
            tree,
            self.line
                .lock()
                .unwrap()
                .last()
                .copied()
                .into_iter()
                .collect(),
            Identity::ed25519(self.key.public.0),
            self.key.public.0,
            format!("c{n}").into_bytes(),
            1_700_000_000 + n as u64,
            [0u8; 64],
        );
        if signed {
            commit.signature = sign::sign_commit(&commit, &self.key).unwrap().0;
        }
        let id = self.put(&Object::Commit(commit));
        self.line.lock().unwrap().push(id);
        self.heads.lock().unwrap().insert("main".to_owned(), id);
        id
    }

    /// A line of `n` signed commits.
    fn with_line(n: usize) -> Self {
        let server = Self::new();
        for _ in 0..n {
            server.commit(true);
        }
        server
    }

    fn c(&self, i: usize) -> Hash {
        self.line.lock().unwrap()[i]
    }

    fn source(&self) -> TransportSource<'_> {
        TransportSource::new(self)
    }
}

impl Transport for Server {
    fn supports_download_window(&self) -> bool {
        true
    }

    fn download_window(
        &self,
        request: &WindowRequest,
        sink: &mut dyn WindowSink,
    ) -> TransportResult<Vec<Hash>> {
        request.validate()?;
        self.requests.lock().unwrap().push(request.clone());
        let tips: Vec<(Hash, u32)> = request.tips.iter().map(|t| (*t, request.depth)).collect();
        let window =
            shallow::window_in(&self.store, &tips).map_err(|_| TransportError::PackNotFound)?;
        let have: Vec<Hash> = request
            .have
            .iter()
            .copied()
            .filter(|h| self.store.read(h).is_ok())
            .collect();
        let objects = shallow::window_objects(&self.store, &window, &have).unwrap();
        let mut writer = PackWriter::new_raw_only();
        for id in &objects {
            writer.push_raw(*id, &self.store.read(id).unwrap()).unwrap();
        }
        let (pack, id) = writer.finish_with_key().unwrap();
        sink.begin_pack(&PackKey::from_hash(id), pack.len() as u64)?;
        for chunk in pack.chunks(1000) {
            sink.write(chunk)?;
        }
        sink.end_pack()?;
        let mut boundary: Vec<Hash> = window.boundary.iter().copied().collect();
        boundary.extend(*self.lie.lock().unwrap());
        Ok(boundary)
    }

    fn upload_pack(&self, _: &dyn PackBody, _: &PackKey, _: Option<&str>) -> TransportResult<()> {
        Err(TransportError::ProtocolError)
    }
    fn download_pack(
        &self,
        _: &PackKey,
        _: Option<&str>,
        _: &mut dyn PackSink,
    ) -> TransportResult<()> {
        // A shallow fetch never downloads a packmap pack.
        Err(TransportError::ProtocolError)
    }
    fn pack_exists(&self, _: &PackKey, _: Option<&str>) -> TransportResult<bool> {
        Ok(false)
    }
    fn update_ref(&self, _: &str, _: RefWriteCondition, _: &Hash) -> TransportResult<()> {
        Err(TransportError::ProtocolError)
    }
    fn delete_ref(&self, _: &str, _: &Hash) -> TransportResult<()> {
        Err(TransportError::ProtocolError)
    }
    fn read_ref(&self, name: &str) -> TransportResult<Option<Hash>> {
        Ok(name
            .strip_prefix("refs/heads/")
            .and_then(|b| self.heads.lock().unwrap().get(b).copied()))
    }
    fn list_refs(&self, prefix: &str) -> TransportResult<Vec<Ref>> {
        if prefix != "refs/heads/" {
            return Ok(vec![]);
        }
        Ok(self
            .heads
            .lock()
            .unwrap()
            .iter()
            .map(|(name, hash)| Ref {
                name: name.clone(),
                hash: Some(*hash),
            })
            .collect())
    }
}

fn remote() -> CloneRemote {
    CloneRemote {
        name: "default".to_owned(),
        url: "kit+memory://x".to_owned(),
        kind: "memory".to_owned(),
    }
}

fn options(depth: Option<Depth>) -> SyncOptions {
    SyncOptions::default().with_depth(depth)
}

/// Clone `server` into `dir` at `depth`.
fn shallow_clone(server: &Server, dir: &Path, depth: u32) -> Result<(), SyncError> {
    init_clone_dir(dir, &remote()).unwrap();
    pull(
        dir,
        &server.source(),
        "default",
        &options(Some(Depth::Exact(depth))),
        &NoopObserver,
    )
    .map(|_| ())
}

fn fetch_with(server: &Server, dir: &Path, depth: Option<Depth>) -> Result<(), SyncError> {
    fetch(
        dir,
        &server.source(),
        "default",
        &options(depth),
        &NoopObserver,
    )
    .map(|_| ())
}

fn record(dir: &Path) -> Vec<Hash> {
    shallow::read(&RepoLayout::single(dir))
        .unwrap()
        .iter()
        .copied()
        .collect()
}

fn present(dir: &Path, id: &Hash) -> bool {
    ObjectStore::open(&RepoLayout::single(dir))
        .unwrap()
        .read(id)
        .is_ok()
}

fn tracking(dir: &Path) -> Option<Hash> {
    refs::read_remote_ref(&RepoLayout::single(dir), "default", "main").unwrap()
}

/// Every object id in the store of `dir`.
fn objects(store: &ObjectStore) -> BTreeSet<Hash> {
    (0..=u8::MAX)
        .flat_map(|shard| store.list_shard(shard).unwrap())
        .collect()
}

#[test]
fn a_clone_with_a_depth_holds_the_window_and_records_its_boundary() {
    let server = Server::with_line(5);
    let dir = TempDir::new().unwrap();
    let work = dir.path().join("work");
    shallow_clone(&server, &work, 2).unwrap();

    assert_eq!(record(&work), [server.c(3)]);
    for i in 3..5 {
        assert!(present(&work, &server.c(i)), "c{i} is in the window");
    }
    for i in 0..3 {
        assert!(!present(&work, &server.c(i)), "c{i} is beyond the window");
    }
    let layout = RepoLayout::single(&work);
    assert_eq!(refs::read_ref(&layout, "main").unwrap(), Some(server.c(4)));
    assert_eq!(tracking(&work), Some(server.c(4)));
    assert_eq!(std::fs::read(work.join("f.txt")).unwrap(), b"4\n");
    assert_eq!(server.requests.lock().unwrap()[0].depth, 2);
}

#[test]
fn a_depth_that_covers_the_history_writes_no_record() {
    let server = Server::with_line(3);
    let dir = TempDir::new().unwrap();
    let work = dir.path().join("work");
    shallow_clone(&server, &work, 3).unwrap();
    assert!(record(&work).is_empty());
    assert!(!RepoLayout::single(&work).shallow_file().exists());
    for i in 0..3 {
        assert!(present(&work, &server.c(i)));
    }
}

#[test]
fn a_deepen_only_adds_and_moves_the_boundary_toward_the_roots() {
    let server = Server::with_line(6);
    let dir = TempDir::new().unwrap();
    let work = dir.path().join("work");
    shallow_clone(&server, &work, 2).unwrap();
    assert_eq!(record(&work), [server.c(4)]);
    let store = ObjectStore::open(&RepoLayout::single(&work)).unwrap();
    let before = objects(&store);

    fetch_with(&server, &work, Some(Depth::Deepen(2))).unwrap();

    assert_eq!(record(&work), [server.c(2)]);
    let after = objects(&store);
    assert!(before.is_subset(&after), "SH5: a deepen removes nothing");
    for i in 2..6 {
        assert!(present(&work, &server.c(i)));
    }
    assert!(!present(&work, &server.c(1)));
    // git counts a deepen from the boundary: c4 gains two generations.
    let requests = server.requests.lock().unwrap().clone();
    let deepen = requests
        .iter()
        .find(|r| r.tips == [server.c(4)])
        .expect("a request from the boundary");
    assert_eq!(deepen.depth, 3);
    assert!(
        deepen.have.contains(&server.c(5)),
        "the tracking tip is had"
    );
    assert!(deepen.have.contains(&server.c(4)), "the record is had");
}

#[test]
fn an_unshallow_ends_as_a_full_clone_of_the_same_tips() {
    let server = Server::with_line(5);
    let dir = TempDir::new().unwrap();
    let work = dir.path().join("work");
    shallow_clone(&server, &work, 1).unwrap();
    fetch_with(&server, &work, Some(Depth::Unshallow)).unwrap();

    assert!(!RepoLayout::single(&work).shallow_file().exists());
    let store = ObjectStore::open(&RepoLayout::single(&work)).unwrap();
    // SH5: every object of the remote's history. The clone may hold more of
    // its own, as a full clone does.
    assert!(objects(&server.store).is_subset(&objects(&store)));
    assert_eq!(tracking(&work), Some(server.c(4)));
}

#[test]
fn a_plain_fetch_in_a_shallow_repository_keeps_the_depth() {
    let server = Server::with_line(4);
    let dir = TempDir::new().unwrap();
    let work = dir.path().join("work");
    shallow_clone(&server, &work, 2).unwrap();
    server.commit(true);
    server.commit(true);

    fetch_with(&server, &work, None).unwrap();

    assert_eq!(server.requests.lock().unwrap()[1].depth, 2);
    assert_eq!(tracking(&work), Some(server.c(5)));
    assert!(present(&work, &server.c(4)));
    assert!(!present(&work, &server.c(1)));
    // The new window joins the old one at c3, so c4 has every parent and
    // the boundary stays at c2.
    assert_eq!(record(&work), [server.c(2)]);
}

#[test]
fn the_signature_check_covers_the_window_and_stops_at_the_boundary() {
    // c0 is unsigned and beyond the window: the clone takes no notice.
    let server = Server::new();
    server.commit(false);
    server.commit(true);
    server.commit(true);
    let dir = TempDir::new().unwrap();
    let work = dir.path().join("work");
    shallow_clone(&server, &work, 2).unwrap();
    assert_eq!(record(&work), [server.c(1)]);
}

#[test]
fn an_unsigned_commit_in_the_window_writes_no_record_and_no_ref() {
    let server = Server::with_line(3);
    server.commit(false);
    let dir = TempDir::new().unwrap();
    let work = dir.path().join("work");
    let err = shallow_clone(&server, &work, 2).unwrap_err();
    assert!(
        matches!(err, SyncError::UnsignedOrInvalidObject { .. }),
        "{err:?}"
    );
    assert!(!RepoLayout::single(&work).shallow_file().exists());
    assert_eq!(tracking(&work), None);
    assert_eq!(
        refs::read_ref(&RepoLayout::single(&work), "main").unwrap(),
        None
    );
}

#[test]
fn a_refused_window_writes_no_record_and_no_ref() {
    let server = Server::with_line(4);
    *server.lie.lock().unwrap() = Some(server.c(0));
    let dir = TempDir::new().unwrap();
    let work = dir.path().join("work");
    let err = shallow_clone(&server, &work, 2).unwrap_err();
    assert!(matches!(err, SyncError::Window(_)), "{err:?}");
    assert!(!RepoLayout::single(&work).shallow_file().exists());
    assert_eq!(tracking(&work), None);
}

#[test]
fn a_remote_that_cannot_serve_windows_is_refused_and_nothing_is_written() {
    let tx = MemoryTransport::new();
    let dir = TempDir::new().unwrap();
    let work = dir.path().join("work");
    init_clone_dir(&work, &remote()).unwrap();
    let err = pull(
        &work,
        &TransportSource::new(&tx),
        "default",
        &options(Some(Depth::Exact(1))),
        &NoopObserver,
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .ends_with(kit_core::protocol::SHALLOW_UNSUPPORTED),
        "{err}"
    );
    assert!(!RepoLayout::single(&work).shallow_file().exists());
}

#[test]
fn unshallow_in_a_full_repository_is_refused() {
    let server = Server::with_line(2);
    let dir = TempDir::new().unwrap();
    let work = dir.path().join("work");
    shallow_clone(&server, &work, 5).unwrap();
    let err = fetch_with(&server, &work, Some(Depth::Unshallow)).unwrap_err();
    assert!(matches!(err, SyncError::NotShallow), "{err:?}");
}

#[test]
fn a_pull_in_a_shallow_repository_fast_forwards_inside_the_window() {
    let server = Server::with_line(3);
    let dir = TempDir::new().unwrap();
    let work = dir.path().join("work");
    shallow_clone(&server, &work, 1).unwrap();
    server.commit(true);
    pull(
        &work,
        &server.source(),
        "default",
        &options(None),
        &NoopObserver,
    )
    .unwrap();
    assert_eq!(
        refs::read_ref(&RepoLayout::single(&work), "main").unwrap(),
        Some(server.c(3))
    );
    assert_eq!(std::fs::read(work.join("f.txt")).unwrap(), b"3\n");
}

#[test]
fn a_deepen_after_the_remote_moved_counts_from_the_boundary() {
    let server = Server::with_line(4);
    let dir = TempDir::new().unwrap();
    let work = dir.path().join("work");
    shallow_clone(&server, &work, 1).unwrap();
    server.commit(true);
    server.commit(true);

    fetch_with(&server, &work, Some(Depth::Deepen(1))).unwrap();

    // As git: the new commits down to c3, and one more generation below it.
    for i in 2..6 {
        assert!(present(&work, &server.c(i)), "c{i}");
    }
    assert!(!present(&work, &server.c(1)));
    assert_eq!(record(&work), [server.c(2)]);
    assert_eq!(tracking(&work), Some(server.c(5)));
}

#[test]
fn a_fetch_fills_the_history_a_remote_added_past_the_depth() {
    let server = Server::with_line(3);
    let dir = TempDir::new().unwrap();
    let work = dir.path().join("work");
    shallow_clone(&server, &work, 1).unwrap();
    for _ in 0..3 {
        server.commit(true);
    }

    fetch_with(&server, &work, None).unwrap();

    for i in 2..6 {
        assert!(present(&work, &server.c(i)), "c{i}");
    }
    assert!(!present(&work, &server.c(1)), "the old boundary stays");
    assert_eq!(record(&work), [server.c(2)]);
    pull(
        &work,
        &server.source(),
        "default",
        &options(None),
        &NoopObserver,
    )
    .unwrap();
    assert_eq!(
        refs::read_ref(&RepoLayout::single(&work), "main").unwrap(),
        Some(server.c(5)),
        "main fast-forwards inside the window"
    );
}

/// The parents of `id` in `store`, or `None` when it is absent.
fn parents_in(store: &ObjectStore, id: &Hash) -> Option<Vec<Hash>> {
    match store.read_object(id).ok()? {
        Object::Commit(c) => Some(c.parents),
        _ => None,
    }
}

/// SH1 and SH2 for the refs on disk in `work`: every commit they reach is
/// present, and the record names exactly the reached commits with an absent
/// parent. After a crash (`interrupted`), a record entry may be stale: the
/// fetch stored the parents of a boundary commit and was killed before it
/// rewrote the record. The walk still stops there, so that is safe, and the
/// next fetch drops the entry (SPEC-SHALLOW §5, SH8).
fn assert_closed(work: &Path, what: &str, interrupted: bool) {
    let layout = RepoLayout::single(work);
    let store = ObjectStore::open(&layout).unwrap();
    let tips: Vec<Hash> = [refs::read_ref(&layout, "main").unwrap(), tracking(work)]
        .into_iter()
        .flatten()
        .collect();
    let boundary = shallow::read(&layout).unwrap();
    match shallow::check(&tips, &boundary, |id| parents_in(&store, id)) {
        Ok(()) => {}
        Err(shallow::Violation::Whole(id)) if interrupted => {
            // Check the rest with the stale entry kept as a cut.
            let mut seen = BTreeSet::new();
            let mut stack = tips.clone();
            while let Some(c) = stack.pop() {
                if !seen.insert(c) {
                    continue;
                }
                let ps = parents_in(&store, &c).unwrap_or_else(|| {
                    panic!(
                        "{what}: {} is reachable but missing",
                        kit_core::hash::to_hex(&c)
                    )
                });
                if boundary.contains(&c) {
                    continue;
                }
                for p in &ps {
                    assert!(
                        parents_in(&store, p).is_some(),
                        "{what}: {} is missing parent {} outside the record",
                        kit_core::hash::to_hex(&c),
                        kit_core::hash::to_hex(p)
                    );
                }
                stack.extend(ps);
            }
            assert!(boundary.contains(&id), "{what}");
        }
        Err(v) => panic!("{what}: {v}"),
    }
}

/// SH8: a fetch that deepens and takes new commits is killed after each
/// write it makes to the drive in turn. Whatever it left, the refs on disk
/// reach only present commits and the record is exact for them, and the same
/// fetch run again completes with the same invariants.
#[test]
fn a_fetch_killed_at_any_write_leaves_the_refs_on_disk_closed() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use kit_core::fault::{self, SyncStep};

    fn under(step: &SyncStep, root: &Path) -> bool {
        match step {
            SyncStep::DirBarrier(p)
            | SyncStep::DeviceFlush(p)
            | SyncStep::Writeout(p)
            | SyncStep::Flush(p) => p.starts_with(root),
        }
    }

    // Run the fetch with a hook that counts the writes under `work` and
    // kills it at write number `kill_at`.
    fn run(server: &Server, work: &Path, kill_at: Option<usize>) -> usize {
        let seen = Arc::new(AtomicUsize::new(0));
        let _hook = {
            let (seen, root) = (Arc::clone(&seen), work.to_path_buf());
            fault::on_sync(move |step| {
                if !under(step, &root) {
                    return;
                }
                let n = seen.fetch_add(1, Ordering::SeqCst);
                assert!(Some(n) != kill_at, "the fetch is killed at write {n}");
            })
        };
        let result = catch_unwind(AssertUnwindSafe(|| {
            fetch_with(server, work, Some(Depth::Deepen(1)))
        }));
        if kill_at.is_none() {
            result.unwrap().unwrap();
        }
        seen.load(Ordering::SeqCst)
    }

    fn setup() -> (Server, TempDir) {
        let server = Server::with_line(5);
        let dir = TempDir::new().unwrap();
        shallow_clone(&server, &dir.path().join("work"), 2).unwrap();
        server.commit(true);
        server.commit(true);
        (server, dir)
    }

    let writes = {
        let (server, dir) = setup();
        let work = dir.path().join("work");
        let writes = run(&server, &work, None);
        assert_closed(&work, "an uninterrupted fetch", false);
        assert_eq!(tracking(&work), Some(server.c(6)));
        writes
    };
    assert!(writes > 2, "the fetch writes objects, the record and a ref");

    for kill_at in 0..writes {
        let (server, dir) = setup();
        let work = dir.path().join("work");
        run(&server, &work, Some(kill_at));
        assert_closed(&work, &format!("killed at write {kill_at}"), true);

        fetch_with(&server, &work, Some(Depth::Deepen(1))).unwrap();
        assert_closed(&work, &format!("rerun after write {kill_at}"), false);
        assert_eq!(tracking(&work), Some(server.c(6)), "{kill_at}");
    }
}
