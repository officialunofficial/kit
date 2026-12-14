#![allow(clippy::unwrap_used)]
include!("support/attestation_fetch.rs");
use kit_core::{
    hash::{self, Hash},
    layout::RepoLayout,
    protocol::{PackKey, Transport},
    refs::{self, ATTESTMAP_REF, RefWriteCondition},
};
use kit_sync::{
    CloneRemote, NoopObserver, PushLease, PushOptions, PushTarget, SyncOptions, TransportSource,
};

fn local(tx: &dyn Transport, predicate: &str) -> (tempfile::TempDir, Hash) {
    let temp = tempfile::tempdir().unwrap();
    let desc = CloneRemote {
        name: "origin".into(),
        url: "kit+memory://push".into(),
        kind: "memory".into(),
    };
    // One caller removes a tree to exercise incomplete attested history.
    let layout = kit_sync::init_clone_dir(temp.path(), &desc).unwrap();
    kit_core::fault::keep_loose(&layout);
    kit_sync::clone(
        temp.path(),
        &TransportSource::new(tx),
        &desc,
        &SyncOptions::default(),
        &NoopObserver,
    )
    .unwrap();
    let layout = RepoLayout::single(temp.path());
    let tip = refs::read_ref(&layout, "main").unwrap().unwrap();
    let mut env = kit_attest::envelope::decode(&attestation_fetch::envelope(tip)).unwrap();
    env.payload = String::from_utf8(env.payload)
        .unwrap()
        .replace("example.com/test/v1", predicate)
        .into_bytes();
    kit_attest::store::save(&layout, &tip, env.encode().unwrap().as_bytes()).unwrap();
    (temp, tip)
}
fn options() -> PushOptions<'static> {
    let mut opts = PushOptions::default();
    opts.target = PushTarget::Branch {
        local: "main".into(),
        remote: "main".into(),
        lease: PushLease::FastForward,
    };
    opts.remote_name = "origin";
    opts.attestations = true;
    opts
}
struct UpdateOnly;
impl kit_sync::push::StepAuthority for UpdateOnly {
    fn can_compact_attestations(&self) -> bool {
        false
    }
    fn authorize(&self, _: &str, _: RefWriteCondition, _: bool) -> Result<(), String> {
        Ok(())
    }
}
#[test]
fn compaction_replaces_4097_listed_packs_only_with_force_permission() {
    let tx = kit_transport_memory::MemoryTransport::new();
    let (tip, _) = attestation_fetch::code(&tx);
    let old = kit_attest::pack::build(&[&attestation_fetch::envelope(tip)], 4096).unwrap();
    let key = hash::hash(&old);
    tx.upload_blob(&old, &PackKey::new(key), None).unwrap();
    let node = kit_core::transfer::encode_packlist(None, &vec![key; 4096]).unwrap();
    let head = hash::hash(&node);
    tx.upload_blob(&node, &PackKey::new(head), None).unwrap();
    tx.update_ref(ATTESTMAP_REF, RefWriteCondition::Missing, &head)
        .unwrap();
    let (dir, _) = local(&tx, "example.com/new/v1");
    let mut opts = options();
    opts.control.authority = Some(&UpdateOnly);
    let result = kit_sync::push(dir.path(), &TransportSource::new(&tx), &opts).unwrap();
    assert_eq!(result.steps, 0);
    assert_eq!(result.attestations_pushed, 0);
    assert!(
        result
            .attestation_warnings
            .iter()
            .any(|s| s.contains("requires the f"))
    );
    assert_eq!(tx.read_ref(ATTESTMAP_REF).unwrap(), Some(head));
    opts.control.authority = None;
    let result = kit_sync::push(dir.path(), &TransportSource::new(&tx), &opts).unwrap();
    assert_eq!(result.attestations_pushed, 1);
    let next = tx.read_ref(ATTESTMAP_REF).unwrap().unwrap();
    let bytes = tx
        .download_blob(&PackKey::new(next), None, 1 << 20)
        .unwrap();
    let baseline = kit_core::transfer::decode_packlist(&bytes).unwrap();
    assert!(baseline.prev.is_none());
    assert_eq!(baseline.packs.len(), 1);
}
#[test]
fn simultaneous_attesters_both_survive_cas() {
    let tx = kit_transport_memory::MemoryTransport::new();
    attestation_fetch::code(&tx);
    let (a, _) = local(&tx, "example.com/a/v1");
    let (b, _) = local(&tx, "example.com/b/v1");
    let barrier = std::sync::Barrier::new(2);
    let source = TransportSource::new(&tx);
    std::thread::scope(|scope| {
        let source = &source;
        let barrier = &barrier;
        let a = scope.spawn(|| {
            let gated = Gated {
                deny_compaction: false,
                members_only: false,
                hook: None,
                source,
                barrier,
                first: std::cell::Cell::new(true),
                limits: kit_core::protocol::UploadLimits::default(),
            };
            kit_sync::push(a.path(), &gated, &options()).unwrap()
        });
        let b = scope.spawn(|| {
            let gated = Gated {
                deny_compaction: false,
                members_only: false,
                hook: None,
                source,
                barrier,
                first: std::cell::Cell::new(true),
                limits: kit_core::protocol::UploadLimits::default(),
            };
            kit_sync::push(b.path(), &gated, &options()).unwrap()
        });
        assert_eq!(a.join().unwrap().attestations_pushed, 1);
        assert_eq!(b.join().unwrap().attestations_pushed, 1);
    });
    let dir = tempfile::tempdir().unwrap();
    let desc = CloneRemote {
        name: "origin".into(),
        url: "kit+memory://push".into(),
        kind: "memory".into(),
    };
    let cloned = kit_sync::clone(
        dir.path(),
        &TransportSource::new(&tx),
        &desc,
        &SyncOptions::default(),
        &NoopObserver,
    )
    .unwrap();
    assert_eq!(cloned.pull.fetch.attestations_stored, 2);
}
#[test]
fn failed_attestation_log_does_not_fail_the_code_push() {
    let tx = kit_transport_memory::MemoryTransport::new();
    attestation_fetch::code(&tx);
    let (dir, _) = local(&tx, "example.com/local/v1");
    tx.update_ref(ATTESTMAP_REF, RefWriteCondition::Any, &[2; 32])
        .unwrap();
    let result = kit_sync::push(dir.path(), &TransportSource::new(&tx), &options()).unwrap();
    assert_eq!(result.attestations_pushed, 0);
    assert!(!result.attestation_warnings.is_empty());
}

// Both writers observe the same head before either can publish.
struct Gated<'a> {
    source: &'a TransportSource<'a>,
    barrier: &'a std::sync::Barrier,
    first: std::cell::Cell<bool>,
    limits: kit_core::protocol::UploadLimits,
    deny_compaction: bool,
    members_only: bool,
    hook: Option<&'a dyn Fn(bool)>,
}
impl kit_sync::RemoteSource for Gated<'_> {
    fn upload_limits(&self) -> kit_core::protocol::UploadLimits {
        self.limits
    }
    fn supports_push(&self) -> bool {
        true
    }
    fn supports_attestations(&self) -> bool {
        true
    }
    fn list_branches(&self) -> Result<Vec<refs::Ref>, kit_sync::SourceError> {
        self.source.list_branches()
    }
    fn list_refs(&self, prefix: &str) -> Result<Vec<refs::Ref>, kit_sync::SourceError> {
        self.source.list_refs(prefix)
    }
    fn read_ref(&self, name: &str) -> Result<Option<Hash>, kit_sync::SourceError> {
        if name == ATTESTMAP_REF
            && let Some(hook) = self.hook
        {
            hook(false);
        }
        let result = self.source.read_ref(name);
        if name == ATTESTMAP_REF && self.first.replace(false) {
            self.barrier.wait();
        }
        result
    }
    fn download_blob(&self, key: &PackKey, hint: &str) -> Result<Vec<u8>, kit_sync::SourceError> {
        self.source.download_blob(key, hint)
    }
    fn download_pack(
        &self,
        key: &PackKey,
        hint: &str,
        sink: &mut dyn kit_core::protocol::PackSink,
    ) -> Result<(), kit_sync::SourceError> {
        if self.members_only && hint == ATTESTMAP_REF {
            let mut head = self.source.read_ref(ATTESTMAP_REF)?;
            let mut member = false;
            while let Some(id) = head {
                let node = kit_core::transfer::decode_packlist(
                    &self.source.download_blob(&PackKey::new(id), hint)?,
                )
                .unwrap();
                if PackKey::new(id) == *key || node.packs.iter().any(|id| PackKey::new(*id) == *key)
                {
                    member = true;
                    break;
                }
                head = node.prev;
            }
            if !member {
                return Err(kit_sync::SourceError::PackNotFound);
            }
        }
        self.source.download_pack(key, hint, sink)
    }
    fn upload_pack(
        &self,
        body: &dyn kit_core::protocol::PackBody,
        key: &PackKey,
        hint: &str,
    ) -> Result<(), kit_sync::SourceError> {
        self.source.upload_pack(body, key, hint)
    }
    fn upload_blob(
        &self,
        bytes: &[u8],
        key: &PackKey,
        hint: &str,
    ) -> Result<(), kit_sync::SourceError> {
        self.source.upload_blob(bytes, key, hint)
    }
    fn write_attestmap(
        &self,
        condition: RefWriteCondition,
        tip: &Hash,
        keys: &[PackKey],
    ) -> Result<(), kit_sync::SourceError> {
        if let Some(budget) = self.limits.data_packs_per_advance {
            assert!(keys.len() <= budget + 1);
        }
        if self.deny_compaction {
            let bytes = self
                .source
                .download_blob(&PackKey::new(*tip), ATTESTMAP_REF)?;
            if kit_core::transfer::decode_packlist(&bytes)
                .unwrap()
                .prev
                .is_none()
            {
                return Err(kit_sync::SourceError::Remote(Box::new(
                    kit_sync::RemoteFailure {
                        code: "permission_denied".into(),
                        message: "force required".into(),
                        status: 403,
                        details: Vec::new(),
                        headers: Vec::new(),
                    },
                )));
            }
        }
        if let Some(hook) = self.hook {
            hook(true);
        }
        self.source.write_attestmap(condition, tip, keys)
    }
}

#[test]
fn compaction_splits_existing_packs_under_smaller_upload_and_ticket_caps() {
    let tx = kit_transport_memory::MemoryTransport::new();
    let (tip, _) = attestation_fetch::code(&tx);
    let envelopes: Vec<_> = (0..8)
        .map(|n| {
            let mut env = kit_attest::envelope::decode(&attestation_fetch::envelope(tip)).unwrap();
            env.payload = String::from_utf8(env.payload)
                .unwrap()
                .replace("example.com/test/v1", &format!("example.com/old{n}/v1"))
                .into_bytes();
            env.encode().unwrap().into_bytes()
        })
        .collect();
    let old = kit_attest::pack::build(
        &envelopes.iter().map(Vec::as_slice).collect::<Vec<_>>(),
        1 << 20,
    )
    .unwrap();
    let key = hash::hash(&old);
    tx.upload_blob(&old, &PackKey::new(key), None).unwrap();
    let node = kit_core::transfer::encode_packlist(None, &vec![key; 4096]).unwrap();
    let id = hash::hash(&node);
    tx.upload_blob(&node, &PackKey::new(id), None).unwrap();
    tx.update_ref(ATTESTMAP_REF, RefWriteCondition::Missing, &id)
        .unwrap();
    let (dir, _) = local(&tx, "example.com/new/v1");
    let source = TransportSource::new(&tx);
    let mut gated = Gated {
        deny_compaction: false,
        members_only: true,
        hook: None,
        source: &source,
        barrier: &std::sync::Barrier::new(1),
        first: std::cell::Cell::new(false),
        limits: kit_core::protocol::UploadLimits {
            max_pack_bytes: Some(1024),
            data_packs_per_advance: Some(16),
            ..Default::default()
        },
    };
    gated.limits.data_packs_per_advance = Some(1);
    let refused = kit_sync::push(dir.path(), &gated, &options()).unwrap();
    assert_eq!(refused.attestations_pushed, 0);
    assert_eq!(tx.read_ref(ATTESTMAP_REF).unwrap(), Some(id));
    assert!(
        refused
            .attestation_warnings
            .iter()
            .any(|w| w.contains("atomic upload ticket limit"))
    );
    assert!(
        !refused
            .attestation_warnings
            .iter()
            .any(|w| w.contains("permanent"))
    );
    gated.limits.data_packs_per_advance = Some(16);
    let report = kit_sync::push(dir.path(), &gated, &options()).unwrap();
    assert_eq!(report.attestations_pushed, 1);
    assert!(
        report
            .attestation_warnings
            .iter()
            .all(|w| w.contains("permanent")),
        "{:?}",
        report.attestation_warnings
    );
    let id = tx.read_ref(ATTESTMAP_REF).unwrap().unwrap();
    let bytes = tx.download_blob(&PackKey::new(id), None, 1 << 20).unwrap();
    let node = kit_core::transfer::decode_packlist(&bytes).unwrap();
    assert!(node.prev.is_none());
    assert_eq!(node.packs.len(), 9);
}

#[test]
fn invalid_local_and_remote_envelopes_do_not_block_valid_publication() {
    let tx = kit_transport_memory::MemoryTransport::new();
    attestation_fetch::code(&tx);
    let (dir, tip) = local(&tx, "example.com/good/v1");
    let layout = RepoLayout::single(dir.path());
    kit_attest::store::save(&layout, &tip, b"invalid").unwrap();
    let bad = b"invalid pack";
    let key = hash::hash(bad);
    tx.upload_blob(bad, &PackKey::new(key), None).unwrap();
    let node = kit_core::transfer::encode_packlist(None, &vec![key; 4096]).unwrap();
    let id = hash::hash(&node);
    tx.upload_blob(&node, &PackKey::new(id), None).unwrap();
    tx.update_ref(ATTESTMAP_REF, RefWriteCondition::Missing, &id)
        .unwrap();
    let report = kit_sync::push(dir.path(), &TransportSource::new(&tx), &options()).unwrap();
    assert_eq!(report.attestations_pushed, 1);
    assert!(
        report
            .attestation_warnings
            .iter()
            .any(|w| w.contains("invalid local"))
    );
    assert!(
        report
            .attestation_warnings
            .iter()
            .any(|w| w.contains("invalid attestation pack"))
    );
}

#[test]
fn depth_64_rebaseline_preserves_oldest_first_pack_order_under_update_permission() {
    let tx = kit_transport_memory::MemoryTransport::new();
    let (tip, _) = attestation_fetch::code(&tx);
    let env = attestation_fetch::envelope(tip);
    let pack = kit_attest::pack::build(&[&env], 4096).unwrap();
    let key = hash::hash(&pack);
    for _ in 0..64 {
        attestation_fetch::append(&tx, &pack);
    }
    let (dir, _) = local(&tx, "example.com/new/v1");
    let mut opts = options();
    opts.control.authority = Some(&UpdateOnly);
    let report = kit_sync::push(dir.path(), &TransportSource::new(&tx), &opts).unwrap();
    assert_eq!(report.attestations_pushed, 1);
    let id = tx.read_ref(ATTESTMAP_REF).unwrap().unwrap();
    let bytes = tx.download_blob(&PackKey::new(id), None, 1 << 20).unwrap();
    let node = kit_core::transfer::decode_packlist(&bytes).unwrap();
    assert!(node.prev.is_none());
    assert_eq!(&node.packs[..64], &vec![key; 64]);
    assert_eq!(node.packs.len(), 65);
}

#[test]
fn push_skips_private_git_locators_and_publishes_safe_envelopes() {
    let tx = kit_transport_memory::MemoryTransport::new();
    attestation_fetch::code(&tx);
    let (dir, tip) = local(&tx, "example.com/local/v1");
    let layout = RepoLayout::single(dir.path());
    let safe = std::fs::read(&kit_attest::store::list(&layout, &tip).unwrap()[0]).unwrap();
    let mut published = vec![safe];
    let mut skipped = Vec::new();
    let bridge_cases = [
        ("https://user:example@example.org/repo", Some("userinfo")),
        ("ssh://user@example.org/repo", Some("userinfo")),
        ("/private/example/repo", Some("local path")),
        ("relative/repo", Some("local path")),
        ("git@example.org:repo", Some("local path")),
        ("FiLe:///private/example/repo", Some("local path")),
        ("https://example.org/repo?key=example", Some("query")),
        ("https://example.org/repo?", Some("query")),
        ("https://example.org/repo#example", Some("fragment")),
        ("https://example.org/path@revision", Some("userinfo")),
        ("https://user:part/part@example.org/repo", Some("userinfo")),
        ("https://user%40example.org/repo", Some("userinfo")),
        ("/private/https://example.org/repo", Some("local path")),
        ("helper::https://example.org/repo", Some("local path")),
        ("C://private/repo", Some("local path")),
        (r"https://localhost\private\repo", Some("local path")),
        ("https:///private/repo", Some("local path")),
        ("https://example.org/:/private/repo", Some("local path")),
        ("1https://example.org/repo", Some("local path")),
        ("ssh://[::1]:22/group/repo", None),
        ("ssh://[::1]/group/repo", None),
        ("https://example.org:443/repo", None),
        ("https://example.org/repo", None),
        ("local", None),
    ];
    let import_cases = [
        ("/private/old-import/repo", Some("local path")),
        ("https://user:partial", Some("userinfo")),
        ("https://[user:partial]/repo", Some("userinfo")),
        ("https://user:123:456/repo", Some("userinfo")),
        ("https://[::1]partial/repo", Some("userinfo")),
        ("https://[::1/repo", Some("userinfo")),
        ("https://:443/repo", Some("userinfo")),
        ("https://example.org:/repo", Some("userinfo")),
        ("file:///private/source/repo", Some("local path")),
        ("https://example.org/source", None),
        ("local", None),
    ];
    let other_cases = [("file:///example/provenance/source", None)];
    for (kind, cases) in [
        ("git-bridge", bridge_cases.as_slice()),
        ("git-import", import_cases.as_slice()),
        ("provenance", other_cases.as_slice()),
    ] {
        for &(locator, reason) in cases {
            let bytes = attestation_fetch::git_locator_envelope(tip, kind, locator);
            let (id, path) = kit_attest::store::save(&layout, &tip, &bytes).unwrap();
            if let Some(reason) = reason {
                skipped.push((kind, locator, id, path, reason));
            } else {
                published.push(bytes);
            }
        }
    }
    let report = kit_sync::push(dir.path(), &TransportSource::new(&tx), &options()).unwrap();
    assert_eq!(report.attestations_pushed, published.len());
    assert_eq!(report.attestation_warnings.len(), skipped.len() + 1);
    for (kind, locator, id, path, reason) in skipped {
        assert!(report.attestation_warnings.iter().any(|warning| {
            warning.contains("skipped")
                && warning.contains(kind)
                && warning.contains(&hash::to_hex(&id))
                && warning.contains(reason)
                && !warning.contains(locator)
        }));
        assert!(path.is_file());
    }
    published.sort_by_key(|bytes| hash::hash(bytes));
    let expected = kit_attest::pack::build(
        &published.iter().map(Vec::as_slice).collect::<Vec<_>>(),
        1 << 20,
    )
    .unwrap();
    let head = tx.read_ref(ATTESTMAP_REF).unwrap().unwrap();
    let node = kit_core::transfer::decode_packlist(
        &tx.download_blob(&PackKey::new(head), None, 4096).unwrap(),
    )
    .unwrap();
    assert_eq!(node.packs, vec![hash::hash(&expected)]);
}

#[test]
fn compaction_skips_reuploading_unsafe_git_bridge_envelopes() {
    let tx = kit_transport_memory::MemoryTransport::new();
    let (tip, _) = attestation_fetch::code(&tx);
    let mirror = "https://example.org/repo?key=example";
    let bridge = attestation_fetch::git_locator_envelope(tip, "git-bridge", mirror);
    let safe = attestation_fetch::envelope(tip);
    let safe_pack = kit_attest::pack::build(&[&safe], 4096).unwrap();
    let old_pack = kit_attest::pack::build(&[&bridge, &safe], 4096).unwrap();
    let key = hash::hash(&old_pack);
    tx.upload_blob(&old_pack, &PackKey::new(key), None).unwrap();
    let node = kit_core::transfer::encode_packlist(None, &vec![key; 4096]).unwrap();
    let head = hash::hash(&node);
    tx.upload_blob(&node, &PackKey::new(head), None).unwrap();
    tx.update_ref(ATTESTMAP_REF, RefWriteCondition::Missing, &head)
        .unwrap();
    attestation_fetch::append(&tx, &safe_pack);
    let (dir, tip) = local(&tx, "example.com/local/v1");
    let layout = RepoLayout::single(dir.path());
    for path in kit_attest::store::list(&layout, &tip).unwrap() {
        std::fs::remove_file(path).unwrap();
    }
    let report = kit_sync::push(dir.path(), &TransportSource::new(&tx), &options()).unwrap();
    assert_eq!(report.attestations_pushed, 0);
    let head = tx.read_ref(ATTESTMAP_REF).unwrap().unwrap();
    let node = kit_core::transfer::decode_packlist(
        &tx.download_blob(&PackKey::new(head), None, 4096).unwrap(),
    )
    .unwrap();
    assert!(node.prev.is_none());
    assert_eq!(node.packs, vec![hash::hash(&safe_pack)]);
    assert!(report.attestation_warnings.iter().any(|warning| {
        warning.contains("skipped")
            && warning.contains("during compaction")
            && warning.contains(&hash::to_hex(&hash::hash(&bridge)))
            && warning.contains("query")
            && !warning.contains(mirror)
    }));
}
#[test]
fn cached_push_never_walks_an_incomplete_tree() {
    let tx = kit_transport_memory::MemoryTransport::new();
    let (_, tree) = attestation_fetch::code(&tx);
    let (dir, _) = local(&tx, "example.com/local/v1");
    let source = TransportSource::new(&tx);
    assert_eq!(
        kit_sync::push(dir.path(), &source, &options())
            .unwrap()
            .attestations_pushed,
        1
    );
    let layout = RepoLayout::single(dir.path());
    let hex = hash::to_hex(&tree);
    std::fs::remove_file(layout.objects_dir().join(&hex[..2]).join(&hex[2..])).unwrap();
    let report = kit_sync::push(dir.path(), &source, &options()).unwrap();
    assert_eq!(report.attestations_pushed, 0);
    assert!(report.attestation_warnings.is_empty());
}

#[test]
fn owner_with_only_fetched_envelopes_compacts_an_overfull_log() {
    let tx = kit_transport_memory::MemoryTransport::new();
    let (tip, _) = attestation_fetch::code(&tx);
    let pack = kit_attest::pack::build(&[&attestation_fetch::envelope(tip)], 4096).unwrap();
    let key = hash::hash(&pack);
    tx.upload_blob(&pack, &PackKey::new(key), None).unwrap();
    let first = kit_core::transfer::encode_packlist(None, &vec![key; 4096]).unwrap();
    let id = hash::hash(&first);
    tx.upload_blob(&first, &PackKey::new(id), None).unwrap();
    tx.update_ref(ATTESTMAP_REF, RefWriteCondition::Missing, &id)
        .unwrap();
    attestation_fetch::append(&tx, &pack);
    let (dir, _) = local(&tx, "example.com/local/v1");
    // Remove the sole authored envelope; only fetched provenance remains.
    let layout = RepoLayout::single(dir.path());
    for path in kit_attest::store::list(&layout, &tip).unwrap() {
        let bytes = std::fs::read(&path).unwrap();
        if !kit_sync::attestation_records::fetched_path(&layout, &hash::hash(&bytes)).exists() {
            std::fs::remove_file(path).unwrap();
        }
    }
    let report = kit_sync::push(dir.path(), &TransportSource::new(&tx), &options()).unwrap();
    assert_eq!(report.attestations_pushed, 0);
    assert!(report.attestation_warnings.is_empty());
    let id = tx.read_ref(ATTESTMAP_REF).unwrap().unwrap();
    let bytes = tx.download_blob(&PackKey::new(id), None, 1 << 20).unwrap();
    let node = kit_core::transfer::decode_packlist(&bytes).unwrap();
    assert!(node.prev.is_none());
    assert_eq!(node.packs, vec![key]);
}

#[test]
fn refused_compaction_retries_do_not_grow_the_published_log() {
    use kit_sync::RemoteSource;
    let tx = kit_transport_memory::MemoryTransport::new();
    let (tip, _) = attestation_fetch::code(&tx);
    let pack = kit_attest::pack::build(&[&attestation_fetch::envelope(tip)], 4096).unwrap();
    let key = hash::hash(&pack);
    tx.upload_blob(&pack, &PackKey::new(key), None).unwrap();
    let first = kit_core::transfer::encode_packlist(None, &vec![key; 4096]).unwrap();
    let id = hash::hash(&first);
    tx.upload_blob(&first, &PackKey::new(id), None).unwrap();
    tx.update_ref(ATTESTMAP_REF, RefWriteCondition::Missing, &id)
        .unwrap();
    let (dir, _) = local(&tx, "example.com/new/v1");
    let source = TransportSource::new(&tx);
    let gated = Gated {
        source: &source,
        barrier: &std::sync::Barrier::new(1),
        first: std::cell::Cell::new(false),
        limits: kit_core::protocol::UploadLimits::default(),
        deny_compaction: true,
        members_only: false,
        hook: None,
    };
    let result = kit_sync::push(dir.path(), &gated, &options()).unwrap();
    assert!(
        result
            .attestation_warnings
            .iter()
            .any(|warning| warning.contains("requires f"))
    );
    let after = gated.read_ref(ATTESTMAP_REF).unwrap();
    assert_eq!(after, Some(id));
    assert_eq!(result.attestations_pushed, 0);
    assert!(
        !result
            .attestation_warnings
            .iter()
            .any(|w| w.contains("permanent"))
    );
    let layout = RepoLayout::single(dir.path());
    let cache = kit_sync::attestation_records::path(&layout, &gated, "origin", "", true);
    assert!(!cache.exists());
    let again = kit_sync::push(dir.path(), &gated, &options()).unwrap();
    assert!(
        again
            .attestation_warnings
            .iter()
            .any(|warning| warning.contains("requires f"))
    );
    assert_eq!(gated.read_ref(ATTESTMAP_REF).unwrap(), after);
}

#[test]
fn stale_subjects_never_block_commit_attestations_on_an_incomplete_tree() {
    for missing in [false, true] {
        let tx = kit_transport_memory::MemoryTransport::new();
        let (_, tree) = attestation_fetch::code(&tx);
        let (dir, _) = local(&tx, "example.com/valid/v1");
        let layout = RepoLayout::single(dir.path());
        let store = kit_core::store::ObjectStore::open(&layout).unwrap();
        let subject = if missing {
            [99; 32]
        } else {
            store
                .write(
                    &kit_core::serialize::serialize(&kit_core::object::Object::Blob(
                        kit_core::object::Blob {
                            data: b"unpublished blob".to_vec(),
                        },
                    ))
                    .unwrap(),
                )
                .unwrap()
        };
        kit_attest::store::save(&layout, &subject, &attestation_fetch::envelope(subject)).unwrap();
        store.remove_object(&tree).unwrap();
        let report = kit_sync::push(dir.path(), &TransportSource::new(&tx), &options()).unwrap();
        assert_eq!(report.attestations_pushed, 1);
        assert!(
            report
                .attestation_warnings
                .iter()
                .any(|warning| warning.contains("subjects"))
        );
    }
}

#[test]
fn permanence_warning_is_recorded_only_after_publication() {
    use kit_sync::Observer;
    struct Warning<'a> {
        transport: &'a kit_transport_memory::MemoryTransport,
        count: std::sync::atomic::AtomicUsize,
        pack: PackKey,
    }
    impl Observer<kit_sync::SyncEvent> for Warning<'_> {
        fn event(&self, event: &kit_sync::SyncEvent) {
            if matches!(event, kit_sync::SyncEvent::AttestationWarning { message } if message.contains("permanent"))
            {
                assert!(self.transport.read_ref(ATTESTMAP_REF).unwrap().is_some());
                assert!(self.transport.pack_exists(&self.pack, None).unwrap());
                self.count
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
    let transport = kit_transport_memory::MemoryTransport::new();
    attestation_fetch::code(&transport);
    let (dir, _) = local(&transport, "example.com/local/v1");
    let layout = RepoLayout::single(dir.path());
    let bytes = std::fs::read(
        kit_attest::store::list(&layout, &refs::read_ref(&layout, "main").unwrap().unwrap())
            .unwrap()
            .remove(0),
    )
    .unwrap();
    let pack = kit_attest::pack::build(&[&bytes], kit_core::protocol::PACK_BODY_LIMIT).unwrap();
    let warning = Warning {
        transport: &transport,
        count: std::sync::atomic::AtomicUsize::new(0),
        pack: PackKey::new(hash::hash(&pack)),
    };
    let mut opts = options();
    opts.control.observer = &warning;
    let report = kit_sync::push(dir.path(), &TransportSource::new(&transport), &opts).unwrap();
    assert_eq!(report.attestations_pushed, 1);
    assert_eq!(warning.count.load(std::sync::atomic::Ordering::Relaxed), 1);
}

#[test]
fn concurrent_compaction_and_append_preserve_every_envelope() {
    for shrink in [false, true] {
        let tx = kit_transport_memory::MemoryTransport::new();
        let (tip, _) = attestation_fetch::code(&tx);
        let old = kit_attest::pack::build(&[&attestation_fetch::envelope(tip)], 4096).unwrap();
        let old_key = hash::hash(&old);
        tx.upload_blob(&old, &PackKey::new(old_key), None).unwrap();
        let bytes = kit_core::transfer::encode_packlist(None, &vec![old_key; 4096]).unwrap();
        let id = hash::hash(&bytes);
        tx.upload_blob(&bytes, &PackKey::new(id), None).unwrap();
        tx.update_ref(ATTESTMAP_REF, RefWriteCondition::Missing, &id)
            .unwrap();
        let (dir, _) = local(&tx, "example.com/local/v1");
        let reads = std::cell::Cell::new(0);
        let fired = std::cell::Cell::new(false);
        let remote_env = {
            let mut env = kit_attest::envelope::decode(&attestation_fetch::envelope(tip)).unwrap();
            env.payload = String::from_utf8(env.payload)
                .unwrap()
                .replace("example.com/test/v1", "example.com/racing/v1")
                .into_bytes();
            env.encode().unwrap().into_bytes()
        };
        let remote_pack = kit_attest::pack::build(&[&remote_env], 4096).unwrap();
        let hook = |writing: bool| {
            if !writing {
                reads.set(reads.get() + 1);
            }
            if fired.get() || (shrink && (writing || reads.get() != 2)) || (!shrink && !writing) {
                return;
            }
            fired.set(true);
            if shrink {
                let bytes = kit_core::transfer::encode_packlist(None, &[old_key]).unwrap();
                let id = hash::hash(&bytes);
                tx.upload_blob(&bytes, &PackKey::new(id), None).unwrap();
                tx.update_ref(ATTESTMAP_REF, RefWriteCondition::Any, &id)
                    .unwrap();
            } else {
                attestation_fetch::append(&tx, &remote_pack);
            }
        };
        let source = TransportSource::new(&tx);
        let gated = Gated {
            source: &source,
            barrier: &std::sync::Barrier::new(1),
            first: std::cell::Cell::new(false),
            limits: kit_core::protocol::UploadLimits::default(),
            deny_compaction: false,
            members_only: true,
            hook: Some(&hook),
        };
        let report = kit_sync::push(dir.path(), &gated, &options()).unwrap();
        assert_eq!(report.attestations_pushed, 1);
        assert!(fired.get());
        let clone_dir = tempfile::tempdir().unwrap();
        let remote = CloneRemote {
            name: "verify".into(),
            url: "kit+memory://verify".into(),
            kind: "memory".into(),
        };
        kit_sync::clone(
            clone_dir.path(),
            &source,
            &remote,
            &SyncOptions::default(),
            &NoopObserver,
        )
        .unwrap();
        let layout = RepoLayout::single(clone_dir.path());
        assert_eq!(
            kit_attest::store::list(&layout, &tip).unwrap().len(),
            if shrink { 2 } else { 3 }
        );
    }
}

/// Always reports an interrupt, as after a Ctrl-C.
struct Interrupted;
impl kit_sync::Observer<kit_sync::SyncEvent> for Interrupted {
    fn cancelled(&self) -> bool {
        true
    }
}

/// An interrupt in the attestation phase ends the push as interrupted, not
/// as a success with a warning. The branch is already up to date, so the
/// attestation phase is the first to see the interrupt.
#[test]
fn an_interrupt_in_the_attestation_phase_ends_the_push_as_interrupted() {
    let tx = kit_transport_memory::MemoryTransport::new();
    attestation_fetch::code(&tx);
    let (dir, _) = local(&tx, "example.com/new/v1");
    let before = tx.read_ref(ATTESTMAP_REF).unwrap();
    let mut opts = options();
    opts.control.observer = &Interrupted;
    let result = kit_sync::push(dir.path(), &TransportSource::new(&tx), &opts);
    assert!(
        matches!(
            result,
            Err(kit_sync::PushError::Sync(kit_sync::SyncError::Interrupted))
        ),
        "{result:?}"
    );
    assert_eq!(tx.read_ref(ATTESTMAP_REF).unwrap(), before);
    // The next push publishes the envelope.
    let report = kit_sync::push(dir.path(), &TransportSource::new(&tx), &options()).unwrap();
    assert_eq!(report.attestations_pushed, 1);
}

#[test]
fn a_small_append_flattens_a_linked_log_and_keeps_the_old_pack_order() {
    let tx = kit_transport_memory::MemoryTransport::new();
    let (tip, _) = attestation_fetch::code(&tx);
    let mut expected = Vec::new();
    for i in 0..15 {
        let bytes = attestation_fetch::git_locator_envelope(
            tip,
            "git-bridge",
            &format!("https://example.org/old/{i}"),
        );
        let pack = kit_attest::pack::build(&[&bytes], 4096).unwrap();
        expected.push(hash::hash(&pack));
        attestation_fetch::append(&tx, &pack);
    }
    let old = tx.read_ref(ATTESTMAP_REF).unwrap().unwrap();
    let (dir, _) = local(&tx, "example.com/new/v1");
    let mut opts = options();
    opts.control.authority = Some(&UpdateOnly);
    let report = kit_sync::push(dir.path(), &TransportSource::new(&tx), &opts).unwrap();
    assert_eq!(report.attestations_pushed, 1);
    let read = |id| {
        let key = PackKey::new(id);
        let bytes = tx.download_blob(&key, None, 1 << 20).unwrap();
        key.verify_bytes(&bytes).unwrap();
        kit_core::transfer::decode_packlist(&bytes).unwrap()
    };
    let node = read(tx.read_ref(ATTESTMAP_REF).unwrap().unwrap());
    assert!(node.prev.is_none());
    assert_eq!(node.packs.len(), 16);
    assert_eq!(node.packs[..15], expected);
    assert!(read(old).prev.is_some());
}

#[test]
fn larger_indexes_and_small_upload_limits_keep_the_link() {
    for (count, limit) in [(128, 1 << 20), (40, 1024)] {
        let tx = kit_transport_memory::MemoryTransport::new();
        let (tip, _) = attestation_fetch::code(&tx);
        let (dir, _) = local(&tx, "example.com/new/v1");
        let pack = kit_attest::pack::build(&[&attestation_fetch::envelope(tip)], 4096).unwrap();
        let key = hash::hash(&pack);
        tx.upload_blob(&pack, &PackKey::new(key), None).unwrap();
        let previous = kit_core::transfer::encode_packlist(None, &vec![key; count]).unwrap();
        let head = hash::hash(&previous);
        tx.upload_blob(&previous, &PackKey::new(head), None)
            .unwrap();
        tx.update_ref(ATTESTMAP_REF, RefWriteCondition::Missing, &head)
            .unwrap();
        let source = Gated {
            source: &TransportSource::new(&tx),
            barrier: &std::sync::Barrier::new(1),
            first: std::cell::Cell::new(false),
            limits: kit_core::protocol::UploadLimits {
                max_pack_bytes: Some(limit),
                ..Default::default()
            },
            deny_compaction: false,
            members_only: true,
            hook: None,
        };
        let report = kit_sync::push(dir.path(), &source, &options()).unwrap();
        assert_eq!(report.attestations_pushed, 1);
        let id = tx.read_ref(ATTESTMAP_REF).unwrap().unwrap();
        let bytes = tx.download_blob(&PackKey::new(id), None, limit).unwrap();
        let node = kit_core::transfer::decode_packlist(&bytes).unwrap();
        assert_eq!(node.prev, Some(head));
        assert_eq!(node.packs.len(), 1);
    }
}

#[test]
fn an_append_refuses_a_well_formed_predecessor_under_the_wrong_key() {
    let tx = kit_transport_memory::MemoryTransport::new();
    attestation_fetch::code(&tx);
    let (dir, _) = local(&tx, "example.com/new/v1");
    let wrong = [3; 32];
    let previous = kit_core::transfer::encode_packlist(None, &[]).unwrap();
    tx.upload_pack(
        &kit_core::protocol::SliceBody(&previous),
        &PackKey::new(wrong),
        None,
    )
    .unwrap();
    let node = kit_core::transfer::encode_packlist(Some(wrong), &[]).unwrap();
    let head = hash::hash(&node);
    tx.upload_blob(&node, &PackKey::new(head), None).unwrap();
    tx.update_ref(ATTESTMAP_REF, RefWriteCondition::Missing, &head)
        .unwrap();
    let report = kit_sync::push(dir.path(), &TransportSource::new(&tx), &options()).unwrap();
    assert_eq!(report.attestations_pushed, 0);
    assert!(!report.attestation_warnings.is_empty());
    assert_eq!(tx.read_ref(ATTESTMAP_REF).unwrap(), Some(head));
}
