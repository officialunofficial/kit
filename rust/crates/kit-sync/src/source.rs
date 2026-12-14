//! Remote repository reads and optional native push operations.
//!
//! Reads list branches, read refs, and download packmap nodes and packs.
//! Push adds bounded uploads and conditioned head/packmap advances.
//! [`TransportSource`] delegates these operations to kit-core's synchronous
//! [`Transport`], preserving every existing scheme. Read-only sources retain
//! the default push refusal.

use kit_core::hash::Hash;
use kit_core::protocol::{PackBody, PackKey, PackSink, Transport};
use kit_core::refs::Ref;

use crate::SourceError;
use crate::error::SyncError;

/// A remote repository. Read-only backends keep the default push refusal.
pub trait RemoteSource {
    /// A shared handle for independent pack reads. Sources default to serial reads.
    fn parallel_download_source(&self) -> Option<&(dyn RemoteSource + Sync)> {
        None
    }

    /// Whether the remote supports the attestation log. Unknown sources refuse.
    fn supports_attestations(&self) -> bool {
        false
    }

    /// Publish the attestation log under Missing or Match, consuming uploaded
    /// pack and node keys. A key without a session reservation must already
    /// belong to the repository. Any is refused.
    fn write_attestmap(
        &self,
        condition: kit_core::refs::RefWriteCondition,
        tip: &Hash,
        keys: &[PackKey],
    ) -> Result<(), SourceError> {
        let _ = (condition, tip, keys);
        Err(SourceError::ProtocolError)
    }

    /// Every branch (`refs/heads/*`) with its tip, named without the prefix.
    fn list_branches(&self) -> Result<Vec<Ref>, SourceError>;
    /// Every ref under `prefix` (`refs/tags/`, `refs/kit/tagmap/`) with its
    /// value, named without the prefix and sorted by name, as
    /// [`Transport::list_refs`] returns them. Required, so that no source can
    /// silently fetch no tags.
    fn list_refs(&self, prefix: &str) -> Result<Vec<Ref>, SourceError>;
    /// A strong read of one ref by its full name (`refs/heads/main`,
    /// `refs/kit/packmap/main`).
    fn read_ref(&self, name: &str) -> Result<Option<Hash>, SourceError>;
    /// Download a packmap node blob, of at most the node bound the source
    /// keeps. `ref_hint` is the full head ref the node is for.
    fn download_blob(&self, key: &PackKey, ref_hint: &str) -> Result<Vec<u8>, SourceError>;
    /// Download a pack into `sink`. `ref_hint` is the full head ref the pack
    /// is for. A source never retries an attempt after
    /// [`PackSink::failed`] is set.
    fn download_pack(
        &self,
        key: &PackKey,
        ref_hint: &str,
        sink: &mut dyn PackSink,
    ) -> Result<(), SourceError>;

    /// Whether the remote builds window packs for a shallow fetch
    /// (SPEC-SHALLOW §8.2). Unknown sources refuse.
    fn supports_download_window(&self) -> bool {
        false
    }

    /// `DownloadWindow`: the packs go to `sink` and the reply is the boundary
    /// the server listed. The caller checks the window before it names
    /// anything.
    fn download_window(
        &self,
        request: &kit_core::protocol::WindowRequest,
        sink: &mut dyn kit_core::protocol::WindowSink,
    ) -> Result<Vec<Hash>, SourceError> {
        let _ = (request, sink);
        Err(SourceError::Unsupported(
            kit_core::protocol::SHALLOW_UNSUPPORTED,
        ))
    }

    /// The remote's repository cursor (SPEC-TRANSPORT §1.2), or `None` when
    /// it offers none.
    fn repo_cursor(&self) -> Result<Option<kit_core::protocol::RepoCursor>, SourceError> {
        Ok(None)
    }

    /// Whether this source implements the native push operations. Read-only
    /// sources refuse push before any local tracking or remote mutation.
    fn supports_push(&self) -> bool {
        false
    }
    /// Check a content-addressed pack before uploading.
    fn pack_exists(&self, key: &PackKey, hint: &str) -> Result<bool, SourceError> {
        let _ = (key, hint);
        Ok(false)
    }
    /// The length of the pack stored under `key`, when the source can read
    /// it without fetching the pack; `None` when the pack is not stored or
    /// the length is not known. One attempt, never a retry ladder.
    fn pack_len(&self, key: &PackKey, hint: &str) -> Result<Option<u64>, SourceError> {
        let _ = (key, hint);
        Ok(None)
    }
    /// Upload a sealed pack using the head ref as its authorization hint.
    /// A retry reads `pack` again from its start.
    fn upload_pack(
        &self,
        pack: &dyn PackBody,
        key: &PackKey,
        head_ref: &str,
    ) -> Result<(), SourceError> {
        let _ = (pack, key, head_ref);
        Err(SourceError::ProtocolError)
    }
    /// Upload a packmap node using the head ref as its authorization hint.
    fn upload_blob(&self, bytes: &[u8], key: &PackKey, head_ref: &str) -> Result<(), SourceError> {
        let _ = (bytes, key, head_ref);
        Err(SourceError::ProtocolError)
    }
    /// Advance a head under its lease.
    fn update_ref(
        &self,
        name: &str,
        condition: kit_core::refs::RefWriteCondition,
        tip: &Hash,
    ) -> Result<(), SourceError> {
        let _ = (name, condition, tip);
        Err(SourceError::ProtocolError)
    }
    /// Advance the packmap and head, consuming their upload commitments.
    #[allow(clippy::too_many_arguments)]
    fn advance_refs_committing(
        &self,
        head: &str,
        head_condition: kit_core::refs::RefWriteCondition,
        tip: &Hash,
        packmap: &str,
        packmap_condition: kit_core::refs::RefWriteCondition,
        node: &Hash,
        keys: &[PackKey],
    ) -> Result<kit_core::protocol::CommitOutcome, SourceError> {
        let _ = (
            head,
            head_condition,
            tip,
            packmap,
            packmap_condition,
            node,
            keys,
        );
        Err(SourceError::ProtocolError)
    }
    /// Delete a head ref and then its chain ref, each under `Match`, as
    /// [`Transport::delete_refs`] defines it. `map_expected` `None` deletes
    /// the head alone. The default refuses, as the other write verbs do.
    fn delete_refs(
        &self,
        head: &str,
        head_expected: &Hash,
        map: &str,
        map_expected: Option<&Hash>,
    ) -> Result<kit_core::protocol::AdvanceOutcome, SourceError> {
        let _ = (head, head_expected, map, map_expected);
        Err(SourceError::ProtocolError)
    }
    /// Remote upload bounds, unchanged from the transport contract.
    fn upload_limits(&self) -> kit_core::protocol::UploadLimits {
        kit_core::protocol::UploadLimits::default()
    }
    /// The most distinct objects one advance may carry for the server to
    /// inspect, when it says (SPEC-TRANSPORT-CONNECT §2.1,
    /// `inspection_max_objects`). `None` sets no bound.
    fn inspection_max_objects(&self) -> Option<u64> {
        None
    }
    /// How [`Self::list_refs`] answers, as [`Transport::ref_listing`].
    fn ref_listing(&self) -> kit_core::protocol::RefListing {
        kit_core::protocol::RefListing::Ordered
    }
    /// Whether a push may send a replacement chunk manifest as a delta, as
    /// [`Transport::accepts_manifest_deltas`]. A source says `false` unless it
    /// reaches a remote kit controls; a hosted source keeps full manifests.
    fn accepts_manifest_deltas(&self) -> bool {
        false
    }
    /// Both conditioned refs can advance atomically.
    fn supports_atomic_advance(&self) -> bool {
        false
    }
    /// Both conditioned refs advance serialized against other writers, as
    /// `Transport::supports_serialized_advance` defines it. Every atomic
    /// advance is serialized.
    fn supports_serialized_advance(&self) -> bool {
        self.supports_atomic_advance()
    }
    /// Known atomic-advance capability; `None` means discovery was unavailable
    /// or invalid, so a force push must refuse before uploading or publishing.
    fn atomic_advance_status(&self) -> Option<bool> {
        Some(self.supports_atomic_advance())
    }
    /// Select an encodable atomic head condition for a self-contained force
    /// advance. The caller also compares the packmap; dependency plans compare
    /// the observed head as well, even when the endpoint supports `Any`.
    fn atomic_force_head_condition(
        &self,
        _observed_head: Option<Hash>,
    ) -> kit_core::refs::RefWriteCondition {
        kit_core::refs::RefWriteCondition::Any
    }
    /// Identity and origin of the repository, for error context and fetch
    /// checkpoints. Both must identify this source's destination: changing
    /// either invalidates checkpoint reuse. `None` disables checkpoints.
    fn repository_address(&self) -> Option<(String, String)> {
        None
    }
    /// Map a failed repository-level call to a [`SyncError`]. The default
    /// recognises a missing repository; backends may add their own cases.
    fn repository_error(&self, error: SourceError) -> SyncError {
        default_repository_error(self.repository_address(), error)
    }
}

/// The default mapping of a failed repository-level call: a missing pack at
/// repository level means the repository does not exist.
fn default_repository_error(address: Option<(String, String)>, error: SourceError) -> SyncError {
    if error.is_not_found()
        && let Some((identity, origin)) = address
    {
        return SyncError::RepositoryNotFound {
            identity,
            origin,
            source: error,
        };
    }
    error.into()
}

/// Classifies a failed repository-level call before the default mapping.
pub type ErrorClassifier<'a> = &'a (dyn Fn(&SourceError) -> Option<SyncError> + Send + Sync);

/// A [`RemoteSource`] over a synchronous kit-core [`Transport`].
#[derive(Clone, Copy)]
pub struct TransportSource<'a> {
    transport: &'a dyn Transport,
    classifier: Option<ErrorClassifier<'a>>,
}

impl std::fmt::Debug for TransportSource<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransportSource")
            .field("classifier", &self.classifier.is_some())
            .finish_non_exhaustive()
    }
}

impl<'a> TransportSource<'a> {
    #[must_use]
    pub fn new(transport: &'a dyn Transport) -> Self {
        Self {
            transport,
            classifier: None,
        }
    }

    /// Recognise transport-specific failures of repository-level calls (for
    /// example an interrupted upload) and map them to a typed error.
    #[must_use]
    pub fn with_error_classifier(mut self, classifier: ErrorClassifier<'a>) -> Self {
        self.classifier = Some(classifier);
        self
    }
}

impl RemoteSource for TransportSource<'_> {
    fn parallel_download_source(&self) -> Option<&(dyn RemoteSource + Sync)> {
        self.transport.supports_parallel_downloads().then_some(self)
    }

    fn supports_download_window(&self) -> bool {
        self.transport.supports_download_window()
    }
    fn download_window(
        &self,
        request: &kit_core::protocol::WindowRequest,
        sink: &mut dyn kit_core::protocol::WindowSink,
    ) -> Result<Vec<Hash>, SourceError> {
        self.transport
            .download_window(request, sink)
            .map_err(Into::into)
    }
    fn pack_exists(&self, key: &PackKey, hint: &str) -> Result<bool, SourceError> {
        self.transport
            .pack_exists(key, Some(hint))
            .map_err(Into::into)
    }
    fn pack_len(&self, key: &PackKey, hint: &str) -> Result<Option<u64>, SourceError> {
        self.transport.pack_len(key, Some(hint)).map_err(Into::into)
    }
    fn supports_attestations(&self) -> bool {
        self.transport.supports_attestations()
    }
    fn write_attestmap(
        &self,
        condition: kit_core::refs::RefWriteCondition,
        tip: &Hash,
        keys: &[PackKey],
    ) -> Result<(), SourceError> {
        self.transport
            .write_attestmap(condition, tip, keys)
            .map_err(Into::into)
    }

    fn supports_push(&self) -> bool {
        true
    }
    fn upload_pack(
        &self,
        pack: &dyn PackBody,
        key: &PackKey,
        head_ref: &str,
    ) -> Result<(), SourceError> {
        self.transport
            .upload_pack(pack, key, Some(head_ref))
            .map_err(Into::into)
    }
    fn upload_blob(&self, bytes: &[u8], key: &PackKey, head_ref: &str) -> Result<(), SourceError> {
        self.transport
            .upload_blob(bytes, key, Some(head_ref))
            .map_err(Into::into)
    }
    fn update_ref(
        &self,
        name: &str,
        condition: kit_core::refs::RefWriteCondition,
        tip: &Hash,
    ) -> Result<(), SourceError> {
        self.transport
            .update_ref(name, condition, tip)
            .map_err(Into::into)
    }
    fn advance_refs_committing(
        &self,
        head: &str,
        head_condition: kit_core::refs::RefWriteCondition,
        tip: &Hash,
        packmap: &str,
        packmap_condition: kit_core::refs::RefWriteCondition,
        node: &Hash,
        keys: &[PackKey],
    ) -> Result<kit_core::protocol::CommitOutcome, SourceError> {
        self.transport
            .advance_refs_committing(
                head,
                head_condition,
                tip,
                packmap,
                packmap_condition,
                node,
                keys,
            )
            .map_err(Into::into)
    }
    fn delete_refs(
        &self,
        head: &str,
        head_expected: &Hash,
        map: &str,
        map_expected: Option<&Hash>,
    ) -> Result<kit_core::protocol::AdvanceOutcome, SourceError> {
        self.transport
            .delete_refs(head, head_expected, map, map_expected)
            .map_err(Into::into)
    }
    fn upload_limits(&self) -> kit_core::protocol::UploadLimits {
        self.transport.upload_limits()
    }
    fn ref_listing(&self) -> kit_core::protocol::RefListing {
        self.transport.ref_listing()
    }
    fn accepts_manifest_deltas(&self) -> bool {
        self.transport.accepts_manifest_deltas()
    }
    fn supports_atomic_advance(&self) -> bool {
        self.transport.supports_atomic_advance()
    }

    fn supports_serialized_advance(&self) -> bool {
        self.transport.supports_serialized_advance()
    }

    fn atomic_advance_status(&self) -> Option<bool> {
        self.transport.atomic_advance_status()
    }

    fn atomic_force_head_condition(
        &self,
        observed_head: Option<Hash>,
    ) -> kit_core::refs::RefWriteCondition {
        self.transport.atomic_force_head_condition(observed_head)
    }

    fn list_branches(&self) -> Result<Vec<Ref>, SourceError> {
        self.transport
            .list_refs("refs/heads/")
            .map_err(SourceError::from)
    }

    fn list_refs(&self, prefix: &str) -> Result<Vec<Ref>, SourceError> {
        self.transport.list_refs(prefix).map_err(SourceError::from)
    }

    fn read_ref(&self, name: &str) -> Result<Option<Hash>, SourceError> {
        self.transport.read_ref(name).map_err(SourceError::from)
    }

    fn repo_cursor(&self) -> Result<Option<kit_core::protocol::RepoCursor>, SourceError> {
        self.transport.repo_cursor().map_err(SourceError::from)
    }

    /// A node is at most [`MAX_PACKLIST_NODE_BYTES`]: a file, ssh or S3
    /// remote cannot make the client hold a pack-sized "node".
    ///
    /// [`MAX_PACKLIST_NODE_BYTES`]: kit_core::transfer::MAX_PACKLIST_NODE_BYTES
    fn download_blob(&self, key: &PackKey, ref_hint: &str) -> Result<Vec<u8>, SourceError> {
        self.transport
            .download_blob(
                key,
                Some(ref_hint),
                kit_core::transfer::MAX_PACKLIST_NODE_BYTES,
            )
            .map_err(SourceError::from)
    }

    fn download_pack(
        &self,
        key: &PackKey,
        ref_hint: &str,
        sink: &mut dyn PackSink,
    ) -> Result<(), SourceError> {
        self.transport
            .download_pack(key, Some(ref_hint), sink)
            .map_err(SourceError::from)
    }

    fn repository_address(&self) -> Option<(String, String)> {
        self.transport
            .repository_address()
            .map(|a| (a.repository.to_owned(), a.origin.to_owned()))
    }

    fn repository_error(&self, error: SourceError) -> SyncError {
        if let Some(classified) = self.classifier.and_then(|classify| classify(&error)) {
            return classified;
        }
        default_repository_error(self.repository_address(), error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FailureClass;
    use kit_core::protocol::{
        AdmissionChallengeEntry, AdmissionRequired, RefWriteCondition, TransportError,
        TransportResult,
    };
    use std::sync::Mutex;
    use std::time::Duration;

    struct Failure(Mutex<Option<TransportError>>);
    impl Failure {
        fn take<T>(&self) -> TransportResult<T> {
            Err(self
                .0
                .lock()
                .unwrap()
                .take()
                .expect("source must never retry"))
        }
    }
    impl Transport for Failure {
        fn upload_pack(
            &self,
            _: &dyn PackBody,
            _: &PackKey,
            _: Option<&str>,
        ) -> TransportResult<()> {
            self.take()
        }
        fn download_pack(
            &self,
            _: &PackKey,
            _: Option<&str>,
            _: &mut dyn PackSink,
        ) -> TransportResult<()> {
            self.take()
        }
        fn pack_exists(&self, _: &PackKey, _: Option<&str>) -> TransportResult<bool> {
            unreachable!()
        }
        fn update_ref(&self, _: &str, _: RefWriteCondition, _: &Hash) -> TransportResult<()> {
            self.take()
        }
        fn delete_ref(&self, _: &str, _: &Hash) -> TransportResult<()> {
            self.take()
        }
        fn read_ref(&self, _: &str) -> TransportResult<Option<Hash>> {
            self.take()
        }
        fn list_refs(&self, _: &str) -> TransportResult<Vec<Ref>> {
            self.take()
        }
    }

    #[test]
    fn every_resumable_outcome_survives_transport_source_and_sync() {
        let required = AdmissionRequired::new(
            vec![AdmissionChallengeEntry {
                scheme: "admission".into(),
                value: "opaque".into(),
            }],
            "admit".into(),
            vec!["challenge".into()],
            vec!["admission".into()],
        );
        for index in 0..4 {
            // Every read verb uses the same explicit adapter, and none retries.
            for verb in 0..4 {
                let error = match index {
                    0 => TransportError::PendingVerification {
                        retry_after: Duration::from_secs(2),
                    },
                    1 => TransportError::MembershipNotVisible,
                    2 => TransportError::RetryAfter { ms: 3000 },
                    _ => TransportError::AdmissionRequired(Box::new(required.clone())),
                };
                // Core backoff must not schedule host-owned outcomes.
                assert!(!kit_core::protocol::is_retryable(&error));
                let transport = Failure(Mutex::new(Some(error)));
                let source = TransportSource::new(&transport);
                let key = PackKey::new([0; 32]);
                let error = match verb {
                    0 => source.list_branches().unwrap_err(),
                    1 => source.read_ref("refs/heads/main").unwrap_err(),
                    2 => source.download_blob(&key, "refs/heads/main").unwrap_err(),
                    _ => source
                        .download_pack(
                            &key,
                            "refs/heads/main",
                            &mut kit_core::protocol::MemorySink::new(1 << 20),
                        )
                        .unwrap_err(),
                };
                assert_eq!(error.class(), FailureClass::Resumable);
                let SyncError::Source(error) = source.repository_error(error) else {
                    panic!("outcome flattened")
                };
                match (index, error) {
                    (0, SourceError::PendingVerification { retry_after }) => {
                        assert_eq!(retry_after, Duration::from_secs(2));
                    }
                    (1, SourceError::MembershipNotVisible) => (),
                    (2, SourceError::RetryAfter { ms }) => assert_eq!(ms, 3000),
                    (3, SourceError::AdmissionRequired { challenges }) => {
                        assert_eq!(*challenges, required);
                    }
                    other => panic!("unexpected {other:?}"),
                }
            }
        }
    }

    fn write_error(source: &TransportSource<'_>, verb: usize) -> SourceError {
        let key = PackKey::new([0; 32]);
        match verb {
            0 => source
                .upload_pack(
                    &kit_core::protocol::SliceBody(b"pack"),
                    &key,
                    "refs/heads/main",
                )
                .unwrap_err(),
            1 => source
                .upload_blob(b"node", &key, "refs/heads/main")
                .unwrap_err(),
            2 => source
                .update_ref("refs/heads/main", RefWriteCondition::Missing, &[1; 32])
                .unwrap_err(),
            _ => source
                .advance_refs_committing(
                    "refs/heads/main",
                    RefWriteCondition::Missing,
                    &[1; 32],
                    "refs/kit/packmap/main",
                    RefWriteCondition::Missing,
                    &[2; 32],
                    &[key],
                )
                .unwrap_err(),
        }
    }

    #[test]
    fn every_resumable_write_outcome_survives_transport_source_and_sync() {
        let required = AdmissionRequired::new(
            vec![AdmissionChallengeEntry {
                scheme: "admission".into(),
                value: "opaque".into(),
            }],
            "admit".into(),
            vec!["challenge".into()],
            vec!["admission".into()],
        );
        for index in 0..4 {
            for verb in 0..4 {
                let error = match index {
                    0 => TransportError::PendingVerification {
                        retry_after: Duration::from_secs(2),
                    },
                    1 => TransportError::MembershipNotVisible,
                    2 => TransportError::RetryAfter { ms: 3000 },
                    _ => TransportError::AdmissionRequired(Box::new(required.clone())),
                };
                assert!(!kit_core::protocol::is_retryable(&error));
                let transport = Failure(Mutex::new(Some(error)));
                let source = TransportSource::new(&transport);
                let error = write_error(&source, verb);
                // The default advance stops at the failed packmap write;
                // a retry or head write would exhaust Failure and panic.
                assert!(transport.0.lock().unwrap().is_none());
                assert_eq!(error.class(), FailureClass::Resumable);
                let SyncError::Source(error) = source.repository_error(error) else {
                    panic!("write outcome flattened")
                };
                match (index, error) {
                    (0, SourceError::PendingVerification { retry_after }) => {
                        assert_eq!(retry_after, Duration::from_secs(2));
                    }
                    (1, SourceError::MembershipNotVisible) => (),
                    (2, SourceError::RetryAfter { ms }) => assert_eq!(ms, 3000),
                    (3, SourceError::AdmissionRequired { challenges }) => {
                        assert_eq!(*challenges, required);
                    }
                    other => panic!("unexpected {other:?}"),
                }
            }
        }
    }

    #[test]
    fn write_refusals_and_transient_failures_keep_display_and_class() {
        for verb in 0..4 {
            for error in [
                TransportError::AccessDenied,
                TransportError::RemoteError("deterministic refusal".into()),
                TransportError::ConnectionFailed,
                TransportError::ServerError { status: 429 },
                TransportError::ServerError { status: 503 },
                TransportError::ServerError { status: 400 },
                TransportError::AdmissionRequired(Box::new(
                    AdmissionRequired::new(Vec::new(), "admit".into(), Vec::new(), Vec::new())
                        .with_reason("helper failed"),
                )),
            ] {
                let expected = error.to_string();
                let class = if kit_core::protocol::is_retryable(&error) {
                    FailureClass::Transient
                } else {
                    FailureClass::Refusal
                };
                let transport = Failure(Mutex::new(Some(error)));
                let source = TransportSource::new(&transport);
                let error = write_error(&source, verb);
                assert_eq!(error.to_string(), expected);
                assert_eq!(error.class(), class);
                let SyncError::Source(error) = source.repository_error(error) else {
                    panic!("write failure flattened")
                };
                assert_eq!(error.to_string(), expected);
                assert_eq!(error.class(), class);
            }
        }
    }

    #[test]
    fn repository_classifier_can_recognize_typed_write_errors() {
        let classify = |error: &SourceError| {
            matches!(error, SourceError::ConnectionFailed).then_some(SyncError::Interrupted)
        };
        for verb in 0..4 {
            let transport = Failure(Mutex::new(Some(TransportError::ConnectionFailed)));
            let source = TransportSource::new(&transport).with_error_classifier(&classify);
            assert!(matches!(
                source.repository_error(write_error(&source, verb)),
                SyncError::Interrupted
            ));
        }
    }

    struct Absent(crate::RemoteFailure);
    impl RemoteSource for Absent {
        fn list_branches(&self) -> Result<Vec<Ref>, SourceError> {
            Err(SourceError::Remote(Box::new(self.0.clone())))
        }
        fn list_refs(&self, _: &str) -> Result<Vec<Ref>, SourceError> {
            Err(SourceError::Remote(Box::new(self.0.clone())))
        }
        fn read_ref(&self, _: &str) -> Result<Option<Hash>, SourceError> {
            Err(SourceError::Remote(Box::new(self.0.clone())))
        }
        fn download_blob(&self, _: &PackKey, _: &str) -> Result<Vec<u8>, SourceError> {
            Err(SourceError::Remote(Box::new(self.0.clone())))
        }
        fn download_pack(
            &self,
            _: &PackKey,
            _: &str,
            _: &mut dyn PackSink,
        ) -> Result<(), SourceError> {
            Err(SourceError::Remote(Box::new(self.0.clone())))
        }
        fn repository_address(&self) -> Option<(String, String)> {
            Some(("default".into(), "https://vcs.example.org".into()))
        }
    }

    /// A source that only states whether its advance is atomic.
    struct Advance(bool);
    impl RemoteSource for Advance {
        fn list_branches(&self) -> Result<Vec<Ref>, SourceError> {
            Ok(Vec::new())
        }
        fn list_refs(&self, _: &str) -> Result<Vec<Ref>, SourceError> {
            Ok(Vec::new())
        }
        fn read_ref(&self, _: &str) -> Result<Option<Hash>, SourceError> {
            Ok(None)
        }
        fn download_blob(&self, _: &PackKey, _: &str) -> Result<Vec<u8>, SourceError> {
            Err(SourceError::ProtocolError)
        }
        fn download_pack(
            &self,
            _: &PackKey,
            _: &str,
            _: &mut dyn PackSink,
        ) -> Result<(), SourceError> {
            Err(SourceError::ProtocolError)
        }
        fn supports_atomic_advance(&self) -> bool {
            self.0
        }
    }

    /// Every atomic advance is serialized; a source that claims neither
    /// gets neither.
    #[test]
    fn serialized_advance_defaults_to_atomic_advance() {
        for atomic in [false, true] {
            assert_eq!(Advance(atomic).supports_serialized_advance(), atomic);
        }
    }

    #[test]
    fn contextual_sync_errors_keep_remote_evidence() {
        let source = Absent(crate::RemoteFailure {
            code: "not_found".into(),
            message: "absent".into(),
            status: 404,
            details: vec![crate::RemoteDetail {
                type_url: "example.Detail".into(),
                value: Some("opaque".into()),
            }],
            headers: vec![("x-evidence".into(), b"value".to_vec())],
        });
        let SyncError::RepositoryNotFound { source: cause, .. } =
            source.repository_error(source.list_branches().unwrap_err())
        else {
            panic!("wrong repository error")
        };
        let chain_error = crate::packmap::walk_pack_chain(
            &source,
            &crate::NoopObserver,
            "refs/heads/main",
            [0; 32],
        )
        .unwrap_err();
        let SyncError::PackChainInvalid {
            source: Some(chain_cause),
            ..
        } = chain_error
        else {
            panic!("wrong chain error")
        };
        let td = tempfile::tempdir().unwrap();
        let layout = kit_core::layout::RepoLayout::single(td.path());
        let store = kit_core::store::ObjectStore::init(&layout).unwrap();
        let mut applied = crate::AppliedPacks::load(&layout, "origin").unwrap();
        let Err(SyncError::AdvertisedPackMissing {
            source: pack_cause, ..
        }) = crate::apply::apply_pack_chain(
            &store,
            &source,
            &crate::NoopObserver,
            "origin",
            "refs/heads/main",
            &[[0; 32]],
            &mut applied,
            false,
            &mut crate::apply::ChainApplied::default(),
            &store.prune_guard().unwrap(),
            &mut kit_core::pack::FetchDecodeBudget::new(),
            |_| Ok(()),
        )
        else {
            panic!("wrong pack error")
        };
        for cause in [cause, chain_cause, pack_cause] {
            let SourceError::Remote(remote) = cause else {
                panic!("remote evidence flattened")
            };
            assert_eq!(remote.code, "not_found");
            assert_eq!(remote.status, 404);
            assert_eq!(remote.details, source.0.details);
            assert_eq!(remote.headers, source.0.headers);
        }
    }

    #[test]
    fn classified_transport_errors_retain_display_and_class() {
        for error in [
            TransportError::PackNotFound,
            TransportError::AccessDenied,
            TransportError::AdmissionConfiguration("bad".into()),
            TransportError::TlsConfiguration("bad".into()),
            TransportError::AdmissionHelperFailed("bad".into()),
            TransportError::RemoteError("bad".into()),
            TransportError::RefConflict,
            TransportError::InvalidRef("bad".into()),
            TransportError::ConnectionFailed,
            TransportError::ServerError { status: 429 },
            TransportError::ServerError { status: 503 },
            TransportError::ServerError { status: 400 },
            TransportError::InvalidResponse,
            TransportError::ProtocolError,
            TransportError::PayloadTooLarge(42),
            TransportError::InsecureScheme,
        ] {
            let expected = error.to_string();
            let class = if kit_core::protocol::is_retryable(&error) {
                FailureClass::Transient
            } else {
                FailureClass::Refusal
            };
            let source = Failure(Mutex::new(Some(error)));
            let error = TransportSource::new(&source).list_branches().unwrap_err();
            assert_eq!(error.to_string(), expected);
            assert_eq!(error.class(), class);
        }
    }
}
