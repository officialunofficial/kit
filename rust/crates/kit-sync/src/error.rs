//! The error type of every fallible `kit-sync` call.

use crate::SourceError;
use kit_core::layout::DiscoverError;
use kit_core::object::KitError;
use kit_core::ops::restore::RestoreError;
use kit_core::pack::PackError;
use kit_core::refs::RefError;
use kit_core::repo_lock::LockError;
use kit_core::store::StoreError;
use kit_core::transfer::PackListError;

/// Why a clone, fetch or pull failed.
///
/// Display text is part of the contract the `kit` command line relies on:
/// it prints these messages verbatim.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SyncError {
    /// The caller's [`Observer::cancelled`](crate::Observer::cancelled)
    /// returned `true` at a checkpoint. The transfer is half-finished, but no
    /// remote-tracking ref was published for a branch that had not completed,
    /// so retrying is safe.
    #[error("interrupted")]
    Interrupted,
    /// A multi-part upload was interrupted (reported by a remote source whose
    /// error classifier recognises it; see
    /// [`TransportSource::with_error_classifier`](crate::TransportSource::with_error_classifier)).
    #[error("{0}")]
    UploadInterrupted(String),
    /// The remote has no such repository.
    #[error(
        "repository `{identity}` not found at {origin}; check the remote URL path against the server's configured name (an empty path selects `default` on a single-repository deployment)"
    )]
    RepositoryNotFound {
        identity: String,
        origin: String,
        source: SourceError,
    },
    #[error("transport: {0}")]
    Source(#[from] SourceError),
    #[error("refs: {0}")]
    Refs(#[from] RefError),
    #[error("repo lock: {0}")]
    RepoLock(#[from] LockError),
    #[error("worktree discovery: {0}")]
    Discover(#[from] DiscoverError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("pack: {0}")]
    Pack(PackError),
    #[error("packlist: {0}")]
    PackList(#[from] PackListError),
    /// A pull needs HEAD to name a branch.
    #[error("pull requires HEAD to point at a branch")]
    DetachedHead,
    /// The requested (or only candidate) branch is not on the remote.
    #[error("remote branch '{0}' not found")]
    RemoteBranchMissing(String),
    /// The pull would not be a fast-forward; pull refuses anything else.
    #[error("pull would not fast-forward branch '{branch}'; merge or rebase first")]
    NonFastForwardPull { branch: String },
    /// Updating the working tree would lose local work, or failed.
    #[error("restore safety: {0}")]
    RestoreSafety(String),
    #[error("object is not a commit")]
    NotCommit,
    #[error("restore: {0}")]
    Restore(#[from] RestoreError),
    /// A packmap chain was malformed: too deep, cyclic, or a node could not
    /// be downloaded or decoded. A corrupt or hostile remote.
    #[error("pack map chain for branch '{branch}' is malformed (too deep, cyclic, or unreadable)")]
    PackChainInvalid {
        branch: String,
        source: Option<SourceError>,
    },
    /// The remote advertised a branch but no packmap for it.
    #[error("remote advertised branch '{0}' but no pack map to reconstruct it")]
    PackmapMissing(String),
    /// The packmap names a pack the remote does not hold.
    #[error("remote advertised pack {pack} for '{branch}' but does not hold it")]
    AdvertisedPackMissing {
        branch: String,
        pack: String,
        source: SourceError,
    },
    /// After unpacking the whole chain an object reachable from the tip is
    /// still absent locally.
    #[error("remote is missing object {0} needed to reconstruct the ref")]
    RemoteMissingObject(String),
    /// The fetched history has a chunk that does not fit the manifest that
    /// names it: not a blob, or a blob of another length than its span. The
    /// check reads everything the fetched tip reaches in the local store, so
    /// the mismatch may come from what this fetch received, such as a manifest
    /// whose span is wrong, or from damage to the local store. Nothing was
    /// published. Never retried as local staleness.
    #[error("fetched history has a chunk that does not fit its manifest: {0}")]
    RemoteObject(KitError),
    /// The fetched tip's closure exceeds the verification cap, so
    /// completeness could not be confirmed. Fails closed.
    #[error(
        "fetched history is too large to verify (closure exceeds the {0}-object cap); refusing to publish an unverified ref"
    )]
    ClosureTooLarge(usize),
    /// A commit, remix or tag introduced by this fetch failed Ed25519
    /// signature verification. Never retried as local staleness.
    #[error("object {hash} failed signature verification: {reason}")]
    UnsignedOrInvalidObject { hash: String, reason: String },
    /// The tip a remote branch names is a tree, a blob or another object that
    /// is not a commit or a remix, so the branch cannot be a tracking ref.
    /// Nothing was published for the branch, and the fetch stops there.
    #[error("remote branch '{branch}' points at a {found}, not a commit")]
    BranchTipNotCommit {
        branch: String,
        /// The type the tip has, such as `tree`.
        found: &'static str,
    },
    /// The window a remote sent does not make the window it claimed
    /// (SPEC-SHALLOW §8.2). Nothing names it.
    #[error("refused the window: {0}")]
    Window(kit_core::shallow::ReceivedError),
    /// The boundary record cannot be read or written.
    #[error("shallow record: {0}")]
    Shallow(#[from] kit_core::shallow::ShallowError),
    /// `--unshallow` in a repository with no boundary record.
    #[error("the repository is not shallow")]
    NotShallow,
    /// A pull needs history beyond the shallow boundary to decide whether it
    /// fast-forwards.
    #[error("the merge base is beyond the shallow boundary; run kit fetch --deepen")]
    BeyondShallowBoundary,
    /// A remote name is not a legal ref name, so it cannot name a record
    /// under `.kit/applied-packs/`.
    #[error("invalid remote name for applied-packs record: '{0}'")]
    InvalidRemoteName(String),
}

/// A local disk error while a pack is spooled, read back or unpacked is
/// [`SyncError::Io`]: [`PackError::Io`], and a store write's
/// [`StoreError::Io`] (out of space, say). Every other pack error is about
/// the pack. Damage in a local pack is the local store's fault, not the
/// pack's: [`SyncError::Store`].
impl From<PackError> for SyncError {
    fn from(error: PackError) -> Self {
        match error {
            PackError::Io(error) | PackError::Store(StoreError::Io(error)) => Self::Io(error),
            PackError::Store(error @ StoreError::LocalPackDamaged { .. }) => Self::Store(error),
            error => Self::Pack(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_local_disk_error_in_a_pack_is_an_io_error() {
        let full = || std::io::Error::from(std::io::ErrorKind::StorageFull);
        for error in [
            PackError::Io(full()),
            PackError::Store(StoreError::Io(full())),
        ] {
            let SyncError::Io(io) = SyncError::from(error) else {
                panic!("not an I/O error");
            };
            assert_eq!(io.kind(), std::io::ErrorKind::StorageFull);
        }
        assert!(matches!(
            SyncError::from(PackError::KeyMismatch),
            SyncError::Pack(PackError::KeyMismatch)
        ));
    }

    #[test]
    fn damage_in_a_local_pack_is_a_store_error_not_a_pack_fault() {
        let damaged = StoreError::LocalPackDamaged {
            pack: "a.pack".into(),
            reason: "bad trailer".into(),
        };
        assert!(matches!(
            SyncError::from(PackError::Store(damaged)),
            SyncError::Store(StoreError::LocalPackDamaged { .. })
        ));
    }
}
