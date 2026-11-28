//! Receiving the window of a shallow fetch (SPEC-SHALLOW §8.2).
//!
//! [`receive_window`] asks a remote for the window of some tips, writes each
//! pack it sends into the store, and then checks what arrived: the window it
//! computes from the received objects must have the boundary the server
//! listed, and every window commit must have its full snapshot closure. Only
//! a window that passes is returned, and only then may a caller write the
//! record and the refs (SH8).

use kit_core::pack::{PackError, PackReader, PackSpool};
use kit_core::protocol::{
    PACK_BODY_LIMIT, PackKey, PackSink, SHALLOW_UNSUPPORTED, Transport, TransportError,
    TransportResult, WindowRequest, WindowSink,
};
use kit_core::shallow::{ReceivedError, Window, check_received};
use kit_core::store::ObjectStore;

use crate::source::RemoteSource;
use crate::{SourceError, SyncError};

/// Why a shallow fetch could not receive its window.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WindowFetchError {
    /// The remote refused or failed, or the request broke a limit.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// A received pack could not be unpacked.
    #[error("unpack a window pack: {0}")]
    Pack(#[from] PackError),
    /// The received objects do not make the window the server claimed.
    #[error("refused the window: {0}")]
    Received(#[from] ReceivedError),
}

/// Receive the window `request` names from `transport` into `store`, and
/// check it. The objects stay in the store even when the check fails: no
/// ref names them, and `kit gc` drops them.
///
/// # Errors
/// [`WindowFetchError::Transport`] for a refused or failed request, among
/// them a remote that cannot serve a shallow fetch;
/// [`WindowFetchError::Pack`] for a pack that does not unpack; and
/// [`WindowFetchError::Received`] for a window that fails the checks.
pub fn receive_window(
    transport: &dyn Transport,
    store: &ObjectStore,
    request: &WindowRequest,
) -> Result<Window, WindowFetchError> {
    request.validate()?;
    if !transport.supports_download_window() {
        return Err(TransportError::Unsupported(SHALLOW_UNSUPPORTED).into());
    }
    let mut sink = StoreSink {
        store,
        open: None,
        failure: None,
    };
    let listed = transport.download_window(request, &mut sink);
    if let Some(failure) = sink.failure {
        return Err(failure);
    }
    let listed = listed?;
    Ok(check_received(
        store,
        &request.tips,
        request.depth,
        &listed,
    )?)
}

/// [`receive_window`] through a [`RemoteSource`], as a fetch reads a remote.
/// A refused or failed request is [`SyncError::Source`], a pack that does not
/// unpack is [`SyncError::Pack`] or [`SyncError::Io`], and a window that
/// fails the checks is [`SyncError::Window`].
pub(crate) fn receive_window_from(
    source: &dyn RemoteSource,
    store: &ObjectStore,
    request: &WindowRequest,
) -> Result<Window, SyncError> {
    request.validate().map_err(SourceError::from)?;
    if !source.supports_download_window() {
        return Err(SourceError::Unsupported(SHALLOW_UNSUPPORTED).into());
    }
    let mut sink = StoreSink {
        store,
        open: None,
        failure: None,
    };
    let listed = source.download_window(request, &mut sink);
    match sink.failure {
        Some(WindowFetchError::Pack(e)) => return Err(e.into()),
        Some(WindowFetchError::Transport(e)) => return Err(SourceError::from(e).into()),
        Some(WindowFetchError::Received(e)) => return Err(SyncError::Window(e)),
        None => {}
    }
    let listed = listed?;
    check_received(store, &request.tips, request.depth, &listed).map_err(SyncError::Window)
}

/// Spools each pack of a window, checks it against its key and unpacks it
/// into the store.
struct StoreSink<'a> {
    store: &'a ObjectStore,
    open: Option<(PackKey, PackSpool)>,
    /// A local failure, reported in place of the transport error it caused.
    failure: Option<WindowFetchError>,
}

impl StoreSink<'_> {
    fn fail(&mut self, error: impl Into<WindowFetchError>) -> TransportError {
        self.failure.get_or_insert(error.into());
        TransportError::ProtocolError
    }
}

impl WindowSink for StoreSink<'_> {
    /// A pack left open by a failed attempt is dropped: a retried request
    /// sends it again from its start.
    fn begin_pack(&mut self, key: &PackKey, len: u64) -> TransportResult<()> {
        self.open = None;
        if len > PACK_BODY_LIMIT {
            return Err(TransportError::PayloadTooLarge(usize::MAX));
        }
        let mut spool = match PackSpool::create(&self.store.spool_dir(), len) {
            Ok(spool) => spool,
            Err(e) => return Err(self.fail(e)),
        };
        PackSink::begin(&mut spool, Some(len))?;
        self.open = Some((*key, spool));
        Ok(())
    }

    fn write(&mut self, data: &[u8]) -> TransportResult<()> {
        match &mut self.open {
            Some((_, spool)) => PackSink::write(spool, data),
            None => Err(TransportError::InvalidResponse),
        }
    }

    fn end_pack(&mut self) -> TransportResult<()> {
        let Some((key, spool)) = self.open.take() else {
            return Err(TransportError::InvalidResponse);
        };
        // A pack whose bytes do not hash to its key is the remote's fault.
        let pack = spool
            .finish(&key)
            .map_err(|_| TransportError::InvalidResponse)?;
        match PackReader::read_verified(&pack, self.store) {
            Ok(_) => Ok(()),
            Err(e) => Err(self.fail(e)),
        }
    }
}
