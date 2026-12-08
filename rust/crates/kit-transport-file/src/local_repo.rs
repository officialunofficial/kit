//! Read-only on-the-fly packmap and pack synthesis for local Kit worktree
//! stores.
//!
//! A local Kit worktree (created by `kit init && kit commit`, `kit clone`, or
//! `uno kit clone`) stores objects under `<root>/objects/` and branch/tag refs
//! under `<root>/refs/{heads,tags}/`, without writing transport-format
//! `packs/<hex>` or `refs/kit/packmap/<branch>` files.
//!
//! When [`crate::FileTransport`] is pointed at such a `.kit` directory, this
//! module synthesizes a single-pack closure and single-node `PackListNode`
//! strictly in memory on demand, leaving the source repository untouched.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use kit_core::hash::{self, Hash};
use kit_core::layout::RepoLayout;
use kit_core::ops::graph::reachable_objects;
use kit_core::pack::PackWriter;
use kit_core::protocol::{PackKey, TransportError, TransportResult};
use kit_core::store::ObjectStore;
use kit_core::transfer::encode_packlist;

/// Whether `root` looks like a local Kit worktree store (`.kit` directory)
/// with an on-disk object store.
pub(crate) fn is_local_worktree_store(root: &Path) -> bool {
    root.join("format").is_file() && root.join("objects").is_dir() && root.join("HEAD").is_file()
}

#[derive(Debug, Default)]
struct CacheState {
    /// Cached synthesized packlist node hash per `(packmap_ref, tip_hash)`.
    ref_nodes: HashMap<(String, Hash), Hash>,
    /// Cached synthesized pack and packlist node payloads keyed by `PackKey`.
    blobs: HashMap<PackKey, Arc<Vec<u8>>>,
}

/// Per-`FileTransport` in-memory cache of synthesized packmaps and packs for a
/// local worktree store.
#[derive(Debug, Default)]
pub(crate) struct LocalRepoCache {
    state: Mutex<CacheState>,
}

impl LocalRepoCache {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn contains(&self, key: &PackKey) -> bool {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.blobs.contains_key(key)
    }

    pub(crate) fn len(&self, key: &PackKey) -> Option<u64> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.blobs.get(key).map(|b| b.len() as u64)
    }

    pub(crate) fn get(&self, key: &PackKey) -> Option<Arc<Vec<u8>>> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.blobs.get(key).cloned()
    }

    /// Synthesize (or return cached) single-node packmap and reachable-object
    /// pack for `packmap_ref` at `tip_hash` from the local store at `root`.
    pub(crate) fn synthesize_packmap(
        &self,
        root: &Path,
        packmap_ref: &str,
        tip_hash: Hash,
    ) -> TransportResult<Hash> {
        {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(&node_hash) = guard.ref_nodes.get(&(packmap_ref.to_owned(), tip_hash)) {
                return Ok(node_hash);
            }
        }

        let (pack_hash, pack_bytes, node_hash, node_bytes) = build_pack_and_node(root, tip_hash)?;

        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .blobs
            .entry(PackKey::from(pack_hash))
            .or_insert_with(|| Arc::new(pack_bytes));
        guard
            .blobs
            .entry(PackKey::from(node_hash))
            .or_insert_with(|| Arc::new(node_bytes));
        guard
            .ref_nodes
            .insert((packmap_ref.to_owned(), tip_hash), node_hash);
        Ok(node_hash)
    }
}

fn build_pack_and_node(
    root: &Path,
    tip_hash: Hash,
) -> TransportResult<(Hash, Vec<u8>, Hash, Vec<u8>)> {
    let layout = RepoLayout::linked(root, root, root);
    let store = ObjectStore::open(&layout)
        .map_err(|e| TransportError::RemoteError(format!("open local object store: {e}")))?;
    let objects = reachable_objects(&store, &tip_hash)
        .map_err(|e| TransportError::RemoteError(format!("walk reachable objects: {e}")))?;

    let mut writer = PackWriter::new();
    for obj_hash in objects {
        let raw = store.read(&obj_hash).map_err(|e| {
            TransportError::RemoteError(format!(
                "read object {} from local store: {e}",
                hash::to_hex(&obj_hash)
            ))
        })?;
        writer
            .push_raw(obj_hash, &raw)
            .map_err(|e| TransportError::RemoteError(format!("build local pack: {e}")))?;
    }
    let pack_bytes = writer
        .finish()
        .map_err(|e| TransportError::RemoteError(format!("finish local pack: {e}")))?;
    let pack_hash = hash::hash(&pack_bytes);

    let node_bytes = encode_packlist(None, &[pack_hash])
        .map_err(|e| TransportError::RemoteError(format!("encode local packlist: {e}")))?;
    let node_hash = hash::hash(&node_bytes);

    Ok((pack_hash, pack_bytes, node_hash, node_bytes))
}
