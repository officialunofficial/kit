//! kit→git object translation (SPEC-GIT-BRIDGE §3–§8).
//!
//! [`translate_closure`] walks the reachable closure of a root object
//! bottom-up (children before parents, so a mirror is always
//! connectivity-valid mid-write) and emits each translated git object
//! exactly once through a caller-supplied sink. All per-object
//! mappings are pure functions; the only state is the blake3→sha1
//! cache the caller threads through, and that cache is rebuildable by
//! construction.

use crate::author;
use crate::error::{BridgeError, Refusal};
use crate::gitobj::{GitObject, GitType, Sha1Id, bytes_hex};
use crate::headers;
use crate::refname;
use kit_core::chunker::Chunker;
use kit_core::object::{ChunkedBlob, Commit, EntryMode, Object, ObjectType, Tag, Tree};
use kit_core::{Hash, ObjectStore};
use std::collections::HashMap;

/// Anything that can hand the translator deserialized kit objects.
pub trait ObjectSource {
    fn read_object(&self, h: &Hash) -> Result<Object, BridgeError>;

    /// The type of `h`. The default reads and decodes the whole object; a
    /// store reads only its prologue.
    fn object_type(&self, h: &Hash) -> Result<ObjectType, BridgeError> {
        Ok(self.read_object(h)?.object_type())
    }
}

impl ObjectSource for ObjectStore {
    fn read_object(&self, h: &Hash) -> Result<Object, BridgeError> {
        ObjectStore::read_object(self, h).map_err(|e| match e {
            kit_core::store::StoreError::Decode(kit_core::KitError::UnsupportedObjectVersion) => {
                Refusal::SchemaVersion { object: *h }.into()
            }
            other => BridgeError::Source(format!("{}: {other}", kit_core::to_hex(h))),
        })
    }

    fn object_type(&self, h: &Hash) -> Result<ObjectType, BridgeError> {
        ObjectStore::object_type(self, h)
            .map_err(|e| BridgeError::Source(format!("{}: {e}", kit_core::to_hex(h))))
    }
}

/// Result of translating one closure: the root's git id plus how many
/// new objects were emitted (objects already in `known` are skipped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TranslationBatch {
    pub root: Sha1Id,
    pub emitted: usize,
}

/// git mode string for a kit tree-entry mode (§5).
#[must_use]
pub fn git_mode(mode: EntryMode) -> &'static [u8] {
    match mode {
        EntryMode::Blob => b"100644",
        EntryMode::Tree => b"40000",
        EntryMode::Symlink => b"120000",
        EntryMode::Executable => b"100755",
    }
}

/// The git type a translated kit object carries (§7.1).
#[must_use]
pub fn git_type_of(t: ObjectType) -> Option<GitType> {
    Some(match t {
        ObjectType::Blob | ObjectType::ChunkedBlob => GitType::Blob,
        ObjectType::Tree => GitType::Tree,
        ObjectType::Commit => GitType::Commit,
        ObjectType::Tag => GitType::Tag,
        ObjectType::Remix | ObjectType::Delta => return None,
    })
}

// ─── pure per-object translations ──────────────────────────────────

/// §3: blob body is the data, verbatim.
#[must_use]
pub fn translate_blob(data: &[u8]) -> GitObject {
    GitObject {
        gtype: GitType::Blob,
        body: data.to_vec(),
    }
}

/// §4: flatten a content-defined chunked blob.
///
/// Refuses (per §4) anything a conformant kit writer cannot have
/// produced — fixed-size chunking, at-or-below-threshold totals, or
/// boundaries that differ from the output of the chunker the manifest
/// names — because such manifests would not survive the §9 round trip.
pub fn translate_chunked<S: ObjectSource>(
    hash: &Hash,
    manifest: &ChunkedBlob,
    source: &S,
) -> Result<GitObject, BridgeError> {
    let Some(chunker) = Chunker::from_chunk_size(manifest.chunk_size()) else {
        return Err(Refusal::FixedSizeChunking {
            object: *hash,
            chunk_size: manifest.chunk_size(),
        }
        .into());
    };
    // The git blob holds the whole file in memory.
    if manifest.total_size() > kit_core::worktree::MAX_FILE_BYTES {
        return Err(Refusal::BlobTooLarge {
            object: *hash,
            size: manifest.total_size(),
        }
        .into());
    }
    if manifest.total_size() <= kit_core::worktree::CHUNK_THRESHOLD {
        // A conformant writer stores this as a plain blob (§4 item 2).
        return Err(Refusal::NonCanonicalChunking {
            object: *hash,
            detail: "total size at or below the 1 MiB chunking threshold",
        }
        .into());
    }
    let mut body = Vec::new();
    let mut lengths = Vec::with_capacity(manifest.chunks().len());
    for (index, chunk_hash) in (0u32..).zip(manifest.chunks()) {
        match source.read_object(chunk_hash)? {
            Object::Blob(b) => {
                manifest
                    .check_chunk_length(index, b.data.len() as u64)
                    .map_err(|e| {
                        BridgeError::Source(format!("chunked blob {}: {e}", kit_core::to_hex(hash)))
                    })?;
                // Each chunk holds exactly its committed span, and the spans
                // end at `total_size`, so `body` is exactly `total_size` long.
                lengths.push(b.data.len());
                body.extend_from_slice(&b.data);
            }
            other => {
                return Err(BridgeError::Source(format!(
                    "chunk {} is a {}, not a blob",
                    kit_core::to_hex(chunk_hash),
                    other.object_type().name()
                )));
            }
        }
    }
    // §4 item 3: boundaries must equal the output of the named chunker,
    // or §9's re-chunking reconstructs a different manifest.
    let canonical: Vec<usize> = kit_core::ChunkIterator::new(chunker.cdc(), &body)
        .map(|b| b.length)
        .collect();
    if canonical != lengths {
        return Err(Refusal::NonCanonicalChunking {
            object: *hash,
            detail: "chunk boundaries differ from the output of the chunker the manifest names",
        }
        .into());
    }
    Ok(GitObject {
        gtype: GitType::Blob,
        body,
    })
}

/// §5: tree with entries re-sorted into git order.
pub fn translate_tree(
    tree: &Tree,
    resolve: &impl Fn(&Hash) -> Option<Sha1Id>,
) -> Result<GitObject, BridgeError> {
    let mut entries: Vec<(&kit_core::object::TreeEntry, Sha1Id)> = tree
        .entries
        .iter()
        .map(|e| {
            resolve(&e.object_hash).map(|id| (e, id)).ok_or_else(|| {
                BridgeError::Source(format!(
                    "tree entry {:?} child not translated",
                    String::from_utf8_lossy(&e.name)
                ))
            })
        })
        .collect::<Result<_, _>>()?;
    // git sorts with directory names compared as `name + "/"`.
    // Keys are materialized once (not per comparison).
    let mut keyed: Vec<(Vec<u8>, &kit_core::object::TreeEntry, Sha1Id)> = entries
        .drain(..)
        .map(|(e, id)| {
            let mut k = e.name.clone();
            if e.mode == EntryMode::Tree {
                k.push(b'/');
            }
            (k, e, id)
        })
        .collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    let mut body = Vec::new();
    for (_, e, id) in keyed {
        body.extend_from_slice(git_mode(e.mode));
        body.push(b' ');
        body.extend_from_slice(&e.name);
        body.push(0);
        body.extend_from_slice(&id);
    }
    Ok(GitObject {
        gtype: GitType::Tree,
        body,
    })
}

/// §6: commit with the pinned header layout, for a tree whose chunked
/// files (if any) are `FastCDC` v1, so no `kit-chunker` header is emitted.
///
/// # Errors
/// As [`translate_commit_with`].
pub fn translate_commit(
    hash: &Hash,
    c: &Commit,
    tree_id: &Sha1Id,
    parent_ids: &[Sha1Id],
) -> Result<GitObject, BridgeError> {
    translate_commit_with(hash, c, tree_id, parent_ids, Chunker::FastCdcV1)
}

/// §6: commit with the pinned header layout. `chunker` is the chunker
/// of the chunked files in the commit's tree (§4); a chunker other than
/// `FastCDC` v1 is named in a last `kit-chunker` header.
pub fn translate_commit_with(
    hash: &Hash,
    c: &Commit,
    tree_id: &Sha1Id,
    parent_ids: &[Sha1Id],
    chunker: Chunker,
) -> Result<GitObject, BridgeError> {
    if c.timestamp > i64::MAX as u64 {
        return Err(Refusal::TimestampOverflow {
            object: *hash,
            timestamp: c.timestamp,
        }
        .into());
    }
    let mut body = Vec::new();
    push_line(
        &mut body,
        b"tree",
        crate::gitobj::sha1_hex(tree_id).as_bytes(),
    );
    for pid in parent_ids {
        push_line(
            &mut body,
            b"parent",
            crate::gitobj::sha1_hex(pid).as_bytes(),
        );
    }
    let person = author::line(&c.author, c.timestamp);
    push_line(&mut body, b"author", &person);
    push_line(&mut body, b"committer", &person);
    push_line(
        &mut body,
        headers::KIT_SCHEMA.as_bytes(),
        headers::SCHEMA_VALUE.as_bytes(),
    );
    push_line(
        &mut body,
        headers::KIT_AUTHOR.as_bytes(),
        headers::identity_value(&c.author).as_bytes(),
    );
    push_line(
        &mut body,
        headers::KIT_SIGNER.as_bytes(),
        bytes_hex(&c.signer).as_bytes(),
    );
    push_line(
        &mut body,
        headers::KIT_SIGNATURE.as_bytes(),
        bytes_hex(&c.signature).as_bytes(),
    );
    push_line(
        &mut body,
        headers::KIT_TREE.as_bytes(),
        headers::hash_value(&c.tree_hash).as_bytes(),
    );
    for p in &c.parents {
        push_line(
            &mut body,
            headers::KIT_PARENT.as_bytes(),
            headers::hash_value(p).as_bytes(),
        );
    }
    if c.message_hash != kit_core::hash::ZERO {
        push_line(
            &mut body,
            headers::KIT_MESSAGE_HASH.as_bytes(),
            headers::hash_value(&c.message_hash).as_bytes(),
        );
    }
    if c.content_digest != kit_core::hash::ZERO {
        push_line(
            &mut body,
            headers::KIT_CONTENT_DIGEST.as_bytes(),
            headers::hash_value(&c.content_digest).as_bytes(),
        );
    }
    if chunker != Chunker::FastCdcV1 {
        push_line(
            &mut body,
            headers::KIT_CHUNKER.as_bytes(),
            chunker.name().as_bytes(),
        );
    }
    body.push(b'\n');
    body.extend_from_slice(&c.message);
    Ok(GitObject {
        gtype: GitType::Commit,
        body,
    })
}

/// §7: annotated/signed tag object.
pub fn translate_tag(hash: &Hash, t: &Tag, target_id: &Sha1Id) -> Result<GitObject, BridgeError> {
    if t.timestamp > i64::MAX as u64 {
        return Err(Refusal::TimestampOverflow {
            object: *hash,
            timestamp: t.timestamp,
        }
        .into());
    }
    if refname::check_tag_name(&t.name).is_err() {
        return Err(Refusal::TagName { object: *hash }.into());
    }
    let Some(target_gtype) = git_type_of(t.target_type) else {
        // A tag pointing at a remix carries the remix policy.
        return Err(Refusal::Remix { object: t.target }.into());
    };
    let mut body = Vec::new();
    push_line(
        &mut body,
        b"object",
        crate::gitobj::sha1_hex(target_id).as_bytes(),
    );
    push_line(&mut body, b"type", target_gtype.name().as_bytes());
    push_line(&mut body, b"tag", &t.name);
    let person = author::line(&t.tagger, t.timestamp);
    push_line(&mut body, b"tagger", &person);
    push_line(
        &mut body,
        headers::KIT_SCHEMA.as_bytes(),
        headers::SCHEMA_VALUE.as_bytes(),
    );
    push_line(
        &mut body,
        headers::KIT_TAGGER.as_bytes(),
        headers::identity_value(&t.tagger).as_bytes(),
    );
    push_line(
        &mut body,
        headers::KIT_SIGNER.as_bytes(),
        bytes_hex(&t.signer).as_bytes(),
    );
    push_line(
        &mut body,
        headers::KIT_SIGNATURE.as_bytes(),
        bytes_hex(&t.signature).as_bytes(),
    );
    push_line(
        &mut body,
        headers::KIT_TARGET.as_bytes(),
        headers::hash_value(&t.target).as_bytes(),
    );
    push_line(
        &mut body,
        headers::KIT_TARGET_TYPE.as_bytes(),
        format!("{:02x}", t.target_type as u8).as_bytes(),
    );
    body.push(b'\n');
    body.extend_from_slice(&t.message);
    Ok(GitObject {
        gtype: GitType::Tag,
        body,
    })
}

fn push_line(body: &mut Vec<u8>, key: &[u8], value: &[u8]) {
    body.extend_from_slice(key);
    body.push(b' ');
    body.extend_from_slice(value);
    body.push(b'\n');
}

// ─── closure driver ─────────────────────────────────────────────────

/// Translate the reachable closure of `root`, emitting every *newly*
/// translated object through `sink` in dependency order (children
/// first). `known` is the blake3→sha1 cache; it is consulted to skip
/// already-translated subgraphs and updated with every emission.
// The concrete HashMap is deliberate: `known` is the on-disk map
// cache's in-memory form (map::load_map), not a generic lookup.
#[allow(clippy::implicit_hasher)]
pub fn translate_closure<S: ObjectSource>(
    source: &S,
    root: &Hash,
    known: &mut HashMap<Hash, Sha1Id>,
    sink: &mut dyn FnMut(&Hash, &GitObject) -> Result<(), BridgeError>,
) -> Result<TranslationBatch, BridgeError> {
    let mut emitted = 0usize;
    // Explicit stack: (hash, expanded?). Content addressing makes the
    // graph acyclic, so no cycle guard is needed; `known` collapses
    // diamonds.
    let mut stack: Vec<(Hash, bool)> = vec![(*root, false)];
    let mut parsed: HashMap<Hash, Object> = HashMap::new();
    let mut chunkers = TreeChunkers::default();

    while let Some((h, expanded)) = stack.pop() {
        if known.contains_key(&h) {
            continue;
        }
        if !expanded {
            let obj = match parsed.get(&h) {
                Some(_) => continue, // already queued for post-visit
                None => source.read_object(&h)?,
            };
            let deps = dependencies(&h, &obj)?;
            stack.push((h, true));
            parsed.insert(h, obj);
            for d in deps {
                if !known.contains_key(&d) && !parsed.contains_key(&d) {
                    stack.push((d, false));
                }
            }
            continue;
        }
        let obj = parsed
            .remove(&h)
            .ok_or_else(|| BridgeError::Source("post-visit without parse".into()))?;
        let chunker = match &obj {
            Object::Commit(c) => chunkers.of_commit(source, &h, &c.tree_hash)?,
            _ => Chunker::FastCdcV1,
        };
        let git = translate_one(source, &h, &obj, chunker, &|child| {
            known.get(child).copied()
        })?;
        let id = git.id();
        sink(&h, &git)?;
        known.insert(h, id);
        emitted += 1;
    }

    let root_id = known
        .get(root)
        .copied()
        .ok_or_else(|| BridgeError::Source("root not translated".into()))?;
    Ok(TranslationBatch {
        root: root_id,
        emitted,
    })
}

/// A chunker and one chunked file cut with it.
type Found = Option<(Chunker, Hash)>;

/// The chunker of the chunked files in each tree seen so far (§4), so a
/// subtree that many commits share is walked once per export run.
#[derive(Default)]
struct TreeChunkers(HashMap<Hash, Found>);

impl TreeChunkers {
    /// The chunker that the commit `commit`'s git form names: the chunker
    /// of every chunked file in `tree`, or `FastCDC` v1 when it has none.
    fn of_commit<S: ObjectSource>(
        &mut self,
        source: &S,
        commit: &Hash,
        tree: &Hash,
    ) -> Result<Chunker, BridgeError> {
        Ok(self
            .of_tree(source, commit, tree, 0)?
            .map_or(Chunker::FastCdcV1, |(chunker, _)| chunker))
    }

    fn of_tree<S: ObjectSource>(
        &mut self,
        source: &S,
        commit: &Hash,
        tree: &Hash,
        depth: usize,
    ) -> Result<Found, BridgeError> {
        if let Some(found) = self.0.get(tree) {
            return Ok(*found);
        }
        if depth > kit_core::store::MAX_TREE_DEPTH {
            return Err(BridgeError::Source(format!(
                "tree {} nests deeper than {} levels",
                kit_core::to_hex(tree),
                kit_core::store::MAX_TREE_DEPTH
            )));
        }
        let Object::Tree(t) = source.read_object(tree)? else {
            return Err(BridgeError::Source(format!(
                "{} is not a tree",
                kit_core::to_hex(tree)
            )));
        };
        let mut found: Found = None;
        for entry in &t.entries {
            let here = match entry.mode {
                EntryMode::Tree => self.of_tree(source, commit, &entry.object_hash, depth + 1)?,
                EntryMode::Blob | EntryMode::Executable => {
                    chunker_of_file(source, &entry.object_hash)?
                }
                EntryMode::Symlink => None,
            };
            found = match (found, here) {
                (Some((a, first)), Some((b, second))) if a != b => {
                    return Err(Refusal::MixedChunkers {
                        object: *commit,
                        first,
                        second,
                    }
                    .into());
                }
                (None, here) => here,
                (found, _) => found,
            };
        }
        self.0.insert(*tree, found);
        Ok(found)
    }
}

/// The content-defined chunker that the file `file` was cut with, or
/// `None` for a plain blob. A fixed-size manifest is `None` here and is
/// refused when it is translated.
fn chunker_of_file<S: ObjectSource>(source: &S, file: &Hash) -> Result<Found, BridgeError> {
    if source.object_type(file)? != ObjectType::ChunkedBlob {
        return Ok(None);
    }
    match source.read_object(file)? {
        Object::ChunkedBlob(manifest) => {
            Ok(Chunker::from_chunk_size(manifest.chunk_size()).map(|chunker| (chunker, *file)))
        }
        _ => Ok(None),
    }
}

/// The child hashes that must be translated before `obj` (§1.1 graph
/// edges). Chunk blobs of a manifest are *consumed*, not translated,
/// so they are not dependencies.
fn dependencies(hash: &Hash, obj: &Object) -> Result<Vec<Hash>, BridgeError> {
    Ok(match obj {
        Object::Blob(_) | Object::ChunkedBlob(_) => Vec::new(),
        Object::Tree(t) => t.entries.iter().map(|e| e.object_hash).collect(),
        Object::Commit(c) => {
            let mut v = Vec::with_capacity(1 + c.parents.len());
            v.push(c.tree_hash);
            v.extend_from_slice(&c.parents);
            v
        }
        Object::Tag(t) => vec![t.target],
        Object::Remix(_) => return Err(Refusal::Remix { object: *hash }.into()),
        Object::Delta(_) => {
            return Err(BridgeError::Source(format!(
                "delta object {} in store (pack-only type)",
                kit_core::to_hex(hash)
            )));
        }
    })
}

fn translate_one<S: ObjectSource>(
    source: &S,
    hash: &Hash,
    obj: &Object,
    chunker: Chunker,
    resolve: &impl Fn(&Hash) -> Option<Sha1Id>,
) -> Result<GitObject, BridgeError> {
    match obj {
        Object::Blob(b) => {
            // §3: a conformant writer stores content above the 1 MiB
            // threshold chunked; a plain blob past it cannot survive
            // the §9 round trip (reconstruction would re-chunk it).
            if b.data.len() as u64 > kit_core::worktree::CHUNK_THRESHOLD {
                return Err(Refusal::NonCanonicalChunking {
                    object: *hash,
                    detail: "plain blob above the 1 MiB chunking threshold",
                }
                .into());
            }
            Ok(translate_blob(&b.data))
        }
        Object::ChunkedBlob(m) => translate_chunked(hash, m, source),
        Object::Tree(t) => translate_tree(t, resolve),
        Object::Commit(c) => {
            let tree_id = resolve(&c.tree_hash)
                .ok_or_else(|| BridgeError::Source("commit tree not translated".into()))?;
            let parent_ids: Vec<Sha1Id> = c
                .parents
                .iter()
                .map(|p| {
                    resolve(p)
                        .ok_or_else(|| BridgeError::Source("commit parent not translated".into()))
                })
                .collect::<Result<_, _>>()?;
            translate_commit_with(hash, c, &tree_id, &parent_ids, chunker)
        }
        Object::Tag(t) => {
            let target_id = resolve(&t.target)
                .ok_or_else(|| BridgeError::Source("tag target not translated".into()))?;
            translate_tag(hash, t, &target_id)
        }
        Object::Remix(_) => Err(Refusal::Remix { object: *hash }.into()),
        Object::Delta(_) => Err(BridgeError::Source("delta is pack-only".into())),
    }
}
