//! Golden vectors for SPEC-GIT-BRIDGE §13, pinned under
//! `rust/tests/golden/git-bridge/`.
//!
//! Layout per vector `<name>`:
//! - `<name>.kit.bin` — serialized kit v1 object bytes
//! - `<name>.git.bin`  — full git object bytes (`"<type> <len>\0"+body`)
//! - `<name>.json`     — human-readable ids
//! - `MANIFEST.txt`    — `<name> <kit-object-id> <git-sha1>`
//!
//! The chunked-blob vector (§13.9) commits its (small) kit manifest
//! bytes but not its ~1.2 MiB flattened git bytes — that content is
//! regenerated deterministically here instead of being committed.
//!
//! Default mode is read-only assertion (the repo convention). Set
//! `UPDATE_GOLDEN=1` to (re)write the files after a *deliberate,
//! spec-versioned* mapping change.
#![allow(clippy::unwrap_used)] // unwrap is the assertion in test helpers

use kit_core::chunker::Chunker;
use kit_core::object::{
    Blob, ChunkedBlob, Commit, EntryMode, Identity, Object, Tag, Tree, TreeEntry,
};
use kit_core::sign::{KeyPair, sign_commit, sign_tag};
use kit_core::{ChunkIterator, FastCdc, Hash};
use kit_git_bridge::BridgeError;
use kit_git_bridge::gitobj::{GitObject, sha1_hex};
use kit_git_bridge::reconstruct;
use kit_git_bridge::translate::{ObjectSource, translate_closure};
use kit_git_bridge::verify::{ShallowVerdict, shallow_verify};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;

const KEY_SEED: [u8; 32] = [0x11; 32];
const TS: u64 = 1_700_000_000;

fn golden_dir() -> PathBuf {
    // crates/kit-git-bridge -> crates -> rust, then tests/golden/git-bridge
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.pop();
    p.join("tests").join("golden").join("git-bridge")
}

struct MemSource(HashMap<Hash, Object>);

impl MemSource {
    fn put(&mut self, obj: Object) -> Hash {
        // Address objects exactly as the real store does: a merkle BMT root
        // for Tree/ChunkedBlob, BLAKE3 of the bytes otherwise.
        let h = obj.id().unwrap();
        self.0.insert(h, obj);
        h
    }
}

impl ObjectSource for MemSource {
    fn read_object(&self, h: &Hash) -> Result<Object, BridgeError> {
        self.0
            .get(h)
            .cloned()
            .ok_or_else(|| BridgeError::Source("missing".into()))
    }
}

/// §13 fixture set, in dependency order. Returns (name, hash) pairs
/// for the ten pinned vectors plus the source they live in.
// One vector per spec item; splitting the builder would scatter the
// §13 list across functions.
#[allow(clippy::too_many_lines)]
fn build_vectors() -> (MemSource, Vec<(&'static str, Hash)>) {
    let mut src = MemSource(HashMap::new());
    let kp = KeyPair::from_seed(KEY_SEED);
    let mut vectors = Vec::new();

    // 1. blob
    let blob = src.put(Object::Blob(Blob {
        data: b"hello bridge\n".to_vec(),
    }));
    vectors.push(("blob", blob));

    // 2. empty tree
    let empty_tree = src.put(Object::Tree(Tree { entries: vec![] }));
    vectors.push(("tree_empty", empty_tree));

    // 3. single-entry tree
    let tree_single = src.put(Object::Tree(Tree {
        entries: vec![TreeEntry {
            name: b"README.md".to_vec(),
            mode: EntryMode::Blob,
            object_hash: blob,
        }],
    }));
    vectors.push(("tree_single", tree_single));

    // 4. divergent-sort tree: kit orders foo < foo.txt, git reverses.
    let sub = src.put(Object::Tree(Tree {
        entries: vec![TreeEntry {
            name: b"inner.txt".to_vec(),
            mode: EntryMode::Blob,
            object_hash: blob,
        }],
    }));
    let tree_divergent = src.put(Object::Tree(Tree {
        entries: vec![
            TreeEntry {
                name: b"foo".to_vec(),
                mode: EntryMode::Tree,
                object_hash: sub,
            },
            TreeEntry {
                name: b"foo.txt".to_vec(),
                mode: EntryMode::Blob,
                object_hash: blob,
            },
        ],
    }));
    vectors.push(("tree_divergent_sort", tree_divergent));

    // 5. root commit, ed25519 identity, zero annotation slots.
    let mut root = Commit::new_unannotated(
        empty_tree,
        vec![],
        Identity::ed25519(kp.public.0),
        kp.public.0,
        b"root commit\n".to_vec(),
        TS,
        [0; 64],
    );
    root.signature = sign_commit(&root, &kp).unwrap().0;
    let root_hash = src.put(Object::Commit(root));
    vectors.push(("commit_root", root_hash));

    // 6. two-parent commit with annotations + base64-fallback identity.
    let mut second = Commit::new_unannotated(
        tree_single,
        vec![],
        Identity::ed25519(kp.public.0),
        kp.public.0,
        b"second root\n".to_vec(),
        TS,
        [0; 64],
    );
    second.signature = sign_commit(&second, &kp).unwrap().0;
    let second_hash = src.put(Object::Commit(second));
    let mut merge = Commit {
        tree_hash: tree_divergent,
        parents: vec![root_hash, second_hash],
        author: Identity::opaque(b"Author <with@angle.brackets>".to_vec()),
        signer: kp.public.0,
        message: b"merge with annotations\n".to_vec(),
        timestamp: TS,
        message_hash: [0xAA; 32],
        content_digest: [0xBB; 32],
        signature: [0; 64],
    };
    merge.signature = sign_commit(&merge, &kp).unwrap().0;
    let merge_hash = src.put(Object::Commit(merge));
    vectors.push(("commit_merge_annotated", merge_hash));

    // 7. unsigned annotated tag (all-zero signature carried as-is).
    let tag_unsigned = src.put(Object::Tag(Tag {
        target: root_hash,
        target_type: kit_core::ObjectType::Commit,
        name: b"unsigned-tag".to_vec(),
        tagger: Identity::opaque(b"Tagger".to_vec()),
        signer: [0; 32],
        message: b"annotated, unsigned\n".to_vec(),
        timestamp: TS,
        signature: [0; 64],
    }));
    vectors.push(("tag_unsigned", tag_unsigned));

    // 8. signed tag.
    let mut tag = Tag {
        target: merge_hash,
        target_type: kit_core::ObjectType::Commit,
        name: b"v1.0.0".to_vec(),
        tagger: Identity::ed25519(kp.public.0),
        signer: kp.public.0,
        message: b"release\n".to_vec(),
        timestamp: TS,
        signature: [0; 64],
    };
    tag.signature = sign_tag(&tag, &kp).unwrap().0;
    let tag_signed = src.put(Object::Tag(tag));
    vectors.push(("tag_signed", tag_signed));

    // 9. chunked blob (>1 MiB), pinned by ids only.
    let big = chunked_content();
    let mut end = 0u64;
    let chunks: Vec<(Hash, u64)> = ChunkIterator::new(FastCdc::v1(), &big)
        .map(|b| {
            end += b.length as u64;
            let id = src.put(Object::Blob(Blob {
                data: big[b.offset..b.offset + b.length].to_vec(),
            }));
            (id, end)
        })
        .collect();
    let manifest = src.put(Object::ChunkedBlob(
        ChunkedBlob::new(big.len() as u64, 0, chunks).unwrap(),
    ));
    vectors.push(("chunked_blob", manifest));

    // 10. commit over the same content cut with FastCDC v2: the git blob
    // is vector 9's, and the commit carries `kit-chunker fastcdc-v2`.
    let mut end = 0u64;
    let chunks: Vec<(Hash, u64)> = ChunkIterator::new(FastCdc::v2(), &big)
        .map(|b| {
            end += b.length as u64;
            let id = src.put(Object::Blob(Blob {
                data: big[b.offset..b.offset + b.length].to_vec(),
            }));
            (id, end)
        })
        .collect();
    let manifest_v2 = src.put(Object::ChunkedBlob(
        ChunkedBlob::new(big.len() as u64, Chunker::FastCdcV2.chunk_size(), chunks).unwrap(),
    ));
    let tree_v2 = src.put(Object::Tree(Tree {
        entries: vec![TreeEntry {
            name: b"big.bin".to_vec(),
            mode: EntryMode::Blob,
            object_hash: manifest_v2,
        }],
    }));
    let mut commit_v2 = Commit::new_unannotated(
        tree_v2,
        vec![],
        Identity::ed25519(kp.public.0),
        kp.public.0,
        b"chunked with FastCDC v2\n".to_vec(),
        TS,
        [0; 64],
    );
    commit_v2.signature = sign_commit(&commit_v2, &kp).unwrap().0;
    let commit_v2 = src.put(Object::Commit(commit_v2));
    vectors.push(("commit_chunker_v2", commit_v2));

    (src, vectors)
}

fn chunked_content() -> Vec<u8> {
    (0u32..300_000).flat_map(u32::to_le_bytes).collect()
}

/// Vectors whose large flattened git bytes are regenerated, not
/// committed (the kit manifest bytes ARE committed).
const GIT_BYTES_REGENERATED: &[&str] = &["chunked_blob"];

fn translate_vectors(
    src: &MemSource,
    vectors: &[(&'static str, Hash)],
) -> HashMap<Hash, GitObject> {
    let mut known = HashMap::new();
    let mut emitted: HashMap<Hash, GitObject> = HashMap::new();
    for (_, h) in vectors {
        translate_closure(src, h, &mut known, &mut |eh, g| {
            emitted.insert(*eh, g.clone());
            Ok(())
        })
        .unwrap();
    }
    emitted
}

#[test]
#[allow(clippy::too_many_lines)] // §13's write mode + 4 assertion groups
fn golden_vectors_match() {
    let dir = golden_dir();
    let (src, vectors) = build_vectors();
    let emitted = translate_vectors(&src, &vectors);

    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::create_dir_all(&dir).unwrap();
        let mut manifest = String::from(
            "# SPEC-GIT-BRIDGE §13 vectors. <name> <kit-object-id> <git-sha1>\n\
             # Regenerate with: UPDATE_GOLDEN=1 cargo test -p kit-git-bridge --test golden\n",
        );
        for (name, h) in &vectors {
            let kit_bytes = kit_core::serialize(&src.read_object(h).unwrap()).unwrap();
            let git = &emitted[h];
            let sha1 = sha1_hex(&git.id());
            std::fs::write(dir.join(format!("{name}.kit.bin")), &kit_bytes).unwrap();
            if !GIT_BYTES_REGENERATED.contains(name) {
                std::fs::write(dir.join(format!("{name}.git.bin")), git.raw()).unwrap();
            }
            std::fs::write(
                dir.join(format!("{name}.json")),
                format!(
                    "{{\"name\":\"{name}\",\"kit_id\":\"{}\",\"git_sha1\":\"{sha1}\",\"git_type\":\"{}\"}}\n",
                    kit_core::to_hex(h),
                    git.gtype.name()
                ),
            )
            .unwrap();
            let _ = writeln!(manifest, "{name} {} {sha1}", kit_core::to_hex(h));
        }
        std::fs::write(dir.join("MANIFEST.txt"), manifest).unwrap();
        eprintln!("golden vectors rewritten at {}", dir.display());
        return;
    }

    let manifest = std::fs::read_to_string(dir.join("MANIFEST.txt"))
        .expect("golden vectors missing — run UPDATE_GOLDEN=1 once");
    let mut pinned: HashMap<&str, (&str, &str)> = HashMap::new();
    for line in manifest
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let mut parts = line.split(' ');
        let (Some(n), Some(b3), Some(s1)) = (parts.next(), parts.next(), parts.next()) else {
            panic!("malformed manifest line {line:?}");
        };
        pinned.insert(n, (b3, s1));
    }
    assert_eq!(vectors.len(), 10, "SPEC-GIT-BRIDGE §13 pins ten vectors");
    assert_eq!(pinned.len(), vectors.len(), "vector count drifted");

    for (name, h) in &vectors {
        let (b3, s1) = pinned[name];
        let git = &emitted[h];
        assert_eq!(kit_core::to_hex(h), b3, "{name}: kit hash drifted");
        assert_eq!(sha1_hex(&git.id()), s1, "{name}: git sha1 drifted");
        let kit_bin = std::fs::read(dir.join(format!("{name}.kit.bin"))).unwrap();
        let obj_bytes = kit_core::serialize(&src.read_object(h).unwrap()).unwrap();
        assert_eq!(obj_bytes, kit_bin, "{name}: kit bytes drifted");
        if !GIT_BYTES_REGENERATED.contains(name) {
            let git_bin = std::fs::read(dir.join(format!("{name}.git.bin"))).unwrap();
            assert_eq!(git.raw(), git_bin, "{name}: git bytes drifted");
        }
    }

    // §13 closing MUSTs: every vector round-trips through §9 to
    // bit-identical kit bytes…
    let mut known = HashMap::new();
    for (_, h) in &vectors {
        translate_closure(&src, h, &mut known, &mut |_, _| Ok(())).unwrap();
    }
    let inverse: HashMap<[u8; 20], Hash> = known.iter().map(|(k, v)| (*v, *k)).collect();
    for (name, h) in &vectors {
        let git = &emitted[h];
        let rec = reconstruct::reconstruct(git, &|id| inverse.get(id).copied(), Chunker::FastCdcV1)
            .unwrap_or_else(|e| panic!("{name}: reconstruction failed: {e}"));
        assert_eq!(rec.hash, *h, "{name}: round-trip hash mismatch");
        let original = kit_core::serialize(&src.read_object(h).unwrap()).unwrap();
        assert_eq!(rec.bytes, original, "{name}: round-trip byte mismatch");
    }
    // …and vectors 5–8 shallow-verify (§10), vector 7 as Unsigned.
    for (name, expected) in [
        ("commit_root", ShallowVerdict::Verified),
        ("commit_merge_annotated", ShallowVerdict::Verified),
        ("tag_unsigned", ShallowVerdict::Unsigned),
        ("tag_signed", ShallowVerdict::Verified),
        ("commit_chunker_v2", ShallowVerdict::Verified),
    ] {
        let (_, h) = vectors.iter().find(|(n, _)| *n == name).unwrap();
        assert_eq!(
            shallow_verify(&emitted[h]).unwrap(),
            expected,
            "{name}: shallow verdict"
        );
    }

    // Vector 10 names FastCDC v2, and its git blob is vector 9's: under
    // that chunker it reconstructs to the v2 manifest, not the v1 one.
    let v2 = vectors
        .iter()
        .find(|(n, _)| *n == "commit_chunker_v2")
        .unwrap();
    let commit_body = &emitted[&v2.1].body;
    assert!(commit_body.ends_with(b"\nkit-chunker fastcdc-v2\n\nchunked with FastCDC v2\n"));
    let chunker = reconstruct::chunker_of_commit(commit_body).unwrap();
    assert_eq!(chunker, Chunker::FastCdcV2);
    let Object::Commit(commit) = src.read_object(&v2.1).unwrap() else {
        panic!("vector 10 is a commit");
    };
    let Object::Tree(tree) = src.read_object(&commit.tree_hash).unwrap() else {
        panic!("vector 10 has a tree");
    };
    let blob = &emitted[&tree.entries[0].object_hash];
    let v1 = vectors.iter().find(|(n, _)| *n == "chunked_blob").unwrap();
    assert_eq!(blob.id(), emitted[&v1.1].id());
    let rebuilt = reconstruct::reconstruct_blob(&blob.body, chunker).unwrap();
    assert_eq!(rebuilt.hash, tree.entries[0].object_hash);

    // The empty tree pins git's well-known id (§13.2).
    let empty = vectors.iter().find(|(n, _)| *n == "tree_empty").unwrap();
    assert_eq!(
        sha1_hex(&emitted[&empty.1].id()),
        "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
    );

    // Divergent-sort vector really exercises the §5 re-sort.
    let div = vectors
        .iter()
        .find(|(n, _)| *n == "tree_divergent_sort")
        .unwrap();
    let body = &emitted[&div.1].body;
    let foo_txt_pos = body
        .windows(7)
        .position(|w| w == b"foo.txt")
        .expect("foo.txt present");
    let foo_dir_pos = body
        .windows(4)
        .position(|w| w == b"foo\0")
        .expect("foo dir present");
    assert!(
        foo_txt_pos < foo_dir_pos,
        "git order must place foo.txt before foo/"
    );
}
