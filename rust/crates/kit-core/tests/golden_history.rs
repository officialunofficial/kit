//! Golden vectors for first-parent ancestry roots and inclusion proofs
//! (`docs/specs/SPEC-HISTORY-PROOF.md` §2).
//!
//! `roots.json` pins the root over the first `n` leaves for several `n`.
//! Each proof vector is an encoded inclusion proof (`<name>.bin`) plus a
//! `.json` sidecar with the leaf, its index, the root to check against and
//! the expected outcome. Leaf `i` of every vector is `BLAKE3(be64(i))`.
//! `MANIFEST.txt` pins the BLAKE3 digest of every `.bin`.
//!
//! `KIT_WRITE_GOLDEN=1` writes the files once from [`write_all`]. The
//! default run only reads the committed files and checks them with the
//! current code. `scripts/golden/history_ref.py` checks the same files from
//! the spec alone.
#![cfg(feature = "history-mmr")]
#![allow(clippy::unwrap_used)] // unwrap is the assertion in test helpers

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use commonware_codec::{Decode, Encode};
use kit_core::hash::{Hash, from_hex, hash, to_hex};
use kit_core::history::{CommitHistory, InclusionProof, Position, verify_inclusion};
use serde_json::{Value, json};

/// Leaf counts pinned in `roots.json`.
const ROOT_COUNTS: [u64; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 11, 64, 100];

/// `(leaf count, leaf index)` of each accepted proof vector.
const PROOFS: [(u64, u64); 12] = [
    (1, 0),
    (2, 0),
    (2, 1),
    (3, 2),
    (7, 0),
    (7, 3),
    (7, 6),
    (8, 4),
    (11, 9),
    (100, 0),
    (100, 57),
    (100, 99),
];

/// Upper bound on the digest count a decoder accepts before it allocates.
const MAX_DIGESTS: usize = 122;

fn history_dir() -> PathBuf {
    let mut d = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    d.pop();
    d.pop();
    d.join("tests").join("golden").join("history")
}

fn leaf(i: u64) -> Hash {
    hash(&i.to_be_bytes())
}

fn history(n: u64) -> CommitHistory {
    let mut h = CommitHistory::open();
    let leaves: Vec<Hash> = (0..n).map(leaf).collect();
    h.extend(leaves.iter()).unwrap();
    h
}

fn proof_bytes(n: u64, index: u64) -> Vec<u8> {
    history(n).prove(Position(index)).unwrap().encode().to_vec()
}

/// Put a non-minimal varint for `leaves` in front of the rest of a proof.
fn overlong_leaves(bytes: &[u8]) -> Vec<u8> {
    assert!(bytes[0] < 0x80, "fixture leaf count fits in one byte");
    let mut out = vec![bytes[0] | 0x80, 0x00];
    out.extend_from_slice(&bytes[1..]);
    out
}

/// A rejected proof vector, checked against the root over 8 leaves.
struct Negative {
    name: &'static str,
    bytes: Vec<u8>,
    /// The leaf index the proof is checked at.
    index: u64,
    /// The leaf the proof is checked against is `leaf(commit)`.
    commit: u64,
    reason: &'static str,
}

/// Each rejected proof vector. All of them start from the proof of leaf 4 in
/// an 8-leaf history.
fn negatives() -> Vec<Negative> {
    let good = proof_bytes(8, 4);
    // 8 leaves: one byte of leaf count, one of inactive peaks, one of count.
    let header = 3;
    let digests = (good.len() - header) / 32;
    assert_eq!(good[..header], [8, 0, u8::try_from(digests).unwrap()]);

    let mut inactive = good.clone();
    inactive[1] = 1;
    let mut trailing = good.clone();
    trailing.push(0);
    let mut extra = good.clone();
    extra[2] += 1;
    extra.extend_from_slice(&[0u8; 32]);
    let mut missing = good.clone();
    missing[2] -= 1;
    missing.truncate(good.len() - 32);
    let mut swapped = good.clone();
    let (a, b) = swapped[header..].split_at_mut(32);
    a.swap_with_slice(&mut b[..32]);
    let mut leaves9 = good.clone();
    leaves9[0] = 9;
    let mut flipped = good.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;

    let n = |name, bytes, index, commit, reason| Negative {
        name,
        bytes,
        index,
        commit,
        reason,
    };
    vec![
        n(
            "neg_inactive_peaks",
            inactive,
            4,
            4,
            "inactive_peaks is not zero",
        ),
        n(
            "neg_overlong_varint",
            overlong_leaves(&good),
            4,
            4,
            "the leaf count varint is not minimal",
        ),
        n(
            "neg_trailing_byte",
            trailing,
            4,
            4,
            "a byte follows the proof",
        ),
        n("neg_extra_digest", extra, 4, 4, "one digest too many"),
        n("neg_missing_digest", missing, 4, 4, "one digest too few"),
        n(
            "neg_swapped_digests",
            swapped,
            4,
            4,
            "the first two digests are swapped",
        ),
        n(
            "neg_wrong_index",
            good.clone(),
            5,
            4,
            "the proof is checked at another leaf index",
        ),
        n(
            "neg_wrong_leaf",
            good.clone(),
            4,
            5,
            "the proof is checked against another leaf",
        ),
        n(
            "neg_leaf_count",
            leaves9,
            4,
            4,
            "the proof claims 9 leaves for an 8-leaf root",
        ),
        n("neg_flipped_bit", flipped, 4, 4, "a digest bit is flipped"),
    ]
}

/// Decode strictly and verify, as a reader of SPEC-HISTORY-PROOF §2 does.
fn accepts(bytes: &[u8], index: u64, commit: &Hash, root: &Hash) -> bool {
    let Ok(proof) = InclusionProof::decode_cfg(bytes.to_vec(), &MAX_DIGESTS) else {
        return false;
    };
    proof.inactive_peaks == 0 && verify_inclusion(commit, Position(index), &proof, root)
}

fn write_all() {
    let dir = history_dir();
    fs::create_dir_all(&dir).unwrap();

    let roots: Vec<Value> = ROOT_COUNTS
        .iter()
        .map(|&n| json!({ "leaves": n, "root_hex": to_hex(&history(n).root()) }))
        .collect();
    let roots = json!({
        "leaf_rule": "leaf i is BLAKE3(be64(i))",
        "roots": roots,
    });
    fs::write(
        dir.join("roots.json"),
        serde_json::to_string_pretty(&roots).unwrap() + "\n",
    )
    .unwrap();

    let mut manifest = String::from(
        "# First-parent ancestry inclusion-proof golden vectors (deterministic)\n\
         # Produced by `KIT_WRITE_GOLDEN=1 cargo test -p kit-core --features history-mmr --test golden_history`\n\
         # Format: <name> <blake3-hex-of-bin-bytes>\n\
         # See docs/specs/SPEC-HISTORY-PROOF.md §2.\n",
    );
    let mut write = |name: &str, bytes: &[u8], sidecar: Value| {
        fs::write(dir.join(format!("{name}.bin")), bytes).unwrap();
        fs::write(
            dir.join(format!("{name}.json")),
            serde_json::to_string_pretty(&sidecar).unwrap() + "\n",
        )
        .unwrap();
        writeln!(manifest, "{name} {}", to_hex(&hash(bytes))).unwrap();
    };

    for (n, index) in PROOFS {
        let bytes = proof_bytes(n, index);
        write(
            &format!("proof_n{n}_i{index}"),
            &bytes,
            json!({
                "leaves": n,
                "index": index,
                "commit_hex": to_hex(&leaf(index)),
                "root_hex": to_hex(&history(n).root()),
                "expect": "accept",
            }),
        );
    }
    for neg in negatives() {
        write(
            neg.name,
            &neg.bytes,
            json!({
                "leaves": 8,
                "index": neg.index,
                "commit_hex": to_hex(&leaf(neg.commit)),
                "root_hex": to_hex(&history(8).root()),
                "expect": "reject",
                "reason": neg.reason,
            }),
        );
    }
    fs::write(dir.join("MANIFEST.txt"), manifest).unwrap();
}

/// Write the vectors once per run when `KIT_WRITE_GOLDEN` is set, before
/// either test reads them.
fn maybe_write() {
    static WRITE: std::sync::Once = std::sync::Once::new();
    if std::env::var("KIT_WRITE_GOLDEN").is_ok() {
        WRITE.call_once(write_all);
    }
}

#[test]
fn golden_history_roots_match() {
    maybe_write();
    let raw = fs::read_to_string(history_dir().join("roots.json")).unwrap();
    let doc: Value = serde_json::from_str(&raw).unwrap();
    let roots = doc["roots"].as_array().unwrap();
    assert_eq!(roots.len(), ROOT_COUNTS.len());
    for entry in roots {
        let n = entry["leaves"].as_u64().unwrap();
        let expected = from_hex(entry["root_hex"].as_str().unwrap()).unwrap();
        assert_eq!(history(n).root(), expected, "root over {n} leaves");
    }
}

#[test]
fn golden_history_proofs_verify() {
    maybe_write();
    let dir = history_dir();
    let manifest = fs::read_to_string(dir.join("MANIFEST.txt")).unwrap();
    let mut seen = 0;
    for line in manifest.lines().filter(|l| !l.starts_with('#')) {
        let (name, digest) = line.split_once(' ').unwrap();
        let bytes = fs::read(dir.join(format!("{name}.bin"))).unwrap();
        assert_eq!(to_hex(&hash(&bytes)), digest, "{name}: manifest digest");
        let sidecar: Value =
            serde_json::from_str(&fs::read_to_string(dir.join(format!("{name}.json"))).unwrap())
                .unwrap();
        let index = sidecar["index"].as_u64().unwrap();
        let commit = from_hex(sidecar["commit_hex"].as_str().unwrap()).unwrap();
        let root = from_hex(sidecar["root_hex"].as_str().unwrap()).unwrap();
        let expect = sidecar["expect"].as_str().unwrap() == "accept";
        assert_eq!(
            accepts(&bytes, index, &commit, &root),
            expect,
            "{name}: expected {}",
            sidecar["expect"]
        );
        if expect {
            let n = sidecar["leaves"].as_u64().unwrap();
            assert_eq!(bytes, proof_bytes(n, index), "{name}: current prover bytes");
        }
        seen += 1;
    }
    assert_eq!(seen, PROOFS.len() + negatives().len());
}
