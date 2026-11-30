//! Packfile writer / reader — conformant to `docs/specs/SPEC-PACKFILE.md`.
//!
//! Layout (SPEC-PACKFILE §1, §2, §3, §8):
//!
//! ```text
//! [4B  magic            "KIT\0"]                       offset 0
//! [4B  version u32 LE  == 1 or 2]
//! [4B  entry_count u32 LE     ]
//!   for each entry:
//!     [u8  entry_type]           0x00 raw | 0x02 delta | 0x03 zstd-raw | 0x04 zstd-delta
//!     [u32 LE payload_len]                            length of payload only
//!     [payload_len bytes payload]
//! [32B trailer = BLAKE3 of all preceding bytes]
//! ```
//!
//! Entry types (SPEC-PACKFILE §3):
//!
//! * `0x00` raw        — payload is a fully serialised kit object.
//! * `0x01`             — RESERVED, MUST be rejected.
//! * `0x02` delta       — payload is `[32B base_hash][SPEC-DELTA stream]`.
//! * `0x03` zstd-raw    — v2 only. payload is `[4B uncompressed_len LE][zstd frame]`;
//!   the frame decompresses to exactly what a `0x00` payload would be.
//! * `0x04` zstd-delta  — v2 only. payload is `[32B base_hash][4B uncompressed_len LE][zstd frame]`;
//!   `base_hash` stays uncompressed, the frame decompresses to exactly
//!   what a `0x02` entry's post-base-hash bytes would be.
//!
//! **Version selection is writer policy, not caller policy**
//! (SPEC-PACKFILE §1): [`PackWriter`] emits `version = 1` when the
//! finished pack contains no `0x03`/`0x04` entries, and `version = 2`
//! the moment it contains at least one — even in an otherwise-mixed
//! pack. `0x03`/`0x04` are illegal inside a `version = 1` pack; a
//! reader seeing one there rejects with `InvalidEntryType` exactly as
//! it would for any other unrecognized type (SPEC-PACKFILE §3).
//!
//! **Compression is per-entry**, not a whole-pack stream: every
//! `0x03`/`0x04` entry carries its own independent zstd frame, so
//! existing framing/caps/trailer semantics (§2, §5, §8) are unchanged
//! and decompression memory is bounded to one entry at a time.
//! Decoding a `0x03`/`0x04` entry is bomb-guarded: the claimed
//! `uncompressed_len` is checked against [`MAX_RAW_OBJECT_SIZE`]
//! *before* any decompression allocation, decompression itself is
//! capacity-bounded to that claim, and the actual decompressed length
//! is re-checked against the claim afterward (`DecompressedSizeMismatch`
//! / `DecompressedSizeOverCap`). The payload must be exactly one
//! Zstandard frame. The C decoder (`pack-zstd`) serves reads when it is
//! compiled in. Without it, a compressed entry fails closed.
//!
//! Caps (SPEC-PACKFILE §5, unchanged by v2 — measured on the *wire*
//! size; the decompressed-side cap above is separate and new):
//!
//! * `entry_count <= 10_000_000`
//! * total `payload_len` sum `<= 4 GiB`
//!
//! Delta-base ordering rule (SPEC-PACKFILE §4): every delta entry's
//! (`0x02` or `0x04`) `base_hash` MUST appear earlier in the same pack
//! as a raw entry, OR already exist in the destination object store.
//! `0x04`'s `base_hash` is never compressed, so this never requires
//! decompression to evaluate. The "destination object store" is the
//! [`DeltaBaseSource`] the decoder is given: the local [`ObjectStore`]
//! for [`PackReader::read`], or a repository-scoped source for the
//! store-less [`decode_entries_with`].
//!
//! The pack key (SPEC-PACKFILE §7) is `packs/<lower-hex BLAKE3 of entire
//! pack>`. The trailer is then redundant w.r.t. that key, but it lets a
//! streaming reader detect bit-rot before the whole pack has been
//! hashed end-to-end.

pub mod window;

mod file_read;
mod object_spool;
mod retained;
pub mod rewrite;
mod spool;
use crate::delta;
use crate::hash::{self, Hash};
use crate::object::{KitError, Object};
use crate::store::StoreError;
use crate::store::{MAX_RAW_OBJECT_SIZE, ObjectStore};
pub use file_read::{
    MAX_FRAME_PAYLOAD, MAX_RAW_FRAME_PAYLOAD, PACK_ENTRY_READ_COST, RESIDENT_ENTRY_MAX,
    STAGE_WINDOW_BYTES, UNPACK_MEMORY_CAP, max_frame_payload,
};
#[doc(hidden)]
pub use object_spool::{LooseStaging, ObjectSpool};
pub use retained::RetainedPacks;
pub use rewrite::{Rewritten, rewrite_excluding};
pub use spool::{
    CountingWriter, PackSpool, SPOOL_BUFFER, SpoolWriter, SpooledPack, VerifiedPack,
    sweep_spool_dir,
};
pub(crate) use spool::{read_exact_at as read_spooled, write_all_at as write_spooled, write_at};
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};

/// ASCII magic ("KIT\0") at the start of every pack, v1 or v2.
pub const MAGIC: &[u8; 4] = b"KIT\0";
/// Packfile version emitted when a pack contains no compressed
/// (`0x03`/`0x04`) entries. Also the minimum version any reader
/// accepts.
pub const VERSION: u32 = 1;
/// Packfile version emitted the moment a pack contains at least one
/// compressed (`0x03`/`0x04`) entry (SPEC-PACKFILE §1, §9). Readers
/// accept both `VERSION` and `VERSION_V2`; only `VERSION_V2` packs may
/// contain `0x03`/`0x04` entries.
pub const VERSION_V2: u32 = 2;

/// The floor of the reader's memory caps: twice the largest object, which is
/// a maximum-size base plus its target. The resident cap of a pack read and
/// the decoded cap of a small pack are both this much at least, see
/// [`MIN_TOTAL_DECODED`] and `resident_bytes_cap`.
const MEMORY_FLOOR: usize = 2 * MAX_RAW_OBJECT_SIZE;

/// Hard cap on entries (SPEC-PACKFILE §5).
pub const MAX_ENTRIES: u32 = 10_000_000;
/// Hard cap on the sum of payload bytes across all entries.
pub const MAX_TOTAL_PAYLOAD: u64 = 4 * 1024 * 1024 * 1024;
/// Absolute ceiling on the total bytes [`PackReader::read`] decodes from one
/// pack: the sum of every compressed entry's decompressed size (`0x03` and
/// `0x04`) and every delta's result size (16 GiB). It bounds the CPU, disk
/// and IO a small hostile pack can force through decompression and staging.
///
/// The value is four times [`MAX_TOTAL_PAYLOAD`]. A pack at its wire cap may
/// expand about four to one. That is more than real objects compress, so an
/// honest pack stays under the cap. A smaller pack gets a lower cap, see
/// [`decoded_bytes_cap`].
const MAX_TOTAL_DECODED: u64 = 16 * 1024 * 1024 * 1024;
/// Decoded bytes that [`PackReader::read`] allows any pack, however small:
/// a compressed delta stream of up to 1 GiB plus its 1 GiB result.
pub const MIN_TOTAL_DECODED: u64 = MEMORY_FLOOR as u64;
/// Decoded bytes allowed per wire byte of a pack, above [`MIN_TOTAL_DECODED`].
///
/// Real packs expand about 2 to 4 times. The most that an honest pack can
/// expand is a delta of a file that is too small to chunk: a blob of up to
/// 1 MiB takes about 170 wire bytes as a near copy of its base, or about 90
/// when zstd shrinks the delta stream. A pack of such deltas expands 6,000 to
/// 12,000 times. The ratio is about three times the larger figure.
const DECODED_PER_WIRE_BYTE: u64 = 32_768;

/// The cap on decoded bytes for a pack of `pack_len` bytes: a multiple of the
/// pack size, no lower than [`MIN_TOTAL_DECODED`] and no higher than
/// 16 GiB. A few kilobytes of hostile input cannot force the
/// full ceiling of decompression work.
///
/// This is the cap of [`PackReader::read`]. A writer seals a pack under a lower
/// bound, the budget of [`DecodeLimits::default`] (see
/// [`PackFill::seals_before`]), which every kit reader applies at least.
fn decoded_bytes_cap(pack_len: usize) -> u64 {
    (pack_len as u64)
        .saturating_mul(DECODED_PER_WIRE_BYTE)
        .clamp(MIN_TOTAL_DECODED, MAX_TOTAL_DECODED)
}

/// What a fetch may decode before its packs add to it: 1 TiB.
///
/// A pack's own cap ([`decoded_bytes_cap`]) never falls under
/// [`MIN_TOTAL_DECODED`], so a fetch of a million tiny packs could decode
/// that much from each. Each pack the fetch reads adds
/// [`FETCH_DECODED_PER_WIRE_BYTE`] times its length to this, so a fetch of
/// tiny packs that claim more than that ratio runs out after about 570 of
/// them. The floor is high so that the packs of older writers, which paired a
/// changed same-path blob of any size as a delta, do not run an honest fetch
/// out: each such delta over a base of 1 GiB drains about 1 GiB, so a fetch
/// would need over a thousand of them, over a TiB of stored merged blobs that
/// were each cut short.
const FETCH_DECODED_FLOOR: u64 = 1 << 40;

/// What each wire byte of a pack adds to the budget of its fetch: 2 Mi
/// decoded bytes. A fetch of packs that a kit writer makes stays under it.
///
/// The bound on what a writer makes: a zstd entry expands at most 32,768
/// times, since a 128 KiB block of one byte takes 4 bytes. A delta stream
/// expands at most 9,362 times, since a COPY of 65,535 bytes takes 7 (SPEC-DELTA §7),
/// and the planner deltas results of at most 16 MiB (`ManifestBudget::each`,
/// `MAX_PAIRED_BLOB`) against bases of at most 16 MiB. The most a pack counts per wire byte is
/// then a zstd delta entry of 256 COPYs of one 64 KiB block of its base, whose stream
/// zstd packs into a few dozen bytes, with the result and the base read from
/// the store counted: about 32 MiB of decoded bytes for about 70 bytes of
/// pack, or 480,000 times. The test `a_pack_a_kit_writer_makes_fits_the_fetch_ratio` builds
/// that pack and keeps this at least twice that. A hostile pack that claims
/// 2 GiB from a hundred bytes is 21 million times and runs the budget out.
const FETCH_DECODED_PER_WIRE_BYTE: u64 = 2 << 20;

/// The decoded bytes the packs of one fetch may still expand to.
///
/// Each pack of the fetch obeys its own cap and also what is left here, and
/// the bytes it decodes, a failed pack's included, come off what is left.
///
/// A retry of a chain decodes its packs again and is charged again, and adds
/// the length of each pack to the budget again.
#[doc(hidden)]
#[derive(Debug)]
pub struct FetchDecodeBudget {
    remaining: u64,
    per_wire_byte: u64,
}

impl FetchDecodeBudget {
    /// What each wire byte of a pack adds to the budget (see the limit's doc).
    pub const PER_WIRE_BYTE: u64 = FETCH_DECODED_PER_WIRE_BYTE;

    /// The budget of a fetch that has applied no pack: 1 TiB.
    #[must_use]
    pub const fn new() -> Self {
        Self::with_limit(FETCH_DECODED_FLOOR)
    }

    /// A budget of `bytes`, before the packs add to it.
    #[must_use]
    pub const fn with_limit(bytes: u64) -> Self {
        Self {
            remaining: bytes,
            per_wire_byte: FETCH_DECODED_PER_WIRE_BYTE,
        }
    }

    /// A budget of `bytes` that the packs add nothing to, so a test can run it
    /// out with a pack of a few hundred bytes.
    #[cfg(test)]
    const fn exact(bytes: u64) -> Self {
        Self {
            remaining: bytes,
            per_wire_byte: 0,
        }
    }

    /// Add what a pack of `pack_len` bytes brings, and return the cap on what
    /// its results may decode and what is left for results and base reads
    /// together.
    fn admit(&mut self, pack_len: u64) -> (u64, u64) {
        self.remaining = self
            .remaining
            .saturating_add(pack_len.saturating_mul(self.per_wire_byte));
        let cap = decoded_bytes_cap(usize::try_from(pack_len).unwrap_or(usize::MAX));
        (self.remaining.min(cap), self.remaining)
    }

    /// Take what a pack decoded off what is left.
    fn settle(&mut self, decoded: u64) {
        self.remaining = self.remaining.saturating_sub(decoded);
    }
}

impl Default for FetchDecodeBudget {
    fn default() -> Self {
        Self::new()
    }
}

/// The budget of one [`PackReader::read`] of a pack of `pack_len` bytes.
fn read_budget(pack_len: usize, owned_bytes: Option<&AtomicU64>) -> ResidentBudget<'_> {
    ResidentBudget::new(resident_bytes_cap(pack_len), owned_bytes)
        .with_entry_cost(PACK_ENTRY_RESIDENT_COST)
        .with_decoded_cap(decoded_bytes_cap(pack_len))
}
/// Bytes of resident bookkeeping that [`PackReader::read`] charges to its
/// budget for each pack entry, before it allocates any of it. An entry holds
/// a wire frame in the entry list, a hash in the report, a share of the
/// base-use map, and a share of one staging window: the temp file path, a
/// staged-map slot and a stage result. The path is held twice while the entry
/// waits in the queue, so the figure includes two copies of a store path of
/// up to about 100 bytes. A minimal entry is a few bytes on the wire, so a
/// pack of ten million of them is small yet needs this much memory per entry.
/// The charge makes the memory cap, not the entry cap, refuse such a pack. A
/// test that counts the real peak heap use pins this value. The measured
/// cost depends on the store path and on scheduling: 691 to 705 bytes per
/// entry under `/tmp`, and 728 to 754 under a path of 37 characters.
pub const PACK_ENTRY_RESIDENT_COST: usize = 896;
/// The most entries a writer seals into one pack: half the floor of the
/// reader's resident-memory cap divided by [`PACK_ENTRY_RESIDENT_COST`]. A
/// pack with more entries can be refused on read even though it is under
/// [`MAX_ENTRIES`], the format cap. The writer never relies on a larger cap
/// that a long pack would allow. The reader charges the per-entry bookkeeping
/// to the same cap as the bytes it decodes, so the other half of the floor
/// stays free for the largest object a pack can hold.
pub const MAX_WRITE_ENTRIES: usize = MEMORY_FLOOR / 2 / PACK_ENTRY_RESIDENT_COST;
/// Entries that [`PackReader::read`] stages before it commits them. Each
/// window holds at most this many temp files and staged-map slots, so a
/// pack with millions of entries does not fill the disk or the heap.
const STAGE_WINDOW: usize = 65_536;
/// Trailer is a 32-byte raw BLAKE3 digest.
pub const TRAILER_LEN: usize = 32;

/// Header is `[4B magic][4B version][4B entry_count]`.
pub const HEADER_LEN: usize = 4 + 4 + 4;

/// The length of a pack of no entries: its header and its trailer, the
/// overhead every pack carries beside its entries.
pub(crate) const EMPTY_PACK_LEN: usize = HEADER_LEN + TRAILER_LEN;
/// Per-entry framing overhead is `[1B type][4B payload_len]`.
pub const ENTRY_FRAME_LEN: usize = 1 + 4;
/// Byte offset of the 4-byte `version` field within the header —
/// right after the 4-byte magic. `PackWriter::finish` patches this
/// once the final v1-vs-v2 decision is known (mirrors
/// `ENTRY_COUNT_OFFSET` below).
pub const VERSION_OFFSET: usize = 4;
/// Byte offset of the 4-byte `entry_count` field within the header —
/// after the 4-byte magic and 4-byte version fields. Found hardcoded
/// as the literal range `8..12` at four call sites during
/// code review; named here instead, consistent with this
/// file's existing `HEADER_LEN`/`TRAILER_LEN` convention.
pub const ENTRY_COUNT_OFFSET: usize = 8;

/// Compression candidates shorter than this are never compressed
/// (SPEC-PACKFILE §3.3) — per-entry zstd framing overhead and CPU
/// cost isn't worth it for tiny payloads. Only meaningful when the
/// `pack-zstd` feature is compiled in (see `maybe_compress`).
#[cfg(feature = "pack-zstd")]
const MIN_COMPRESS_LEN: usize = 64;
/// zstd compression level `PackWriter` uses for `0x03`/`0x04` entries.
/// The library default (`ZSTD_CLEVEL_DEFAULT`); no benchmark evidence
/// justified deviating from it.
#[cfg(feature = "pack-zstd")]
const ZSTD_LEVEL: i32 = 3;
/// Byte length of a `0x03`/`0x04` entry's `uncompressed_len` length
/// prefix. Part of the wire format regardless of whether this build
/// can itself produce/consume `0x03`/`0x04` entries.
const ZSTD_LEN_PREFIX: usize = 4;
/// Byte length of the base hash a delta entry's payload starts with, ahead of
/// the stream (SPEC-PACKFILE §3.4).
const DELTA_BASE_LEN: usize = hash::HASH_LEN;
/// The shortest zstd frame: magic, two header bytes and one block header.
const MIN_ZSTD_FRAME_LEN: usize = 9;

/// The limit a pack passed that every kit reader applies, see
/// [`PackError::OverReadLimit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReadLimit {
    /// The most bytes the pack may take, header and trailer included: the
    /// limit its writer was given, the body limit of every transport
    /// (`kit_core::protocol::PACK_BODY_LIMIT`) unless a remote advertises a
    /// lower one.
    BodyLimit(u64),
    /// The decoded-byte budget of [`DecodeLimits::default`] with the delta
    /// bases a reader holds at once.
    DecodedBytes,
    /// The entries a writer seals into one pack, [`MAX_WRITE_ENTRIES`].
    Entries,
}

impl std::fmt::Display for ReadLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BodyLimit(limit) => write!(f, "the {limit}-byte body limit"),
            Self::DecodedBytes => write!(
                f,
                "the {}-byte decoded-byte budget, delta bases held at once included",
                DecodeLimits::DEFAULT_MAX_DECODED_BYTES
            ),
            Self::Entries => write!(f, "the bound of {MAX_WRITE_ENTRIES} entries"),
        }
    }
}

/// Packfile errors. Distinct from [`KitError`] so callers can match on
/// pack-specific failures (trailer mismatch, base-missing) without
/// catching every object decode error.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PackError {
    #[error("packfile is shorter than the {HEADER_LEN}-byte header + {TRAILER_LEN}-byte trailer")]
    PackfileTooShort,
    #[error("first 4 bytes are not ASCII \"KIT\\0\"")]
    InvalidMagic,
    #[error("version {0} is not supported (v1 or v2 only)")]
    UnsupportedVersion(u32),
    #[error(
        "entry_type {0:#04x} is not 0x00 (raw), 0x02 (delta), 0x03 (zstd-raw), or 0x04 \
         (zstd-delta) — or is a v2-only entry type inside a version-1 pack"
    )]
    InvalidEntryType(u8),
    #[error("entry_count {0} exceeds the {MAX_ENTRIES} cap")]
    TooManyObjects(u32),
    /// The payload sum passed [`MAX_TOTAL_PAYLOAD`] or a decode passed its
    /// decoded-byte budget. A pack a writer refuses to seal is
    /// [`Self::OverReadLimit`], which names the limit.
    #[error(
        "pack exceeds a size limit: the {MAX_TOTAL_PAYLOAD}-byte payload sum or the decoded-byte budget"
    )]
    PackfileTooLarge,
    /// A pack a writer would not seal, because a reader would refuse it.
    #[error("pack passes a limit every reader applies: {0}")]
    OverReadLimit(ReadLimit),
    #[error("entry payload extends past the trailer offset")]
    UnexpectedEof,
    #[error("trailer BLAKE3 mismatch — packfile is corrupt or truncated")]
    PackfileCorrupted,
    #[error("delta entry references base hash {0} which is not in this pack or the store")]
    DeltaBaseMissing(String),
    #[error("delta entry payload is shorter than the 32-byte base hash prefix")]
    DeltaEntryTruncated,
    #[error("delta reconstruction failed: {0}")]
    DeltaApply(#[from] KitError),
    #[error("pack entry is not a canonical storable object: {0}")]
    InvalidObject(KitError),
    #[error("pack entry resolves to pack-only delta object")]
    NonStorableObject,
    #[error("pack contains trailing bytes after declared entries")]
    TrailingData,
    #[error("store I/O failure: {0}")]
    Store(#[from] crate::store::StoreError),
    /// A local read or write of a pack file failed: a spool, or a pack read
    /// back from one. The pack itself may be fine.
    #[error("pack file I/O failure: {0}")]
    Io(#[from] std::io::Error),
    /// `0x03`/`0x04` payload shorter than its `[uncompressed_len]`
    /// length-prefix header (SPEC-PACKFILE §3.3, §3.4) — distinct from
    /// `DeltaEntryTruncated`, which covers the 32-byte `base_hash`
    /// prefix a `0x04` entry has in front of this.
    #[error("zstd entry payload is shorter than its length-prefix header")]
    ZstdEntryTruncated,
    /// This build cannot decode compressed pack entries.
    #[error("compressed entries require the pack-zstd feature")]
    CompressionUnavailable,
    /// Claimed `uncompressed_len` exceeds [`MAX_RAW_OBJECT_SIZE`] —
    /// rejected before any decompression allocation is attempted
    /// (SPEC-PACKFILE §3.3 bomb-guarding).
    #[error(
        "zstd entry's claimed decompressed size {0} exceeds the {MAX_RAW_OBJECT_SIZE}-byte cap"
    )]
    DecompressedSizeOverCap(usize),
    /// The zstd frame decompressed successfully but produced a
    /// different byte count than the entry's claimed
    /// `uncompressed_len` (SPEC-PACKFILE §3.3 bomb-guarding).
    #[error("zstd entry claims {0} decompressed bytes but produced {1}")]
    DecompressedSizeMismatch(usize, usize),
    /// The zstd frame itself is corrupt / not a valid zstd stream.
    #[error("zstd decompression failed: {0}")]
    ZstdDecompress(String),
    /// [`PackWriter::new_raw_only`] refuses delta entries (`push_delta` /
    /// `push_prepared_delta`). Compression is skipped rather than
    /// rejected on the raw path.
    #[error("pack writer is in raw-only mode and does not accept delta entries")]
    RawOnly,
    /// The bytes of a downloaded pack do not hash to the key it was asked
    /// for (SPEC-PACKFILE §7).
    #[error("pack bytes do not hash to the requested pack key")]
    KeyMismatch,
}

/// Count `n` bytes hashed by the code that seals and checks packs. Tests read
/// the count to show each pack is hashed once.
#[cfg(test)]
fn note_hashed(n: usize) {
    HASHED_BYTES.with(|count| count.set(count.get() + n as u64));
}

#[cfg(not(test))]
fn note_hashed(_n: usize) {}

#[cfg(test)]
thread_local! {
    static HASHED_BYTES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Result of an unpack: which entries were stored, plus a count of
/// delta resolutions vs raw writes. Useful for transport/CLI summaries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnpackReport {
    pub raw_count: u32,
    pub delta_count: u32,
    /// Hashes inserted into the store this unpack call, one per entry in pack
    /// order. [`PackReader::read_verified`] leaves it empty: a pack read from a
    /// file may hold millions of entries, and its callers need only the counts
    /// and [`Self::signed`].
    pub stored: Vec<Hash>,
    /// The commits, remixes and tags stored, one per entry in pack order, with
    /// the length of each object's bytes: the objects whose signatures a
    /// fetch checks.
    pub signed: Vec<(Hash, u32)>,
    /// Each delta entry's target and base, in pack order. Filled exactly when
    /// [`Self::stored`] is.
    pub deltas: Vec<(Hash, Hash)>,
}

impl UnpackReport {
    /// Count one stored entry. `keep_stored` lists its hash in
    /// [`Self::stored`].
    fn note(&mut self, staged: Staged, keep_stored: bool) {
        if keep_stored {
            self.stored.push(staged.hash);
        }
        if let Some(len) = staged.signed {
            self.signed.push((staged.hash, len));
        }
    }
}

/// An object one entry stored: its id, and its length when it is a signed
/// object (a commit, remix or tag).
#[derive(Debug, Clone, Copy)]
struct Staged {
    hash: Hash,
    signed: Option<u32>,
}

impl Staged {
    fn of(hash: Hash, object: &Object, bytes: &[u8]) -> Self {
        let signed = matches!(
            object,
            Object::Commit(_) | Object::Remix(_) | Object::Tag(_)
        )
        .then(|| u32::try_from(bytes.len()).unwrap_or(u32::MAX));
        Self { hash, signed }
    }
}

/// A raw entry whose pack-compression decision has already been made by
/// [`PackWriter::prepare_raw`], off any [`PackWriter`] instance — the
/// CPU-bound step, safe to run in parallel across entries before any of
/// them touch the writer's sequential state. Feed it to
/// [`PackWriter::push_prepared_raw`] to append it in order.
#[derive(Debug)]
pub struct PreparedRaw {
    hash: Hash,
    bytes: Vec<u8>,
    frame: Option<Vec<u8>>,
}

impl PreparedRaw {
    /// The object hash this entry was prepared for — lets a caller
    /// batching many entries (and a test asserting order-preservation
    /// across that batching) identify which input produced which
    /// prepared output without re-deriving it.
    #[must_use]
    pub fn hash(&self) -> Hash {
        self.hash
    }

    /// Conservative (uncompressed) wire-size bound for this entry —
    /// the same quantity a caller would use, pre-compression, to decide
    /// whether pushing it risks exceeding a payload cap (compression
    /// only ever shrinks the actual wire size, never grows it).
    #[must_use]
    pub fn conservative_len(&self) -> usize {
        self.bytes.len()
    }

    /// Bytes a reader decodes for this entry: the object length when the
    /// entry is compressed, none when it is stored raw. This is the amount
    /// [`PackWriter::total_decoded`] adds on push.
    #[must_use]
    pub fn decoded_len(&self) -> u64 {
        if self.frame.is_some() {
            self.bytes.len() as u64
        } else {
            0
        }
    }

    /// This entry as [`PackFill::seals_before`] sees it.
    #[must_use]
    pub fn incoming(&self) -> Incoming {
        Incoming::raw(self.conservative_len() as u64, self.decoded_len())
    }
}

/// The delta-entry counterpart of [`PreparedRaw`], produced by
/// [`PackWriter::prepare_delta`] and appended via
/// [`PackWriter::push_prepared_delta`].
#[derive(Debug)]
pub struct PreparedDelta {
    base: Hash,
    stream: Vec<u8>,
    frame: Option<Vec<u8>>,
}

impl PreparedDelta {
    /// The delta base hash this entry was prepared against — see
    /// [`PreparedRaw::hash`].
    #[must_use]
    pub fn base(&self) -> Hash {
        self.base
    }

    /// Conservative (uncompressed) wire-size bound for this entry — see
    /// [`PreparedRaw::conservative_len`].
    #[must_use]
    pub fn conservative_len(&self) -> usize {
        hash::HASH_LEN + self.stream.len()
    }

    /// Bytes a reader decodes for this entry: the delta result, plus the
    /// stream when the entry is compressed. This is the amount
    /// [`PackWriter::total_decoded`] adds on push. A stream too short to
    /// carry its result length counts as the largest object, so a caller
    /// that seals on this value seals early rather than late.
    #[must_use]
    pub fn decoded_len(&self) -> u64 {
        delta_decoded_len(&self.stream, self.frame.is_some())
    }

    /// This entry as [`PackFill::seals_before`] sees it, for the pack `w` is
    /// building.
    #[must_use]
    pub fn incoming<W>(&self, w: &PackWriter<W>) -> Incoming {
        Incoming::delta(
            self.conservative_len() as u64,
            &self.stream,
            self.frame.is_some(),
            w.newly_held(&self.base),
        )
    }
}

/// Bytes a reader decodes for a delta entry holding `stream`.
#[must_use]
pub fn delta_decoded_len(stream: &[u8], compressed: bool) -> u64 {
    let result = validate_delta_result_size(stream).unwrap_or(MAX_RAW_OBJECT_SIZE) as u64;
    let stream = if compressed { stream.len() as u64 } else { 0 };
    result.saturating_add(stream)
}

/// Bytes a reader holds while it applies a delta entry holding `stream`: the
/// length of the base the stream names. A stream too short to carry the length
/// counts as the largest object, like [`delta_decoded_len`].
#[must_use]
pub fn delta_base_len(stream: &[u8]) -> u64 {
    stream
        .get(1..5)
        .and_then(|len| <[u8; 4]>::try_from(len).ok())
        .map_or(MAX_RAW_OBJECT_SIZE as u64, |len| {
            u64::from(u32::from_le_bytes(len))
        })
}

/// Can a reader with [`DecodeLimits::default`] take a pack that holds only a
/// delta holding `stream`? It charges the result, the stream when the entry is
/// compressed and the base while the delta needs it, so the check counts the
/// stream as compressed, the larger case. A stream too short to carry its
/// lengths never fits, as a length it lacks counts as the largest object.
///
/// A writer sends a delta that does not fit as the raw object, which fits the
/// same budget stored plain or compressed (see `maybe_compress`).
#[must_use]
pub fn delta_fits_reader(stream: &[u8]) -> bool {
    delta_fits_within(stream, DecodeLimits::DEFAULT_MAX_DECODED_BYTES)
}

/// [`delta_fits_reader`] for a reader with a decoded-byte `budget`.
fn delta_fits_within(stream: &[u8], budget: u64) -> bool {
    delta_decoded_len(stream, true).saturating_add(delta_base_len(stream)) <= budget
}

/// An upper bound on the length of a pack of `entries` entries whose wire
/// payloads total `payload` bytes: the payloads, the frame of each entry, the
/// header and the trailer.
#[must_use]
pub fn serialized_bound(payload: u64, entries: usize) -> u64 {
    payload
        .saturating_add((entries as u64).saturating_mul(ENTRY_FRAME_LEN as u64))
        .saturating_add(EMPTY_PACK_LEN as u64)
}

/// What a pack under construction holds, as far as the limits a reader
/// applies are concerned. Every writer that seals packs asks
/// [`Self::seals_before`] before it adds an entry, so a pack it seals stays
/// within the decoded budget of every reader. The file reader also counts each
/// read of a base from the store toward the budget of its fetch, never toward
/// the cap of the pack.
#[derive(Clone, Copy, Debug, Default)]
pub struct PackFill {
    entries: usize,
    payload: u64,
    decoded: u64,
    // The bases a reader holds across other deltas, added up, and the longest
    // base of any delta. A reader holds at most both at once.
    held: u64,
    longest: u64,
}

/// One entry about to join a pack, as [`PackFill::seals_before`] sees it.
#[derive(Clone, Copy, Debug)]
pub struct Incoming {
    bound: u64,
    decoded: u64,
    base_len: u64,
    held: u64,
}

impl Incoming {
    /// A raw entry of (conservative, uncompressed) wire size `bound` that a
    /// reader decodes to `decoded` bytes: none when it is stored plain.
    #[must_use]
    pub fn raw(bound: u64, decoded: u64) -> Self {
        Self {
            bound,
            decoded,
            base_len: 0,
            held: 0,
        }
    }

    /// A delta entry of (conservative, uncompressed) wire size `bound` holding
    /// `stream`, stored compressed or not. `held` is
    /// [`PackWriter::newly_held`] for its base: the length of the base when
    /// the delta brings it back after other deltas, else zero. A caller that
    /// orders its deltas by base itself passes zero.
    #[must_use]
    pub fn delta(bound: u64, stream: &[u8], compressed: bool, held: u64) -> Self {
        Self {
            bound,
            decoded: delta_decoded_len(stream, compressed),
            base_len: delta_base_len(stream),
            held,
        }
    }
}

impl PackFill {
    /// The fill of the pack `w` is building.
    #[must_use]
    pub fn of<W>(w: &PackWriter<W>) -> Self {
        Self {
            entries: w.entry_count(),
            payload: w.total_payload(),
            decoded: w.total_decoded(),
            held: w.multi_run_base_sum,
            longest: w.max_base_len,
        }
    }

    /// Would adding `add` exceed `payload_cap`, make the pack longer than
    /// `max_pack_bytes` or pass the decoded budget of a reader with
    /// [`DecodeLimits::default`], or does the pack already hold `max_entries`
    /// entries? Never true for an empty pack: a single entry
    /// over the cap (a blob between the cap and [`MAX_RAW_OBJECT_SIZE`], or a
    /// test-injected tiny cap) lands alone in its own pack rather than looping
    /// forever.
    ///
    /// `max_pack_bytes` bounds the whole pack, header and trailer included. It
    /// is a transport's limit, which the caller resolves, as
    /// `kit_core::protocol::max_pack_bytes` does. The decoded budget is
    /// [`DecodeLimits::DEFAULT_MAX_DECODED_BYTES`], the smallest any kit reader
    /// applies. A reader charges it for the bytes of every compressed entry and
    /// delta result, and for each delta base while that base is needed. A
    /// writer that adds the deltas of one base next to each other leaves the
    /// longest base as the only base a reader holds at once. A base that
    /// comes back after other deltas is held across them, so the fill adds
    /// its length to the bases held (`held`) and counts the longest base
    /// beside those, whatever the order of the deltas.
    /// A pack holds at most `max_entries` entries, and never more than
    /// [`MAX_WRITE_ENTRIES`], which this check applies itself: a caller with
    /// no bound of its own passes `usize::MAX`.
    #[must_use]
    pub fn seals_before(
        self,
        add: Incoming,
        payload_cap: u64,
        max_pack_bytes: u64,
        max_entries: usize,
    ) -> bool {
        self.seals_within(
            add,
            payload_cap,
            max_pack_bytes,
            max_entries,
            DecodeLimits::DEFAULT_MAX_DECODED_BYTES,
        )
    }

    /// [`Self::seals_before`] with the decoded budget of a reader given, so a
    /// test can use a small one.
    fn seals_within(
        self,
        add: Incoming,
        payload_cap: u64,
        max_pack_bytes: u64,
        max_entries: usize,
        decoded_budget: u64,
    ) -> bool {
        let next_payload = self.payload.saturating_add(add.bound);
        self.entries > 0
            && (self.entries >= max_entries.min(MAX_WRITE_ENTRIES)
                || next_payload > payload_cap
                || serialized_bound(next_payload, self.entries + 1) > max_pack_bytes
                || self
                    .decoded
                    .saturating_add(add.decoded)
                    .saturating_add(self.held)
                    .saturating_add(add.held)
                    .saturating_add(self.longest.max(add.base_len))
                    > decoded_budget)
    }

    /// This fill with `add` in the pack.
    #[must_use]
    pub fn with(self, add: Incoming) -> Self {
        Self {
            entries: self.entries + 1,
            payload: self.payload.saturating_add(add.bound),
            decoded: self.decoded.saturating_add(add.decoded),
            held: self.held.saturating_add(add.held),
            longest: self.longest.max(add.base_len),
        }
    }

    /// Entries in the pack.
    #[must_use]
    pub fn entries(self) -> usize {
        self.entries
    }

    /// An upper bound on the length of the pack: [`serialized_bound`] of its
    /// payload and entries.
    #[must_use]
    pub fn serialized_bound(self) -> u64 {
        serialized_bound(self.payload, self.entries)
    }
}

/// Would a writer seal a finished pack of `len` bytes that holds
/// `entries` entries, decodes to `decoded` bytes and holds `resident_bases`
/// bytes of delta bases at its peak ([`PackWriter::peak_resident_bases`])? The
/// same limits as [`PackFill::seals_before`], with `max_pack_bytes` the
/// longest pack allowed, for a writer that cannot seal early because it
/// rewrites a pack it was given.
///
/// # Errors
/// [`PackError::OverReadLimit`] naming the first limit the pack passes.
pub(crate) fn within_read_limits(
    len: usize,
    decoded: u64,
    resident_bases: u64,
    entries: usize,
    max_pack_bytes: u64,
) -> Result<(), PackError> {
    let over = if len as u64 > max_pack_bytes {
        ReadLimit::BodyLimit(max_pack_bytes)
    } else if decoded.saturating_add(resident_bases) > DecodeLimits::DEFAULT_MAX_DECODED_BYTES {
        ReadLimit::DecodedBytes
    } else if entries > MAX_WRITE_ENTRIES {
        ReadLimit::Entries
    } else {
        return Ok(());
    };
    Err(PackError::OverReadLimit(over))
}

/// Where the deltas over one base lie in a pack under construction: the length
/// of the base, the positions of the first and the last delta over it, and how
/// many runs of deltas over it there were.
#[derive(Debug, Clone, Copy)]
struct BaseSpan {
    len: u64,
    first: u32,
    last: u32,
    runs: u32,
}

/// Builds a packfile, enforcing entry/payload caps and streaming each
/// pushed entry's frame straight into its output as it arrives: a `Vec<u8>`
/// for a pack held in memory ([`Self::new`]), or a buffered unnamed file
/// for a pack spooled to disk ([`Self::spool`]). Finishing only patches the
/// header's version and entry count (unknown up front from a streaming
/// writer) and appends the trailer. It never re-copies the pushed entries
/// into a second, same-sized buffer.
#[derive(Debug)]
pub struct PackWriter<W = Vec<u8>> {
    // Where the pack goes: `new` writes the header with a zero entry-count
    // placeholder (patched when the pack is finished, once the final count
    // is known); `push_raw`/`push_delta` append each entry's
    // `[type][len][payload]` frame directly here. There is no separate
    // per-entry collection copied a second time at the end.
    out: W,
    // Bytes written to `out` so far, header included.
    len: u64,
    // Set when a write to `out` failed, perhaps partway through a frame: the
    // writer then refuses every later entry and refuses to finish.
    failed: bool,
    entry_count: u32,
    total_payload: u64,
    // Bytes a reader decodes from the entries pushed so far, as it charges
    // them: each compressed entry's uncompressed length plus each delta's
    // result length. A raw entry costs nothing here.
    total_decoded: u64,
    // The base of the last delta pushed, and for each base pushed where its
    // deltas lie. A reader holds a base from its first delta to its last, so a
    // base that comes back after another has followed it is held across those
    // deltas, see `PackWriter::peak_resident_bases`.
    last_base: Option<Hash>,
    base_spans: HashMap<Hash, BaseSpan>,
    // The longest base of any delta pushed, and the lengths of the bases that
    // had more than one run, added up.
    max_base_len: u64,
    multi_run_base_sum: u64,
    // Set the first time `push_raw`/`push_delta` emits a `0x03`/`0x04`
    // entry. Finishing reads this to decide the header's `version`
    // field (SPEC-PACKFILE §1's writer version-selection rule) — v2
    // the moment ANY entry ended up compressed, v1 otherwise.
    has_compressed_entry: bool,
    // When true, `push_raw` never compresses, `push_delta` /
    // `push_prepared_delta` return [`PackError::RawOnly`], and finishing
    // always emits a v1 pack of `0x00` entries. The closure profile
    // (SPEC-DISCLOSURE) is the consumer: a wasm verifier has no zstd.
    raw_only: bool,
}

/// The header a writer starts with: magic, version 1 and a zero entry count.
/// Finishing patches the version and the count.
fn initial_header() -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[..4].copy_from_slice(MAGIC);
    header[VERSION_OFFSET..VERSION_OFFSET + 4].copy_from_slice(&VERSION.to_le_bytes());
    header
}

impl Default for PackWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl<W> PackWriter<W> {
    fn over(out: W) -> Self {
        Self {
            out,
            len: HEADER_LEN as u64,
            failed: false,
            entry_count: 0,
            total_payload: 0,
            total_decoded: 0,
            last_base: None,
            base_spans: HashMap::new(),
            max_base_len: 0,
            multi_run_base_sum: 0,
            has_compressed_entry: false,
            raw_only: false,
        }
    }

    /// The header fields finishing patches: the version (v2 iff at least one
    /// entry ended up compressed, SPEC-PACKFILE §1) and the entry count.
    fn patched_header(&self) -> Result<[u8; 8], PackError> {
        self.check_failed()?;
        if self.entry_count > MAX_ENTRIES {
            return Err(PackError::TooManyObjects(self.entry_count));
        }
        let version = if self.has_compressed_entry {
            VERSION_V2
        } else {
            VERSION
        };
        let mut fields = [0u8; 8];
        fields[..4].copy_from_slice(&version.to_le_bytes());
        fields[4..].copy_from_slice(&self.entry_count.to_le_bytes());
        Ok(fields)
    }
}

impl PackWriter {
    /// Create an empty writer.
    #[must_use]
    pub fn new() -> Self {
        let mut buf = Vec::with_capacity(HEADER_LEN);
        buf.extend_from_slice(&initial_header());
        Self::over(buf)
    }

    /// A writer that never compresses and never accepts deltas.
    ///
    /// Every `push_raw` emits a `0x00` entry even when the `pack-zstd`
    /// feature is on and the payload is highly compressible.
    /// `push_delta` / `push_prepared_delta` return [`PackError::RawOnly`].
    /// [`Self::finish`] always emits a v1 pack. This is the closure
    /// profile's carrier (SPEC-DISCLOSURE): a wasm verifier is built
    /// without `pack-zstd` and can only consume raw v1 packs.
    #[must_use]
    pub fn new_raw_only() -> Self {
        let mut w = Self::new();
        w.raw_only = true;
        w
    }

    /// Pure (no `&self`) compression step for a raw entry, split out of
    /// [`Self::push_raw`] so a caller building a pack out of many
    /// independent objects (e.g. a push serialising a whole plan) can
    /// run the CPU-bound zstd compression for each entry off the
    /// thread-pool of its choosing — in parallel, since one entry's
    /// compression never depends on another's — and only then replay
    /// the writer's sequential, order-preserving append via
    /// [`Self::push_prepared_raw`].
    ///
    /// Takes `bytes` by value (unlike `push_raw`'s `&[u8]`): callers
    /// with a single object already own the bytes fresh out of the
    /// object store, and a fan-out across a thread pool needs an owned,
    /// `'static` value to move into each task anyway, so there is no
    /// zero-copy path to preserve here the way `push_raw` does.
    #[must_use]
    pub fn prepare_raw(hash_of_bytes: Hash, bytes: Vec<u8>) -> PreparedRaw {
        let frame = maybe_compress(&bytes, 0);
        PreparedRaw {
            hash: hash_of_bytes,
            bytes,
            frame,
        }
    }

    /// Pure (no `&self`) compression step for a delta entry — the
    /// delta-entry counterpart of [`Self::prepare_raw`]; see its doc
    /// comment for why this exists and how it's meant to be used (fan
    /// out `prepare_delta` across a thread pool, then replay results in
    /// order via [`Self::push_prepared_delta`]).
    #[must_use]
    pub fn prepare_delta(base_hash: Hash, delta_stream: Vec<u8>) -> PreparedDelta {
        let frame = maybe_compress(&delta_stream, DELTA_BASE_LEN);
        PreparedDelta {
            base: base_hash,
            stream: delta_stream,
            frame,
        }
    }

    /// Serialise the pack: header + entries + trailer. Entries are
    /// already in the buffer (streamed in by `push_raw`/`push_delta`);
    /// `finish` patches the header's `version` (SPEC-PACKFILE §1: v2
    /// iff at least one entry ended up compressed, v1 otherwise) and
    /// `entry_count`, then appends the trailer,
    /// `BLAKE3(everything_before_trailer)`. The whole pack's BLAKE3 is
    /// the on-disk pack key — see [`pack_key`], or [`Self::finish_with_key`],
    /// which computes both in one pass.
    pub fn finish(self) -> Result<Vec<u8>, PackError> {
        self.finish_inner(None).map(|(pack, _)| pack)
    }

    /// [`Self::finish`], also returning the pack key ([`pack_key`] of the
    /// returned bytes). One BLAKE3 pass over the pack yields both the trailer
    /// and the key: the key's input is the trailer's input followed by the
    /// trailer, so the hasher continues from where the trailer was taken.
    pub fn finish_with_key(self) -> Result<(Vec<u8>, Hash), PackError> {
        self.finish_inner(None)
    }

    /// Test-only variant of [`Self::finish`] that also reports, via
    /// `bytes_copied`, how many payload bytes it copies WHILE finishing
    /// (as opposed to while entries were pushed). Proves `finish`
    /// streams rather than double-buffers: the unpatched
    /// writer re-copied every pushed entry's payload into a fresh
    /// same-size buffer inside `finish`, so this counter would track
    /// the whole pack; the streaming writer only ever appends the
    /// 32-byte trailer here.
    #[cfg(test)]
    pub(crate) fn finish_tracking_bytes_copied(
        self,
        bytes_copied: &AtomicU64,
    ) -> Result<Vec<u8>, PackError> {
        self.finish_inner(Some(bytes_copied)).map(|(pack, _)| pack)
    }

    fn finish_inner(self, bytes_copied: Option<&AtomicU64>) -> Result<(Vec<u8>, Hash), PackError> {
        let fields = self.patched_header()?;
        let mut buf = self.out;
        buf[VERSION_OFFSET..ENTRY_COUNT_OFFSET + 4].copy_from_slice(&fields);
        let mut hasher = hash::Hasher::new();
        hasher.update(&buf);
        note_hashed(buf.len());
        let trailer = hasher.finalize();
        if let Some(c) = bytes_copied {
            c.fetch_add(trailer.len() as u64, Ordering::Relaxed);
        }
        hasher.update(&trailer);
        note_hashed(TRAILER_LEN);
        buf.extend_from_slice(&trailer);
        Ok((buf, hasher.finalize()))
    }
}

impl<W: std::io::Write> PackWriter<W> {
    /// Append a raw object entry. `bytes` is the fully serialised object
    /// payload; `hash_of_bytes` is the BLAKE3 of those same bytes —
    /// callers usually have it on hand from the object store, so we take
    /// it explicitly to avoid an extra BLAKE3 pass over the same buffer.
    /// Takes `bytes` by reference (not by value): the streaming writer
    /// copies it straight into the output buffer as it's pushed, so it
    /// never needs to own the caller's copy. Returns the
    /// same hash for chaining.
    ///
    /// Applies the SPEC-PACKFILE §3.3 compression policy transparently:
    /// if `bytes` compresses under zstd strictly smaller on the wire
    /// (and is long enough to bother, see `MIN_COMPRESS_LEN`), this
    /// emits a `0x03` zstd-raw entry instead of `0x00` raw — callers
    /// never need to opt in. Either way the returned/stored identity
    /// (`hash_of_bytes`) is unchanged; only the wire encoding differs.
    pub fn push_raw(&mut self, hash_of_bytes: Hash, bytes: &[u8]) -> Result<Hash, PackError> {
        let frame = if self.raw_only {
            None
        } else {
            maybe_compress(bytes, 0)
        };
        self.append_raw_frame(hash_of_bytes, bytes, frame)
    }

    /// Append a [`PreparedRaw`] produced by [`Self::prepare_raw`].
    /// Identical wire result and cap-check semantics to `push_raw`
    /// called on the same bytes — compression already happened, so
    /// this only replays the cheap bookkeeping + buffer append.
    pub fn push_prepared_raw(&mut self, entry: PreparedRaw) -> Result<Hash, PackError> {
        let frame = if self.raw_only { None } else { entry.frame };
        self.append_raw_frame(entry.hash, &entry.bytes, frame)
    }

    /// Shared tail of `push_raw`/`push_prepared_raw`: given `bytes` and
    /// an already-decided `frame` (zstd output, or `None` when
    /// compression wasn't worth it), do the cap check, bookkeeping, and
    /// buffer append. The only difference between the two public
    /// entry points is where `frame` was computed.
    fn append_raw_frame(
        &mut self,
        hash_of_bytes: Hash,
        bytes: &[u8],
        frame: Option<Vec<u8>>,
    ) -> Result<Hash, PackError> {
        self.check_failed()?;
        if let Some(frame) = frame {
            let uncompressed_len: u32 = bytes
                .len()
                .try_into()
                .map_err(|_| PackError::PackfileTooLarge)?;
            let payload_len = ZSTD_LEN_PREFIX + frame.len();
            self.check_caps_for(0x03, payload_len)?;
            self.total_payload += payload_len as u64;
            self.total_decoded = self.total_decoded.saturating_add(bytes.len() as u64);
            self.append_entry(0x03, &[&uncompressed_len.to_le_bytes(), &frame])?;
            self.has_compressed_entry = true;
        } else {
            self.check_caps_for(0x00, bytes.len())?;
            self.total_payload += bytes.len() as u64;
            self.append_entry(0x00, &[bytes])?;
        }
        self.entry_count += 1;
        Ok(hash_of_bytes)
    }

    /// Append a delta entry. `base_hash` MUST refer to an earlier raw
    /// entry in this pack OR an object already in the destination store.
    /// `delta_stream` MUST be a valid SPEC-DELTA stream — we don't
    /// re-validate here (the writer is trusted), but the reader will.
    ///
    /// Applies the same §3.3 compression policy as [`Self::push_raw`],
    /// but ONLY to `delta_stream` — `base_hash` is always written
    /// uncompressed (SPEC-PACKFILE §3.4), so ordering/base-discovery
    /// logic never needs to decompress anything. Emits `0x04`
    /// zstd-delta when the stream compresses strictly smaller on the
    /// wire and is long enough to bother; `0x02` delta otherwise.
    pub fn push_delta(&mut self, base_hash: &Hash, delta_stream: &[u8]) -> Result<(), PackError> {
        if self.raw_only {
            return Err(PackError::RawOnly);
        }
        let frame = maybe_compress(delta_stream, DELTA_BASE_LEN);
        self.append_delta_frame(base_hash, delta_stream, frame)
    }

    /// Append a [`PreparedDelta`] produced by [`Self::prepare_delta`].
    /// Identical wire result and cap-check semantics to `push_delta`
    /// called on the same base/stream.
    pub fn push_prepared_delta(&mut self, entry: PreparedDelta) -> Result<(), PackError> {
        if self.raw_only {
            return Err(PackError::RawOnly);
        }
        self.append_delta_frame(&entry.base, &entry.stream, entry.frame)
    }

    /// Shared tail of `push_delta`/`push_prepared_delta` — see
    /// [`Self::append_raw_frame`]'s doc comment for the analogous raw-entry
    /// split.
    fn append_delta_frame(
        &mut self,
        base_hash: &Hash,
        delta_stream: &[u8],
        frame: Option<Vec<u8>>,
    ) -> Result<(), PackError> {
        self.check_failed()?;
        if let Some(frame) = frame {
            let uncompressed_len: u32 = delta_stream
                .len()
                .try_into()
                .map_err(|_| PackError::PackfileTooLarge)?;
            let payload_len = hash::HASH_LEN + ZSTD_LEN_PREFIX + frame.len();
            self.check_caps_for(0x04, payload_len)?;
            self.total_payload += payload_len as u64;
            self.total_decoded = self
                .total_decoded
                .saturating_add(delta_decoded_len(delta_stream, true));
            self.append_entry(
                0x04,
                &[
                    base_hash.as_slice(),
                    &uncompressed_len.to_le_bytes(),
                    &frame,
                ],
            )?;
            self.has_compressed_entry = true;
        } else {
            let payload_len = hash::HASH_LEN + delta_stream.len();
            self.check_caps_for(0x02, payload_len)?;
            self.total_payload += payload_len as u64;
            self.total_decoded = self
                .total_decoded
                .saturating_add(delta_decoded_len(delta_stream, false));
            self.append_entry(0x02, &[base_hash.as_slice(), delta_stream])?;
        }
        self.note_base(base_hash, delta_stream);
        self.entry_count += 1;
        Ok(())
    }

    /// Append one entry's frame — `[1B type][4B payload_len][payload]`
    /// — straight onto the output. `parts` is the payload split into its
    /// logical pieces (a delta entry is `[base_hash][stream]`) so no
    /// intermediate concatenated buffer is ever built just to hand a single
    /// contiguous slice to the output.
    fn append_entry(&mut self, etype: u8, parts: &[&[u8]]) -> Result<(), PackError> {
        let payload_len: usize = parts.iter().map(|p| p.len()).sum();
        let plen: u32 = payload_len
            .try_into()
            .map_err(|_| PackError::PackfileTooLarge)?;
        self.check_failed()?;
        if let Err(error) = write_frame(&mut self.out, etype, plen, parts) {
            self.failed = true;
            return Err(error.into());
        }
        self.len += (ENTRY_FRAME_LEN + payload_len) as u64;
        Ok(())
    }
}

/// Write one `[type][len][payload]` frame to `out`.
fn write_frame<W: std::io::Write>(
    out: &mut W,
    etype: u8,
    plen: u32,
    parts: &[&[u8]],
) -> std::io::Result<()> {
    out.write_all(&[etype])?;
    out.write_all(&plen.to_le_bytes())?;
    for p in parts {
        out.write_all(p)?;
    }
    Ok(())
}

impl<W> PackWriter<W> {
    fn check_failed(&self) -> Result<(), PackError> {
        if self.failed {
            return Err(PackError::Io(std::io::Error::other(
                "an earlier write of this pack failed",
            )));
        }
        Ok(())
    }

    fn note_base(&mut self, base: &Hash, stream: &[u8]) {
        let len = delta_base_len(stream);
        let at = self.entry_count;
        self.max_base_len = self.max_base_len.max(len);
        let span = self.base_spans.entry(*base).or_insert(BaseSpan {
            len,
            first: at,
            last: at,
            runs: 0,
        });
        span.last = at;
        if self.last_base.replace(*base) != Some(*base) {
            span.runs += 1;
            if span.runs == 2 {
                self.multi_run_base_sum = self.multi_run_base_sum.saturating_add(span.len);
            }
        }
    }

    /// The length of `base` if a delta over it would bring it back after other
    /// deltas, and no delta has done so before; else zero. A reader holds a
    /// base from the first delta that names it to the last, so such a delta
    /// makes it held across the others. This is [`Incoming::delta`]'s `held`.
    #[must_use]
    pub fn newly_held(&self, base: &Hash) -> u64 {
        match self.base_spans.get(base) {
            Some(span) if span.runs == 1 && self.last_base != Some(*base) => span.len,
            _ => 0,
        }
    }

    /// The most bytes of delta bases that a reader holds at once, taking every
    /// delta base to be one the reader fetches. A reader holds a base from the
    /// first delta that names it to the last, so this is the largest sum of
    /// the bases whose span covers one delta. It is the longest base when the
    /// deltas that share a base sit next to each other.
    #[must_use]
    pub fn peak_resident_bases(&self) -> u64 {
        // A base joins at its first delta and leaves after its last, so at one
        // position the leaving bases go before the joining ones.
        let mut events: Vec<(u64, bool, u64)> = Vec::with_capacity(self.base_spans.len() * 2);
        for span in self.base_spans.values() {
            events.push((u64::from(span.first), true, span.len));
            events.push((u64::from(span.last) + 1, false, span.len));
        }
        events.sort_unstable();
        let (mut held, mut peak) = (0_u64, 0_u64);
        for (_, joins, len) in events {
            held = if joins {
                held.saturating_add(len)
            } else {
                held.saturating_sub(len)
            };
            peak = peak.max(held);
        }
        peak
    }

    /// Can an entry of type `etype` with a payload of `add_len` bytes join the
    /// pack? The entry and payload caps of the format, and the frame limit a
    /// file-backed reader applies ([`max_frame_payload`]).
    fn check_caps_for(&self, etype: u8, add_len: usize) -> Result<(), PackError> {
        if add_len as u64 > max_frame_payload(etype) {
            return Err(PackError::PackfileTooLarge);
        }
        let next_count = u64::from(self.entry_count) + 1;
        if next_count > u64::from(MAX_ENTRIES) {
            return Err(PackError::TooManyObjects(MAX_ENTRIES + 1));
        }
        let next_total = self.total_payload.saturating_add(add_len as u64);
        if next_total > MAX_TOTAL_PAYLOAD {
            return Err(PackError::PackfileTooLarge);
        }
        Ok(())
    }

    /// Number of entries pushed so far. Useful for sizing diagnostics.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.entry_count as usize
    }

    /// Sum of wire payload bytes pushed so far — the quantity the
    /// writer's own internal cap check compares against
    /// [`MAX_TOTAL_PAYLOAD`]. Measured post-compression (SPEC-PACKFILE
    /// §5): each `push_raw`/`push_delta` call adds the *wire* payload
    /// length, not the caller's uncompressed input length. Callers
    /// deciding whether to seal a pack before pushing another entry can
    /// use a conservative uncompressed-length estimate against this
    /// value — the actual wire cost is never more than that estimate,
    /// since compression is only ever applied when it's strictly
    /// smaller (see `maybe_compress`).
    #[must_use]
    pub fn total_payload(&self) -> u64 {
        self.total_payload
    }

    /// Bytes a reader decodes from the entries pushed so far: each
    /// compressed entry's uncompressed length plus each delta's result
    /// length. [`PackReader::read`] refuses a pack whose total passes its cap
    /// for the length of the pack, and [`decode_entries_with`] one that passes
    /// its [`DecodeLimits`].
    #[must_use]
    pub fn total_decoded(&self) -> u64 {
        self.total_decoded
    }

    /// Length in bytes of the pack finishing would produce now: the
    /// header, every entry and the trailer.
    #[must_use]
    pub fn serialized_len(&self) -> usize {
        usize::try_from(self.len).unwrap_or(usize::MAX) + TRAILER_LEN
    }
}

/// Bytes a raw entry for `bytes` takes in a pack, its frame included: what
/// [`PackWriter::push_raw`] writes, compressed or not. A planner that picks
/// between a full entry and a delta compares these, since an object that
/// compresses well is cheaper in full than its raw length says.
#[must_use]
pub fn raw_entry_len(bytes: &[u8]) -> u64 {
    let payload = match maybe_compress(bytes, 0) {
        Some(frame) => ZSTD_LEN_PREFIX + frame.len(),
        None => bytes.len(),
    };
    (ENTRY_FRAME_LEN + payload) as u64
}

/// Bytes a delta entry holding `stream` takes in a pack, its frame and base
/// id included: what [`PackWriter::push_delta`] writes. See
/// [`raw_entry_len`].
#[must_use]
pub fn delta_entry_len(stream: &[u8]) -> u64 {
    let payload = match maybe_compress(stream, DELTA_BASE_LEN) {
        Some(frame) => DELTA_BASE_LEN + ZSTD_LEN_PREFIX + frame.len(),
        None => DELTA_BASE_LEN + stream.len(),
    };
    (ENTRY_FRAME_LEN + payload) as u64
}

/// Compute the on-disk pack key: BLAKE3 of the entire packfile bytes
/// (including the trailer). SPEC-PACKFILE §7. Returns the bare digest;
/// callers prepend `packs/` and lower-hex-encode for the storage path.
#[must_use]
pub fn pack_key(pack_bytes: &[u8]) -> Hash {
    note_hashed(pack_bytes.len());
    hash::hash(pack_bytes)
}

/// SPEC-PACKFILE §3.3 writer compression policy: compress `data` with
/// zstd and return the frame ONLY if doing so is worth it — `data` is
/// at least [`MIN_COMPRESS_LEN`] bytes AND the compressed frame plus
/// its `ZSTD_LEN_PREFIX`-byte length prefix is strictly smaller than
/// `data` itself — and a reader of the smallest budget can take it. A
/// reader that carries a compressed entry across windows charges the
/// entry's whole wire payload on top of the bytes it decodes to, so the
/// frame is kept only when `data` plus that payload fits
/// [`DecodeLimits::DEFAULT_MAX_DECODED_BYTES`]. `framing` is the length of
/// the uncompressed bytes that precede the frame in the payload: none for a
/// raw entry, a base hash for a delta. Mirrors `transfer.rs`'s `try_delta`
/// gate's "strictly smaller or don't bother" posture. Returns `None` (never
/// an error) on any compression failure or when compression isn't
/// worth it — compression is a pure wire-size optimization, so a
/// writer always has a correct fallback (emit the entry uncompressed)
/// rather than a new failure mode to propagate.
#[cfg(feature = "pack-zstd")]
fn maybe_compress(data: &[u8], framing: usize) -> Option<Vec<u8>> {
    maybe_compress_within(data, framing, DecodeLimits::DEFAULT_MAX_DECODED_BYTES)
}

/// [`maybe_compress`] with the decoded-byte budget of the smallest reader
/// given, so a test can use a small one.
#[cfg(feature = "pack-zstd")]
fn maybe_compress_within(data: &[u8], framing: usize, budget: u64) -> Option<Vec<u8>> {
    // SPEC-PACKFILE §3.3: a reader rejects any `uncompressed_len` over
    // MAX_RAW_OBJECT_SIZE. The budget of the smallest reader is that size, so
    // a larger payload fails `fits` below and is written uncompressed.
    if data.len() < MIN_COMPRESS_LEN {
        return None;
    }
    let overhead = (framing + ZSTD_LEN_PREFIX) as u64;
    let fits = |frame_len: u64| {
        (data.len() as u64)
            .saturating_add(overhead)
            .saturating_add(frame_len)
            <= budget
    };
    if !fits(0) {
        return None;
    }
    let mut compressed = ZSTD_COMPRESSOR
        .with(|c| c.borrow_mut().compress(data))
        .ok()?;
    if ZSTD_LEN_PREFIX + compressed.len() < data.len() && fits(compressed.len() as u64) {
        // The compressor reserves its worst case; a writer holds many frames
        // at once, so each keeps only its bytes.
        compressed.shrink_to_fit();
        Some(compressed)
    } else {
        None
    }
}

#[cfg(feature = "pack-zstd")]
thread_local! {
    // Per-thread reused `zstd::bulk::Compressor`, keyed off the same
    // `ZSTD_LEVEL` every call in this build uses. `zstd::bulk::compress`
    // (the plain free function) allocates and initializes a fresh
    // `Compressor` — and its underlying `CCtx` — on every single call; on
    // the push-path's per-entry compression fan-out
    // (`build_and_upload_packs`'s rayon fan-out over
    // `prepare_raw`/`prepare_delta`, `pack_build_fanout`) that means one
    // CCtx alloc/init per object compressed. A one-shot
    // `Compressor::compress` call carries no state across calls (it is
    // not a streaming encoder), so reusing the same context across every
    // object a given thread compresses is behavior-preserving — same
    // level, same output bytes — and turns that per-object setup cost
    // into a one-time cost per worker thread.
    static ZSTD_COMPRESSOR: std::cell::RefCell<zstd::bulk::Compressor<'static>> =
        std::cell::RefCell::new(
            zstd::bulk::Compressor::new(ZSTD_LEVEL).expect("ZSTD_LEVEL is a valid zstd level"),
        );
}

#[cfg(not(feature = "pack-zstd"))]
fn maybe_compress(_data: &[u8], _framing: usize) -> Option<Vec<u8>> {
    // No compression backend compiled in (e.g. a wasm32 build, which opts
    // out of `pack-zstd` for wasm32-buildability — see kit-core's
    // Cargo.toml). Every pack this build writes is a valid v1 pack;
    // it just never uses the v2-only entry types.
    None
}

/// Parse and decompress a `0x03`/`0x04`-style `[uncompressed_len][zstd
/// frame]` payload, enforcing SPEC-PACKFILE §3.3's bomb-guarding
/// before any decompression allocation: the claimed length is checked
/// against [`MAX_RAW_OBJECT_SIZE`] first, decompression is bounded to
/// that claim, and the actual decompressed length is re-checked
/// against the claim afterward.
fn decompress_zstd_entry(payload: &[u8]) -> Result<Vec<u8>, PackError> {
    let (len, frame) = zstd_claim(payload)?;
    check_zstd_claim(frame, len)?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(len)
        .map_err(|_| PackError::PackfileTooLarge)?;
    decompress_zstd_into(payload, &mut output)?;
    Ok(output)
}

fn zstd_claim(payload: &[u8]) -> Result<(usize, &[u8]), PackError> {
    if payload.len() < ZSTD_LEN_PREFIX {
        return Err(PackError::ZstdEntryTruncated);
    }
    let uncompressed_len =
        u32::from_le_bytes(payload[..ZSTD_LEN_PREFIX].try_into().expect("4 bytes")) as usize;
    if uncompressed_len > MAX_RAW_OBJECT_SIZE {
        return Err(PackError::DecompressedSizeOverCap(uncompressed_len));
    }
    let frame = &payload[ZSTD_LEN_PREFIX..];
    Ok((uncompressed_len, frame))
}

/// Check a claimed decompressed size against its zstd frame, from the frame
/// and block headers alone. Callers run it before they reserve a buffer, so a
/// few bytes cannot make them reserve more than the frame can decode to. The
/// frame cannot declare a content size above the claim, and the claim cannot
/// exceed what the frame's blocks can produce.
#[cfg(feature = "pack-zstd")]
fn check_zstd_claim(frame: &[u8], claim: usize) -> Result<(), PackError> {
    let bounds = check_zstd_frame_bounds(frame)
        .map_err(|error| PackError::ZstdDecompress(error.to_string()))?;
    check_single_zstd_frame(frame)?;
    // The errors match what a decode of the same frame reports. A frame
    // larger than its claim does not fit the buffer. A frame smaller than its
    // claim is left to the decode, unless its blocks cannot reach the claim.
    let declared = bounds.declared_size;
    if declared.is_some_and(|size| size > claim as u64) {
        return Err(PackError::ZstdDecompress(
            "zstd frame exceeds its claim".to_string(),
        ));
    }
    if claim as u64 > bounds.max_output {
        let to_usize = |size: u64| usize::try_from(size).unwrap_or(usize::MAX);
        return Err(match declared {
            // A content size above what the blocks can hold, or below what
            // raw and RLE blocks hold exactly, is a corrupt frame.
            Some(size)
                if size > bounds.max_output || (bounds.exact && size != bounds.max_output) =>
            {
                PackError::ZstdDecompress("zstd content size does not match its blocks".to_string())
            }
            Some(size) => PackError::DecompressedSizeMismatch(claim, to_usize(size)),
            None => PackError::DecompressedSizeMismatch(claim, to_usize(bounds.max_output)),
        });
    }
    Ok(())
}

/// Without `pack-zstd` no frame can be decoded, so no buffer is reserved for one.
#[cfg(not(feature = "pack-zstd"))]
// The all-features mutation tests exclude this compression-disabled fallback.
#[cfg_attr(false, mutants::skip)]
fn check_zstd_claim(_frame: &[u8], _claim: usize) -> Result<(), PackError> {
    Err(PackError::CompressionUnavailable)
}

fn zstd_entry_len(payload: &[u8]) -> Result<usize, PackError> {
    zstd_claim(payload).map(|(len, _)| len)
}

/// Reserve and charge before calling this; the decoder does not grow or zero-fill
/// the output. Shared by lazy unpack and buffered/window entry decoding.
fn decompress_zstd_into(payload: &[u8], output: &mut Vec<u8>) -> Result<(), PackError> {
    let (len, frame) = zstd_claim(payload)?;
    output.clear();
    zstd_decompress_into(frame, len, output)?;
    if output.len() != len {
        return Err(PackError::DecompressedSizeMismatch(len, output.len()));
    }
    Ok(())
}

/// RFC 8878 §3.1.1 Zstandard frame magic number, as it appears on the
/// wire (`0xFD2FB528` little-endian). SPEC-PACKFILE §3.3 allows exactly
/// one such frame per entry: a skippable frame (`0x184D2A5?`) or a
/// pre-RFC frame magic is rejected by the decoder.
#[cfg(feature = "pack-zstd")]
const ZSTD_FRAME_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// The first check: the payload must open with the one
/// Zstandard frame magic SPEC-PACKFILE §3.3 permits.
#[cfg(feature = "pack-zstd")]
fn require_zstd_frame_magic(frame: &[u8]) -> Result<(), PackError> {
    if frame.starts_with(&ZSTD_FRAME_MAGIC) {
        Ok(())
    } else {
        Err(PackError::ZstdDecompress(
            "entry payload does not start with a Zstandard frame magic \
             (skippable and pre-RFC frames are not allowed)"
                .to_string(),
        ))
    }
}

/// Decompress `frame` — exactly one Zstandard frame, nothing before or
/// after it — bounding the allocation to `capacity` bytes (already
/// checked against [`MAX_RAW_OBJECT_SIZE`] by the caller) so a corrupt
/// or hostile frame can't force an over-large allocation. The C decoder
/// (`pack-zstd`) is selected whenever it is compiled in.
#[cfg(feature = "pack-zstd")]
fn zstd_decompress_into(
    frame: &[u8],
    capacity: usize,
    output: &mut Vec<u8>,
) -> Result<(), PackError> {
    check_zstd_frame_bounds(frame)
        .map(drop)
        .map_err(|error| PackError::ZstdDecompress(error.to_string()))?;
    // `ZSTD_decompressDCtx` (behind `bulk::decompress`) would otherwise
    // decode concatenated frames and skip skippable ones.
    check_single_zstd_frame(frame)?;
    let mut decoder =
        zstd::bulk::Decompressor::new().map_err(|e| PackError::ZstdDecompress(e.to_string()))?;
    decoder
        .decompress_to_buffer(frame, output)
        .map_err(|e| PackError::ZstdDecompress(e.to_string()))?;
    if output.len() > capacity {
        return Err(PackError::ZstdDecompress(
            "zstd frame exceeds its claim".to_string(),
        ));
    }
    Ok(())
}

/// The payload must be exactly one Zstandard frame, with nothing after it.
#[cfg(feature = "pack-zstd")]
fn check_single_zstd_frame(frame: &[u8]) -> Result<(), PackError> {
    match zstd::zstd_safe::find_frame_compressed_size(frame) {
        Ok(n) if n == frame.len() => {}
        Ok(n) => {
            return Err(PackError::ZstdDecompress(format!(
                "{} byte(s) after the entry's single zstd frame",
                frame.len() - n
            )));
        }
        Err(code) => {
            return Err(PackError::ZstdDecompress(
                zstd::zstd_safe::get_error_name(code).to_string(),
            ));
        }
    }
    Ok(())
}

#[cfg(all(feature = "pack-zstd", test))]
fn zstd_decompress_capped(frame: &[u8], capacity: usize) -> Result<Vec<u8>, PackError> {
    let mut output = Vec::new();
    output
        .try_reserve_exact(capacity)
        .map_err(|_| PackError::PackfileTooLarge)?;
    zstd_decompress_into(frame, capacity, &mut output)?;
    Ok(output)
}

#[cfg(not(feature = "pack-zstd"))]
// The all-features mutation tests exclude this compression-disabled fallback.
#[cfg_attr(false, mutants::skip)]
fn zstd_decompress_into(
    _frame: &[u8],
    _capacity: usize,
    _output: &mut Vec<u8>,
) -> Result<(), PackError> {
    Err(PackError::CompressionUnavailable)
}

/// Shared decode window cap: 8 MiB (`windowLog` 23).
/// This covers the default windows of non-ultra zstd levels. Larger windows
/// fail closed even if the output claim is larger.
#[cfg(feature = "pack-zstd")]
const ZSTD_WINDOW_LIMIT: u64 = 8 << 20;

/// Read the base and result lengths from a zstd-compressed SPEC-DELTA v1 header.
///
/// `frame` is the zstd frame alone, without the pack frame, base hash or
/// uncompressed-length prefix. Only the nine-byte delta header is read out;
/// no allocation is sized from the delta stream's claim or result length.
/// A streaming decoder with the 8 MiB window cap reads the prefix. The decoder
/// is dropped here, before the caller performs its ordinary budgeted decode.
///
/// This is a prefix inspection, not full frame or delta validation. Callers
/// must still decode and verify the complete object after checking metadata.
///
/// # Errors
/// Unsupported compression, malformed/truncated compression or delta header.
pub fn peek_delta_header(frame: &[u8]) -> Result<(u32, u32), PackError> {
    let mut header = [0; delta::HEADER_LEN];
    read_delta_header_prefix(frame, &mut header)?;
    if header[0] != delta::STREAM_VERSION {
        return Err(PackError::DeltaApply(KitError::UnsupportedObjectVersion));
    }
    Ok((
        u32::from_le_bytes([header[1], header[2], header[3], header[4]]),
        u32::from_le_bytes([header[5], header[6], header[7], header[8]]),
    ))
}

#[cfg(feature = "pack-zstd")]
fn read_delta_header_prefix(
    frame: &[u8],
    header: &mut [u8; delta::HEADER_LEN],
) -> Result<(), PackError> {
    use std::io::Read as _;
    require_zstd_frame_magic(frame)?;
    let mut stream = zstd::stream::read::Decoder::with_buffer(frame)
        .map_err(|error| PackError::ZstdDecompress(error.to_string()))?
        .single_frame();
    stream
        .window_log_max(23)
        .map_err(|error| PackError::ZstdDecompress(error.to_string()))?;
    stream
        .read_exact(header)
        .map_err(|error| PackError::ZstdDecompress(error.to_string()))
}

#[cfg(not(feature = "pack-zstd"))]
fn read_delta_header_prefix(
    frame: &[u8],
    _header: &mut [u8; delta::HEADER_LEN],
) -> Result<(), PackError> {
    zstd_decompress_into(frame, 0, &mut Vec::new())
}

/// What the headers of one zstd frame say about its output.
#[cfg(feature = "pack-zstd")]
#[derive(PartialEq, Eq)]
struct ZstdFrameBounds {
    /// The frame's content size, when its header has one.
    declared_size: Option<u64>,
    /// The most bytes that the frame's blocks can decode to.
    max_output: u64,
    /// Whether `max_output` is the exact size: no block is compressed.
    exact: bool,
}

/// Inspect frame and block headers without allocating decoder working memory.
/// The check enforces the window cap and RFC 8878 §3.1.1.2.4
/// block maximum, including raw/RLE blocks the C one-shot decoder accepts.
/// It also rejects reserved sequence-mode bits.
///
/// On success it returns the content size that the frame declares, if any,
/// and the most bytes its blocks can decode to. An RLE or raw block decodes
/// to its size field, and a compressed block to at most the block maximum.
#[cfg(feature = "pack-zstd")]
fn check_zstd_frame_bounds(frame: &[u8]) -> Result<ZstdFrameBounds, &'static str> {
    const MALFORMED: &str = "malformed zstd frame";
    if !frame.starts_with(&ZSTD_FRAME_MAGIC) {
        return Err(MALFORMED);
    }
    let byte = |i: usize| frame.get(i).copied().ok_or(MALFORMED);
    let descriptor = byte(ZSTD_FRAME_MAGIC.len())?;
    if descriptor & 0x08 != 0 {
        return Err("zstd frame descriptor has its reserved bit set");
    }
    let single_segment = descriptor & 0x20 != 0;
    let fcs_len = match descriptor >> 6 {
        0 => usize::from(single_segment),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let fcs_start = ZSTD_FRAME_MAGIC.len()
        + 1
        + usize::from(!single_segment)
        + [0, 1, 2, 4][usize::from(descriptor & 3)];
    let mut pos = fcs_start + fcs_len;
    // Even a frame without FCS must have its entire dictionary field.
    frame.get(..pos).ok_or(MALFORMED)?;
    let declared_size = if fcs_len == 0 {
        None
    } else {
        let mut size = 0u64;
        for i in 0..fcs_len {
            size |= u64::from(byte(fcs_start + i)?) << (8 * i);
        }
        Some(if fcs_len == 2 { size + 256 } else { size })
    };
    let window = if single_segment {
        declared_size.unwrap_or_default()
    } else {
        let descriptor = byte(ZSTD_FRAME_MAGIC.len() + 1)?;
        let base = 1u64 << (10 + (descriptor >> 3));
        base + (base / 8) * u64::from(descriptor & 7)
    };
    if window > ZSTD_WINDOW_LIMIT {
        return Err("zstd frame window exceeds the 8 MiB cap");
    }
    let block_maximum = window.min(128 << 10);
    let mut max_output = 0u64;
    let mut exact = true;
    loop {
        let header_end = pos.checked_add(3).ok_or(MALFORMED)?;
        let bytes = frame.get(pos..header_end).ok_or(MALFORMED)?;
        let header = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0]);
        pos = header_end;
        let size = (header >> 3) as usize;
        if size as u64 > block_maximum {
            return Err("zstd block exceeds its window or the 128 KiB maximum");
        }
        let body_len = match (header >> 1) & 3 {
            1 => 1, // RLE: one byte, repeated `size` times
            3 => return Err("zstd block has its reserved type set"),
            _ => size,
        };
        max_output += if (header >> 1) & 3 == 2 {
            exact = false;
            block_maximum
        } else {
            size as u64
        };
        let body_end = pos.checked_add(body_len).ok_or(MALFORMED)?;
        let body = frame.get(pos..body_end).ok_or(MALFORMED)?;
        if (header >> 1) & 3 == 2 && zstd_sequence_modes(body)? & 3 != 0 {
            return Err("zstd sequences section has its reserved mode bits set");
        }
        pos = body_end;
        if header & 1 == 1 {
            return Ok(ZstdFrameBounds {
                declared_size,
                max_output,
                exact,
            });
        }
    }
}

/// The `Symbol_Compression_Modes` byte of a compressed block, or `0` when
/// the block has no sequences (RFC 8878 §3.1.1.3.1.1, §3.1.1.3.2.1).
#[cfg(feature = "pack-zstd")]
fn zstd_sequence_modes(block: &[u8]) -> Result<u8, &'static str> {
    const MALFORMED: &str = "malformed zstd block";
    // Header fields are assembled in `u64`, never `usize`: the 5-byte
    // literals header spans 40 bits, which overflows a 32-bit `usize`
    // (wasm32) and silently drops the compressed size's top bits.
    let byte = |i: usize| block.get(i).copied().ok_or(MALFORMED).map(u64::from);
    let b0 = byte(0)?;
    // Literals section: header, then its content.
    let (header_len, content_len) = match (b0 & 3, (b0 >> 2) & 3) {
        // Raw / RLE literals: 5-, 12- or 20-bit regenerated size.
        (kind @ (0 | 1), format) => {
            let (len, regen) = match format {
                0 | 2 => (1, b0 >> 3),
                1 => (2, (b0 >> 4) | (byte(1)? << 4)),
                _ => (3, (b0 >> 4) | (byte(1)? << 4) | (byte(2)? << 12)),
            };
            (len, if kind == 0 { regen } else { 1 })
        }
        // Compressed / treeless literals: 10-, 14- or 18-bit sizes.
        (_, format) => {
            let (len, bits) = match format {
                0 | 1 => (3, 10),
                2 => (4, 14),
                _ => (5, 18),
            };
            let mut h = 0u64;
            for i in (0..len).rev() {
                h = (h << 8) | byte(i)?;
            }
            (len, (h >> (4 + bits)) & ((1 << bits) - 1))
        }
    };
    // At most 20 bits, so it fits any `usize`.
    let content_len = usize::try_from(content_len).map_err(|_| MALFORMED)?;
    let seq = header_len + content_len;
    let modes_at = match byte(seq)? {
        0 => return Ok(0),
        n if n < 128 => seq + 1,
        255 => seq + 3,
        _ => seq + 2,
    };
    block.get(modes_at).copied().ok_or(MALFORMED)
}

/// Collect the `base_hash` of every `0x02` delta entry in `pack_bytes`,
/// without resolving or storing anything.
///
/// This lets a caller pre-fetch bases that may live OUTSIDE the pack (e.g.
/// objects a per-object remote stored individually) before calling
/// [`PackReader::read`], so delta resolution never fails part-way through a
/// pack. Raw entries are skipped; duplicates are de-duplicated.
///
/// Only the header (magic/version) and entry framing are validated — the
/// trailer is intentionally NOT verified here, because [`PackReader::read`]
/// re-verifies the whole pack (trailer included) before storing anything.
///
/// # Errors
///
/// Returns the same framing [`PackError`] variants as [`PackReader::read`]
/// for a malformed header or out-of-bounds entry.
///
/// # Panics
///
/// The `try_into` calls on fixed 4-byte slices are statically guaranteed by
/// the preceding bounds checks; they `expect`-panic only if slice-bounds
/// elision is wrong.
pub fn delta_base_hashes(pack_bytes: &[u8]) -> Result<Vec<Hash>, PackError> {
    if pack_bytes.len() < EMPTY_PACK_LEN {
        return Err(PackError::PackfileTooShort);
    }
    if &pack_bytes[..4] != MAGIC.as_slice() {
        return Err(PackError::InvalidMagic);
    }
    let version = u32::from_le_bytes(pack_bytes[4..8].try_into().expect("4 bytes"));
    if version != VERSION && version != VERSION_V2 {
        return Err(PackError::UnsupportedVersion(version));
    }
    let count = u32::from_le_bytes(
        pack_bytes[ENTRY_COUNT_OFFSET..ENTRY_COUNT_OFFSET + 4]
            .try_into()
            .expect("4 bytes"),
    );
    if count > MAX_ENTRIES {
        return Err(PackError::TooManyObjects(count));
    }
    // Entries live between the header and the 32-byte trailer.
    let split = pack_bytes.len() - TRAILER_LEN;

    let mut bases = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut pos = HEADER_LEN;
    for _ in 0..count {
        if ENTRY_FRAME_LEN > split - pos {
            return Err(PackError::UnexpectedEof);
        }
        let etype = pack_bytes[pos];
        pos = pos.checked_add(1).ok_or(PackError::UnexpectedEof)?;
        let payload_len = u32::from_le_bytes(
            pack_bytes[pos..pos.checked_add(4).ok_or(PackError::UnexpectedEof)?]
                .try_into()
                .expect("4 bytes"),
        ) as usize;
        pos = pos.checked_add(4).ok_or(PackError::UnexpectedEof)?;
        if payload_len > split - pos {
            return Err(PackError::UnexpectedEof);
        }
        // `0x04`'s base_hash sits at the same offset (byte 0 of the
        // payload) as `0x02`'s and is always uncompressed
        // (SPEC-PACKFILE §3.4), so both entry types are scanned the
        // same way here — no decompression needed to pre-fetch bases.
        if etype == 0x02 || etype == 0x04 {
            if payload_len < TRAILER_LEN {
                return Err(PackError::DeltaEntryTruncated);
            }
            let mut base = [0u8; 32];
            base.copy_from_slice(
                &pack_bytes[pos..pos
                    .checked_add(TRAILER_LEN)
                    .ok_or(PackError::UnexpectedEof)?],
            );
            if seen.insert(base) {
                bases.push(base);
            }
        }
        pos = pos
            .checked_add(payload_len)
            .ok_or(PackError::UnexpectedEof)?;
    }
    Ok(bases)
}

/// Streaming-style packfile reader. Verifies header, trailer, entry
/// framing, and the base-before-delta ordering rule. Reconstructs delta
/// targets and writes every resolved object to `store`.
#[derive(Debug)]
pub struct PackReader;

impl PackReader {
    /// Verify and unpack `pack_bytes` into `store`. Returns counts of
    /// raw vs. delta entries plus the list of stored hashes (in pack
    /// order, deduped within this call).
    ///
    /// # Errors
    ///
    /// Returns the matching [`PackError`] variant on any malformed
    /// input or trailer mismatch. The store is not modified if the
    /// trailer fails verification.
    ///
    /// # Panics
    ///
    /// The internal `try_into` calls on fixed-size byte slices are
    /// statically guaranteed to succeed (we slice exactly 4 bytes for
    /// every `u32::from_le_bytes`). They `expect`-panic only if the
    /// compiler's slice-bounds elision is wrong.
    pub fn read(pack_bytes: &[u8], store: &ObjectStore) -> Result<UnpackReport, PackError> {
        Self::read_with_payload_cap(pack_bytes, store, MAX_TOTAL_PAYLOAD)
    }

    /// Same as [`Pack::read`], but with a caller-supplied running-total
    /// payload cap instead of the hardcoded [`MAX_TOTAL_PAYLOAD`] (4
    /// GiB). `pub(crate)`, not part of the public API — test-only
    /// injection point so `PackfileTooLarge` can be exercised without
    /// constructing a multi-gigabyte pack. Real callers MUST use
    /// [`Pack::read`] instead.
    pub(crate) fn read_with_payload_cap(
        pack_bytes: &[u8],
        store: &ObjectStore,
        payload_cap: u64,
    ) -> Result<UnpackReport, PackError> {
        Self::read_inner(pack_bytes, store, payload_cap, None)
    }

    /// Test-only variant of [`Self::read`] that also reports, via
    /// `owned_bytes`, the total number of payload bytes it allocates
    /// freshly (as opposed to borrowing straight from the
    /// already-resident `pack_bytes`). Proves the streaming reader
    /// never re-copies a raw entry's bytes: only delta
    /// targets and successfully staged compressed raw payloads increment
    /// this counter. Borrowed raw entries never increment it.
    #[cfg(test)]
    pub(crate) fn read_tracking_owned_bytes(
        pack_bytes: &[u8],
        store: &ObjectStore,
        owned_bytes: &AtomicU64,
    ) -> Result<UnpackReport, PackError> {
        Self::read_inner(pack_bytes, store, MAX_TOTAL_PAYLOAD, Some(owned_bytes))
    }

    fn read_inner(
        pack_bytes: &[u8],
        store: &ObjectStore,
        payload_cap: u64,
        owned_bytes: Option<&AtomicU64>,
    ) -> Result<UnpackReport, PackError> {
        let budget = read_budget(pack_bytes.len(), owned_bytes);
        Self::read_with_budget(pack_bytes, store, payload_cap, &budget, STAGE_WINDOW)
    }

    fn read_with_budget(
        pack_bytes: &[u8],
        store: &ObjectStore,
        payload_cap: u64,
        budget: &ResidentBudget<'_>,
        window: usize,
    ) -> Result<UnpackReport, PackError> {
        let window = window.max(1);
        let mut parser = PackEntries::new_with_payload_cap(pack_bytes, payload_cap)?;
        // Charge the per-entry bookkeeping before any of it is allocated.
        budget.reserve_entries(parser.entry_count())?;
        // Step 1 retains only borrowed wire frames. Count uses without
        // decompressing, and remember the final position naming each base.
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(parser.entry_count())
            .map_err(|_| PackError::PackfileTooLarge)?;
        let mut uses: std::collections::HashMap<Hash, BaseUses> = std::collections::HashMap::new();
        for position in 0..parser.entry_count() {
            let entry = parser.next_encoded_entry()?;
            if let Entry::Raw(EncodedPayload::Zstd(payload))
            | Entry::Delta {
                stream: EncodedPayload::Zstd(payload),
                ..
            } = entry
            {
                budget.charge_decoded(zstd_entry_len(payload)?)?;
            }
            if let Entry::Delta { base, .. } = entry {
                let usage = uses.entry(base).or_default();
                usage.remaining += 1;
                usage.last_position = position;
            }
            entries.push(entry);
        }
        let mut bases = store;
        let mut in_pack = std::collections::HashMap::new();
        let mut report = UnpackReport::default();
        report
            .stored
            .try_reserve_exact(entries.len())
            .map_err(|_| PackError::PackfileTooLarge)?;
        // Steps 2 and 3 run one window at a time. Each window stages into
        // its own batch and commits it, so the temp files and the staged
        // map stay bounded however many entries the pack holds. A bad
        // entry leaves earlier windows in the store. They hold verified,
        // content-addressed objects, and a retry finds them as duplicates.
        for (index, frames) in entries.chunks(window).enumerate() {
            let first_position = index * window;
            let batch = store.batch();
            // Step 2 keeps the native fan-out. Each worker decompresses its
            // current raw frame, stages it, and drops unneeded owned bytes.
            let raw_frames: Vec<_> = frames
                .iter()
                .enumerate()
                .filter_map(|(offset, entry)| match entry {
                    Entry::Raw(payload) => Some((first_position + offset, *payload)),
                    Entry::Delta { .. } => None,
                })
                .collect();
            let raw_results = stage_raw_entries(&batch, &raw_frames, &uses, budget);
            replay_window(
                frames,
                first_position,
                raw_results,
                &mut uses,
                &mut in_pack,
                &mut report,
                budget,
                &mut bases,
                &batch,
                true,
            )?;
            batch.commit()?;
        }
        Ok(report)
    }
}

/// Where a delta's *external* base — one that is not an earlier entry
/// of the same pack — may come from.
///
/// SPEC-PACKFILE §3.2's "destination object store" is the implementor:
/// the local [`ObjectStore`] on a client, and on a server the pushing
/// repository's own membership. A server MUST NOT back this with a
/// global content store or another repository's objects: whether a
/// delta resolves would then reveal that some other repository holds
/// the base (repository isolation, no existence oracles).
///
/// The seam is generic, never `dyn`: [`PackReader::read`] instantiates
/// it with `&ObjectStore` so the hot unpack path stays monomorphic.
pub trait DeltaBaseSource {
    /// Whether [`Self::base`] returns bytes already verified to be the
    /// object named by the requested id (the store's `read` verifies).
    ///
    /// When `false` (the default), the decoder deserializes the bytes
    /// and re-derives the id itself; anything that is not a storable
    /// canonical object with exactly the requested id is treated as
    /// absent ([`PackError::DeltaBaseMissing`]), so an untrusted source
    /// can never smuggle a different object in as a base. Set it to
    /// `true` only when `base` itself guarantees that identity, as
    /// `ObjectStore::read` does; the decoder then skips the re-derive.
    const VERIFIED: bool = false;

    /// Canonical object bytes for `id`, or `None` when this source may
    /// not provide it. "Not permitted" and "does not exist" MUST both
    /// be `None`: the decoder reports them identically, by design.
    ///
    /// # Errors
    ///
    /// A source failure (I/O, backend error) that is not an answer
    /// about `id`. It aborts the decode.
    fn base(&mut self, id: &Hash) -> Result<Option<Vec<u8>>, PackError>;

    /// Fetch with allocation admission. The default charges after `base`
    /// returns; sources that know the length first should override this to
    /// call `admit` before allocating, as `&ObjectStore` does. Before
    /// returning `Some(bytes)`, every override must successfully invoke
    /// `admit` exactly once with `bytes.len()` and propagate its error.
    ///
    /// # Errors
    /// Returns a source failure or the error from `admit`.
    fn base_with_admission(
        &mut self,
        id: &Hash,
        admit: impl FnOnce(usize) -> Result<(), PackError>,
    ) -> Result<Option<Vec<u8>>, PackError> {
        let Some(bytes) = self.base(id)? else {
            return Ok(None);
        };
        admit(bytes.len())?;
        Ok(Some(bytes))
    }
    /// Admit a replacement after a corrupt copy. Each call replaces the
    /// previous reservation for this object. Sources with one copy use
    /// the same admission path as before.
    #[doc(hidden)]
    fn base_with_retry_admission(
        &mut self,
        id: &Hash,
        admit: impl FnMut(usize) -> Result<(), PackError>,
    ) -> Result<Option<Vec<u8>>, PackError> {
        self.base_with_admission(id, admit)
    }
}

/// A [`DeltaBaseSource`] with no external bases: a pack must be
/// self-contained (every delta's base an earlier entry). Used for
/// closure-profile packs, pack rewrites and tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoExternalBases;

impl DeltaBaseSource for NoExternalBases {
    fn base(&mut self, _id: &Hash) -> Result<Option<Vec<u8>>, PackError> {
        Ok(None)
    }
}

impl DeltaBaseSource for &ObjectStore {
    /// `ObjectStore::read` BLAKE3/BMT-verifies the bytes against `id`
    /// and fails with `HashMismatch` otherwise.
    const VERIFIED: bool = true;

    fn base(&mut self, id: &Hash) -> Result<Option<Vec<u8>>, PackError> {
        match self.read(id) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(StoreError::ObjectNotFound(_)) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn base_with_admission(
        &mut self,
        id: &Hash,
        admit: impl FnOnce(usize) -> Result<(), PackError>,
    ) -> Result<Option<Vec<u8>>, PackError> {
        self.base_with_retry_admission(id, admit_same_size(admit))
    }

    fn base_with_retry_admission(
        &mut self,
        id: &Hash,
        mut admit: impl FnMut(usize) -> Result<(), PackError>,
    ) -> Result<Option<Vec<u8>>, PackError> {
        match self.read_with_allocator(id, |len| {
            admit(len)?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(len)
                .map_err(|_| PackError::PackfileTooLarge)?;
            Ok(bytes)
        }) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(PackError::Store(StoreError::ObjectNotFound(_))) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

// The run-once API can reuse the same reservation for another copy of the
// same size. Different-sized copies need a replacement reservation.
fn admit_same_size(
    admit: impl FnOnce(usize) -> Result<(), PackError>,
) -> impl FnMut(usize) -> Result<(), PackError> {
    let mut admit = Some(admit);
    let mut admitted = None;
    move |len| {
        if let Some(admit) = admit.take() {
            admit(len)?;
            admitted = Some(len);
        }
        if admitted != Some(len) {
            return Err(PackError::PackfileTooLarge);
        }
        Ok(())
    }
}

/// One entry handed to [`decode_entries_with`]'s sink, in pack order.
#[derive(Debug)]
#[non_exhaustive]
pub struct DecodedEntry<'a> {
    /// The entry's object id, re-derived from `bytes` (BLAKE3, or the
    /// BMT root for `Tree`/`ChunkedBlob`).
    pub id: Hash,
    /// Canonical object bytes: the raw payload (decompressed for
    /// `0x03`), or the reconstructed delta target.
    pub bytes: &'a [u8],
    /// `bytes` decoded, so the consumer need not deserialize again.
    pub object: Object,
    /// `true` for a `0x02`/`0x04` delta target, `false` for a raw entry.
    pub from_delta: bool,
    /// Offset of the complete encoded frame in the source pack.
    pub frame_offset: u64,
    /// Length of the complete encoded frame, including type and length.
    pub frame_length: u64,
    /// Encoded frame type (`0x00`, `0x02`, `0x03`, or `0x04`).
    pub wire_type: u8,
    /// Delta base id, if this frame is a delta.
    pub delta_base: Option<Hash>,
}

/// Summary of a successful [`decode_entries_with`] call.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecodeReport {
    /// Raw (`0x00`/`0x03`) entries decoded.
    pub raw_count: usize,
    /// Delta (`0x02`/`0x04`) entries reconstructed.
    pub delta_count: usize,
    /// Every entry's id, in pack order (a repeated entry repeats here,
    /// as in [`UnpackReport::stored`]).
    pub ids: Vec<Hash>,
}

/// Resource limits for [`decode_entries_with`].
///
/// A pack's wire size says little about what decoding it allocates: a
/// `0x03`/`0x04` entry may claim up to [`MAX_RAW_OBJECT_SIZE`] bytes from a
/// few-byte zstd frame, a delta may declare a result of the same size
/// from a short run of copies, and a tiny delta may name a huge external
/// base. A decoder that held all of that until the pack ends would let a
/// sub-kilobyte pack pin gigabytes. [`decode_entries_with`] therefore
/// charges every such allocation against [`Self::max_decoded_bytes`] and
/// rejects the pack with [`PackError::PackfileTooLarge`] once the total
/// passes it.
///
/// The budget is **per call**. It bounds one decode, not a process: a
/// server running several decodes at once must size it from its
/// isolate's memory limit divided by its decode concurrency. The default,
/// [`Self::DEFAULT_MAX_DECODED_BYTES`] (1 GiB), equals the largest object
/// the format allows ([`MAX_RAW_OBJECT_SIZE`]) so that any single valid
/// object decodes; it is not sized for a constrained isolate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecodeLimits {
    /// Cap on the bytes one decode may hold beyond the pack itself: every
    /// `0x03`/`0x04` entry's claimed `uncompressed_len`, every delta's
    /// declared result length, and every external base fetched from the
    /// [`DeltaBaseSource`] while it is cached. `0x00` payloads are borrowed
    /// from the pack and do not count. An external base is measured once
    /// fetched, so the peak can pass the cap by the one base whose fetch
    /// trips it. A [`window::WindowReader`] also cumulatively counts the
    /// `0x03`/`0x04` claims of the entries it has yielded, and no other bytes;
    /// it still checks every entry alone. A host that streams sealed packs
    /// through a window reader sets it to at least
    /// [`Self::DEFAULT_MAX_DECODED_BYTES`], the most a sealed pack decodes.
    pub max_decoded_bytes: u64,
    entry_geometry: Option<(u64, u64)>,
}

impl DecodeLimits {
    /// Default [`Self::max_decoded_bytes`]: 1 GiB, the maximum object size
    /// ([`MAX_RAW_OBJECT_SIZE`]). Servers set their own (see the type docs).
    pub const DEFAULT_MAX_DECODED_BYTES: u64 = MAX_RAW_OBJECT_SIZE as u64;

    /// These limits with [`Self::max_decoded_bytes`] set to `bytes`.
    #[must_use]
    pub const fn with_max_decoded_bytes(mut self, bytes: u64) -> Self {
        self.max_decoded_bytes = bytes;
        self
    }
    /// Bound encoded payloads and delta streams separately from canonical bytes.
    #[must_use]
    pub const fn with_entry_geometry(mut self, frame: u64, delta_stream: u64) -> Self {
        self.entry_geometry = Some((frame, delta_stream));
        self
    }

    fn check_frame(&self, kind: u8, payload: &[u8]) -> Result<(), PackError> {
        if let Some((frame, stream)) = self.entry_geometry {
            let bytes = payload.len() as u64;
            if bytes > frame || (kind == 2 && bytes > stream.saturating_add(32)) {
                return Err(PackError::PackfileTooLarge);
            }
            if kind == 4
                && zstd_claim(payload.get(32..).ok_or(PackError::DeltaEntryTruncated)?)?.0 as u64
                    > stream
            {
                return Err(PackError::PackfileTooLarge);
            }
        }
        Ok(())
    }
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_decoded_bytes: Self::DEFAULT_MAX_DECODED_BYTES,
            entry_geometry: None,
        }
    }
}

/// Running total of a decode's claimed allocations against
/// [`DecodeLimits::max_decoded_bytes`].
// Distinct from ResidentBudget: compressed and delta claims accumulate over
// the entire storeless decode; only external-base charges are credited on last
// use, matching DecodeLimits. PackReader uses the peak resident cap instead.
#[derive(Debug)]
struct DecodeBudget {
    used: u64,
    max: u64,
}

impl DecodeBudget {
    fn charge(&mut self, bytes: u64) -> Result<(), PackError> {
        self.used = self.used.saturating_add(bytes);
        if self.used > self.max {
            return Err(PackError::PackfileTooLarge);
        }
        Ok(())
    }
}

/// The decode path's [`DeltaBaseSource`]: forwards to the caller's source
/// and charges each base it returns against the decode budget, remembering
/// the charge so [`Self::release`] can credit it back once no later delta
/// needs that base. [`PackReader::read`] never uses this.
struct ChargedBases<'b, B> {
    inner: &'b mut B,
    budget: &'b mut DecodeBudget,
    charged: &'b mut std::collections::HashMap<Hash, u64>,
}

impl<B: DeltaBaseSource> DeltaBaseSource for ChargedBases<'_, B> {
    const VERIFIED: bool = B::VERIFIED;

    fn base(&mut self, id: &Hash) -> Result<Option<Vec<u8>>, PackError> {
        self.base_with_retry_admission(id, |_| Ok(()))
    }

    fn base_with_admission(
        &mut self,
        id: &Hash,
        admit: impl FnOnce(usize) -> Result<(), PackError>,
    ) -> Result<Option<Vec<u8>>, PackError> {
        self.base_with_retry_admission(id, admit_same_size(admit))
    }

    fn base_with_retry_admission(
        &mut self,
        id: &Hash,
        mut admit: impl FnMut(usize) -> Result<(), PackError>,
    ) -> Result<Option<Vec<u8>>, PackError> {
        let result = self.inner.base_with_retry_admission(id, |len| {
            if let Some(prev) = self.charged.remove(id) {
                self.budget.used = self.budget.used.saturating_sub(prev);
            }
            let charged_len = u64::try_from(len).map_err(|_| PackError::PackfileTooLarge)?;
            self.budget.charge(charged_len)?;
            self.charged.insert(*id, charged_len);
            admit(len)
        });
        if !matches!(result, Ok(Some(_))) {
            self.release(id);
        }
        result
    }
}

impl<B> ChargedBases<'_, B> {
    /// Credit back the charge for external base `id`, if it had one.
    fn release(&mut self, id: &Hash) {
        if let Some(len) = self.charged.remove(id) {
            self.budget.used = self.budget.used.saturating_sub(len);
        }
    }
}

/// Little-endian `u32` at `at` in `bytes`, if all four bytes are there.
fn le_u32_at(bytes: &[u8], at: usize) -> Option<u64> {
    let field: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u64::from(u32::from_le_bytes(field)))
}

/// Charge every `0x03`/`0x04` entry's claimed decompressed size, reading
/// only its uncompressed-length prefix. Runs after [`PackEntries::new`]
/// has validated the framing (every frame lies inside the body, which is
/// why the bounds here can only fall short on a malformed pack) and
/// before anything is decompressed. A payload too short to carry its
/// prefix is left for the drain to reject. Returns the number of such
/// entries long enough to hold a zstd frame, which sizes the slots that the
/// cursor reserves for their decompressed payloads.
fn charge_compressed_claims(pack: &[u8], budget: &mut DecodeBudget) -> Result<usize, PackError> {
    let mut compressed = 0usize;
    let split = pack.len() - TRAILER_LEN;
    let mut pos = HEADER_LEN;
    while pos < split {
        let etype = pack[pos];
        let payload_len = le_u32_at(pack, pos + 1)
            .and_then(|len| usize::try_from(len).ok())
            .ok_or(PackError::UnexpectedEof)?;
        let start = pos + ENTRY_FRAME_LEN;
        if payload_len > split.saturating_sub(start) {
            return Err(PackError::UnexpectedEof);
        }
        let payload = &pack[start..start + payload_len];
        let smallest = match etype {
            0x03 => ZSTD_LEN_PREFIX + MIN_ZSTD_FRAME_LEN,
            0x04 => hash::HASH_LEN + ZSTD_LEN_PREFIX + MIN_ZSTD_FRAME_LEN,
            _ => usize::MAX,
        };
        compressed += usize::from(payload_len >= smallest);
        let claim = match etype {
            0x03 => le_u32_at(payload, 0),
            0x04 => le_u32_at(payload, hash::HASH_LEN),
            _ => None,
        };
        if let Some(claim) = claim {
            budget.charge(claim)?;
        }
        pos = start + payload_len;
    }
    Ok(compressed)
}

/// A store-less pack decoder that pauses at an unresolved external base.
///
/// [`Self::new`] performs the same framing and allocation preflight as
/// [`decode_entries_with`]. Each successful entry reaches the sink exactly
/// once across calls to [`Self::resume`]; a missing base leaves its frame at
/// the cursor so the caller can supply that base and resume. Other errors
/// end the decode. The same cumulative budget spans every resume call.
///
/// The cursor keeps no record per frame. It holds the position of the next
/// frame and parses that frame when [`Self::resume`] reaches it. Only the
/// decompressed payloads of `0x03`/`0x04` frames are kept. Each takes a
/// 24-byte slot, which the decode budget does not charge, beside the bytes
/// that it does charge.
#[derive(Debug)]
pub struct PackDecodeCursor<'a> {
    /// Positioned at the next frame to decode.
    frames: PackEntries<'a>,
    /// Decompressed payloads of the `0x03`/`0x04` frames not yet decoded,
    /// in pack order.
    decompressed: VecDeque<Cow<'a, [u8]>>,
    limits: DecodeLimits,
    /// Set while a frame is being decoded. A frame that fails leaves it set,
    /// which ends the decode.
    failed: bool,
    budget: DecodeBudget,
    charged: std::collections::HashMap<Hash, u64>,
    uses: std::collections::HashMap<Hash, usize>,
    in_pack: std::collections::HashMap<Hash, Cow<'a, [u8]>>,
    report: Option<DecodeReport>,
}

impl<'a> PackDecodeCursor<'a> {
    /// Preflight one content-addressed pack without fetching external bases.
    ///
    /// # Errors
    /// Invalid framing, unsupported content, or a decoded-size claim over
    /// `limits` is returned before the sink observes any entry. An entry-
    /// geometry cap (see [`DecodeLimits::with_entry_geometry`]) is the exception:
    /// it is reported by [`Self::resume`] when the decode reaches that frame,
    /// so an earlier entry's refusal takes precedence in wire order.
    pub fn new(pack: &'a [u8], limits: DecodeLimits) -> Result<Self, PackError> {
        let mut pack_entries = PackEntries::new(pack)?;
        let mut budget = DecodeBudget {
            used: 0,
            max: limits.max_decoded_bytes,
        };
        let compressed = charge_compressed_claims(pack, &mut budget)?;

        // A pristine copy of the iterator becomes the decode position.
        let frames = pack_entries.clone();
        // The count covers only frames long enough to hold a zstd frame, so
        // the slots reserved follow the input size.
        let mut decompressed = VecDeque::with_capacity(compressed);
        while let Some(entry) = pack_entries.next() {
            let entry = entry?;
            let payload = pack_entries
                .last_payload_range()
                .ok_or(PackError::UnexpectedEof)?;
            if matches!(pack[payload.start - ENTRY_FRAME_LEN], 0x03 | 0x04) {
                decompressed.push_back(match entry {
                    PackEntry::Raw { bytes } => bytes,
                    PackEntry::Delta { stream, .. } => stream,
                });
            }
        }

        // As in decode_entries_with, all delta result claims precede the
        // first object validation; base charges are added only on use.
        let mut uses = std::collections::HashMap::new();
        let mut scan = frames.clone();
        let mut owned = decompressed.iter();
        while scan.yielded < scan.count {
            match scan.next_encoded_entry()? {
                Entry::Raw(EncodedPayload::Zstd(_)) => {
                    owned.next();
                }
                Entry::Raw(EncodedPayload::Plain(_)) => {}
                Entry::Delta { base, stream } => {
                    let stream = match stream {
                        EncodedPayload::Plain(bytes) => bytes,
                        EncodedPayload::Zstd(_) => owned
                            .next()
                            .map(AsRef::as_ref)
                            .ok_or(PackError::PackfileCorrupted)?,
                    };
                    if let Some(result_len) = le_u32_at(stream, 5) {
                        budget.charge(result_len)?;
                    }
                    let n = uses.entry(base).or_insert(0usize);
                    *n = n.saturating_add(1);
                }
            }
        }
        Ok(Self {
            frames,
            decompressed,
            limits,
            failed: false,
            report: Some(DecodeReport::default()),
            budget,
            charged: std::collections::HashMap::new(),
            uses,
            in_pack: std::collections::HashMap::new(),
        })
    }

    /// Set the remaining decode's allocation cap. A caller retaining
    /// external objects beside this cursor can lower the cap as those
    /// objects accumulate. Earlier claims and live bases stay charged.
    ///
    /// # Errors
    /// [`PackError::PackfileTooLarge`] if bytes already charged exceed
    /// `max`; the previous cap is kept in that case.
    pub fn set_max_decoded_bytes(&mut self, max: u64) -> Result<(), PackError> {
        if self.budget.used > max {
            return Err(PackError::PackfileTooLarge);
        }
        self.budget.max = max;
        Ok(())
    }

    /// Continue from the first unprocessed frame.
    ///
    /// # Errors
    /// [`PackError::DeltaBaseMissing`] leaves the current frame ready to
    /// retry after `bases` gains that id. Any other error is terminal. The
    /// sink may have seen earlier entries when either error is returned.
    pub fn resume<B: DeltaBaseSource>(
        &mut self,
        bases: &mut B,
        sink: impl FnMut(DecodedEntry<'_>) -> Result<(), PackError>,
    ) -> Result<DecodeReport, PackError> {
        self.resume_checked(bases, |_| Ok(()), sink)
    }

    /// [`Self::resume`] with a check run on each frame's delta base, if any,
    /// after the frame's wire cap and before anything of it is decoded or its
    /// base fetched. An error from `before` ends the decode like any other.
    /// A frame retried after [`PackError::DeltaBaseMissing`] runs it again.
    ///
    /// # Errors
    /// As [`Self::resume`], plus whatever `before` returns.
    #[allow(clippy::too_many_lines)] // One stateful loop preserves frame order and charges.
    pub fn resume_checked<B: DeltaBaseSource>(
        &mut self,
        bases: &mut B,
        mut before: impl FnMut(Option<Hash>) -> Result<(), PackError>,
        mut sink: impl FnMut(DecodedEntry<'_>) -> Result<(), PackError>,
    ) -> Result<DecodeReport, PackError> {
        if self.report.is_none() {
            return Err(PackError::PackfileCorrupted);
        }
        let mut bases = ChargedBases {
            inner: bases,
            budget: &mut self.budget,
            charged: &mut self.charged,
        };
        if self.failed {
            return Err(PackError::PackfileCorrupted);
        }
        while self.frames.yielded < self.frames.count {
            let resume_at = (self.frames.pos, self.frames.yielded);
            // A frame that fails from here on ends the decode.
            self.failed = true;
            let encoded = self.frames.next_encoded_entry()?;
            let payload = self
                .frames
                .last_payload_range()
                .ok_or(PackError::UnexpectedEof)?;
            let offset = payload
                .start
                .checked_sub(ENTRY_FRAME_LEN)
                .ok_or(PackError::UnexpectedEof)?;
            let wire_type = self.frames.bytes[offset];
            let frame_offset = offset as u64;
            let frame_length = (payload.end - offset) as u64;
            self.limits
                .check_frame(wire_type, &self.frames.bytes[payload])?;
            let delta_base = match encoded {
                Entry::Delta { base, .. } => Some(base),
                Entry::Raw(_) => None,
            };
            before(delta_base)?;
            let entry = match encoded {
                Entry::Raw(payload) => PackEntry::Raw {
                    bytes: materialize(payload, &mut self.decompressed)?,
                },
                Entry::Delta { base, stream } => PackEntry::Delta {
                    base,
                    stream: materialize(stream, &mut self.decompressed)?,
                },
            };
            match entry {
                PackEntry::Raw { bytes } => {
                    let object = validate_storable_object(&bytes)?;
                    let id = crate::object::id_from_object(&object, &bytes);
                    sink(DecodedEntry {
                        id,
                        bytes: bytes.as_ref(),
                        object,
                        from_delta: false,
                        frame_offset,
                        frame_length,
                        wire_type,
                        delta_base,
                    })?;
                    if self.uses.contains_key(&id) {
                        self.in_pack.insert(id, bytes);
                    }
                    let report = self.report.as_mut().ok_or(PackError::PackfileCorrupted)?;
                    report.raw_count += 1;
                    report.ids.push(id);
                }
                PackEntry::Delta { base, stream } => {
                    // A source may return invalid bytes, which is publicly
                    // indistinguishable from absence. Undo that attempted
                    // base's charge before a caller retries with good bytes.
                    let before_used = bases.budget.used;
                    let before_charged = bases.charged.get(&base).copied();
                    let resolved = match resolve_delta_target(
                        &mut bases,
                        &mut self.in_pack,
                        base,
                        stream.as_ref(),
                    ) {
                        Ok(resolved) => resolved,
                        Err(error @ PackError::DeltaBaseMissing(_)) => {
                            bases.budget.used = before_used;
                            match before_charged {
                                Some(len) => {
                                    bases.charged.insert(base, len);
                                }
                                None => {
                                    bases.charged.remove(&base);
                                }
                            }
                            // Leave the frame at the cursor for a retry.
                            if wire_type == 0x04 {
                                self.decompressed.push_front(stream);
                            }
                            (self.frames.pos, self.frames.yielded) = resume_at;
                            self.failed = false;
                            return Err(error);
                        }
                        Err(error) => return Err(error),
                    };
                    drop(stream);
                    if let Some(left) = self.uses.get_mut(&base) {
                        *left = left.saturating_sub(1);
                        if *left == 0 {
                            self.uses.remove(&base);
                            self.in_pack.remove(&base);
                            bases.release(&base);
                        }
                    }
                    let object = validate_storable_object(&resolved)?;
                    let id = crate::object::id_from_object(&object, &resolved);
                    sink(DecodedEntry {
                        id,
                        bytes: &resolved,
                        object,
                        from_delta: true,
                        frame_offset,
                        frame_length,
                        wire_type,
                        delta_base,
                    })?;
                    if self.uses.contains_key(&id) {
                        self.in_pack.insert(id, Cow::Owned(resolved));
                    }
                    let report = self.report.as_mut().ok_or(PackError::PackfileCorrupted)?;
                    report.delta_count += 1;
                    report.ids.push(id);
                }
            }
            self.failed = false;
        }
        self.report.take().ok_or(PackError::PackfileCorrupted)
    }
}

/// Store-less decode of `pack` over an explicit [`DeltaBaseSource`].
///
/// Validates the pack exactly as [`PackReader::read`] does — header,
/// trailer, caps and framing via [`PackEntries`], every entry drained
/// (and `0x03`/`0x04` decompressed) before any entry is judged — then,
/// in pack order, validates each raw payload as a storable canonical
/// object, resolves each delta against an earlier entry or else
/// `bases`, validates the reconstructed target, and hands every entry to
/// `sink`, without writing to the store. Given `&ObjectStore` as `bases`
/// and non-binding limits, it decodes the same valid objects as
/// `PackReader::read`. Its cumulative-budget and decompression preflight
/// precede object validation; lazy unpack instead reports errors as their
/// pack positions are reached, so malformed packs can differ in error order.
///
/// Memory is bounded by `limits` (see [`DecodeLimits`]): every
/// compressed entry's claimed size is charged before anything is
/// decompressed, every delta's declared result length before any delta
/// is applied, and every external base as it is fetched. An entry or an
/// external base stays resident only until the last delta that names it
/// as its base; an external base's charge is then credited back.
///
/// External bases are fetched only for a delta whose base is not an
/// earlier entry, at most once per distinct base while it is needed, and
/// never recursively: a base is a canonical object, never a pack-only
/// delta.
///
/// # Errors
///
/// [`PackError::PackfileTooLarge`] when the decoded size passes
/// `limits.max_decoded_bytes`: claims are checked ahead of every
/// per-entry error except framing, an external base when the delta that
/// names it is reached. After preflight, the first [`PackError`] in pack
/// order, or the first error `sink` returns. `sink` may already have seen earlier
/// entries when an error is returned; a consumer staging them must
/// discard that staging.
pub fn decode_entries_with<B: DeltaBaseSource>(
    pack: &[u8],
    bases: &mut B,
    limits: DecodeLimits,
    sink: impl FnMut(DecodedEntry<'_>) -> Result<(), PackError>,
) -> Result<DecodeReport, PackError> {
    PackDecodeCursor::new(pack, limits)?.resume(bases, sink)
}

/// Decode one complete encoded frame, using the same payload parser and
/// repository-supplied base contract as [`decode_entries_with`]. The caller
/// authenticates the containing pack and its frame offset separately.
///
/// # Errors
/// Invalid framing, unsupported version, missing or invalid base, decoded
/// object, or a result beyond `limits`.
pub fn decode_frame_with<B: DeltaBaseSource>(
    frame: &[u8],
    version: u32,
    bases: &mut B,
    limits: DecodeLimits,
) -> Result<(Hash, Vec<u8>), PackError> {
    if version != VERSION && version != VERSION_V2 {
        return Err(PackError::UnsupportedVersion(version));
    }
    if frame.len() < ENTRY_FRAME_LEN {
        return Err(PackError::UnexpectedEof);
    }
    let payload_len = u32::from_le_bytes(
        frame[1..5]
            .try_into()
            .map_err(|_| PackError::UnexpectedEof)?,
    ) as usize;
    if Some(frame.len()) != ENTRY_FRAME_LEN.checked_add(payload_len) {
        return Err(PackError::UnexpectedEof);
    }
    let payload = &frame[ENTRY_FRAME_LEN..];
    limits.check_frame(frame[0], payload)?;
    match frame[0] {
        0x00 if payload.len() as u64 > limits.max_decoded_bytes => {
            return Err(PackError::PackfileTooLarge);
        }
        0x03 if zstd_claim(payload)?.0 as u64 > limits.max_decoded_bytes => {
            return Err(PackError::PackfileTooLarge);
        }
        0x04 if payload.len() >= hash::HASH_LEN
            && zstd_claim(&payload[hash::HASH_LEN..])?.0 as u64
                > limits
                    .entry_geometry
                    .map_or(limits.max_decoded_bytes, |(_, stream)| stream) =>
        {
            return Err(PackError::PackfileTooLarge);
        }
        _ => {}
    }
    decode_entry_with(
        decode_payload(frame[0], version, &frame[ENTRY_FRAME_LEN..])?,
        bases,
        limits,
    )
}

/// Resolve one already-framed entry, such as a [`window::WindowReader`]
/// yield, into its canonical bytes and id, with the payload rules of
/// [`decode_frame_with`]: a delta's base comes only from `bases`, and the
/// result is a storable canonical object bounded by `limits`.
///
/// # Errors
/// A missing or invalid base, an invalid object, or a result beyond `limits`.
pub fn decode_entry_with<B: DeltaBaseSource>(
    entry: PackEntry<'_>,
    bases: &mut B,
    limits: DecodeLimits,
) -> Result<(Hash, Vec<u8>), PackError> {
    let bytes = match entry {
        PackEntry::Raw { bytes } => bytes.into_owned(),
        PackEntry::Delta { base, stream } => {
            if limits
                .entry_geometry
                .is_some_and(|(_, cap)| stream.len() as u64 > cap)
                || validate_delta_result_size(stream.as_ref())? as u64 > limits.max_decoded_bytes
            {
                return Err(PackError::PackfileTooLarge);
            }
            resolve_delta_target(
                bases,
                &mut std::collections::HashMap::new(),
                base,
                stream.as_ref(),
            )?
        }
    };
    if bytes.len() as u64 > limits.max_decoded_bytes {
        return Err(PackError::PackfileTooLarge);
    }
    let object = validate_storable_object(&bytes)?;
    let id = crate::object::id_from_object(&object, &bytes);
    Ok((id, bytes))
}

trait UnpackSink: Sync {
    fn stage(
        &self,
        position: usize,
        id: Hash,
        ty: crate::object::ObjectType,
        bytes: &[u8],
    ) -> Result<(), PackError>;
}

impl UnpackSink for crate::batch::WriteBatch<'_> {
    fn stage(
        &self,
        _position: usize,
        id: Hash,
        _ty: crate::object::ObjectType,
        bytes: &[u8],
    ) -> Result<(), PackError> {
        self.write_prehashed(id, &[bytes])?;
        Ok(())
    }
}

/// Replay one window's staging results in pack order. Deferred admissions
/// are strict here. `first_position` is the pack position of `window[0]`.
#[allow(clippy::too_many_arguments)]
fn replay_window<'p, 'b>(
    window: &[Entry<'p>],
    first_position: usize,
    raw_results: RawStageResults<'b>,
    uses: &mut std::collections::HashMap<Hash, BaseUses>,
    in_pack: &mut std::collections::HashMap<Hash, ResidentBytes<'p, 'b>>,
    report: &mut UnpackReport,
    budget: &'b ResidentBudget<'_>,
    bases: &mut impl DeltaBaseSource,
    batch: &(impl UnpackSink + ?Sized),
    keep_stored: bool,
) -> Result<(), PackError> {
    let mut raw_results = raw_results.into_iter();
    // Step 3 exposes bases only at their pack position and releases
    // them immediately after their last use, including cached store bases.
    for (offset, entry) in window.iter().copied().enumerate() {
        let position = first_position + offset;
        match entry {
            Entry::Raw(payload) => {
                let (staged, retained) = raw_results
                    .next()
                    .expect("raw frame result")
                    .unwrap_or_else(|| {
                        prepare_and_stage_raw(batch, position, payload, uses, budget)
                    })?;
                let stored_hash = staged.hash;
                if has_remaining_uses(uses, &stored_hash) {
                    if let Some(bytes) = retained {
                        in_pack.insert(stored_hash, ResidentBytes::Owned(bytes));
                    } else if let EncodedPayload::Plain(bytes) = payload {
                        in_pack.insert(stored_hash, ResidentBytes::Borrowed(bytes));
                    }
                }
                report.raw_count += 1;
                report.note(staged, keep_stored);
            }
            Entry::Delta { base, stream } => {
                let stream = stream.decode(budget)?;
                let staged = stage_delta_target(
                    bases,
                    (batch, position),
                    in_pack,
                    uses,
                    budget,
                    base,
                    stream.as_ref(),
                )?;
                report.delta_count += 1;
                if keep_stored {
                    report.deltas.push((staged.hash, base));
                }
                report.note(staged, keep_stored);
            }
        }
    }
    Ok(())
}

/// Owned payload cap: `max(2 * MAX_RAW_OBJECT_SIZE, 16 * pack_len)`.
/// The 2 GiB floor covers a maximum-size base plus target; a compressed delta
/// also charges its decoded stream, so a 1 GiB store base plus 1 GiB target
/// from a small pack is refused while that stream is resident.
/// Saturation avoids arithmetic traps on 32-bit hosts.
fn resident_bytes_cap(pack_len: usize) -> usize {
    MEMORY_FLOOR.max(pack_len.saturating_mul(16))
}

/// Peak owned payload bytes, released with each reservation. Unlike
/// `DecodeBudget`, this applies to `PackReader::read` and bounds live
/// compressed output, delta targets and external bases rather than total work.
struct ResidentBudget<'a> {
    cap: usize,
    used: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    peak: std::sync::atomic::AtomicUsize,
    owned_bytes: Option<&'a AtomicU64>,
    /// Running total of decoded bytes charged so far, never credited back.
    decoded: AtomicU64,
    decoded_cap: u64,
    /// Running total of the bytes of delta bases read back from the store,
    /// never credited back. A pack's own cap does not count them, since a
    /// writer seals no pack by how many bases it reads; the fetch's budget
    /// does.
    base_reads: AtomicU64,
    /// What the fetch has left for results and base reads together.
    fetch_left: u64,
    /// Bytes charged per pack entry by [`Self::reserve_entries`]. Zero
    /// charges nothing.
    entry_cost: usize,
    /// Bookkeeping bytes reserved so far. It counts against `cap` beside
    /// `used` and is never released.
    entries: std::sync::atomic::AtomicUsize,
}

impl<'a> ResidentBudget<'a> {
    fn new(cap: usize, owned_bytes: Option<&'a AtomicU64>) -> Self {
        Self {
            cap,
            used: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            peak: std::sync::atomic::AtomicUsize::new(0),
            owned_bytes,
            decoded: AtomicU64::new(0),
            decoded_cap: MAX_TOTAL_DECODED,
            base_reads: AtomicU64::new(0),
            fetch_left: u64::MAX,
            entry_cost: 0,
            entries: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// This budget with a charge of `cost` bytes per pack entry.
    fn with_entry_cost(mut self, cost: usize) -> Self {
        self.entry_cost = cost;
        self
    }

    /// This budget with a cap of `cap` decoded bytes.
    fn with_decoded_cap(mut self, cap: u64) -> Self {
        self.decoded_cap = cap;
        self
    }

    /// This budget with `left` bytes of a fetch for results and base reads
    /// together.
    fn with_fetch_left(mut self, left: u64) -> Self {
        self.fetch_left = left;
        self
    }

    /// Charge `count` entries of `entry_cost` bytes each. The charge is
    /// never released: the bookkeeping lives until the read ends.
    fn reserve_entries(&self, count: usize) -> Result<(), PackError> {
        let len = count
            .checked_mul(self.entry_cost)
            .ok_or(PackError::PackfileTooLarge)?;
        self.reserve_bookkeeping(len)
    }

    /// Charge `len` bytes of bookkeeping for the whole read. Like
    /// [`Self::reserve_entries`], it is never released.
    fn reserve_bookkeeping(&self, len: usize) -> Result<(), PackError> {
        let used = self.used.load(Ordering::Relaxed);
        let total = used.checked_add(len).filter(|&total| total <= self.cap);
        if total.is_none() {
            return Err(PackError::PackfileTooLarge);
        }
        self.entries.store(len, Ordering::Relaxed);
        Ok(())
    }

    /// The decoded bytes and base reads charged so far.
    fn decoded_so_far(&self) -> u64 {
        self.decoded
            .load(Ordering::Relaxed)
            .saturating_add(self.base_reads.load(Ordering::Relaxed))
    }

    /// Add `len` to the cumulative decoded total, failing past the cap.
    /// Unlike [`Self::charge`], the amount is never released.
    fn charge_decoded(&self, len: usize) -> Result<(), PackError> {
        let len = u64::try_from(len).map_err(|_| PackError::PackfileTooLarge)?;
        let reads = self.base_reads.load(Ordering::Relaxed);
        self.decoded
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(len).filter(|&total| {
                    total <= self.decoded_cap && total.saturating_add(reads) <= self.fetch_left
                })
            })
            .map(|_| ())
            .map_err(|_| PackError::PackfileTooLarge)
    }

    /// Add the `len` bytes of a delta base read from the store, failing past
    /// what the fetch has left for results and reads together. Reading and
    /// hashing a base costs as much as decoding it, and a base comes back for
    /// each window that needs it. A pack's own cap does not count the read.
    fn charge_base_read(&self, len: usize) -> Result<(), PackError> {
        let len = u64::try_from(len).map_err(|_| PackError::PackfileTooLarge)?;
        let decoded = self.decoded.load(Ordering::Relaxed);
        self.base_reads
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |reads| {
                reads
                    .checked_add(len)
                    .filter(|&total| total.saturating_add(decoded) <= self.fetch_left)
            })
            .map(|_| ())
            .map_err(|_| PackError::PackfileTooLarge)
    }

    fn charge(&self, len: usize) -> Result<Reservation<'_>, PackError> {
        let previous = self
            .used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                let reserved = self.entries.load(Ordering::Relaxed);
                used.checked_add(len)
                    .filter(|&total| total.saturating_add(reserved) <= self.cap)
            })
            .map_err(|_| PackError::PackfileTooLarge)?;
        #[cfg(test)]
        self.peak.fetch_max(previous + len, Ordering::Relaxed);
        #[cfg(not(test))]
        let _ = previous;
        Ok(Reservation { budget: self, len })
    }

    fn allocate(&self, len: usize) -> Result<OwnedBytes<'_>, PackError> {
        self.charge(len)?.allocate()
    }

    fn record_owned(&self, len: usize) {
        if let Some(counter) = self.owned_bytes {
            counter.fetch_add(len as u64, Ordering::Relaxed);
        }
    }
}

struct Reservation<'a> {
    budget: &'a ResidentBudget<'a>,
    len: usize,
}

impl<'a> Reservation<'a> {
    fn allocate(self) -> Result<OwnedBytes<'a>, PackError> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(self.len)
            .map_err(|_| PackError::PackfileTooLarge)?;
        Ok(OwnedBytes {
            bytes,
            _reservation: self,
        })
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.len, Ordering::Relaxed);
    }
}

struct OwnedBytes<'a> {
    bytes: Vec<u8>,
    _reservation: Reservation<'a>,
}

enum ResidentBytes<'p, 'b> {
    Borrowed(&'p [u8]),
    Owned(OwnedBytes<'b>),
}

impl AsRef<[u8]> for ResidentBytes<'_, '_> {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Owned(bytes) => &bytes.bytes,
        }
    }
}

#[derive(Clone, Copy)]
enum EncodedPayload<'p> {
    Plain(&'p [u8]),
    Zstd(&'p [u8]),
}

impl<'p> EncodedPayload<'p> {
    fn decode<'b>(
        self,
        budget: &'b ResidentBudget<'_>,
    ) -> Result<ResidentBytes<'p, 'b>, PackError> {
        match self {
            Self::Plain(bytes) => Ok(ResidentBytes::Borrowed(bytes)),
            Self::Zstd(payload) => {
                let (len, frame) = zstd_claim(payload)?;
                let reservation = budget.charge(len)?;
                check_zstd_claim(frame, len)?;
                let mut output = reservation.allocate()?;
                decompress_zstd_into(payload, &mut output.bytes)?;
                Ok(ResidentBytes::Owned(output))
            }
        }
    }

    /// Only a failed admission is deferred; allocation and decode errors are permanent.
    fn decode_for_staging<'b>(
        self,
        budget: &'b ResidentBudget<'_>,
    ) -> Result<Option<ResidentBytes<'p, 'b>>, PackError> {
        match self {
            Self::Plain(bytes) => Ok(Some(ResidentBytes::Borrowed(bytes))),
            Self::Zstd(payload) => {
                let (len, frame) = zstd_claim(payload)?;
                let Ok(reservation) = budget.charge(len) else {
                    return Ok(None);
                };
                check_zstd_claim(frame, len)?;
                let mut output = reservation.allocate()?;
                decompress_zstd_into(payload, &mut output.bytes)?;
                Ok(Some(ResidentBytes::Owned(output)))
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Entry<'p> {
    Raw(EncodedPayload<'p>),
    Delta {
        base: Hash,
        stream: EncodedPayload<'p>,
    },
}

#[derive(Default)]
struct BaseUses {
    remaining: usize,
    last_position: usize,
}

fn has_remaining_uses(uses: &std::collections::HashMap<Hash, BaseUses>, hash: &Hash) -> bool {
    uses.get(hash).is_some_and(|usage| usage.remaining != 0)
}

// None marks deferred admission or work skipped after an earlier failure.
type RawStageResult<'b> = Option<Result<(Staged, Option<OwnedBytes<'b>>), PackError>>;
type RawStageResults<'b> = Vec<RawStageResult<'b>>;

/// Validate, hash and stage independent raw frames, preserving result order.
/// Errors stay in the result queue until step 3 reaches that pack position.
fn stage_raw_entries<'b>(
    batch: &(impl UnpackSink + ?Sized),
    frames: &[(usize, EncodedPayload<'_>)],
    uses: &std::collections::HashMap<Hash, BaseUses>,
    budget: &'b ResidentBudget<'_>,
) -> RawStageResults<'b> {
    let first_failure = std::sync::atomic::AtomicUsize::new(usize::MAX);
    stage_independent(frames, |&(position, payload)| {
        stage_raw_in_phase_two(batch, position, payload, uses, budget, &first_failure)
    })
}

/// Run independent staging operations with bounded workers and return their
/// results in input order. Small windows use the caller's thread.
pub(crate) fn stage_independent<T: Sync, R: Send>(
    entries: &[T],
    stage: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        const ENTRIES_PER_THREAD: usize = 8;
        let threads = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        if threads > 1 && entries.len() >= ENTRIES_PER_THREAD.saturating_mul(threads) {
            return stage_parallel(entries, &stage, threads);
        }
    }
    entries.iter().map(stage).collect()
}

#[cfg(not(target_arch = "wasm32"))]
fn stage_parallel<T: Sync, R: Send>(
    entries: &[T],
    stage: &(impl Fn(&T) -> R + Sync),
    threads: usize,
) -> Vec<R> {
    let chunk_size = entries.len().div_ceil(threads).max(1);
    let mut out = Vec::with_capacity(entries.len());
    std::thread::scope(|scope| {
        let handles: Vec<_> = entries
            .chunks(chunk_size)
            .map(|chunk| scope.spawn(move || chunk.iter().map(stage).collect::<Vec<_>>()))
            .collect();
        for handle in handles {
            out.extend(handle.join().expect("pack unpack worker thread panicked"));
        }
    });
    out
}

fn stage_raw_in_phase_two<'b>(
    batch: &(impl UnpackSink + ?Sized),
    position: usize,
    payload: EncodedPayload<'_>,
    uses: &std::collections::HashMap<Hash, BaseUses>,
    budget: &'b ResidentBudget<'_>,
    first_failure: &std::sync::atomic::AtomicUsize,
) -> RawStageResult<'b> {
    if position > first_failure.load(Ordering::Relaxed) {
        return None;
    }
    let result = match payload.decode_for_staging(budget) {
        Ok(Some(payload)) => stage_decoded_raw(batch, position, payload, uses, budget),
        Ok(None) => return None,
        Err(error) => Err(error),
    };
    if result.is_err() {
        first_failure.fetch_min(position, Ordering::Relaxed);
    }
    Some(result)
}

fn prepare_and_stage_raw<'b>(
    batch: &(impl UnpackSink + ?Sized),
    position: usize,
    payload: EncodedPayload<'_>,
    uses: &std::collections::HashMap<Hash, BaseUses>,
    budget: &'b ResidentBudget<'_>,
) -> Result<(Staged, Option<OwnedBytes<'b>>), PackError> {
    stage_decoded_raw(batch, position, payload.decode(budget)?, uses, budget)
}

fn stage_decoded_raw<'b>(
    batch: &(impl UnpackSink + ?Sized),
    position: usize,
    payload: ResidentBytes<'_, 'b>,
    uses: &std::collections::HashMap<Hash, BaseUses>,
    budget: &'b ResidentBudget<'_>,
) -> Result<(Staged, Option<OwnedBytes<'b>>), PackError> {
    let obj = validate_storable_object(payload.as_ref())?;
    let stored_hash = crate::object::id_from_object(&obj, payload.as_ref());
    let staged = Staged::of(stored_hash, &obj, payload.as_ref());
    batch.stage(position, stored_hash, obj.object_type(), payload.as_ref())?;
    let retained = if let ResidentBytes::Owned(bytes) = payload {
        budget.record_owned(bytes.bytes.len());
        if uses
            .get(&stored_hash)
            .is_some_and(|usage| usage.last_position > position)
        {
            Some(bytes)
        } else {
            None
        }
    } else {
        None
    };
    Ok((staged, retained))
}

/// SPEC-PACKFILE §1/§5/§8 steps 1-5: length sanity, magic, version,
/// trailer verification (BEFORE anything touches the store), and
/// entry-count cap. Returns `(version, split, count)` — `split` is the
/// byte offset where the trailer begins (entries live in
/// `pack_bytes[HEADER_LEN..split]`). Split out of
/// [`PackReader::read_inner`] purely to keep that function's
/// entry-parsing loop under clippy's line-count cap; no check moves,
/// reorders, or changes behavior.
fn validate_pack_header(pack_bytes: &[u8]) -> Result<(u32, usize, u32), PackError> {
    // 1. Length sanity: must fit header + trailer at minimum.
    if pack_bytes.len() < EMPTY_PACK_LEN {
        return Err(PackError::PackfileTooShort);
    }
    // 2. Magic.
    if &pack_bytes[..4] != MAGIC.as_slice() {
        return Err(PackError::InvalidMagic);
    }
    // 3. Version. v1 and v2 both decode here; only v2 packs may
    // contain `0x03`/`0x04` entries (enforced per-entry by the caller).
    let version = u32::from_le_bytes(pack_bytes[4..8].try_into().expect("4 bytes"));
    if version != VERSION && version != VERSION_V2 {
        return Err(PackError::UnsupportedVersion(version));
    }
    // 4. Trailer must match BEFORE we touch the store. SPEC-PACKFILE §8.
    // Every entry parsed by the caller is staged into its batch as
    // it's seen (not buffered up front), but that's only safe to do
    // BECAUSE the pack's own integrity is already established here,
    // first — a corrupt/truncated pack is rejected before a single
    // byte is staged, so the "abort leaves the store untouched"
    // guarantee does not depend on holding the whole pack's staged
    // output in memory at once (see `WriteBatch`'s module docs: a
    // dropped, uncommitted batch unlinks its temp files for free).
    let split = pack_bytes.len() - TRAILER_LEN;
    let body = &pack_bytes[..split];
    let trailer = &pack_bytes[split..];
    let computed = hash::hash(body);
    if computed.as_slice() != trailer {
        return Err(PackError::PackfileCorrupted);
    }
    // 5. Entry count + cap.
    let count = u32::from_le_bytes(
        pack_bytes[ENTRY_COUNT_OFFSET..ENTRY_COUNT_OFFSET + 4]
            .try_into()
            .expect("4 bytes"),
    );
    if count > MAX_ENTRIES {
        return Err(PackError::TooManyObjects(count));
    }
    // Quick lower bound sanity: each entry is at least ENTRY_FRAME_LEN bytes.
    let body_after_header = body.len() - HEADER_LEN;
    if u64::from(count) * ENTRY_FRAME_LEN as u64 > body_after_header as u64 {
        return Err(PackError::TooManyObjects(count));
    }
    Ok((version, split, count))
}

/// One decoded pack entry, with `0x03`/`0x04` already decompressed into
/// the matching uncompressed variant when the `pack-zstd` feature is
/// compiled in.
///
/// The closure profile (SPEC-DISCLOSURE) accepts only [`Self::Raw`]
/// produced from a `0x00` wire type — see [`PackEntries::is_raw_only`].
#[derive(Debug)]
pub enum PackEntry<'a> {
    /// A fully serialised kit object (`0x00`, or decompressed `0x03`).
    /// Raw (`0x00`) payloads borrow the pack bytes; decompressed `0x03`
    /// payloads own a buffer.
    Raw { bytes: Cow<'a, [u8]> },
    /// A delta (`0x02`, or decompressed `0x04`) against `base`.
    Delta { base: Hash, stream: Cow<'a, [u8]> },
}

/// Store-less iterator over a packfile's entries.
///
/// [`Self::new`] validates the header, trailer, entry-count cap, and
/// the running payload-sum cap *before* yielding anything, and scans
/// entry types (without decompressing) so [`Self::is_raw_only`] is
/// known up front. Iteration then walks the same frames, decompressing
/// `0x03`/`0x04` when `pack-zstd` is compiled in. Canonical-object
/// validation of raw payloads is left to the consumer
/// ([`PackReader::read`] still rejects non-storable objects before
/// they touch the store).
///
/// [`PackReader::read`] consumes the same private frame parser, deferring
/// decompression until validation/staging or delta application.
#[derive(Debug, Clone)]
pub struct PackEntries<'a> {
    bytes: &'a [u8],
    version: u32,
    split: usize,
    count: u32,
    pos: usize,
    yielded: u32,
    raw_only: bool,
    first_non_raw: Option<u32>,
    last_payload_range: Option<Range<usize>>,
    done: bool,
}

impl<'a> PackEntries<'a> {
    /// Total entry count declared in the pack header — the header
    /// field this iterator validates every position against (`self.pos
    /// == self.count`⇒ done), exposed so a caller collecting every
    /// entry into a `Vec` up front (as [`PackReader::read_inner`]'s
    /// step 1 does) can size it exactly instead of growing it one
    /// `push` at a time.
    pub(crate) fn entry_count(&self) -> usize {
        self.count as usize
    }

    /// Validate `bytes` as a packfile and prepare to iterate its entries.
    ///
    /// # Errors
    ///
    /// The same framing [`PackError`] variants as [`PackReader::read`]:
    /// short input, bad magic/version/trailer, over-cap entry count or
    /// payload sum, unknown entry type, trailing data.
    pub fn new(bytes: &'a [u8]) -> Result<Self, PackError> {
        Self::new_with_payload_cap(bytes, MAX_TOTAL_PAYLOAD)
    }

    pub(crate) fn new_with_payload_cap(
        bytes: &'a [u8],
        payload_cap: u64,
    ) -> Result<Self, PackError> {
        let (version, split, count) = validate_pack_header(bytes)?;
        let mut pos = HEADER_LEN;
        let mut total_payload: u64 = 0;
        let mut raw_only = true;
        let mut first_non_raw = None;
        for i in 0..count {
            if ENTRY_FRAME_LEN > split - pos {
                return Err(PackError::UnexpectedEof);
            }
            let etype = bytes[pos];
            pos = pos.checked_add(1).ok_or(PackError::UnexpectedEof)?;
            let payload_len = u32::from_le_bytes(
                bytes[pos..pos.checked_add(4).ok_or(PackError::UnexpectedEof)?]
                    .try_into()
                    .expect("4 bytes"),
            ) as usize;
            pos = pos.checked_add(4).ok_or(PackError::UnexpectedEof)?;
            total_payload = total_payload.saturating_add(payload_len as u64);
            if total_payload > payload_cap {
                return Err(PackError::PackfileTooLarge);
            }
            if payload_len > split - pos {
                return Err(PackError::UnexpectedEof);
            }
            match etype {
                0x00 => {}
                0x02 => {
                    if payload_len < hash::HASH_LEN {
                        return Err(PackError::DeltaEntryTruncated);
                    }
                    if first_non_raw.is_none() {
                        first_non_raw = Some(i);
                    }
                    raw_only = false;
                }
                0x03 if version == VERSION_V2 => {
                    if first_non_raw.is_none() {
                        first_non_raw = Some(i);
                    }
                    raw_only = false;
                }
                0x04 if version == VERSION_V2 => {
                    if payload_len < hash::HASH_LEN {
                        return Err(PackError::DeltaEntryTruncated);
                    }
                    if first_non_raw.is_none() {
                        first_non_raw = Some(i);
                    }
                    raw_only = false;
                }
                0x01 => return Err(PackError::InvalidEntryType(0x01)),
                other => return Err(PackError::InvalidEntryType(other)),
            }
            pos = pos
                .checked_add(payload_len)
                .ok_or(PackError::UnexpectedEof)?;
        }
        if pos != split {
            return Err(PackError::TrailingData);
        }
        Ok(Self {
            bytes,
            version,
            split,
            count,
            pos: HEADER_LEN,
            yielded: 0,
            raw_only,
            first_non_raw,
            last_payload_range: None,
            done: false,
        })
    }

    /// True iff every entry is wire type `0x00` (including the empty
    /// pack). Computed during [`Self::new`] by scanning entry types
    /// without decompressing — a wasm verifier can reject a non-raw
    /// pack before touching zstd.
    #[must_use]
    pub fn is_raw_only(&self) -> bool {
        self.raw_only
    }

    /// Index of the first non-`0x00` entry, if any.
    #[must_use]
    pub fn first_non_raw_index(&self) -> Option<u32> {
        self.first_non_raw
    }

    /// Byte range of the payload returned by the most recent successful
    /// iteration, relative to the original pack buffer. `None` before the
    /// first item. For a raw-only pack, this is the borrowed object slice;
    /// compressed entries, which are rejected by the closure profile, still
    /// report the encoded payload range rather than the decompressed buffer.
    #[must_use]
    pub(crate) fn last_payload_range(&self) -> Option<Range<usize>> {
        self.last_payload_range.clone()
    }

    fn next_encoded_entry(&mut self) -> Result<Entry<'a>, PackError> {
        if ENTRY_FRAME_LEN > self.split - self.pos {
            return Err(PackError::UnexpectedEof);
        }
        let etype = self.bytes[self.pos];
        self.pos = self.pos.checked_add(1).ok_or(PackError::UnexpectedEof)?;
        let payload_len = u32::from_le_bytes(
            self.bytes[self.pos..self.pos.checked_add(4).ok_or(PackError::UnexpectedEof)?]
                .try_into()
                .expect("4 bytes"),
        ) as usize;
        self.pos = self.pos.checked_add(4).ok_or(PackError::UnexpectedEof)?;
        if payload_len > self.split - self.pos {
            return Err(PackError::UnexpectedEof);
        }
        let payload_start = self.pos;
        let payload_end = self
            .pos
            .checked_add(payload_len)
            .ok_or(PackError::UnexpectedEof)?;
        let payload = &self.bytes[payload_start..payload_end];
        self.last_payload_range = Some(payload_start..payload_end);
        self.pos = payload_end;
        self.yielded += 1;
        encoded_payload(etype, self.version, payload)
    }

    fn next_entry(&mut self) -> Result<PackEntry<'a>, PackError> {
        decode_encoded_payload(self.next_encoded_entry()?)
    }
}

/// The bytes of one payload that the cursor preflight already decoded: a
/// plain payload borrows the pack, a compressed one is the next buffer kept.
fn materialize<'a>(
    payload: EncodedPayload<'a>,
    decompressed: &mut VecDeque<Cow<'a, [u8]>>,
) -> Result<Cow<'a, [u8]>, PackError> {
    match payload {
        EncodedPayload::Plain(bytes) => Ok(Cow::Borrowed(bytes)),
        EncodedPayload::Zstd(_) => decompressed.pop_front().ok_or(PackError::PackfileCorrupted),
    }
}

// One type/payload parser shared by buffered iteration, lazy unpack and windows.
fn encoded_payload(etype: u8, version: u32, payload: &[u8]) -> Result<Entry<'_>, PackError> {
    match etype {
        0x00 => Ok(Entry::Raw(EncodedPayload::Plain(payload))),
        0x03 if version == VERSION_V2 => Ok(Entry::Raw(EncodedPayload::Zstd(payload))),
        0x02 | 0x04 if etype == 0x02 || version == VERSION_V2 => {
            if payload.len() < hash::HASH_LEN {
                return Err(PackError::DeltaEntryTruncated);
            }
            let base = payload[..hash::HASH_LEN].try_into().expect("32 bytes");
            let bytes = &payload[hash::HASH_LEN..];
            let stream = if etype == 0x02 {
                EncodedPayload::Plain(bytes)
            } else {
                EncodedPayload::Zstd(bytes)
            };
            Ok(Entry::Delta { base, stream })
        }
        other => Err(PackError::InvalidEntryType(other)),
    }
}

fn decode_encoded_payload(entry: Entry<'_>) -> Result<PackEntry<'_>, PackError> {
    fn decode(payload: EncodedPayload<'_>) -> Result<Cow<'_, [u8]>, PackError> {
        match payload {
            EncodedPayload::Plain(bytes) => Ok(Cow::Borrowed(bytes)),
            EncodedPayload::Zstd(bytes) => Ok(Cow::Owned(decompress_zstd_entry(bytes)?)),
        }
    }
    match entry {
        Entry::Raw(bytes) => Ok(PackEntry::Raw {
            bytes: decode(bytes)?,
        }),
        Entry::Delta { base, stream } => Ok(PackEntry::Delta {
            base,
            stream: decode(stream)?,
        }),
    }
}

// Framing is checked by each caller, payload interpretation is shared.
fn decode_payload(etype: u8, version: u32, payload: &[u8]) -> Result<PackEntry<'_>, PackError> {
    decode_encoded_payload(encoded_payload(etype, version, payload)?)
}

impl<'a> Iterator for PackEntries<'a> {
    type Item = Result<PackEntry<'a>, PackError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.yielded >= self.count {
            self.done = true;
            return None;
        }
        match self.next_entry() {
            Ok(entry) => Some(Ok(entry)),
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

/// Apply a delta while charging the stream, cached base and declared target
/// before allocating. The use count is consumed before retaining the target,
/// which also handles identity deltas whose target hash equals their base.
fn stage_delta_target<'b, B: DeltaBaseSource>(
    bases: &mut B,
    (batch, position): (&(impl UnpackSink + ?Sized), usize),
    in_pack: &mut std::collections::HashMap<Hash, ResidentBytes<'_, 'b>>,
    uses: &mut std::collections::HashMap<Hash, BaseUses>,
    budget: &'b ResidentBudget<'_>,
    base_hash: Hash,
    stream: &[u8],
) -> Result<Staged, PackError> {
    if let std::collections::hash_map::Entry::Vacant(entry) = in_pack.entry(base_hash) {
        let mut reservation = None;
        let bytes = bases
            .base_with_retry_admission(&base_hash, |len| {
                drop(reservation.take());
                reservation = Some(budget.charge(len)?);
                Ok(())
            })?
            .ok_or_else(|| PackError::DeltaBaseMissing(hash::to_hex(&base_hash)))?;
        // Each read counts toward what the fetch has left, before the hash.
        budget.charge_base_read(bytes.len())?;
        if !external_base_matches::<B>(&bytes, &base_hash)? {
            return Err(PackError::DeltaBaseMissing(hash::to_hex(&base_hash)));
        }
        entry.insert(ResidentBytes::Owned(OwnedBytes {
            bytes,
            _reservation: reservation.expect("source admitted its buffer"),
        }));
    }
    let result_len = validate_delta_result_size(stream)?;
    budget.charge_decoded(result_len)?;
    let mut resolved = budget.allocate(result_len)?;
    resolved.bytes =
        delta::decode_preallocated(in_pack[&base_hash].as_ref(), stream, resolved.bytes)?;
    let obj = validate_storable_object(&resolved.bytes)?;
    let stored_hash = crate::object::id_from_object(&obj, &resolved.bytes);
    let staged = Staged::of(stored_hash, &obj, &resolved.bytes);
    batch.stage(position, stored_hash, obj.object_type(), &resolved.bytes)?;
    budget.record_owned(resolved.bytes.len());
    let usage = uses.get_mut(&base_hash).expect("counted delta base");
    usage.remaining -= 1;
    if usage.remaining == 0 {
        in_pack.remove(&base_hash);
    }
    if has_remaining_uses(uses, &stored_hash) {
        in_pack.insert(stored_hash, ResidentBytes::Owned(resolved));
    }
    Ok(staged)
}

/// Resolve a delta's base (in-pack first, then the external
/// [`DeltaBaseSource`]) and decode `stream` against it. Shared by the
/// `0x02` and `0x04` branches of [`PackReader::read_inner`] and by
/// [`decode_entries_with`] — `0x04` differs only in how `stream` was
/// sourced (decompressed vs. borrowed straight from `pack_bytes`), not
/// in how base resolution or delta decoding work.
fn resolve_delta_target<B: DeltaBaseSource>(
    bases: &mut B,
    in_pack: &mut std::collections::HashMap<Hash, Cow<'_, [u8]>>,
    base_hash: Hash,
    stream: &[u8],
) -> Result<Vec<u8>, PackError> {
    // Resolve base: in-pack first, then the external source. An
    // externally resolved base is cached into `in_pack` under its own
    // hash, so a later delta entry that names the same out-of-pack base
    // skips another read, verify and decode. `external_base` has already
    // established that the bytes are the object `base_hash` names. The
    // delta decodes against the cached copy, so the base is held once.
    if let std::collections::hash_map::Entry::Vacant(slot) = in_pack.entry(base_hash) {
        let bytes = external_base(bases, &base_hash)?
            .ok_or_else(|| PackError::DeltaBaseMissing(hash::to_hex(&base_hash)))?;
        slot.insert(Cow::Owned(bytes));
    }
    let base_bytes: &[u8] = in_pack[&base_hash].as_ref();
    validate_delta_result_size(stream)?;
    let resolved = delta::decode(base_bytes, stream)?;
    Ok(resolved)
}

/// Fetch an external delta base from `bases` and establish that it is the
/// storable canonical object `id` names, or report it absent.
///
/// A [`DeltaBaseSource::VERIFIED`] source (the local [`ObjectStore`])
/// already hash-verified the bytes, so this runs exactly the pre-seam
/// store path: a non-storable object is a loud error. Any other source
/// is untrusted for identity: bytes that do not deserialize to a
/// storable object whose re-derived id is `id` are treated as absent,
/// so the caller reports [`PackError::DeltaBaseMissing`] — the same
/// error bytes as a base the source does not have at all.
fn external_base<B: DeltaBaseSource>(
    bases: &mut B,
    id: &Hash,
) -> Result<Option<Vec<u8>>, PackError> {
    let Some(bytes) = bases.base(id)? else {
        return Ok(None);
    };
    Ok(external_base_matches::<B>(&bytes, id)?.then_some(bytes))
}

fn external_base_matches<B: DeltaBaseSource>(bytes: &[u8], id: &Hash) -> Result<bool, PackError> {
    if B::VERIFIED {
        validate_storable_object(bytes)?;
        return Ok(true);
    }
    Ok(matches!(validate_storable_object(bytes),
        Ok(obj) if crate::object::id_from_object(&obj, bytes) == *id))
}

/// Decode `bytes`, enforce the size and storability invariants, and hand back
/// the decoded [`Object`] so callers can address it without decoding twice.
fn validate_storable_object(bytes: &[u8]) -> Result<Object, PackError> {
    if bytes.len() > MAX_RAW_OBJECT_SIZE {
        return Err(PackError::Store(crate::store::StoreError::ObjectTooLarge));
    }
    match crate::serialize::deserialize(bytes).map_err(PackError::InvalidObject)? {
        Object::Delta(_) => Err(PackError::NonStorableObject),
        obj @ (Object::Blob(_)
        | Object::Tree(_)
        | Object::Commit(_)
        | Object::Remix(_)
        | Object::ChunkedBlob(_)
        | Object::Tag(_)) => Ok(obj),
    }
}

fn validate_delta_result_size(stream: &[u8]) -> Result<usize, PackError> {
    if stream.len() < delta::HEADER_LEN {
        return Err(PackError::DeltaApply(KitError::UnexpectedEof));
    }
    let result_len = u32::from_le_bytes(stream[5..9].try_into().expect("4 bytes")) as usize;
    if result_len > MAX_RAW_OBJECT_SIZE {
        return Err(PackError::Store(crate::store::StoreError::ObjectTooLarge));
    }
    Ok(result_len)
}

// =========================================================================
// Tests
// =========================================================================

#[cfg(test)]
mod file_tests;
#[cfg(test)]
mod zstd_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::PACK_BODY_LIMIT;
    use tempfile::TempDir;

    /// Replay `entries` as one window and commit it.
    fn finish_pack_read<'b>(
        entries: &[Entry<'_>],
        raw_results: RawStageResults<'b>,
        mut uses: std::collections::HashMap<Hash, BaseUses>,
        budget: &'b ResidentBudget<'_>,
        store: &ObjectStore,
        batch: crate::batch::WriteBatch<'_>,
    ) -> Result<UnpackReport, PackError> {
        let mut report = UnpackReport::default();
        replay_window(
            entries,
            0,
            raw_results,
            &mut uses,
            &mut std::collections::HashMap::new(),
            &mut report,
            budget,
            &mut &*store,
            &batch,
            true,
        )?;
        batch.commit()?;
        Ok(report)
    }

    fn fresh_store() -> (TempDir, ObjectStore) {
        let dir = TempDir::new().unwrap();
        let store = ObjectStore::init(&crate::layout::RepoLayout::single(dir.path())).unwrap();
        (dir, store)
    }

    fn write_blob_via_serialize(payload: &[u8]) -> Vec<u8> {
        // Use the serialize/object stack so the bytes are a real kit
        // object — important because `store.write` accepts any bytes
        // but unpack-time delta apply produces what serialize would.
        let blob = crate::object::Object::Blob(crate::object::Blob {
            data: payload.to_vec(),
        });
        crate::serialize::serialize(&blob).expect("serialize blob")
    }

    fn finish_pack_body(mut body: Vec<u8>) -> Vec<u8> {
        let trailer = hash::hash(&body);
        body.extend_from_slice(&trailer);
        body
    }

    /// Deterministic, high-entropy filler for tests that specifically
    /// exercise UNCOMPRESSED-entry behavior (zero-copy borrows, exact
    /// on-wire cap arithmetic) and therefore need payloads the §3.3
    /// writer policy will decline to compress. A simple LCG byte
    /// stream is enough: zstd's LZ+entropy stages find no exploitable
    /// redundancy in it, unlike a repeated-byte or short-period
    /// pattern, so `4 + compressed_len < raw_len` never holds and
    /// these payloads stay `0x00`/`0x02` exactly as before this
    /// change. (Payloads elsewhere in this file that use a short
    /// repeating pattern are fine to leave as-is — those tests assert
    /// only functional round-trip correctness, not wire-format byte
    /// counts, so whether they end up compressed doesn't affect them.)
    fn incompressible_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        let mut state = seed | 1; // odd seed keeps the LCG full-period
        for chunk in buf.chunks_mut(8) {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let bytes = state.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        buf
    }

    #[test]
    fn a_fetch_budget_caps_each_pack_and_loses_what_a_pack_decodes() {
        let mut fetch = FetchDecodeBudget::new();
        // A fresh budget leaves each pack its own cap.
        assert_eq!(fetch.admit(100).0, decoded_bytes_cap(100));
        assert_eq!(fetch.admit(64 << 20).0, MAX_TOTAL_DECODED);
        // What a pack decodes comes off what is left for the next, and each
        // pack adds a share of its own length.
        let share = 100 * FETCH_DECODED_PER_WIRE_BYTE;
        let mut fetch = FetchDecodeBudget::with_limit(3 << 30);
        assert_eq!(fetch.admit(100).0, MIN_TOTAL_DECODED);
        fetch.settle(MIN_TOTAL_DECODED);
        assert_eq!(fetch.admit(100).0, (1 << 30) + 2 * share);
        fetch.settle(u64::MAX);
        assert_eq!(fetch.admit(100).0, share);
        // A fetch whose packs all stay under the ratio never runs out, however
        // many there are.
        let mut fetch = FetchDecodeBudget::with_limit(0);
        for _ in 0..1000 {
            let cap = fetch.admit(100).0;
            assert!(cap >= 100 * FETCH_DECODED_PER_WIRE_BYTE.min(MIN_TOTAL_DECODED));
            fetch.settle(100 * (FETCH_DECODED_PER_WIRE_BYTE - 1));
        }
    }

    #[test]
    fn a_fetch_of_tiny_packs_that_claim_the_most_runs_out_after_a_few_hundred() {
        // Each pack is a hundred bytes that claim the whole floor of its own
        // cap, 21 million bytes decoded for each wire byte.
        let mut fetch = FetchDecodeBudget::new();
        let mut packs = 0u32;
        loop {
            let cap = fetch.admit(100).0;
            if cap < MIN_TOTAL_DECODED {
                break;
            }
            fetch.settle(MIN_TOTAL_DECODED);
            packs += 1;
        }
        assert!((560..=580).contains(&packs), "{packs} packs");
    }

    #[test]
    fn decoded_cap_follows_the_pack_size_between_the_floor_and_the_ceiling() {
        assert_eq!(decoded_bytes_cap(0), MIN_TOTAL_DECODED);
        assert_eq!(decoded_bytes_cap(1 << 10), MIN_TOTAL_DECODED);
        let at_floor = (MIN_TOTAL_DECODED / DECODED_PER_WIRE_BYTE) as usize;
        assert_eq!(decoded_bytes_cap(at_floor), MIN_TOTAL_DECODED);
        let mid = 128 << 10;
        assert_eq!(decoded_bytes_cap(mid), mid as u64 * DECODED_PER_WIRE_BYTE);
        assert!(decoded_bytes_cap(mid) > MIN_TOTAL_DECODED);
        assert!(decoded_bytes_cap(mid) < MAX_TOTAL_DECODED);
        assert_eq!(decoded_bytes_cap(64 << 20), MAX_TOTAL_DECODED);
        assert_eq!(decoded_bytes_cap(usize::MAX), MAX_TOTAL_DECODED);
    }

    #[test]
    fn base_reads_count_toward_the_fetch_and_not_toward_the_pack_cap() {
        // Without a fetch, a pack reads as many bases as it needs.
        let budget = read_budget(300, None);
        for _ in 0..3 {
            assert!(budget.charge_base_read(1 << 30).is_ok());
        }
        // With a fetch, reads and results share what it has left.
        let budget = read_budget(300, None).with_fetch_left(10 << 20);
        assert!(budget.charge_base_read(6 << 20).is_ok());
        assert!(budget.charge_decoded(3 << 20).is_ok());
        assert!(budget.charge_base_read(2 << 20).is_err());
        assert!(budget.charge_decoded(2 << 20).is_err());
        assert!(budget.charge_base_read(1 << 20).is_ok());
        assert_eq!(budget.decoded_so_far(), 10 << 20);
    }

    #[test]
    fn reader_budget_uses_the_pack_size_for_its_decoded_cap() {
        let budget = read_budget(300, None);
        assert_eq!(budget.decoded_cap, MIN_TOTAL_DECODED);
        assert!(budget.charge_decoded(MAX_RAW_OBJECT_SIZE).is_ok());
        assert!(budget.charge_decoded(MAX_RAW_OBJECT_SIZE).is_ok());
        assert!(matches!(
            budget.charge_decoded(1),
            Err(PackError::PackfileTooLarge)
        ));
        assert_eq!(
            read_budget(1 << 20, None).decoded_cap,
            decoded_bytes_cap(1 << 20)
        );
    }

    #[test]
    #[cfg(feature = "pack-zstd")]
    fn cumulative_decoded_cap_rejects_before_decompression() {
        const CONTENT_LEN: usize = 1024 * 1024;
        let mut writer = PackWriter::new();
        let mut content = vec![b'a'; CONTENT_LEN];
        for i in 0..4u64 {
            content[..8].copy_from_slice(&i.to_le_bytes());
            let blob = write_blob_via_serialize(&content);
            writer.push_raw(hash::hash(&blob), &blob).unwrap();
        }
        let pack = writer.finish().unwrap();
        let (_dir, store) = fresh_store();
        let mut budget = ResidentBudget::new(resident_bytes_cap(pack.len()), None);
        budget.decoded_cap = 3 * CONTENT_LEN as u64;
        assert!(matches!(
            PackReader::read_with_budget(&pack, &store, MAX_TOTAL_PAYLOAD, &budget, STAGE_WINDOW),
            Err(PackError::PackfileTooLarge)
        ));
        assert_eq!(budget.peak.load(Ordering::Relaxed), 0);
        let budget = ResidentBudget::new(resident_bytes_cap(pack.len()), None);
        PackReader::read_with_budget(&pack, &store, MAX_TOTAL_PAYLOAD, &budget, STAGE_WINDOW)
            .unwrap();
    }

    #[test]
    fn entry_len_matches_what_the_writer_writes() {
        // The planner compares these lengths, so each must be exact for a
        // body that compresses (the zstd frame) and one that does not.
        let squeezes = vec![b'a'; 8 * 1024];
        let mut noise = vec![0u8; 8 * 1024];
        let mut x = 0x9E37_79B9_7F4A_7C15_u64;
        for b in &mut noise {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x.to_le_bytes()[0];
        }
        for body in [&squeezes[..], &noise[..], &noise[..10]] {
            let mut writer = PackWriter::new();
            let before = writer.serialized_len();
            writer.push_raw(hash::hash(body), body).unwrap();
            assert_eq!(
                writer.serialized_len() - before,
                usize::try_from(raw_entry_len(body)).unwrap()
            );
        }
        let base = noise.clone();
        let mut grown = noise.clone();
        grown.extend(vec![b'z'; 8 * 1024]);
        let mut edited = noise.clone();
        edited[100] ^= 1;
        for target in [&grown, &edited] {
            let stream = delta::encode(&base, target).unwrap();
            let mut writer = PackWriter::new();
            let before = writer.serialized_len();
            writer.push_delta(&hash::hash(&base), &stream).unwrap();
            assert_eq!(
                writer.serialized_len() - before,
                usize::try_from(delta_entry_len(&stream)).unwrap()
            );
        }
    }

    #[test]
    fn cumulative_decoded_cap_counts_delta_results() {
        let base = write_blob_via_serialize(&vec![b'a'; 64 * 1024]);
        let base_hash = hash::hash(&base);
        let mut writer = PackWriter::new();
        writer.push_raw(base_hash, &base).unwrap();
        for i in 0..4u8 {
            let mut content = vec![b'a'; 64 * 1024];
            content[0] = b'b' + i;
            let target = write_blob_via_serialize(&content);
            writer
                .push_delta(&base_hash, &delta::encode(&base, &target).unwrap())
                .unwrap();
        }
        let pack = writer.finish().unwrap();
        let (_dir, store) = fresh_store();
        let mut budget = ResidentBudget::new(resident_bytes_cap(pack.len()), None);
        budget.decoded_cap = 3 * 64 * 1024;
        assert!(matches!(
            PackReader::read_with_budget(&pack, &store, MAX_TOTAL_PAYLOAD, &budget, STAGE_WINDOW),
            Err(PackError::PackfileTooLarge)
        ));
    }

    #[test]
    #[cfg(feature = "pack-zstd")]
    fn cumulative_decoded_cap_counts_compressed_delta_streams() {
        let mut body = Vec::from(MAGIC.as_slice());
        body.extend_from_slice(&VERSION_V2.to_le_bytes());
        body.extend_from_slice(&2u32.to_le_bytes());
        for _ in 0..2 {
            body.push(0x04);
            body.extend_from_slice(&u32::try_from(hash::HASH_LEN + 5).unwrap().to_le_bytes());
            body.extend_from_slice(&[0; hash::HASH_LEN]);
            body.extend_from_slice(&u32::try_from(MAX_RAW_OBJECT_SIZE).unwrap().to_le_bytes());
            body.push(0xAA);
        }
        let pack = finish_pack_body(body);
        let (_dir, store) = fresh_store();
        let mut budget = ResidentBudget::new(resident_bytes_cap(pack.len()), None);
        budget.decoded_cap = MAX_RAW_OBJECT_SIZE as u64;
        assert!(matches!(
            PackReader::read_with_budget(&pack, &store, MAX_TOTAL_PAYLOAD, &budget, STAGE_WINDOW),
            Err(PackError::PackfileTooLarge)
        ));
    }

    #[test]
    fn unreferenced_delta_targets_do_not_accumulate() {
        let base = write_blob_via_serialize(&vec![b'a'; 64 * 1024]);
        let base_hash = hash::hash(&base);
        let mut writer = PackWriter::new();
        writer.push_raw(base_hash, &base).unwrap();
        for i in 0..8 {
            let mut content = vec![b'a'; 256 * 1024];
            content[0] = b'b' + i;
            let target = write_blob_via_serialize(&content);
            writer
                .push_delta(&base_hash, &delta::encode(&base, &target).unwrap())
                .unwrap();
        }
        let pack = writer.finish().unwrap();
        let (_dir, store) = fresh_store();
        let budget = ResidentBudget::new(resident_bytes_cap(pack.len()), None);
        PackReader::read_with_budget(&pack, &store, MAX_TOTAL_PAYLOAD, &budget, STAGE_WINDOW)
            .unwrap();
        assert!(budget.peak.load(Ordering::Relaxed) <= 512 * 1024);
        assert_eq!(budget.used.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn maximum_wire_lengths_return_framing_errors() {
        for len in [u32::MAX, u32::MAX - 4] {
            let mut body = Vec::from(MAGIC.as_slice());
            body.extend_from_slice(&VERSION.to_le_bytes());
            body.extend_from_slice(&1u32.to_le_bytes());
            body.push(0x00);
            body.extend_from_slice(&len.to_le_bytes());
            let pack = finish_pack_body(body);
            assert!(matches!(
                PackEntries::new(&pack),
                Err(PackError::UnexpectedEof)
            ));
            assert!(matches!(
                delta_base_hashes(&pack),
                Err(PackError::UnexpectedEof)
            ));
            let (_dir, store) = fresh_store();
            assert!(matches!(
                PackReader::read(&pack, &store),
                Err(PackError::UnexpectedEof)
            ));
            // Also exercise the iterator's defensive check independently
            // of the eager framing validation in its public constructor.
            let mut parser = PackEntries {
                bytes: &pack,
                version: VERSION,
                split: pack.len() - TRAILER_LEN,
                count: 1,
                pos: HEADER_LEN,
                yielded: 0,
                raw_only: true,
                first_non_raw: None,
                last_payload_range: None,
                done: false,
            };
            assert!(matches!(parser.next(), Some(Err(PackError::UnexpectedEof))));
        }
    }

    #[test]
    #[cfg(feature = "pack-zstd")]
    fn junk_zstd_claims_fail_without_zero_filling() {
        for etype in [0x03, 0x04] {
            for count in [4u32, 8, 16] {
                let mut body = Vec::from(MAGIC.as_slice());
                body.extend_from_slice(&VERSION_V2.to_le_bytes());
                body.extend_from_slice(&count.to_le_bytes());
                for _ in 0..count {
                    body.push(etype);
                    let base_len = if etype == 0x04 { hash::HASH_LEN } else { 0 };
                    body.extend_from_slice(&u32::try_from(base_len + 5).unwrap().to_le_bytes());
                    if etype == 0x04 {
                        body.extend_from_slice(&[0; hash::HASH_LEN]);
                    }
                    body.extend_from_slice(
                        &u32::try_from(MAX_RAW_OBJECT_SIZE).unwrap().to_le_bytes(),
                    );
                    body.push(0xAA);
                }
                let pack = finish_pack_body(body);
                let (_dir, store) = fresh_store();
                // The read caps decoded bytes by the pack size. Lift that cap
                // here: the test is about junk frames, not the cap.
                let budget = ResidentBudget::new(resident_bytes_cap(pack.len()), None)
                    .with_entry_cost(PACK_ENTRY_RESIDENT_COST);
                let started = std::time::Instant::now();
                assert!(matches!(
                    PackReader::read_with_budget(
                        &pack,
                        &store,
                        MAX_TOTAL_PAYLOAD,
                        &budget,
                        STAGE_WINDOW
                    ),
                    Err(PackError::ZstdDecompress(_))
                ));
                let elapsed = started.elapsed();
                println!("junk zstd type=0x{etype:02x} N={count}: {elapsed:?}");
                assert!(
                    elapsed < std::time::Duration::from_secs(5),
                    "junk frames must not initialize the claimed buffers: {elapsed:?}"
                );
                assert!(store.iter_object_hashes().unwrap().is_empty());
            }
        }
    }

    #[test]
    fn resident_and_decode_limits_are_independent() {
        let base = write_blob_via_serialize(b"base payload");
        let target = write_blob_via_serialize(b"target payload");
        let mut writer = PackWriter::new();
        writer.push_raw(hash::hash(&base), &base).unwrap();
        let stream = delta::encode(&base, &target).unwrap();
        for _ in 0..3 {
            writer.push_delta(&hash::hash(&base), &stream).unwrap();
        }
        let pack = writer.finish().unwrap();
        let (_dir, store) = fresh_store();
        let resident = ResidentBudget::new(target.len(), None);
        PackReader::read_with_budget(&pack, &store, MAX_TOTAL_PAYLOAD, &resident, STAGE_WINDOW)
            .unwrap();
        assert_eq!(resident.used.load(Ordering::Relaxed), 0);
        // Each target fits simultaneously resident memory, but all three
        // declared targets together exceed the cumulative DecodeLimits.
        let low = DecodeLimits::default().with_max_decoded_bytes(target.len() as u64);
        let mut seen = 0;
        assert!(matches!(
            decode_entries_with(&pack, &mut NoExternalBases, low, |_| {
                seen += 1;
                Ok(())
            }),
            Err(PackError::PackfileTooLarge)
        ));
        assert_eq!(seen, 0);
        let high = DecodeLimits::default().with_max_decoded_bytes((3 * target.len()) as u64);
        decode_entries_with(&pack, &mut NoExternalBases, high, |_| Ok(())).unwrap();
        let (_dir, store) = fresh_store();
        let resident = ResidentBudget::new(target.len() - 1, None);
        assert!(matches!(
            PackReader::read_with_budget(&pack, &store, MAX_TOTAL_PAYLOAD, &resident, STAGE_WINDOW),
            Err(PackError::PackfileTooLarge)
        ));
        assert_eq!(resident.peak.load(Ordering::Relaxed), 0);
        assert!(store.iter_object_hashes().unwrap().is_empty());
    }

    #[test]
    fn external_base_admission_charges_both_budgets() {
        let (_dir, store) = fresh_store();
        let bytes = write_blob_via_serialize(b"external base");
        let id = store.write(&bytes).unwrap();
        for (decoded_cap, resident_cap) in [
            (bytes.len() - 1, bytes.len()),
            (bytes.len(), bytes.len() - 1),
            (bytes.len(), bytes.len()),
        ] {
            let mut source = &store;
            let mut budget = DecodeBudget {
                used: 0,
                max: decoded_cap as u64,
            };
            let mut charged = std::collections::HashMap::new();
            let mut bases = ChargedBases {
                inner: &mut source,
                budget: &mut budget,
                charged: &mut charged,
            };
            let resident = ResidentBudget::new(resident_cap, None);
            let mut reservation = None;
            let result = bases.base_with_admission(&id, |len| {
                reservation = Some(resident.charge(len)?);
                Ok(())
            });
            if decoded_cap < bytes.len() || resident_cap < bytes.len() {
                assert!(matches!(result, Err(PackError::PackfileTooLarge)));
                assert!(reservation.is_none());
                assert_eq!(resident.peak.load(Ordering::Relaxed), 0);
            } else {
                assert_eq!(result.unwrap(), Some(bytes.clone()));
                assert_eq!(bases.budget.used, bytes.len() as u64);
                assert_eq!(resident.used.load(Ordering::Relaxed), bytes.len());
                bases.release(&id);
                drop(reservation);
                assert_eq!(bases.budget.used, 0);
                assert_eq!(resident.used.load(Ordering::Relaxed), 0);
            }
        }
    }

    #[test]
    fn retrying_a_base_replaces_its_decode_and_resident_reservations() {
        struct Source;
        impl DeltaBaseSource for Source {
            fn base(&mut self, _: &Hash) -> Result<Option<Vec<u8>>, PackError> {
                unreachable!("this source admits before allocation")
            }

            fn base_with_retry_admission(
                &mut self,
                _id: &Hash,
                mut admit: impl FnMut(usize) -> Result<(), PackError>,
            ) -> Result<Option<Vec<u8>>, PackError> {
                admit(8)?;
                admit(12)?;
                Ok(Some(vec![0; 12]))
            }
        }

        let id = [0; 32];
        let mut source = Source;
        let mut budget = DecodeBudget { used: 0, max: 12 };
        let mut charged = std::collections::HashMap::new();
        let mut bases = ChargedBases {
            inner: &mut source,
            budget: &mut budget,
            charged: &mut charged,
        };
        for cap in [11, 12] {
            let resident = ResidentBudget::new(cap, None);
            let mut reservation = None;
            let result = bases.base_with_retry_admission(&id, |len| {
                drop(reservation.take());
                reservation = Some(resident.charge(len)?);
                Ok(())
            });
            if cap == 12 {
                assert_eq!(result.unwrap().unwrap().len(), 12);
                assert_eq!(bases.budget.used, 12);
                assert_eq!(resident.used.load(Ordering::Relaxed), 12);
            } else {
                assert!(matches!(result, Err(PackError::PackfileTooLarge)));
                assert_eq!(bases.budget.used, 0);
                assert_eq!(resident.used.load(Ordering::Relaxed), 0);
            }
            bases.release(&id);
            drop(reservation);
        }
    }

    #[test]
    fn provided_base_admission_preserves_existing_sources() {
        struct Source(Vec<u8>);
        impl DeltaBaseSource for Source {
            fn base(&mut self, _id: &Hash) -> Result<Option<Vec<u8>>, PackError> {
                Ok(Some(self.0.clone()))
            }
        }
        let mut source = Source(vec![1, 2, 3]);
        let mut admitted = None;
        assert_eq!(
            source
                .base_with_admission(&[0; 32], |len| {
                    admitted = Some(len);
                    Ok(())
                })
                .unwrap(),
            Some(vec![1, 2, 3])
        );
        assert_eq!(admitted, Some(3));
        assert!(matches!(
            source.base_with_admission(&[0; 32], |_| Err(PackError::PackfileTooLarge)),
            Err(PackError::PackfileTooLarge)
        ));
    }

    #[test]
    fn staging_a_small_window_uses_the_callers_thread() {
        let caller = std::thread::current().id();
        let workers = stage_independent(&[()], |()| std::thread::current().id());
        assert_eq!(workers, vec![caller]);
    }

    #[test]
    #[cfg(all(feature = "pack-zstd", not(target_arch = "wasm32")))]
    fn phase_two_budget_contention_retries_sequentially() {
        let bytes = write_blob_via_serialize(&vec![b'a'; 256 * 1024]);
        let mut writer = PackWriter::new();
        for _ in 0..16 {
            writer.push_raw(hash::hash(&bytes), &bytes).unwrap();
        }
        let pack = writer.finish().unwrap();
        let mut parser = PackEntries::new(&pack).unwrap();
        let frames: Vec<_> = (0..parser.entry_count())
            .map(|position| match parser.next_encoded_entry().unwrap() {
                Entry::Raw(payload @ EncodedPayload::Zstd(_)) => (position, payload),
                _ => panic!("expected compressed raw frame"),
            })
            .collect();
        for threads in [1, 2, 4] {
            let (_dir, store) = fresh_store();
            let batch = store.batch();
            let budget = ResidentBudget::new(bytes.len(), None);
            let uses = std::collections::HashMap::new();
            // Hold an in-flight worker's entire allowance until every other
            // worker has attempted admission, avoiding scheduler-dependent races.
            let in_flight = budget.allocate(bytes.len()).unwrap();
            let first_failure = std::sync::atomic::AtomicUsize::new(usize::MAX);
            assert!(
                stage_raw_in_phase_two(
                    &batch,
                    frames[0].0,
                    frames[0].1,
                    &uses,
                    &budget,
                    &first_failure
                )
                .is_none()
            );
            assert_eq!(first_failure.load(Ordering::Relaxed), usize::MAX);
            let results = stage_parallel(
                &frames,
                &|(position, payload)| {
                    stage_raw_in_phase_two(
                        &batch,
                        *position,
                        *payload,
                        &uses,
                        &budget,
                        &first_failure,
                    )
                },
                threads,
            );
            assert_eq!(results.len(), frames.len());
            assert!(results.iter().all(Option::is_none));
            drop(in_flight);

            let entries: Vec<_> = frames
                .iter()
                .map(|(_, payload)| Entry::Raw(*payload))
                .collect();
            let report = finish_pack_read(&entries, results, uses, &budget, &store, batch).unwrap();
            assert_eq!(report.raw_count, 16);
            assert_eq!(report.delta_count, 0);
            assert_eq!(report.stored, vec![hash::hash(&bytes); 16]);
            assert_eq!(store.read(&hash::hash(&bytes)).unwrap(), bytes);
            assert_eq!(budget.peak.load(Ordering::Relaxed), bytes.len());
            assert_eq!(budget.used.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn phase_two_skips_after_the_first_permanent_failure() {
        let (_dir, store) = fresh_store();
        let batch = store.batch();
        let uses = std::collections::HashMap::new();
        let budget = ResidentBudget::new(1024, None);
        let first_failure = std::sync::atomic::AtomicUsize::new(usize::MAX);
        assert!(matches!(
            stage_raw_in_phase_two(
                &batch,
                7,
                EncodedPayload::Plain(b"garbage"),
                &uses,
                &budget,
                &first_failure
            ),
            Some(Err(PackError::InvalidObject(_)))
        ));
        let invalid_claim = u32::MAX.to_le_bytes();
        assert!(
            stage_raw_in_phase_two(
                &batch,
                19,
                EncodedPayload::Zstd(&invalid_claim),
                &uses,
                &budget,
                &first_failure
            )
            .is_none()
        );
        assert_eq!(budget.peak.load(Ordering::Relaxed), 0);
        let valid = write_blob_via_serialize(b"earlier pack position");
        assert!(matches!(
            stage_raw_in_phase_two(
                &batch,
                3,
                EncodedPayload::Plain(&valid),
                &uses,
                &budget,
                &first_failure
            ),
            Some(Ok(_))
        ));
        assert_eq!(first_failure.load(Ordering::Relaxed), 7);
        for _ in 0..2 {
            assert!(matches!(
                stage_raw_in_phase_two(
                    &batch,
                    2,
                    EncodedPayload::Plain(b"garbage"),
                    &uses,
                    &budget,
                    &first_failure
                ),
                Some(Err(PackError::InvalidObject(_)))
            ));
            assert_eq!(first_failure.load(Ordering::Relaxed), 2);
        }
    }

    #[test]
    #[cfg(feature = "pack-zstd")]
    fn deferred_raw_error_precedes_a_later_staging_failure() {
        let mut payload = 7u32.to_le_bytes().to_vec();
        payload.extend_from_slice(&zstd::bulk::compress(b"garbage", 3).unwrap());
        let over_cap = u32::try_from(MAX_RAW_OBJECT_SIZE + 1)
            .unwrap()
            .to_le_bytes();
        let (_dir, store) = fresh_store();
        let batch = store.batch();
        let uses = std::collections::HashMap::new();
        let budget = ResidentBudget::new(7, None);
        let first_failure = std::sync::atomic::AtomicUsize::new(usize::MAX);
        let in_flight = budget.allocate(7).unwrap();
        let earlier = EncodedPayload::Zstd(&payload);
        let later = EncodedPayload::Zstd(&over_cap);
        let deferred = stage_raw_in_phase_two(&batch, 0, earlier, &uses, &budget, &first_failure);
        assert!(deferred.is_none());
        let failed = stage_raw_in_phase_two(&batch, 1, later, &uses, &budget, &first_failure);
        assert!(matches!(
            failed,
            Some(Err(PackError::DecompressedSizeOverCap(_)))
        ));
        assert_eq!(first_failure.load(Ordering::Relaxed), 1);
        drop(in_flight);
        assert!(matches!(
            finish_pack_read(
                &[Entry::Raw(earlier), Entry::Raw(later)],
                vec![deferred, failed],
                uses,
                &budget,
                &store,
                batch
            ),
            Err(PackError::InvalidObject(KitError::InvalidObjectType(103)))
        ));
        assert_eq!(budget.used.load(Ordering::Relaxed), 0);
        assert!(!store.contains(&hash::hash(b"garbage")));
    }

    #[test]
    fn resident_cap_saturates_and_allocation_failure_is_an_error() {
        assert_eq!(resident_bytes_cap(0), 2 * MAX_RAW_OBJECT_SIZE);
        assert_eq!(
            resident_bytes_cap(MAX_RAW_OBJECT_SIZE),
            MAX_RAW_OBJECT_SIZE.saturating_mul(16)
        );
        assert_eq!(resident_bytes_cap(usize::MAX), usize::MAX);
        let budget = ResidentBudget::new(usize::MAX, None);
        assert!(matches!(
            budget.allocate(usize::MAX),
            Err(PackError::PackfileTooLarge)
        ));
        assert_eq!(budget.used.load(Ordering::Relaxed), 0);
        let _full = budget.charge(usize::MAX).unwrap();
        assert!(matches!(budget.charge(1), Err(PackError::PackfileTooLarge)));
    }

    /// Build a canonical large Blob using a tiny COPY stream without ever
    /// allocating its target in the fixture. The last byte distinguishes IDs.
    #[cfg(feature = "pack-zstd")]
    fn repeated_blob_delta(base_len: usize, target_len: usize, marker: u8) -> (Vec<u8>, Hash) {
        let prologue = crate::serialize::blob_prologue(target_len - 10).unwrap();
        let mut stream = vec![delta::STREAM_VERSION];
        stream.extend_from_slice(&u32::try_from(base_len).unwrap().to_le_bytes());
        stream.extend_from_slice(&u32::try_from(target_len).unwrap().to_le_bytes());
        stream.push(10);
        stream.extend_from_slice(&prologue);
        let mut remaining = target_len - prologue.len() - 1;
        let mut hasher = blake3::Hasher::new();
        hasher.update(&prologue);
        let block = vec![b'a'; usize::from(u16::MAX)];
        while remaining != 0 {
            let len = remaining.min(block.len());
            stream.push(0x80);
            stream.extend_from_slice(&10u32.to_le_bytes());
            stream.extend_from_slice(&u16::try_from(len).unwrap().to_le_bytes());
            hasher.update(&block[..len]);
            remaining -= len;
        }
        stream.extend_from_slice(&[1, marker]);
        hasher.update(&[marker]);
        (stream, *hasher.finalize().as_bytes())
    }

    #[test]
    #[cfg(feature = "pack-zstd")]
    fn compressed_delta_bomb_releases_targets_and_checks_cap_before_allocation() {
        const TARGET_LEN: usize = 128 * 1024 * 1024;
        let base = write_blob_via_serialize(&vec![b'a'; 64 * 1024]);
        let base_hash = hash::hash(&base);
        for consume_targets in [false, true] {
            let mut writer = PackWriter::new();
            writer.push_raw(base_hash, &base).unwrap();
            let mut expected = vec![base_hash];
            for marker in 0..3 {
                let (stream, target_hash) = repeated_blob_delta(base.len(), TARGET_LEN, marker);
                writer.push_delta(&base_hash, &stream).unwrap();
                expected.push(target_hash);
                if consume_targets {
                    // Consume each large target exactly once into a tiny
                    // object, so it is released before the next expansion.
                    let small = write_blob_via_serialize(&[marker]);
                    let mut stream = vec![delta::STREAM_VERSION];
                    stream.extend_from_slice(&u32::try_from(TARGET_LEN).unwrap().to_le_bytes());
                    stream.extend_from_slice(&u32::try_from(small.len()).unwrap().to_le_bytes());
                    stream.push(u8::try_from(small.len()).unwrap());
                    stream.extend_from_slice(&small);
                    writer.push_delta(&target_hash, &stream).unwrap();
                    expected.push(hash::hash(&small));
                }
            }
            let pack = writer.finish().unwrap();
            assert!(
                pack.len() < 2048,
                "fixture must remain a small compressed pack"
            );
            let (_dir, store) = fresh_store();
            let budget = ResidentBudget::new(resident_bytes_cap(pack.len()), None);
            let report = PackReader::read_with_budget(
                &pack,
                &store,
                MAX_TOTAL_PAYLOAD,
                &budget,
                STAGE_WINDOW,
            )
            .unwrap();
            assert_eq!(report.stored, expected);
            assert_eq!(report.raw_count, 1);
            assert_eq!(report.delta_count, if consume_targets { 6 } else { 3 });
            assert!(budget.peak.load(Ordering::Relaxed) < TARGET_LEN + 128 * 1024);
            assert!(budget.peak.load(Ordering::Relaxed) <= budget.cap);
            assert_eq!(budget.used.load(Ordering::Relaxed), 0);
            for hash in expected {
                assert!(store.contains(&hash));
            }
            // Inject a lower cap to exercise the same production admission
            // check without allocating several GiB in the test suite.
            let (_dir, store) = fresh_store();
            let budget = ResidentBudget::new(TARGET_LEN - 1, None);
            assert!(matches!(
                PackReader::read_with_budget(
                    &pack,
                    &store,
                    MAX_TOTAL_PAYLOAD,
                    &budget,
                    STAGE_WINDOW
                ),
                Err(PackError::PackfileTooLarge)
            ));
            assert!(
                budget.peak.load(Ordering::Relaxed) < 128 * 1024,
                "target allocation was not admitted"
            );
            assert_eq!(budget.used.load(Ordering::Relaxed), 0);
            assert!(!store.contains(&base_hash));
        }
    }

    #[test]
    #[cfg(feature = "pack-zstd")]
    fn compressed_raw_bomb_is_bounded_by_workers_and_retained_bases() {
        const CONTENT_LEN: usize = 4 * 1024 * 1024;
        let threads = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        let count = 8 * threads;
        let mut writer = PackWriter::new();
        let mut content = vec![b'a'; CONTENT_LEN];
        for i in 0..count {
            content[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let blob = write_blob_via_serialize(&content);
            writer.push_raw(hash::hash(&blob), &blob).unwrap();
        }
        let pack = writer.finish().unwrap();
        assert!(pack.len() < count * 1024);
        let (_dir, store) = fresh_store();
        let budget = ResidentBudget::new(resident_bytes_cap(pack.len()), None);
        let report =
            PackReader::read_with_budget(&pack, &store, MAX_TOTAL_PAYLOAD, &budget, STAGE_WINDOW)
                .unwrap();
        assert_eq!(report.raw_count as usize, count);
        assert!(budget.peak.load(Ordering::Relaxed) <= threads * (CONTENT_LEN + 10));
        assert!(budget.peak.load(Ordering::Relaxed) <= budget.cap);
        assert_eq!(budget.used.load(Ordering::Relaxed), 0);
        let (_dir, store) = fresh_store();
        let budget = ResidentBudget::new(CONTENT_LEN - 1, None);
        assert!(matches!(
            PackReader::read_with_budget(&pack, &store, MAX_TOTAL_PAYLOAD, &budget, STAGE_WINDOW),
            Err(PackError::PackfileTooLarge)
        ));
        assert_eq!(
            budget.peak.load(Ordering::Relaxed),
            0,
            "zstd claim must be rejected before allocation"
        );
        assert_eq!(budget.used.load(Ordering::Relaxed), 0);
    }

    /// Copy of the parent reader's ownership/ordering algorithm, deliberately
    /// simple and unbounded; used only with small equivalence fixtures.
    fn parent_reader(pack: &[u8], store: &ObjectStore) -> Result<UnpackReport, PackError> {
        let entries: Vec<_> = PackEntries::new(pack)?.collect::<Result<_, _>>()?;
        let batch = store.batch();
        let mut in_pack: std::collections::HashMap<Hash, Cow<'_, [u8]>> =
            std::collections::HashMap::new();
        let mut report = UnpackReport::default();
        for entry in entries {
            let (bytes, delta_base) = match entry {
                PackEntry::Raw { bytes } => (bytes, None),
                PackEntry::Delta { base, stream } => {
                    if let std::collections::hash_map::Entry::Vacant(entry) = in_pack.entry(base) {
                        if !store.contains(&base) {
                            return Err(PackError::DeltaBaseMissing(hash::to_hex(&base)));
                        }
                        let bytes = store.read(&base)?;
                        validate_storable_object(&bytes)?;
                        entry.insert(Cow::Owned(bytes));
                    }
                    validate_delta_result_size(&stream)?;
                    (
                        Cow::Owned(delta::decode(in_pack[&base].as_ref(), &stream)?),
                        Some(base),
                    )
                }
            };
            let obj = validate_storable_object(&bytes)?;
            let hash = crate::object::id_from_object(&obj, &bytes);
            batch.write_prehashed(hash, &[bytes.as_ref()])?;
            in_pack.insert(hash, bytes);
            if let Some(base) = delta_base {
                report.delta_count += 1;
                report.deltas.push((hash, base));
            } else {
                report.raw_count += 1;
            }
            report.stored.push(hash);
        }
        batch.commit()?;
        Ok(report)
    }

    #[test]
    fn retention_matches_parent_for_chains_duplicates_and_shared_bases() {
        let raw_base = write_blob_via_serialize(&vec![b'a'; 1024]);
        let first_target = write_blob_via_serialize(&vec![b'b'; 1024]);
        let second_target = write_blob_via_serialize(&vec![b'c'; 1024]);
        let shared_target = write_blob_via_serialize(&vec![b'd'; 1024]);
        let external = write_blob_via_serialize(b"external base");
        let object_hash = |bytes: &[u8]| hash::hash(bytes);
        let mut writer = PackWriter::new();
        writer.push_raw(object_hash(&raw_base), &raw_base).unwrap();
        writer
            .push_delta(
                &object_hash(&raw_base),
                &delta::encode(&raw_base, &first_target).unwrap(),
            )
            .unwrap();
        writer
            .push_delta(
                &object_hash(&raw_base),
                &delta::encode(&raw_base, &second_target).unwrap(),
            )
            .unwrap();
        writer
            .push_delta(
                &object_hash(&first_target),
                &delta::encode(&first_target, &shared_target).unwrap(),
            )
            .unwrap();
        // Raw duplicate after raw_base's final delta use must not re-retain raw_base.
        writer.push_raw(object_hash(&raw_base), &raw_base).unwrap();
        // Duplicate delta targets and identity targets share raw_base single key.
        writer
            .push_delta(
                &object_hash(&second_target),
                &delta::encode(&second_target, &shared_target).unwrap(),
            )
            .unwrap();
        writer
            .push_delta(
                &object_hash(&shared_target),
                &delta::encode(&shared_target, &shared_target).unwrap(),
            )
            .unwrap();
        writer
            .push_delta(
                &object_hash(&shared_target),
                &delta::encode(&shared_target, &first_target).unwrap(),
            )
            .unwrap();
        writer
            .push_delta(
                &object_hash(&external),
                &delta::encode(&external, &raw_base).unwrap(),
            )
            .unwrap();
        writer
            .push_delta(
                &object_hash(&external),
                &delta::encode(&external, &second_target).unwrap(),
            )
            .unwrap();
        let pack = writer.finish().unwrap();
        let (_old_dir, old_store) = fresh_store();
        let (_new_dir, new_store) = fresh_store();
        old_store.write(&external).unwrap();
        new_store.write(&external).unwrap();
        let old = parent_reader(&pack, &old_store).unwrap();
        let budget = ResidentBudget::new(resident_bytes_cap(pack.len()), None);
        let new = PackReader::read_with_budget(
            &pack,
            &new_store,
            MAX_TOTAL_PAYLOAD,
            &budget,
            STAGE_WINDOW,
        )
        .unwrap();
        assert_eq!(new, old);
        assert_eq!(new.stored.len(), 10);
        assert_eq!(new_store.read_call_count(), 1);
        assert_eq!(budget.used.load(Ordering::Relaxed), 0);
        for bytes in [
            raw_base,
            first_target,
            second_target,
            shared_target,
            external,
        ] {
            assert_eq!(
                new_store.read(&object_hash(&bytes)).unwrap(),
                old_store.read(&object_hash(&bytes)).unwrap()
            );
        }
    }

    #[test]
    fn store_base_is_charged_once_and_released_on_last_use() {
        let (_dir, store) = fresh_store();
        let base = write_blob_via_serialize(b"external base payload");
        let target = write_blob_via_serialize(b"target payload");
        let base_hash = store.write(&base).unwrap();
        let target_hash = hash::hash(&target);
        let stream = delta::encode(&base, &target).unwrap();
        let budget = ResidentBudget::new(base.len() + target.len(), None);
        let batch = store.batch();
        let mut in_pack = std::collections::HashMap::new();
        let mut uses = std::collections::HashMap::from([(
            base_hash,
            BaseUses {
                remaining: 2,
                last_position: 1,
            },
        )]);
        for remaining in [1, 0] {
            assert_eq!(
                stage_delta_target(
                    &mut &store,
                    (&batch, 0),
                    &mut in_pack,
                    &mut uses,
                    &budget,
                    base_hash,
                    &stream
                )
                .unwrap()
                .hash,
                target_hash
            );
            assert_eq!(uses[&base_hash].remaining, remaining);
            assert_eq!(in_pack.contains_key(&base_hash), remaining != 0);
            assert!(!in_pack.contains_key(&target_hash));
            assert_eq!(
                budget.used.load(Ordering::Relaxed),
                if remaining == 0 { 0 } else { base.len() }
            );
        }
        assert_eq!(store.read_call_count(), 1);
        assert_eq!(budget.peak.load(Ordering::Relaxed), budget.cap);
        // An insufficient base budget fails inside the store allocator,
        // before any buffer exists, and leaves the cache empty.
        drop(in_pack);
        let budget = ResidentBudget::new(base.len() - 1, None);
        let mut in_pack = std::collections::HashMap::new();
        let mut uses = std::collections::HashMap::from([(
            base_hash,
            BaseUses {
                remaining: 1,
                last_position: 0,
            },
        )]);
        assert!(matches!(
            stage_delta_target(
                &mut &store,
                (&batch, 0),
                &mut in_pack,
                &mut uses,
                &budget,
                base_hash,
                &stream
            ),
            Err(PackError::PackfileTooLarge)
        ));
        assert!(in_pack.is_empty());
        assert_eq!(budget.peak.load(Ordering::Relaxed), 0);
    }

    #[test]
    #[cfg(feature = "pack-zstd")]
    fn retained_compressed_raw_bases_share_the_resident_cap() {
        let first = write_blob_via_serialize(&vec![b'a'; 1024 * 1024]);
        let second = write_blob_via_serialize(&vec![b'b'; 1024 * 1024]);
        let mut writer = PackWriter::new();
        for bytes in [&first, &second] {
            writer.push_raw(hash::hash(bytes), bytes).unwrap();
        }
        for bytes in [&first, &second] {
            writer
                .push_delta(&hash::hash(bytes), &delta::encode(bytes, bytes).unwrap())
                .unwrap();
        }
        let pack = writer.finish().unwrap();
        let (_dir, store) = fresh_store();
        let budget = ResidentBudget::new(first.len() + second.len() - 1, None);
        assert!(matches!(
            PackReader::read_with_budget(&pack, &store, MAX_TOTAL_PAYLOAD, &budget, STAGE_WINDOW),
            Err(PackError::PackfileTooLarge)
        ));
        assert_eq!(budget.peak.load(Ordering::Relaxed), first.len());
        assert_eq!(budget.used.load(Ordering::Relaxed), 0);
        assert!(!store.contains(&hash::hash(&first)));
        assert!(!store.contains(&hash::hash(&second)));
    }

    #[test]
    #[ignore = "decodes more than 200 MiB; run in the serial ignored-lane"]
    #[cfg(feature = "pack-zstd")]
    fn large_mixed_pack_decodes_under_production_resident_cap() {
        const GROUPS: u32 = 13;
        const RAW_LEN: usize = 16 * 1024 * 1024;
        const COMPRESSED_LEN: usize = 4 * 1024 * 1024;
        let started = std::time::Instant::now();
        let mut writer = PackWriter::new();
        let mut expected = Vec::new();
        // Model transfer-planner order: each raw base is immediately
        // followed by its delta, alternating binary and text-like files.
        for group in 0..GROUPS {
            for content in [
                incompressible_bytes(0xA000_0000 + u64::from(group), RAW_LEN),
                vec![u8::try_from(group).unwrap(); COMPRESSED_LEN],
            ] {
                let base = write_blob_via_serialize(&content);
                let base_hash = hash::hash(&base);
                writer.push_raw(base_hash, &base).unwrap();
                expected.push(base_hash);
                let mut target = base.clone();
                *target.last_mut().unwrap() ^= 0x80;
                let target_hash = hash::hash(&target);
                writer
                    .push_delta(&base_hash, &delta::encode(&base, &target).unwrap())
                    .unwrap();
                expected.push(target_hash);
            }
        }
        let pack = writer.finish().unwrap();
        // Require at least 200 MiB on the wire as well as reconstructed
        // content; highly compressed entries cannot satisfy this by claim.
        assert!(pack.len() >= 200 * 1024 * 1024);
        let mut parser = PackEntries::new(&pack).unwrap();
        let (mut raw, mut zstd, mut deltas) = (0, 0, 0);
        for _ in 0..parser.entry_count() {
            match parser.next_encoded_entry().unwrap() {
                Entry::Raw(EncodedPayload::Plain(_)) => raw += 1,
                Entry::Raw(EncodedPayload::Zstd(_)) => zstd += 1,
                Entry::Delta { .. } => deltas += 1,
            }
        }
        assert_eq!((raw, zstd, deltas), (GROUPS, GROUPS, 2 * GROUPS));
        let (_dir, store) = fresh_store();
        let budget = ResidentBudget::new(resident_bytes_cap(pack.len()), None);
        let report =
            PackReader::read_with_budget(&pack, &store, MAX_TOTAL_PAYLOAD, &budget, STAGE_WINDOW)
                .unwrap();
        assert_eq!(report.raw_count, 2 * GROUPS);
        assert_eq!(report.delta_count, 2 * GROUPS);
        assert_eq!(report.stored, expected);
        assert_eq!(budget.used.load(Ordering::Relaxed), 0);
        assert!(budget.peak.load(Ordering::Relaxed) <= budget.cap);
        // Verify every stored object through the real store identity check.
        for id in report.stored {
            store.read(&id).unwrap();
        }
        eprintln!(
            "large mixed pack: {} wire bytes, {} peak owned bytes, {:?}",
            pack.len(),
            budget.peak.load(Ordering::Relaxed),
            started.elapsed()
        );
    }

    #[test]
    fn empty_pack_is_44_bytes() {
        let pack = PackWriter::new().finish().unwrap();
        assert_eq!(pack.len(), HEADER_LEN + TRAILER_LEN);
        assert_eq!(&pack[..4], MAGIC);
        assert_eq!(u32::from_le_bytes(pack[4..8].try_into().unwrap()), VERSION);
        assert_eq!(
            u32::from_le_bytes(
                pack[ENTRY_COUNT_OFFSET..ENTRY_COUNT_OFFSET + 4]
                    .try_into()
                    .unwrap()
            ),
            0
        );

        let (_dir, store) = fresh_store();
        let report = PackReader::read(&pack, &store).unwrap();
        assert_eq!(report.raw_count, 0);
        assert_eq!(report.delta_count, 0);
        assert!(report.stored.is_empty());
    }

    #[test]
    fn unpack_writes_objects_via_single_batch_flush() {
        // clone/fetch receive N objects per pack; durability must cost
        // O(1) full flushes per pack, not O(N).
        use crate::batch::testing::{Ev, RecordingSyncer};
        use std::sync::Arc;

        let mut w = PackWriter::new();
        let mut blobs = Vec::new();
        for i in 0u32..30 {
            let blob = write_blob_via_serialize(format!("pack object {i}").as_bytes());
            w.push_raw(hash::hash(&blob), &blob).unwrap();
            blobs.push(blob);
        }
        let pack = w.finish().unwrap();

        let (_dir, mut store) = fresh_store();
        let rec = Arc::new(RecordingSyncer::default());
        store.set_syncer(rec.clone());

        let report = PackReader::read(&pack, &store).unwrap();
        assert_eq!(report.raw_count, 30);

        let fulls = rec
            .events()
            .iter()
            .filter(|e| matches!(e, Ev::Full(_)))
            .count();
        assert_eq!(
            fulls, 2,
            "unpack flush cost must be constant, not O(objects)"
        );
        for blob in &blobs {
            assert_eq!(store.read(&hash::hash(blob)).unwrap(), *blob);
        }
    }

    fn tiny_blob_pack(count: u32) -> (Vec<u8>, Vec<Hash>) {
        let mut w = PackWriter::new_raw_only();
        let mut ids = Vec::new();
        for i in 0..count {
            let blob = write_blob_via_serialize(&i.to_le_bytes());
            let id = hash::hash(&blob);
            w.push_raw(id, &blob).unwrap();
            ids.push(id);
        }
        (w.finish().unwrap(), ids)
    }

    #[test]
    fn unpack_commits_one_batch_per_window() {
        use crate::batch::testing::{Ev, RecordingSyncer};
        use std::sync::Arc;

        let (pack, ids) = tiny_blob_pack(30);
        let (_dir, mut store) = fresh_store();
        let rec = Arc::new(RecordingSyncer::default());
        store.set_syncer(rec.clone());

        let budget = ResidentBudget::new(resident_bytes_cap(pack.len()), None);
        let report =
            PackReader::read_with_budget(&pack, &store, MAX_TOTAL_PAYLOAD, &budget, 7).unwrap();

        // 30 entries in windows of 7 make five batches of two flushes each.
        let fulls = rec
            .events()
            .iter()
            .filter(|e| matches!(e, Ev::Full(_)))
            .count();
        assert_eq!(fulls, 10);
        assert_eq!(report.stored, ids);
        for id in &ids {
            assert!(store.contains(id));
        }
    }

    #[test]
    fn delta_resolves_its_base_across_a_window_boundary() {
        let base = write_blob_via_serialize(b"base object that a later window needs");
        let mut target = base.clone();
        *target.last_mut().unwrap() ^= 0x01;
        let mut w = PackWriter::new();
        w.push_raw(hash::hash(&base), &base).unwrap();
        for i in 0u32..5 {
            let filler = write_blob_via_serialize(&i.to_le_bytes());
            w.push_raw(hash::hash(&filler), &filler).unwrap();
        }
        w.push_delta(&hash::hash(&base), &delta::encode(&base, &target).unwrap())
            .unwrap();
        let pack = w.finish().unwrap();

        let (_dir, store) = fresh_store();
        let budget = ResidentBudget::new(resident_bytes_cap(pack.len()), None);
        let report =
            PackReader::read_with_budget(&pack, &store, MAX_TOTAL_PAYLOAD, &budget, 2).unwrap();
        assert_eq!(report.raw_count, 6);
        assert_eq!(report.delta_count, 1);
        assert_eq!(store.read(&hash::hash(&target)).unwrap(), target);
    }

    #[test]
    fn the_most_entries_a_writer_seals_leave_room_for_the_largest_object() {
        let floor = resident_bytes_cap(0);
        let budget = || ResidentBudget::new(floor, None).with_entry_cost(PACK_ENTRY_RESIDENT_COST);
        assert_eq!(MAX_WRITE_ENTRIES, 1_198_372);
        // The bookkeeping of a full pack uses half the floor, and an object of
        // the largest size still fits beside it.
        let full = budget();
        full.reserve_entries(MAX_WRITE_ENTRIES).unwrap();
        full.charge(MAX_RAW_OBJECT_SIZE).unwrap();
        // One entry more than the floor holds is refused outright.
        let max_entries_at_floor = floor / PACK_ENTRY_RESIDENT_COST;
        budget().reserve_entries(max_entries_at_floor).unwrap();
        assert!(matches!(
            budget().reserve_entries(max_entries_at_floor + 1),
            Err(PackError::PackfileTooLarge)
        ));
        assert!(MAX_WRITE_ENTRIES <= MAX_ENTRIES as usize);
    }

    /// The header of a delta stream: enough for a writer to count what a
    /// reader decodes and holds.
    fn header_stream(base_len: u32, result_len: u32) -> Vec<u8> {
        let mut stream = vec![delta::STREAM_VERSION];
        stream.extend_from_slice(&base_len.to_le_bytes());
        stream.extend_from_slice(&result_len.to_le_bytes());
        stream
    }

    fn fill(entries: usize, decoded: u64, longest: u64) -> PackFill {
        PackFill {
            entries,
            payload: 0,
            decoded,
            held: 0,
            longest,
        }
    }

    fn seals(fill: PackFill, add: Incoming) -> bool {
        fill.seals_before(add, u64::MAX, PACK_BODY_LIMIT, usize::MAX)
    }

    #[test]
    fn a_fill_seals_where_the_default_reader_stops() {
        let budget = DecodeLimits::default().max_decoded_bytes;
        // Compressed content and delta results count against the default
        // limit of a reader, not the larger cap of a pack read.
        assert!(!seals(fill(1, budget - 1, 0), Incoming::raw(0, 1)));
        assert!(seals(fill(1, budget - 1, 0), Incoming::raw(0, 2)));
        assert!(budget < MIN_TOTAL_DECODED);
        // A raw entry stored plain decodes to nothing.
        assert!(!seals(fill(1, budget, 0), Incoming::raw(0, 0)));
        // One entry over the budget lands alone in its pack.
        assert!(!seals(fill(0, 0, 0), Incoming::raw(0, budget + 1)));
    }

    #[test]
    fn a_fill_counts_the_longest_delta_base_beside_the_decoded_bytes() {
        let budget = DecodeLimits::default().max_decoded_bytes;
        let delta = |base_len, result_len| {
            Incoming::delta(0, &header_stream(base_len, result_len), false, 0)
        };
        // The base of the entry counts, and so does the longest base so far.
        assert!(!seals(fill(1, budget - 1000, 0), delta(600, 400)));
        assert!(seals(fill(1, budget - 1000, 0), delta(601, 400)));
        assert!(!seals(fill(1, budget - 1000, 600), delta(100, 400)));
        assert!(seals(fill(1, budget - 1000, 601), delta(100, 400)));
        // Bases of different deltas do not add up.
        let mut f = fill(0, 0, 0);
        for _ in 0..4 {
            assert!(!seals(f, delta(300, 10)));
            f = f.with(delta(300, 10));
        }
        assert_eq!((f.decoded, f.held, f.longest), (40, 0, 300));
        // A delta that brings back a base other bases followed adds the base
        // to the bases held across others, beside the longest base.
        let returns = |held| Incoming::delta(0, &header_stream(100, 400), false, held);
        assert!(!seals(fill(1, budget - 1000, 500), returns(100)));
        assert!(seals(fill(1, budget - 1000, 501), returns(100)));
        let f = fill(1, 0, 0).with(returns(100));
        assert_eq!((f.decoded, f.held, f.longest), (400, 100, 100));
        let room = u32::try_from(budget - 600).unwrap();
        assert!(!seals(f, delta(0, room)));
        assert!(seals(f, delta(0, room + 1)));
    }

    #[test]
    fn a_delta_fits_a_reader_that_charges_its_result_stream_and_base() {
        let stream = header_stream(300, 400);
        // A reader charges the result, the stream and the base.
        let need = 400 + stream.len() as u64 + 300;
        assert!(delta_fits_within(&stream, need));
        assert!(!delta_fits_within(&stream, need - 1));
        // A stream too short to carry its lengths never fits.
        assert!(!delta_fits_reader(&[delta::STREAM_VERSION, 0, 0, 0]));
        assert!(delta_fits_reader(&stream));
    }

    #[test]
    fn the_writer_tracks_the_bases_a_reader_holds() {
        let a = hash::hash(b"a");
        let b = hash::hash(b"b");
        let c = hash::hash(b"c");
        let mut w = PackWriter::new();
        let push = |w: &mut PackWriter, base: &Hash, base_len| {
            let stream = header_stream(base_len, 1);
            let held = w.newly_held(base);
            w.push_delta(base, &stream).unwrap();
            held
        };
        assert_eq!(w.peak_resident_bases(), 0);
        // Deltas of one base next to each other hold that base once, and a
        // reader holds one base at a time.
        assert_eq!(push(&mut w, &a, 100), 0);
        assert_eq!(push(&mut w, &a, 100), 0);
        assert_eq!(push(&mut w, &b, 300), 0);
        assert_eq!(push(&mut w, &c, 200), 0);
        assert_eq!(w.peak_resident_bases(), 300);
        assert_eq!(w.newly_held(&c), 0);
        // Returning to a base after others holds it across them.
        assert_eq!(w.newly_held(&a), 100);
        assert_eq!(w.newly_held(&b), 300);
        assert_eq!(push(&mut w, &a, 100), 100);
        // The reader holds a from the first delta to this one, so it holds a
        // and b together, and a and c.
        assert_eq!(w.peak_resident_bases(), 100 + 300);
        // The base is held once, however often it returns: it is the last
        // base now, so it adds nothing.
        assert_eq!(w.newly_held(&a), 0);
        assert_eq!(push(&mut w, &b, 300), 300);
        assert_eq!(push(&mut w, &a, 100), 0);
        // a spans every delta, b the deltas 2 to 5, and c the delta 3 inside
        // it: all three are held at delta 3.
        assert_eq!(w.peak_resident_bases(), 100 + 300 + 200);
    }

    /// The peak of the bases a reader holds is the largest sum over the spans
    /// that cover one delta, not the sum of every base that returns.
    #[test]
    fn the_peak_of_held_bases_follows_where_the_spans_lie() {
        let [a, b, c, d] = [b"a", b"b", b"c", b"d"].map(|name| hash::hash(name));
        let mut writer = PackWriter::new();
        // a spans the deltas 0 to 2, with b inside it, and c spans 3 to 5,
        // with d inside it. The spans never overlap.
        for (base, len) in [(a, 100), (b, 10), (a, 100), (c, 200), (d, 20), (c, 200)] {
            writer.push_delta(&base, &header_stream(len, 1)).unwrap();
        }
        assert_eq!(writer.peak_resident_bases(), 220);
        // The bound the fill keeps adds every base held across others, so it
        // is never below the peak. Here it is above.
        let fill = PackFill::of(&writer);
        assert_eq!((fill.held, fill.longest), (300, 200));
        assert!(fill.held + fill.longest > writer.peak_resident_bases());
        // A base that spans both pairs holds them together.
        writer.push_delta(&a, &header_stream(100, 1)).unwrap();
        assert_eq!(writer.peak_resident_bases(), 100 + 200 + 20);
    }

    /// A frame is kept only when its length and the prefix are strictly under
    /// the data, whatever the ratio.
    #[cfg(feature = "pack-zstd")]
    #[test]
    fn a_frame_is_kept_when_the_prefix_and_frame_are_strictly_under_the_data() {
        let noise = |len: usize, seed: u64| {
            let mut state = seed | 1;
            (0..len)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state.to_le_bytes()[0]
                })
                .collect::<Vec<u8>>()
        };
        let frame_len = |data: &[u8]| {
            ZSTD_COMPRESSOR
                .with(|c| c.borrow_mut().compress(data))
                .unwrap()
                .len()
        };
        // Data that compresses to about half is kept: the prefix adds to the
        // frame, it does not multiply it.
        let mut half = noise(2048, 7);
        half.extend(vec![0; 2048]);
        assert!(frame_len(&half) * 4 > half.len());
        assert!(maybe_compress_within(&half, 0, u64::MAX).is_some());
        // Data whose frame and prefix just fill it is not kept; one byte less
        // is.
        let mut equal = 0;
        for plain in 40..100 {
            for zeros in 20..160 {
                let mut data = noise(plain, 11);
                data.extend(vec![0; zeros]);
                let kept = maybe_compress_within(&data, 0, u64::MAX).is_some();
                let total = ZSTD_LEN_PREFIX + frame_len(&data);
                assert_eq!(kept, data.len() >= MIN_COMPRESS_LEN && total < data.len());
                equal += usize::from(total == data.len() && data.len() >= MIN_COMPRESS_LEN);
            }
        }
        assert!(equal > 0, "no data filled exactly");
    }

    #[test]
    fn the_estimate_fill_matches_the_fill_of_a_writer() {
        let a = hash::hash(b"a");
        let mut w = PackWriter::new();
        let mut f = PackFill::default();
        for result in [10, 20] {
            let stream = header_stream(500, result);
            let add = Incoming::delta(
                (hash::HASH_LEN + stream.len()) as u64,
                &stream,
                false,
                w.newly_held(&a),
            );
            f = f.with(add);
            w.push_delta(&a, &stream).unwrap();
        }
        let of_writer = PackFill::of(&w);
        assert_eq!((f.entries(), PackFill::default().entries()), (2, 0));
        assert_eq!(
            (f.entries, f.payload, f.decoded, f.held, f.longest),
            (
                of_writer.entries,
                of_writer.payload,
                of_writer.decoded,
                of_writer.held,
                of_writer.longest
            )
        );
    }

    /// A pack the fill lets a writer seal decodes under the budget it was
    /// sealed for, whatever the order of the deltas and whatever the number of
    /// bases. The reader here is `decode_entries_with`, the one that
    /// `DecodeLimits` bounds.
    #[test]
    fn packs_sealed_under_a_budget_decode_under_it_in_any_delta_order() {
        use std::collections::HashMap;

        struct Bases(HashMap<Hash, Vec<u8>>);
        impl DeltaBaseSource for Bases {
            fn base(&mut self, id: &Hash) -> Result<Option<Vec<u8>>, PackError> {
                Ok(self.0.get(id).cloned())
            }
        }

        const BUDGET: u64 = 40 * 1024;
        let mut state = 0x2545_F491_4F6C_DD1D_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        // Sixteen bases of 1 to 6 KiB, and four edited targets of each.
        let mut bases = HashMap::new();
        let mut deltas: Vec<(Hash, Vec<u8>)> = Vec::new();
        for _ in 0..16 {
            let len = 1024 + (next() % 5120) as usize;
            let content = incompressible_bytes(next(), len);
            let base = write_blob_via_serialize(&content);
            let base_id = hash::hash(&base);
            bases.insert(base_id, base.clone());
            for edit in 0..4_usize {
                let mut changed = content.clone();
                changed[len / 2 + edit] ^= 0xFF;
                let target = write_blob_via_serialize(&changed);
                deltas.push((base_id, delta::encode(&base, &target).unwrap()));
            }
        }
        let mut sealed_packs = 0;
        for shuffled in [false, true] {
            let mut order = deltas.clone();
            if shuffled {
                for i in (1..order.len()).rev() {
                    order.swap(i, usize::try_from(next() % (i as u64 + 1)).unwrap());
                }
            } else {
                order.sort_by_key(|(base, _)| *base);
            }
            let mut packs = Vec::new();
            let mut w = PackWriter::new();
            for (base, stream) in order {
                let entry = PackWriter::prepare_delta(base, stream);
                if PackFill::of(&w).seals_within(
                    entry.incoming(&w),
                    u64::MAX,
                    PACK_BODY_LIMIT,
                    usize::MAX,
                    BUDGET,
                ) {
                    packs.push(std::mem::take(&mut w).finish().unwrap());
                }
                w.push_prepared_delta(entry).unwrap();
            }
            packs.push(w.finish().unwrap());
            for pack in &packs {
                let limits = DecodeLimits::default().with_max_decoded_bytes(BUDGET);
                let mut source = Bases(bases.clone());
                decode_entries_with(pack, &mut source, limits, |_| Ok(()))
                    .expect("a sealed pack decodes under its budget");
            }
            sealed_packs += packs.len();
            // Grouped by base, the 64 deltas make few packs; shuffled, they
            // make more, since every base that comes back is held across the
            // deltas between.
            if !shuffled {
                assert!(packs.len() < 12, "{} packs", packs.len());
            }
        }
        assert!(sealed_packs > 4);
    }

    #[test]
    fn a_fill_seals_on_each_reader_limit_and_never_when_empty() {
        let fill = |entries, payload| PackFill {
            entries,
            payload,
            decoded: 0,
            held: 0,
            longest: 0,
        };
        let seals = |fill: PackFill, bound, payload_cap, max_pack_bytes, max_entries| {
            fill.seals_before(
                Incoming::raw(bound, 0),
                payload_cap,
                max_pack_bytes,
                max_entries,
            )
        };
        // An empty pack takes any entry.
        assert!(!seals(fill(0, 0), u64::MAX, 1, 1, 1));
        // Entry bound: the caller's, and never above the writer's.
        let body = PACK_BODY_LIMIT;
        assert!(seals(fill(3, 0), 0, u64::MAX, body, 3));
        assert!(!seals(fill(2, 0), 0, u64::MAX, body, 3));
        assert!(!seals(
            fill(MAX_WRITE_ENTRIES - 1, 0),
            0,
            u64::MAX,
            body,
            usize::MAX
        ));
        assert!(seals(
            fill(MAX_WRITE_ENTRIES, 0),
            0,
            u64::MAX,
            body,
            usize::MAX
        ));
        // Payload cap.
        assert!(!seals(fill(1, 10), 5, 15, body, usize::MAX));
        assert!(seals(fill(1, 10), 6, 15, body, usize::MAX));
        // The pack's length, header, trailer and frames included.
        let room = serialized_bound(0, 2);
        assert!(!seals(fill(1, 10), 5, u64::MAX, room + 15, usize::MAX));
        assert!(seals(fill(1, 10), 6, u64::MAX, room + 15, usize::MAX));
        assert!(!seals(fill(1, 0), body - room, u64::MAX, body, usize::MAX));
        assert!(seals(
            fill(1, 0),
            body - room + 1,
            u64::MAX,
            body,
            usize::MAX
        ));
    }

    #[test]
    fn a_delta_decodes_to_its_result_and_a_compressed_one_also_to_its_stream() {
        let base = write_blob_via_serialize(&vec![b'a'; 4096]);
        let mut content = vec![b'a'; 4096];
        content[0] = b'b';
        let target = write_blob_via_serialize(&content);
        let stream = delta::encode(&base, &target).unwrap();
        let result = target.len() as u64;
        assert_eq!(delta_decoded_len(&stream, false), result);
        assert_eq!(
            delta_decoded_len(&stream, true),
            result + stream.len() as u64
        );
        // A stream that cannot carry its result length counts as the largest object.
        assert_eq!(delta_decoded_len(&[], false), MAX_RAW_OBJECT_SIZE as u64);
        assert_eq!(delta_decoded_len(&[], true), MAX_RAW_OBJECT_SIZE as u64);
    }

    #[test]
    #[cfg(feature = "pack-zstd")]
    fn the_writer_counts_the_bytes_a_reader_decodes() {
        let stored = write_blob_via_serialize(&incompressible_bytes(7, 4096));
        let squeezed = write_blob_via_serialize(&compressible_bytes(4096));
        let mut w = PackWriter::new();
        // A stored raw entry decodes to nothing, a compressed one to its length.
        w.push_raw(hash::hash(&stored), &stored).unwrap();
        assert_eq!(w.total_decoded(), 0);
        w.push_raw(hash::hash(&squeezed), &squeezed).unwrap();
        assert_eq!(w.total_decoded(), squeezed.len() as u64);
        let before = w.total_decoded();
        let prepared = PackWriter::prepare_raw(hash::hash(&squeezed), squeezed.clone());
        assert_eq!(prepared.decoded_len(), squeezed.len() as u64);
        w.push_prepared_raw(prepared).unwrap();
        assert_eq!(w.total_decoded(), before + squeezed.len() as u64);
        let prepared = PackWriter::prepare_raw(hash::hash(&stored), stored.clone());
        assert_eq!(prepared.decoded_len(), 0);

        // A delta adds its result, and its stream too when it is compressed.
        let mut content = compressible_bytes(4096);
        content[0] = 0x43;
        let target = write_blob_via_serialize(&content);
        let stream = delta::encode(&squeezed, &target).unwrap();
        let compressed = maybe_compress(&stream, DELTA_BASE_LEN).is_some();
        let expected = delta_decoded_len(&stream, compressed);
        let before = w.total_decoded();
        let prepared = PackWriter::prepare_delta(hash::hash(&squeezed), stream.clone());
        assert_eq!(prepared.decoded_len(), expected);
        w.push_prepared_delta(prepared).unwrap();
        assert_eq!(w.total_decoded(), before + expected);
        let before = w.total_decoded();
        w.push_delta(&hash::hash(&squeezed), &stream).unwrap();
        assert_eq!(w.total_decoded(), before + expected);
    }

    #[test]
    fn the_serialized_bound_is_the_length_of_a_pack_of_stored_entries() {
        assert_eq!(serialized_bound(0, 0), 44);
        assert_eq!(serialized_bound(100, 3), 100 + 3 * 5 + 44);
        let (pack, _) = tiny_blob_pack(7);
        let mut w = PackWriter::new_raw_only();
        for i in 0..7_u32 {
            let blob = write_blob_via_serialize(&i.to_le_bytes());
            w.push_raw(hash::hash(&blob), &blob).unwrap();
        }
        assert_eq!(w.serialized_len(), pack.len());
        assert_eq!(
            serialized_bound(w.total_payload(), w.entry_count()),
            pack.len() as u64
        );
        assert_eq!(PackFill::of(&w).serialized_bound(), pack.len() as u64);
    }

    #[test]
    fn a_finished_pack_is_within_the_read_limits_up_to_each_limit() {
        let budget = DecodeLimits::default().max_decoded_bytes;
        let over = |len, decoded, bases, entries| match within_read_limits(
            len,
            decoded,
            bases,
            entries,
            PACK_BODY_LIMIT,
        ) {
            Ok(()) => None,
            Err(PackError::OverReadLimit(limit)) => Some(limit),
            Err(other) => panic!("{other}"),
        };
        assert_eq!(over(100, budget, 0, MAX_WRITE_ENTRIES), None);
        assert_eq!(over(100, budget + 1, 0, 1), Some(ReadLimit::DecodedBytes));
        // The bases a reader holds count beside the decoded bytes.
        assert_eq!(over(100, budget - 7, 7, 1), None);
        assert_eq!(over(100, budget - 7, 8, 1), Some(ReadLimit::DecodedBytes));
        assert_eq!(
            over(100, 0, 0, MAX_WRITE_ENTRIES + 1),
            Some(ReadLimit::Entries)
        );
        // A longer pack decodes no more: the default reader's budget does not
        // follow the length.
        assert_eq!(
            over(1 << 30, budget + 1, 0, 1),
            Some(ReadLimit::DecodedBytes)
        );
        #[cfg(target_pointer_width = "64")]
        {
            let limit = usize::try_from(PACK_BODY_LIMIT).unwrap();
            assert_eq!(over(limit, 0, 0, 1), None);
            assert_eq!(
                over(limit + 1, 0, 0, 1),
                Some(ReadLimit::BodyLimit(PACK_BODY_LIMIT))
            );
        }
        // Each error names its limit.
        for (limit, text) in [
            (ReadLimit::BodyLimit(7), "the 7-byte body limit"),
            (ReadLimit::DecodedBytes, "decoded-byte budget"),
            (ReadLimit::Entries, "entries"),
        ] {
            assert!(PackError::OverReadLimit(limit).to_string().contains(text));
        }
    }

    /// A rewrite counts the bases a reader holds at once by where the deltas
    /// lie, so it takes a pack whose big bases never overlap that the bound of
    /// a writer that seals as it goes would refuse.
    #[test]
    fn a_rewritten_pack_is_judged_by_the_peak_of_its_held_bases() {
        let budget = DecodeLimits::default().max_decoded_bytes;
        let big = u32::try_from(budget / 4).unwrap();
        let names = [b"a", b"b", b"c", b"d", b"e", b"f"].map(|name| hash::hash(name));
        let mut w = PackWriter::new();
        // Three big bases, each held across a small one and never with
        // another big base.
        for pair in names.chunks(2) {
            for (base, len) in [(pair[0], big), (pair[1], 1), (pair[0], big)] {
                w.push_delta(&base, &header_stream(len, 1)).unwrap();
            }
        }
        let fill = PackFill::of(&w);
        let bound = fill.held + fill.longest;
        let peak = w.peak_resident_bases();
        assert_eq!((bound, peak), (4 * u64::from(big), u64::from(big) + 1));
        let entries = w.entry_count();
        let decoded = w.total_decoded();
        assert!(matches!(
            within_read_limits(100, decoded, bound, entries, PACK_BODY_LIMIT),
            Err(PackError::OverReadLimit(ReadLimit::DecodedBytes))
        ));
        assert!(within_read_limits(100, decoded, peak, entries, PACK_BODY_LIMIT).is_ok());
    }

    #[test]
    fn many_tiny_entries_are_charged_before_any_is_allocated() {
        const COUNT: u32 = 200;
        let (pack, ids) = tiny_blob_pack(COUNT);
        let charge = COUNT as usize * PACK_ENTRY_RESIDENT_COST;

        let (_dir, store) = fresh_store();
        let budget =
            ResidentBudget::new(charge - 1, None).with_entry_cost(PACK_ENTRY_RESIDENT_COST);
        assert!(matches!(
            PackReader::read_with_budget(&pack, &store, MAX_TOTAL_PAYLOAD, &budget, STAGE_WINDOW),
            Err(PackError::PackfileTooLarge)
        ));
        assert!(ids.iter().all(|id| !store.contains(id)));

        let budget = ResidentBudget::new(charge, None).with_entry_cost(PACK_ENTRY_RESIDENT_COST);
        let report =
            PackReader::read_with_budget(&pack, &store, MAX_TOTAL_PAYLOAD, &budget, STAGE_WINDOW)
                .unwrap();
        assert_eq!(report.stored, ids);
    }

    #[test]
    fn single_raw_roundtrip() {
        let blob = write_blob_via_serialize(b"hello packfile");
        let h = hash::hash(&blob);

        let mut w = PackWriter::new();
        w.push_raw(h, &blob).unwrap();
        let pack = w.finish().unwrap();

        let (_dir, store) = fresh_store();
        let report = PackReader::read(&pack, &store).unwrap();
        assert_eq!(report.raw_count, 1);
        assert_eq!(report.delta_count, 0);
        assert_eq!(report.stored, vec![h]);
        assert_eq!(store.read(&h).unwrap(), blob);
    }

    // =================================================================
    // `prepare_raw`/`push_prepared_raw` and `prepare_delta`/
    // `push_prepared_delta` — the pure-compression / sequential-append
    // split added so a caller (kit-bin's `build_and_upload_packs`) can
    // run compression across a thread pool before replaying the
    // append in order. Must produce byte-identical output to the
    // original `push_raw`/`push_delta` and preserve call order when
    // interleaved with them — a future refactor of `append_raw_frame`/
    // `append_delta_frame` (the shared tail both paths funnel through)
    // must not let the two paths drift apart.
    // =================================================================

    #[test]
    fn prepared_raw_produces_identical_pack_bytes_to_push_raw() {
        let blob = write_blob_via_serialize(b"hello prepared packfile");
        let h = hash::hash(&blob);

        let mut direct = PackWriter::new();
        direct.push_raw(h, &blob).unwrap();
        let direct_pack = direct.finish().unwrap();

        let prepared = PackWriter::prepare_raw(h, blob.clone());
        assert_eq!(prepared.hash(), h);
        assert_eq!(prepared.conservative_len(), blob.len());
        let mut via_prepared = PackWriter::new();
        via_prepared.push_prepared_raw(prepared).unwrap();
        let prepared_pack = via_prepared.finish().unwrap();

        assert_eq!(
            direct_pack, prepared_pack,
            "push_raw and prepare_raw+push_prepared_raw must produce byte-identical packs"
        );
    }

    #[test]
    fn prepared_delta_produces_identical_pack_bytes_to_push_delta() {
        let base = write_blob_via_serialize(&incompressible_bytes(0xD00D_0000, 2048));
        let target = write_blob_via_serialize(&incompressible_bytes(0xFEED_0000, 2048));
        let base_hash = hash::hash(&base);
        let stream = delta::encode(&base, &target).unwrap();

        let mut direct = PackWriter::new();
        direct.push_delta(&base_hash, &stream).unwrap();
        let direct_pack = direct.finish().unwrap();

        let prepared = PackWriter::prepare_delta(base_hash, stream.clone());
        assert_eq!(prepared.base(), base_hash);
        let mut via_prepared = PackWriter::new();
        via_prepared.push_prepared_delta(prepared).unwrap();
        let prepared_pack = via_prepared.finish().unwrap();

        assert_eq!(
            direct_pack, prepared_pack,
            "push_delta and prepare_delta+push_prepared_delta must produce byte-identical packs"
        );
    }

    #[test]
    fn prepared_and_direct_entries_interleave_in_push_order() {
        // A caller mixing a compression-fan-out batch's prepared
        // entries with directly-pushed ones (e.g. across a
        // pack-splitting boundary) must see them land in the pack in
        // exactly the order they were pushed, whichever path each one
        // took.
        let a = write_blob_via_serialize(b"first entry, pushed directly");
        let ha = hash::hash(&a);
        let b = write_blob_via_serialize(b"second entry, pushed via prepare");
        let hb = hash::hash(&b);

        let mut w = PackWriter::new();
        w.push_raw(ha, &a).unwrap();
        let prepared_b = PackWriter::prepare_raw(hb, b.clone());
        w.push_prepared_raw(prepared_b).unwrap();
        let pack = w.finish().unwrap();

        let (_dir, store) = fresh_store();
        let report = PackReader::read(&pack, &store).unwrap();
        assert_eq!(
            report.stored,
            vec![ha, hb],
            "entries must appear in push order regardless of which path prepared them"
        );
        assert_eq!(store.read(&ha).unwrap(), a);
        assert_eq!(store.read(&hb).unwrap(), b);
    }

    #[test]
    fn total_payload_tracks_wire_sum_for_mixed_raw_and_delta() {
        // Push-side pack-splitting decisions read
        // `total_payload()` to decide when to seal a pack, so it must
        // track the writer's real running wire-payload sum — checked
        // here against both a plain raw entry and a delta entry, and
        // bounded by the uncompressed input sizes (compression only
        // ever makes the wire payload smaller, never larger).
        let mut w = PackWriter::new();
        assert_eq!(w.total_payload(), 0);

        // Incompressible (random-ish) bytes so `maybe_compress` doesn't
        // shrink them — keeps the assertion exact rather than "at most".
        let raw = write_blob_via_serialize(&incompressible_bytes(0xA11C_E000, 2048));
        let raw_hash = hash::hash(&raw);
        w.push_raw(raw_hash, &raw).unwrap();
        assert_eq!(w.total_payload(), raw.len() as u64);

        let base = write_blob_via_serialize(&incompressible_bytes(0xB0BA_1000, 2048));
        let base_hash = hash::hash(&base);
        let target = write_blob_via_serialize(&incompressible_bytes(0xC0FF_EE00, 2048));
        let stream = delta::encode(&base, &target).unwrap();
        let before_delta = w.total_payload();
        w.push_delta(&base_hash, &stream).unwrap();
        let delta_wire_len = w.total_payload() - before_delta;

        // The writer never emits more wire bytes than the caller handed
        // it (delta payload = base_hash + stream, uncompressed worst
        // case), and `total_payload` must equal the sum of what was
        // actually appended so far.
        assert!(delta_wire_len <= (hash::HASH_LEN + stream.len()) as u64);
        assert_eq!(w.total_payload(), before_delta + delta_wire_len);
        assert!(w.total_payload() <= raw.len() as u64 + (hash::HASH_LEN + stream.len()) as u64);
    }

    #[test]
    fn raw_then_delta_resolves_in_pack() {
        // Two near-identical blobs. Delta should reconstruct the second.
        let mut content_base = vec![0u8; 1024];
        for (i, b) in content_base.iter_mut().enumerate() {
            *b = u8::try_from(i % 251).expect("modulo < 256");
        }
        let mut content_target = content_base.clone();
        content_target[500] = 0xFF;
        content_target[501] = 0xFE;

        let base_obj = write_blob_via_serialize(&content_base);
        let target_obj = write_blob_via_serialize(&content_target);
        let base_hash = hash::hash(&base_obj);
        let target_hash = hash::hash(&target_obj);

        let stream = delta::encode(&base_obj, &target_obj).unwrap();

        let mut w = PackWriter::new();
        w.push_raw(base_hash, &base_obj).unwrap();
        w.push_delta(&base_hash, &stream).unwrap();
        let pack = w.finish().unwrap();

        let (_dir, store) = fresh_store();
        let report = PackReader::read(&pack, &store).unwrap();
        assert_eq!(report.raw_count, 1);
        assert_eq!(report.delta_count, 1);
        assert_eq!(report.stored, vec![base_hash, target_hash]);
        assert_eq!(store.read(&target_hash).unwrap(), target_obj);
    }

    #[test]
    fn delta_before_its_base_in_pack_order_is_rejected() {
        // SPEC-PACKFILE §4: a delta's base MUST appear earlier in the
        // pack as a raw entry (or already exist in the destination
        // store) — never later. Same fixture as
        // `raw_then_delta_resolves_in_pack`, but with the delta and its
        // raw base swapped so the base comes *after* the delta that
        // references it. The base is genuinely absent from both the
        // pack-so-far and the (empty) store at the point the delta is
        // read, so this must fail exactly like a base that's missing
        // outright — never silently succeed by resolving against a
        // same-pack entry the reader hasn't reached yet.
        let mut content_base = vec![0u8; 1024];
        for (i, b) in content_base.iter_mut().enumerate() {
            *b = u8::try_from(i % 251).expect("modulo < 256");
        }
        let mut content_target = content_base.clone();
        content_target[500] = 0xFF;
        content_target[501] = 0xFE;

        let base_obj = write_blob_via_serialize(&content_base);
        let target_obj = write_blob_via_serialize(&content_target);
        let base_hash = hash::hash(&base_obj);

        let stream = delta::encode(&base_obj, &target_obj).unwrap();

        let mut w = PackWriter::new();
        w.push_delta(&base_hash, &stream).unwrap();
        w.push_raw(base_hash, &base_obj).unwrap();
        let pack = w.finish().unwrap();

        let (_dir, store) = fresh_store();
        let err = PackReader::read(&pack, &store).unwrap_err();
        assert!(matches!(err, PackError::DeltaBaseMissing(_)), "got {err:?}");
        // Nothing from this rejected pack should be visible — not even
        // the raw base entry that appeared after the bad delta.
        assert!(!store.contains(&base_hash));
    }

    #[test]
    fn delta_before_its_base_is_rejected_under_parallel_raw_fanout() {
        // Same defect as `delta_before_its_base_in_pack_order_is_rejected`,
        // but with enough raw entries ahead of the base (200 — comfortably
        // over `stage_raw_entries`'s `ENTRIES_PER_THREAD * threads` on any
        // CI runner up to dozens of cores) to force step 2's parallel
        // `std::thread::scope` fan-out rather than its small-pack
        // sequential fallback. The base-before-delta rule must hold
        // regardless of how step 2 schedules raw-entry work across
        // threads.
        let mut content_base = vec![0u8; 256];
        for (i, b) in content_base.iter_mut().enumerate() {
            *b = u8::try_from(i % 251).expect("modulo < 256");
        }
        let mut content_target = content_base.clone();
        content_target[10] = 0xFF;

        let base_obj = write_blob_via_serialize(&content_base);
        let target_obj = write_blob_via_serialize(&content_target);
        let base_hash = hash::hash(&base_obj);
        let stream = delta::encode(&base_obj, &target_obj).unwrap();

        let mut w = PackWriter::new();
        w.push_delta(&base_hash, &stream).unwrap();
        for i in 0..200u32 {
            let mut filler = vec![0u8; 64];
            for (j, b) in filler.iter_mut().enumerate() {
                *b = u8::try_from((i as usize + j) % 251).expect("modulo < 256");
            }
            let obj = write_blob_via_serialize(&filler);
            w.push_raw(hash::hash(&obj), &obj).unwrap();
        }
        w.push_raw(base_hash, &base_obj).unwrap();
        let pack = w.finish().unwrap();

        let (_dir, store) = fresh_store();
        let err = PackReader::read(&pack, &store).unwrap_err();
        assert!(matches!(err, PackError::DeltaBaseMissing(_)), "got {err:?}");
        assert!(!store.contains(&base_hash));
    }

    #[test]
    fn earlier_delta_base_missing_wins_over_later_malformed_raw_entry() {
        // Step 2 validates every raw entry in the pack up front
        // (independent per entry, so it can fan out across threads),
        // but step 3 decides *in pack order* which single problem is
        // actually reported. A delta at position 0 with a missing base
        // must win over a malformed raw entry at a later position —
        // the pre-fan-out single-loop reader would have rejected
        // position 0 and never even looked at the later one. 200
        // well-formed raw fillers keep step 2 on its parallel branch
        // (comfortably over `stage_raw_entries`'s threshold on any CI
        // runner), with one malformed entry mixed in among them.
        let base_obj = write_blob_via_serialize(&[0u8; 64]);
        let target_obj = write_blob_via_serialize(&[1u8; 64]);
        let base_hash = hash::hash(&base_obj);
        let stream = delta::encode(&base_obj, &target_obj).unwrap();

        let mut w = PackWriter::new();
        w.push_delta(&base_hash, &stream).unwrap();
        for i in 0..200u32 {
            if i == 100 {
                // Not a canonical storable object — fails step 2's
                // `validate_storable_object` with `PackError::InvalidObject`.
                w.push_raw([0xEE; 32], b"not a valid kit object").unwrap();
                continue;
            }
            let mut filler = vec![0u8; 64];
            for (j, b) in filler.iter_mut().enumerate() {
                *b = u8::try_from((i as usize + j) % 251).expect("modulo < 256");
            }
            let obj = write_blob_via_serialize(&filler);
            w.push_raw(hash::hash(&obj), &obj).unwrap();
        }
        w.push_raw(base_hash, &base_obj).unwrap();
        let pack = w.finish().unwrap();

        let (_dir, store) = fresh_store();
        let err = PackReader::read(&pack, &store).unwrap_err();
        assert!(
            matches!(err, PackError::DeltaBaseMissing(_)),
            "position 0's missing-base error must win over the malformed raw \
             entry at a later position, got {err:?}"
        );
        assert!(!store.contains(&base_hash));
    }

    #[test]
    fn delta_base_hashes_lists_delta_bases_only() {
        // One raw blob + two deltas against two different bases. The scan
        // must return exactly the two (deduped) base hashes, ignoring raw.
        let base_a = write_blob_via_serialize(b"base alpha content here padding");
        let base_b = write_blob_via_serialize(b"base bravo content here padding");
        let ha = hash::hash(&base_a);
        let hb = hash::hash(&base_b);
        let target_a = write_blob_via_serialize(b"base alpha content here PADDED!");
        let target_b = write_blob_via_serialize(b"base bravo content here PADDED!");
        let stream_a = delta::encode(&base_a, &target_a).unwrap();
        let stream_b = delta::encode(&base_b, &target_b).unwrap();

        let mut w = PackWriter::new();
        w.push_raw(ha, &base_a).unwrap(); // a raw entry — must be ignored
        w.push_delta(&ha, &stream_a).unwrap();
        w.push_delta(&hb, &stream_b).unwrap();
        w.push_delta(&ha, &stream_a).unwrap(); // duplicate base — deduped
        let pack = w.finish().unwrap();

        let mut bases = delta_base_hashes(&pack).unwrap();
        bases.sort_unstable();
        let mut expected = vec![ha, hb];
        expected.sort_unstable();
        assert_eq!(bases, expected);
    }

    #[test]
    fn delta_base_hashes_rejects_bad_magic() {
        let mut pack = PackWriter::new().finish().unwrap();
        pack[0] = b'X';
        assert!(matches!(
            delta_base_hashes(&pack),
            Err(PackError::InvalidMagic)
        ));
    }

    #[test]
    fn decoded_frame_metadata_reconstructs_the_same_object() {
        let blob = write_blob_via_serialize(b"frame metadata");
        let id = hash::hash(&blob);
        let mut writer = PackWriter::new_raw_only();
        writer.push_raw(id, &blob).unwrap();
        let pack = writer.finish().unwrap();
        let mut frames = Vec::new();
        decode_entries_with(
            &pack,
            &mut NoExternalBases,
            DecodeLimits::default(),
            |entry| {
                frames.push((
                    entry.id,
                    entry.frame_offset,
                    entry.frame_length,
                    entry.wire_type,
                    entry.delta_base,
                ));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(frames.len(), 1);
        let (found, offset, length, kind, base) = frames[0];
        assert_eq!(found, id);
        assert_eq!(kind, 0);
        assert_eq!(base, None);
        let frame =
            &pack[usize::try_from(offset).unwrap()..usize::try_from(offset + length).unwrap()];
        let (decoded, bytes) = decode_frame_with(
            frame,
            VERSION,
            &mut NoExternalBases,
            DecodeLimits::default(),
        )
        .unwrap();
        assert_eq!((decoded, bytes), (id, blob));
    }

    #[test]
    fn rejects_raw_payload_that_is_not_canonical_object_without_store_write() {
        let payload = b"not a serialized kit object".to_vec();
        let payload_hash = hash::hash(&payload);
        let mut body = Vec::new();
        body.extend_from_slice(MAGIC);
        body.extend_from_slice(&VERSION.to_le_bytes());
        body.extend_from_slice(&1u32.to_le_bytes());
        body.push(0x00);
        let payload_len = u32::try_from(payload.len()).unwrap();
        body.extend_from_slice(&payload_len.to_le_bytes());
        body.extend_from_slice(&payload);
        let pack = finish_pack_body(body);

        let (_dir, store) = fresh_store();
        let err = PackReader::read(&pack, &store).unwrap_err();
        assert!(matches!(err, PackError::InvalidObject(_)), "got {err:?}");
        assert!(!store.contains(&payload_hash));
    }

    #[test]
    fn rejects_raw_delta_object_without_store_write() {
        let delta = crate::object::Object::Delta(crate::object::Delta {
            base_hash: [0xAB; 32],
            result_size: 0,
            instructions: Vec::new(),
        });
        let payload = crate::serialize::serialize(&delta).unwrap();
        let payload_hash = hash::hash(&payload);
        let mut w = PackWriter::new();
        w.push_raw(payload_hash, &payload).unwrap();
        let pack = w.finish().unwrap();

        let (_dir, store) = fresh_store();
        let err = PackReader::read(&pack, &store).unwrap_err();
        assert!(matches!(err, PackError::NonStorableObject), "got {err:?}");
        assert!(!store.contains(&payload_hash));
    }

    #[test]
    fn rejects_delta_resolving_to_non_object_without_partial_store_write() {
        let base_obj = write_blob_via_serialize(b"base bytes");
        let base_hash = hash::hash(&base_obj);
        let invalid_target = b"not a serialized object".to_vec();
        let invalid_hash = hash::hash(&invalid_target);
        let stream = delta::encode(&base_obj, &invalid_target).unwrap();

        let mut w = PackWriter::new();
        w.push_raw(base_hash, &base_obj).unwrap();
        w.push_delta(&base_hash, &stream).unwrap();
        let pack = w.finish().unwrap();

        let (_dir, store) = fresh_store();
        let err = PackReader::read(&pack, &store).unwrap_err();
        assert!(matches!(err, PackError::InvalidObject(_)), "got {err:?}");
        assert!(!store.contains(&base_hash));
        assert!(!store.contains(&invalid_hash));
    }

    #[test]
    fn rejects_delta_result_over_object_cap_without_partial_store_write() {
        let base_obj = write_blob_via_serialize(b"base bytes");
        let base_hash = hash::hash(&base_obj);
        let mut stream = Vec::new();
        stream.push(delta::STREAM_VERSION);
        stream.extend_from_slice(&u32::try_from(base_obj.len()).unwrap().to_le_bytes());
        stream.extend_from_slice(
            &u32::try_from(MAX_RAW_OBJECT_SIZE + 1)
                .unwrap()
                .to_le_bytes(),
        );

        let mut w = PackWriter::new();
        w.push_raw(base_hash, &base_obj).unwrap();
        w.push_delta(&base_hash, &stream).unwrap();
        let pack = w.finish().unwrap();

        let (_dir, store) = fresh_store();
        let err = PackReader::read(&pack, &store).unwrap_err();
        assert!(
            matches!(
                err,
                PackError::Store(crate::store::StoreError::ObjectTooLarge)
            ),
            "got {err:?}"
        );
        assert!(!store.contains(&base_hash));
    }

    #[test]
    fn rejects_trailing_bytes_after_declared_entries_without_store_write() {
        let blob = write_blob_via_serialize(b"trailing bytes test");
        let blob_hash = hash::hash(&blob);
        let mut body = Vec::new();
        body.extend_from_slice(MAGIC);
        body.extend_from_slice(&VERSION.to_le_bytes());
        body.extend_from_slice(&1u32.to_le_bytes());
        body.push(0x00);
        let blob_len = u32::try_from(blob.len()).unwrap();
        body.extend_from_slice(&blob_len.to_le_bytes());
        body.extend_from_slice(&blob);
        body.extend_from_slice(b"junk");
        let pack = finish_pack_body(body);

        let (_dir, store) = fresh_store();
        let err = PackReader::read(&pack, &store).unwrap_err();
        assert!(matches!(err, PackError::TrailingData), "got {err:?}");
        assert!(!store.contains(&blob_hash));
    }

    #[test]
    fn rejects_invalid_magic() {
        // Use an arbitrary invalid 4-byte sequence; the rename gate
        // forbids spelling out the upstream pre-rename magic literally.
        let mut pack = PackWriter::new().finish().unwrap();
        pack[0] = b'X';
        pack[1] = b'X';
        pack[2] = b'X';
        pack[3] = b'X';
        let (_dir, store) = fresh_store();
        let err = PackReader::read(&pack, &store).unwrap_err();
        assert!(matches!(err, PackError::InvalidMagic));
    }

    #[test]
    fn rejects_unknown_version() {
        let mut pack = PackWriter::new().finish().unwrap();
        // version is u32 LE at offset 4
        pack[4] = 99;
        // Corrupt trailer so the version check fires first — but
        // SPEC-PACKFILE §8 says trailer is checked before entries,
        // and we want UnsupportedVersion. Trailer check happens after
        // version check in our impl (see read()), so just leave the
        // trailer; it will fail UnsupportedVersion on byte 4.
        let (_dir, store) = fresh_store();
        let err = PackReader::read(&pack, &store).unwrap_err();
        assert!(matches!(err, PackError::UnsupportedVersion(99)));
    }

    #[test]
    fn rejects_truncated_pack() {
        let pack = vec![b'K', b'I']; // only 2 bytes
        let (_dir, store) = fresh_store();
        let err = PackReader::read(&pack, &store).unwrap_err();
        assert!(matches!(err, PackError::PackfileTooShort));
    }

    #[test]
    fn rejects_bit_flipped_trailer() {
        let blob = write_blob_via_serialize(b"trailer test");
        let h = hash::hash(&blob);
        let mut w = PackWriter::new();
        w.push_raw(h, &blob).unwrap();
        let mut pack = w.finish().unwrap();
        let last = pack.len() - 1;
        pack[last] ^= 0x01; // flip one bit
        let (_dir, store) = fresh_store();
        let err = PackReader::read(&pack, &store).unwrap_err();
        assert!(matches!(err, PackError::PackfileCorrupted));
    }

    #[test]
    fn rejects_reserved_entry_type_0x01() {
        // Hand-build a pack with one entry of type 0x01.
        let mut buf = Vec::new();
        buf.extend_from_slice(MAGIC);
        buf.extend_from_slice(&VERSION.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.push(0x01); // RESERVED type
        buf.extend_from_slice(&0u32.to_le_bytes()); // payload_len = 0
        let trailer = hash::hash(&buf);
        buf.extend_from_slice(&trailer);

        let (_dir, store) = fresh_store();
        let err = PackReader::read(&buf, &store).unwrap_err();
        assert!(matches!(err, PackError::InvalidEntryType(0x01)));
    }

    #[test]
    fn rejects_unknown_entry_type() {
        let mut buf = Vec::new();
        buf.extend_from_slice(MAGIC);
        buf.extend_from_slice(&VERSION.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.push(0x77); // unknown
        buf.extend_from_slice(&0u32.to_le_bytes());
        let trailer = hash::hash(&buf);
        buf.extend_from_slice(&trailer);

        let (_dir, store) = fresh_store();
        let err = PackReader::read(&buf, &store).unwrap_err();
        assert!(matches!(err, PackError::InvalidEntryType(0x77)));
    }

    #[test]
    fn delta_base_missing_is_loud() {
        let mut fake_base = [0u8; 32];
        fake_base[0] = 0xAB;
        // Build a minimal SPEC-DELTA stream that targets a nonexistent base.
        let mut stream = Vec::new();
        stream.push(0x01); // version
        stream.extend_from_slice(&0u32.to_le_bytes()); // base_len
        stream.extend_from_slice(&0u32.to_le_bytes()); // result_len
        let mut w = PackWriter::new();
        w.push_delta(&fake_base, &stream).unwrap();
        let pack = w.finish().unwrap();

        let (_dir, store) = fresh_store();
        let err = PackReader::read(&pack, &store).unwrap_err();
        assert!(matches!(err, PackError::DeltaBaseMissing(_)), "got {err:?}");
    }

    #[test]
    fn entry_payload_past_trailer_rejected() {
        let mut buf = Vec::new();
        buf.extend_from_slice(MAGIC);
        buf.extend_from_slice(&VERSION.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.push(0x00);
        buf.extend_from_slice(&1_000_000u32.to_le_bytes());
        // No payload bytes follow.
        let trailer = hash::hash(&buf);
        buf.extend_from_slice(&trailer);

        let (_dir, store) = fresh_store();
        let err = PackReader::read(&buf, &store).unwrap_err();
        assert!(matches!(err, PackError::UnexpectedEof));
    }

    #[test]
    fn entry_count_over_cap_rejected() {
        let mut buf = Vec::new();
        buf.extend_from_slice(MAGIC);
        buf.extend_from_slice(&VERSION.to_le_bytes());
        buf.extend_from_slice(&u32::MAX.to_le_bytes());
        // Add a fake trailer so trailer-check passes — wait, it can't
        // pass since the body is bogus. Compute it correctly so the
        // trailer is the not-the-failure path; then the count cap must
        // fire first per read() ordering.
        let trailer = hash::hash(&buf);
        buf.extend_from_slice(&trailer);

        let (_dir, store) = fresh_store();
        let err = PackReader::read(&buf, &store).unwrap_err();
        // count cap fires after trailer verify in our impl. Either is
        // acceptable; assert one of them.
        assert!(
            matches!(err, PackError::TooManyObjects(_)),
            "expected TooManyObjects, got {err:?}"
        );
    }

    #[test]
    fn payload_sum_over_cap_is_rejected_before_bounds_or_decode() {
        // `PackfileTooLarge` on the reader's running-payload-total is
        // enforced against MAX_TOTAL_PAYLOAD (4 GiB) in production —
        // impractical to trip directly in a unit test without
        // allocating gigabytes. `read_with_payload_cap` is the
        // test-only injection point: same check, caller-supplied cap.
        // Incompressible filler (not `[0xAA; 64]`/`[0xBB; 64]`, which
        // the §3.3 writer policy would shrink to a handful of
        // compressed bytes): this test's cap arithmetic below assumes
        // `blob_a.len()`/`blob_b.len()` ARE the on-wire sizes.
        let blob_a = write_blob_via_serialize(&incompressible_bytes(0xA5A5, 64));
        let blob_b = write_blob_via_serialize(&incompressible_bytes(0xB6B6, 64));
        let mut w = PackWriter::new();
        w.push_raw(hash::hash(&blob_a), &blob_a).unwrap();
        w.push_raw(hash::hash(&blob_b), &blob_b).unwrap();
        let pack = w.finish().unwrap();

        let (_dir, store) = fresh_store();

        // Cap smaller than the combined payload but big enough that
        // the first entry alone fits — the SECOND entry's running
        // total must trip the cap, not an entry-count or bounds check.
        let cap = (blob_a.len() as u64) + 10;
        let err = PackReader::read_with_payload_cap(&pack, &store, cap).unwrap_err();
        assert!(
            matches!(err, PackError::PackfileTooLarge),
            "expected PackfileTooLarge, got {err:?}"
        );

        // Sanity: the same pack with a generous cap (the real
        // MAX_TOTAL_PAYLOAD) unpacks normally.
        let report = PackReader::read(&pack, &store).unwrap();
        assert_eq!(report.raw_count, 2);
    }

    #[test]
    fn pack_key_is_blake3_of_pack_bytes() {
        let blob = write_blob_via_serialize(b"key test");
        let h = hash::hash(&blob);
        let mut w = PackWriter::new();
        w.push_raw(h, &blob).unwrap();
        let pack = w.finish().unwrap();
        assert_eq!(pack_key(&pack), hash::hash(&pack));
    }

    #[test]
    fn unpack_does_not_recopy_raw_payloads_into_a_second_buffer() {
        // `PackReader::read` used to copy EVERY raw entry's
        // payload into a fresh `Arc<[u8]>` retained in `in_pack` for the
        // whole call — redundant given `pack_bytes` (the pack's own
        // bytes) is already resident in the caller's memory the whole
        // time. A streaming reader only needs a BORROW into
        // `pack_bytes` for raw entries; nothing about a raw entry's
        // bytes should ever be copied a second time. `owned_bytes`
        // tracks the exact production code path that would otherwise
        // do that copy (see `read_tracking_owned_bytes`), so this is a
        // precise, allocator-free proof rather than a fuzzy proxy.
        // Incompressible filler: a repeated-byte 16 KiB payload would
        // trip the §3.3 writer policy into emitting `0x03` zstd-raw
        // instead of `0x00` raw, which genuinely DOES need an owned
        // decompression buffer — that's not what this test is about.
        let mut w = PackWriter::new();
        for i in 0u32..64 {
            let payload = incompressible_bytes(0x1000_0000 + u64::from(i), 16 * 1024);
            let blob = write_blob_via_serialize(&payload);
            w.push_raw(hash::hash(&blob), &blob).unwrap();
        }
        let pack = w.finish().unwrap();
        assert!(
            pack.len() > 512 * 1024,
            "sanity: synthetic pack should be substantial, got {}",
            pack.len()
        );
        assert_eq!(
            u32::from_le_bytes(pack[VERSION_OFFSET..VERSION_OFFSET + 4].try_into().unwrap()),
            VERSION,
            "sanity: incompressible filler must stay an uncompressed v1 pack"
        );

        let (_dir, store) = fresh_store();
        let owned_bytes = AtomicU64::new(0);
        let report = PackReader::read_tracking_owned_bytes(&pack, &store, &owned_bytes).unwrap();
        assert_eq!(report.raw_count, 64);

        assert_eq!(
            owned_bytes.load(Ordering::Relaxed),
            0,
            "an all-raw pack must not allocate a second copy of any entry's payload"
        );
    }

    #[test]
    fn unpack_owned_bytes_for_deltas_is_exactly_the_delta_targets_not_the_whole_pack() {
        // Complements the all-raw test above: the raw base must still
        // be a zero-copy borrow, and each delta's "owned" cost must be
        // exactly its reconstructed target size — never the base's size
        // too, and never the whole pack's. Incompressible base content,
        // same rationale as that test: a compressible base would
        // legitimately need an owned decompression buffer, which is
        // not what this test measures.
        let content_base = incompressible_bytes(0x2BAD_2BAD, 4096);
        let base_obj = write_blob_via_serialize(&content_base);
        let base_hash = hash::hash(&base_obj);

        let mut w = PackWriter::new();
        w.push_raw(base_hash, &base_obj).unwrap();
        let mut expected_owned = 0u64;
        for i in 0u32..10 {
            let mut target = content_base.clone();
            target[i as usize] ^= 0xFF;
            let target_obj = write_blob_via_serialize(&target);
            let stream = delta::encode(&base_obj, &target_obj).unwrap();
            w.push_delta(&base_hash, &stream).unwrap();
            expected_owned += target_obj.len() as u64;
        }
        let pack = w.finish().unwrap();

        let (_dir, store) = fresh_store();
        let owned_bytes = AtomicU64::new(0);
        let report = PackReader::read_tracking_owned_bytes(&pack, &store, &owned_bytes).unwrap();
        assert_eq!(report.raw_count, 1);
        assert_eq!(report.delta_count, 10);

        assert_eq!(
            owned_bytes.load(Ordering::Relaxed),
            expected_owned,
            "owned bytes must equal exactly the sum of delta target sizes — \
             no extra copy of the raw base"
        );
    }

    #[test]
    fn pack_writer_finish_does_not_recopy_pushed_payloads() {
        // `PackWriter::finish()` used to hold every pushed
        // entry in a separate `entries` list and then copy ALL of them
        // a second time into a freshly `Vec::with_capacity`'d output
        // buffer. A streaming writer appends each entry's frame
        // directly into the one output buffer as it's pushed, so
        // `finish()` itself should only ever append the 32-byte
        // trailer — `bytes_copied` tracks exactly that production code
        // path (see `finish_tracking_bytes_copied`).
        // Incompressible filler (see the comment in
        // `unpack_does_not_recopy_raw_payloads_into_a_second_buffer`):
        // a repeated-byte payload would shrink dramatically under the
        // §3.3 writer policy, invalidating the `pack.len() > 512 KiB`
        // sanity check below, which has nothing to do with what this
        // test is proving.
        let mut w = PackWriter::new();
        for i in 0u32..64 {
            let payload = incompressible_bytes(0x2000_0000 + u64::from(i), 16 * 1024);
            let blob = write_blob_via_serialize(&payload);
            w.push_raw(hash::hash(&blob), &blob).unwrap();
        }
        let bytes_copied = AtomicU64::new(0);
        let pack = w.finish_tracking_bytes_copied(&bytes_copied).unwrap();
        assert!(pack.len() > 512 * 1024);

        assert_eq!(
            bytes_copied.load(Ordering::Relaxed),
            TRAILER_LEN as u64,
            "finish() must only append the trailer, not re-copy every pushed entry"
        );
    }

    #[test]
    fn delta_resolves_against_pre_existing_store_object() {
        let (_dir, store) = fresh_store();
        // Plant the base in the store first.
        let mut content_base = vec![0u8; 256];
        for (i, b) in content_base.iter_mut().enumerate() {
            *b = u8::try_from(i % 251).expect("modulo < 256");
        }
        let base_obj = write_blob_via_serialize(&content_base);
        let base_hash = store.write(&base_obj).unwrap();

        // Pack contains ONLY a delta; the base must be resolved from disk.
        let mut content_target = content_base.clone();
        content_target[100] = 0xAA;
        let target_obj = write_blob_via_serialize(&content_target);
        let target_hash = hash::hash(&target_obj);
        let stream = delta::encode(&base_obj, &target_obj).unwrap();

        let mut w = PackWriter::new();
        w.push_delta(&base_hash, &stream).unwrap();
        let pack = w.finish().unwrap();

        let report = PackReader::read(&pack, &store).unwrap();
        assert_eq!(report.delta_count, 1);
        assert_eq!(report.raw_count, 0);
        assert_eq!(store.read(&target_hash).unwrap(), target_obj);
    }

    #[test]
    fn multiple_deltas_against_shared_external_base_read_store_once() {
        // Regression: N deltas in one pack all referencing the
        // SAME out-of-pack (already-in-store) base object must resolve
        // that base with exactly one physical store read, not N — the
        // first store-resolved base should be cached into `in_pack` for
        // subsequent deltas to hit in memory.
        const N: usize = 5;

        let (_dir, store) = fresh_store();

        let mut content_base = vec![0u8; 512];
        for (i, b) in content_base.iter_mut().enumerate() {
            *b = u8::try_from(i % 251).expect("modulo < 256");
        }
        let base_obj = write_blob_via_serialize(&content_base);
        let base_hash = store.write(&base_obj).unwrap();

        // Five distinct deltas against the one shared external base.
        let mut w = PackWriter::new();
        let mut expected_targets = Vec::new();
        for i in 0..N {
            let mut content_target = content_base.clone();
            content_target[100] = u8::try_from(i).unwrap();
            let target_obj = write_blob_via_serialize(&content_target);
            let target_hash = hash::hash(&target_obj);
            let stream = delta::encode(&base_obj, &target_obj).unwrap();
            w.push_delta(&base_hash, &stream).unwrap();
            expected_targets.push((target_hash, target_obj));
        }
        let pack = w.finish().unwrap();

        let reads_before = store.read_call_count();
        let report = PackReader::read(&pack, &store).unwrap();
        let reads_after_for_base = store.read_call_count() - reads_before;

        assert_eq!(report.delta_count, u32::try_from(N).unwrap());
        assert_eq!(
            reads_after_for_base, 1,
            "base object must be read from the store exactly once for {N} deltas sharing it, got {reads_after_for_base}"
        );

        // Correctness: caching the store-resolved base must not change
        // the decoded result for any of the N deltas — every target
        // still comes out byte-identical to the uncached decode.
        for (target_hash, target_obj) in expected_targets {
            assert_eq!(store.read(&target_hash).unwrap(), target_obj);
        }
    }

    // =====================================================================
    // SPEC-PACKFILE v2: zstd-compressed entries
    // =====================================================================

    /// Highly-compressible synthetic payload: `MIN_COMPRESS_LEN` (64) is
    /// the writer's floor, so use something well past it — a single
    /// repeated byte is the easiest thing for zstd to shrink hard.
    #[cfg(feature = "pack-zstd")]
    fn compressible_bytes(len: usize) -> Vec<u8> {
        vec![0x42u8; len]
    }

    #[test]
    #[cfg(feature = "pack-zstd")]
    fn compressed_raw_entry_roundtrips() {
        let payload = compressible_bytes(4096);
        let blob = write_blob_via_serialize(&payload);
        let h = hash::hash(&blob);

        let mut w = PackWriter::new();
        w.push_raw(h, &blob).unwrap();
        let pack = w.finish().unwrap();

        assert_eq!(
            u32::from_le_bytes(pack[VERSION_OFFSET..VERSION_OFFSET + 4].try_into().unwrap()),
            VERSION_V2,
            "a pack containing a compressed entry must be emitted as version 2"
        );
        assert_eq!(
            pack[HEADER_LEN], 0x03,
            "a highly-compressible raw payload must be emitted as 0x03 zstd-raw"
        );

        let (_dir, store) = fresh_store();
        let report = PackReader::read(&pack, &store).unwrap();
        assert_eq!(report.raw_count, 1);
        assert_eq!(report.delta_count, 0);
        assert_eq!(report.stored, vec![h]);
        assert_eq!(
            store.read(&h).unwrap(),
            blob,
            "recovered object must be byte-identical to the pre-compression original"
        );
    }

    #[test]
    #[cfg(feature = "pack-zstd")]
    fn compressed_delta_entry_roundtrips() {
        // Base and target share (almost) nothing, so `delta::encode`
        // emits a stream dominated by one big INSERT of the target's
        // highly-compressible content — long and repetitive enough for
        // the §3.3 writer policy to compress it into a 0x04 entry.
        let base_obj =
            write_blob_via_serialize(b"delta base filler bytes, not compressible-target-shaped");
        let base_hash = hash::hash(&base_obj);
        let target_content = compressible_bytes(4096);
        let target_obj = write_blob_via_serialize(&target_content);
        let target_hash = hash::hash(&target_obj);
        let stream = delta::encode(&base_obj, &target_obj).unwrap();
        assert!(
            stream.len() >= 64,
            "sanity: delta stream must clear the writer's compression-candidate floor, got {}",
            stream.len()
        );

        let mut w = PackWriter::new();
        w.push_raw(base_hash, &base_obj).unwrap();
        w.push_delta(&base_hash, &stream).unwrap();
        let pack = w.finish().unwrap();

        assert_eq!(
            u32::from_le_bytes(pack[VERSION_OFFSET..VERSION_OFFSET + 4].try_into().unwrap()),
            VERSION_V2,
            "a pack containing a compressed entry must be emitted as version 2"
        );
        // Walk past the first (raw base) entry's frame to find the
        // second entry's type byte.
        let base_payload_len =
            u32::from_le_bytes(pack[HEADER_LEN + 1..HEADER_LEN + 5].try_into().unwrap()) as usize;
        let second_entry_type_offset = HEADER_LEN + ENTRY_FRAME_LEN + base_payload_len;
        assert_eq!(
            pack[second_entry_type_offset], 0x04,
            "a highly-compressible delta stream must be emitted as 0x04 zstd-delta"
        );

        let (_dir, store) = fresh_store();
        let report = PackReader::read(&pack, &store).unwrap();
        assert_eq!(report.raw_count, 1);
        assert_eq!(report.delta_count, 1);
        assert_eq!(report.stored, vec![base_hash, target_hash]);
        assert_eq!(
            store.read(&target_hash).unwrap(),
            target_obj,
            "recovered delta target must be byte-identical to the pre-compression original"
        );
    }

    #[test]
    fn rejects_v2_entry_type_in_v1_pack() {
        // Hand-build a version-1-declared pack with one 0x03 entry —
        // even though 0x03's byte layout is otherwise well-formed, it
        // MUST be rejected because the header says version 1
        // (SPEC-PACKFILE §3).
        let mut buf = Vec::new();
        buf.extend_from_slice(MAGIC);
        buf.extend_from_slice(&VERSION.to_le_bytes()); // version = 1
        buf.extend_from_slice(&1u32.to_le_bytes()); // entry_count = 1
        buf.push(0x03);
        let inner_payload = 0u32.to_le_bytes(); // uncompressed_len = 0, no frame bytes
        buf.extend_from_slice(&u32::try_from(inner_payload.len()).unwrap().to_le_bytes());
        buf.extend_from_slice(&inner_payload);
        let pack = finish_pack_body(buf);

        let (_dir, store) = fresh_store();
        let err = PackReader::read(&pack, &store).unwrap_err();
        assert!(
            matches!(err, PackError::InvalidEntryType(0x03)),
            "got {err:?}"
        );
    }

    #[test]
    #[cfg(feature = "pack-zstd")]
    fn rejects_decompressed_len_mismatch() {
        // Build a real compressed pack, then tamper the payload so the
        // claimed `uncompressed_len` no longer matches what the frame
        // actually decompresses to.
        let payload = compressible_bytes(4096);
        let blob = write_blob_via_serialize(&payload);
        let h = hash::hash(&blob);
        let mut w = PackWriter::new();
        w.push_raw(h, &blob).unwrap();
        let mut pack = w.finish().unwrap();

        assert_eq!(pack[HEADER_LEN], 0x03, "sanity: must be a zstd-raw entry");
        let len_prefix_offset = HEADER_LEN + ENTRY_FRAME_LEN;
        let claimed_len = u32::from_le_bytes(
            pack[len_prefix_offset..len_prefix_offset + 4]
                .try_into()
                .unwrap(),
        );
        // Lie about the length: claim one byte more than the frame
        // actually decompresses to. The trailer no longer matches the
        // tampered body, so recompute it (this test targets the
        // length-mismatch check specifically, not trailer verification,
        // which is already covered by `rejects_bit_flipped_trailer`).
        pack[len_prefix_offset..len_prefix_offset + 4]
            .copy_from_slice(&(claimed_len + 1).to_le_bytes());
        let split = pack.len() - TRAILER_LEN;
        let new_trailer = hash::hash(&pack[..split]);
        pack[split..].copy_from_slice(&new_trailer);

        let (_dir, store) = fresh_store();
        let err = PackReader::read(&pack, &store).unwrap_err();
        assert!(
            matches!(err, PackError::DecompressedSizeMismatch(_, _)),
            "got {err:?}"
        );
        assert!(!store.contains(&h));
    }

    #[test]
    #[cfg(feature = "pack-zstd")]
    fn rejects_decompressed_len_over_object_cap() {
        // A `0x03` entry claiming a decompressed size over
        // MAX_RAW_OBJECT_SIZE must be rejected before any decompression
        // is attempted — hand-build the entry rather than actually
        // producing a >1 GiB frame.
        let claimed_len = u32::try_from(MAX_RAW_OBJECT_SIZE + 1).unwrap();
        let mut buf = Vec::new();
        buf.extend_from_slice(MAGIC);
        buf.extend_from_slice(&VERSION_V2.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.push(0x03);
        // Payload: [4B claimed uncompressed_len][tiny bogus "frame"].
        // The over-cap check must fire before the (bogus) frame is
        // ever touched, so its content doesn't need to be valid zstd.
        let mut inner = Vec::new();
        inner.extend_from_slice(&claimed_len.to_le_bytes());
        inner.extend_from_slice(&[0u8; 8]);
        buf.extend_from_slice(&u32::try_from(inner.len()).unwrap().to_le_bytes());
        buf.extend_from_slice(&inner);
        let pack = finish_pack_body(buf);

        let (_dir, store) = fresh_store();
        let err = PackReader::read(&pack, &store).unwrap_err();
        assert!(
            matches!(err, PackError::DecompressedSizeOverCap(n) if n == claimed_len as usize),
            "got {err:?}"
        );
    }

    #[test]
    #[cfg(feature = "pack-zstd")]
    fn raw_only_writer_emits_v1_raw_for_compressible_payload() {
        let payload = compressible_bytes(1024 * 1024);
        let blob = write_blob_via_serialize(&payload);
        let h = hash::hash(&blob);
        let mut w = PackWriter::new_raw_only();
        w.push_raw(h, &blob).unwrap();
        let pack = w.finish().unwrap();

        assert_eq!(
            u32::from_le_bytes(pack[VERSION_OFFSET..VERSION_OFFSET + 4].try_into().unwrap()),
            VERSION,
            "raw-only writer must finish as v1"
        );
        assert_eq!(pack[HEADER_LEN], 0x00, "every entry must be 0x00");
        let entries = PackEntries::new(&pack).unwrap();
        assert!(entries.is_raw_only());
        assert_eq!(entries.first_non_raw_index(), None);

        let (_dir, store) = fresh_store();
        let report = PackReader::read(&pack, &store).unwrap();
        assert_eq!(report.raw_count, 1);
        assert_eq!(store.read(&h).unwrap(), blob);
    }

    #[test]
    fn raw_only_writer_rejects_deltas() {
        let mut w = PackWriter::new_raw_only();
        let err = w.push_delta(&[0u8; 32], &[0u8; 16]).unwrap_err();
        assert!(matches!(err, PackError::RawOnly));
        let prepared = PackWriter::prepare_delta([1u8; 32], vec![0u8; 16]);
        let err = w.push_prepared_delta(prepared).unwrap_err();
        assert!(matches!(err, PackError::RawOnly));
    }

    #[test]
    fn pack_entries_agrees_with_reader_on_empty_and_raw() {
        let mut w = PackWriter::new_raw_only();
        let blob = write_blob_via_serialize(b"pack-entries");
        let h = hash::hash(&blob);
        w.push_raw(h, &blob).unwrap();
        let pack = w.finish().unwrap();

        let entries: Vec<_> = PackEntries::new(&pack)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(entries.len(), 1);
        match &entries[0] {
            PackEntry::Raw { bytes } => assert_eq!(bytes.as_ref(), blob.as_slice()),
            PackEntry::Delta { .. } => panic!("expected raw"),
        }

        let (_dir, store) = fresh_store();
        PackReader::read(&pack, &store).unwrap();
        assert_eq!(store.read(&h).unwrap(), blob);
    }

    // =====================================================================
    // `DeltaBaseSource` seam / `decode_entries_with`
    // =====================================================================

    /// `(target id, target bytes, delta stream against the base)`.
    type Variant = (Hash, Vec<u8>, Vec<u8>);
    /// `(id, bytes, from_delta)` as a decode sink saw it.
    type Seen = (Hash, Vec<u8>, bool);

    /// A 512-byte base blob and `n` single-byte variants of it, with
    /// their delta streams against the base.
    fn base_and_variants(n: usize) -> (Vec<u8>, Hash, Vec<Variant>) {
        let mut content = vec![0u8; 512];
        for (i, b) in content.iter_mut().enumerate() {
            *b = u8::try_from(i % 251).expect("modulo < 256");
        }
        let base = write_blob_via_serialize(&content);
        let base_hash = hash::hash(&base);
        let variants = (0..n)
            .map(|i| {
                let mut c = content.clone();
                c[100] = u8::try_from(i).unwrap() ^ 0xA5;
                let target = write_blob_via_serialize(&c);
                let stream = delta::encode(&base, &target).unwrap();
                (hash::hash(&target), target, stream)
            })
            .collect();
        (base, base_hash, variants)
    }

    /// Decode `pack` through `bases`, collecting what the sink saw.
    fn decode_collect<B: DeltaBaseSource>(
        pack: &[u8],
        bases: &mut B,
    ) -> Result<(DecodeReport, Vec<Seen>), PackError> {
        let mut seen = Vec::new();
        let report = decode_entries_with(pack, bases, DecodeLimits::default(), |e| {
            assert_eq!(e.id, crate::object::id_from_object(&e.object, e.bytes));
            seen.push((e.id, e.bytes.to_vec(), e.from_delta));
            Ok(())
        })?;
        Ok((report, seen))
    }

    #[test]
    fn decode_cursor_resumes_at_two_external_bases_without_replaying_entries() {
        #[derive(Default)]
        struct Supplied(std::collections::HashMap<Hash, Vec<u8>>);
        impl DeltaBaseSource for Supplied {
            fn base(&mut self, id: &Hash) -> Result<Option<Vec<u8>>, PackError> {
                Ok(self.0.get(id).cloned())
            }
        }

        let raw_before = write_blob_via_serialize(b"before first base");
        let raw_between = write_blob_via_serialize(b"between bases");
        let base_a = write_blob_via_serialize(b"external base a");
        let base_b = write_blob_via_serialize(b"external base b");
        let target_a = write_blob_via_serialize(b"target a");
        let target_b = write_blob_via_serialize(b"target b");
        let base_a_id = hash::hash(&base_a);
        let second_id = hash::hash(&base_b);
        let mut writer = PackWriter::new();
        writer
            .push_raw(hash::hash(&raw_before), &raw_before)
            .unwrap();
        writer
            .push_delta(&base_a_id, &delta::encode(&base_a, &target_a).unwrap())
            .unwrap();
        writer
            .push_raw(hash::hash(&raw_between), &raw_between)
            .unwrap();
        writer
            .push_delta(&second_id, &delta::encode(&base_b, &target_b).unwrap())
            .unwrap();
        let pack = writer.finish().unwrap();

        let mut cursor = PackDecodeCursor::new(&pack, DecodeLimits::default()).unwrap();
        let mut supplied = Supplied::default();
        let mut seen = Vec::new();
        let first = cursor
            .resume(&mut supplied, |entry| {
                seen.push((entry.id, entry.bytes.to_vec(), entry.from_delta));
                Ok(())
            })
            .unwrap_err();
        assert!(
            matches!(first, PackError::DeltaBaseMissing(ref id) if *id == hash::to_hex(&base_a_id))
        );
        assert_eq!(seen.len(), 1);
        assert!(matches!(
            cursor.set_max_decoded_bytes(0),
            Err(PackError::PackfileTooLarge)
        ));
        cursor.set_max_decoded_bytes(4096).unwrap();

        supplied.0.insert(base_a_id, base_a.clone());
        let second = cursor
            .resume(&mut supplied, |entry| {
                seen.push((entry.id, entry.bytes.to_vec(), entry.from_delta));
                Ok(())
            })
            .unwrap_err();
        assert!(
            matches!(second, PackError::DeltaBaseMissing(ref id) if *id == hash::to_hex(&second_id))
        );
        assert_eq!(seen.len(), 3);

        supplied.0.insert(second_id, base_b.clone());
        let report = cursor
            .resume(&mut supplied, |entry| {
                seen.push((entry.id, entry.bytes.to_vec(), entry.from_delta));
                Ok(())
            })
            .unwrap();
        let (baseline_report, baseline_seen) = decode_collect(&pack, &mut supplied).unwrap();
        assert_eq!(report, baseline_report);
        assert_eq!(seen, baseline_seen);
        assert_eq!(report.ids.len(), 4);
    }

    /// Self-contained test packs of every entry shape the writer emits
    /// (raw, raw + in-pack delta, and — under `pack-zstd` — `0x03`/`0x04`).
    fn self_contained_packs() -> Vec<Vec<u8>> {
        let mut packs = vec![PackWriter::new().finish().unwrap()];

        let mut w = PackWriter::new();
        for i in 0..20u32 {
            let blob = write_blob_via_serialize(&incompressible_bytes(u64::from(i), 256));
            w.push_raw(hash::hash(&blob), &blob).unwrap();
        }
        packs.push(w.finish().unwrap());

        let (base, base_hash, variants) = base_and_variants(3);
        let mut w = PackWriter::new();
        w.push_raw(base_hash, &base).unwrap();
        for (_, _, stream) in &variants {
            w.push_delta(&base_hash, stream).unwrap();
        }
        // Chain: a delta whose base is itself an earlier delta target.
        let (t0_hash, t0, _) = &variants[0];
        let mut chained = t0.clone();
        let last = chained.len() - 1;
        chained[last] ^= 0x01;
        w.push_delta(t0_hash, &delta::encode(t0, &chained).unwrap())
            .unwrap();
        packs.push(w.finish().unwrap());

        let tree = crate::serialize::serialize(&Object::Tree(crate::object::Tree {
            entries: vec![crate::object::TreeEntry {
                name: b"f".to_vec(),
                mode: crate::object::EntryMode::Blob,
                object_hash: base_hash,
            }],
        }))
        .unwrap();
        let mut w = PackWriter::new_raw_only();
        w.push_raw(crate::object::object_id_from_bytes(&tree), &tree)
            .unwrap();
        w.push_raw(base_hash, &base).unwrap();
        packs.push(w.finish().unwrap());

        #[cfg(feature = "pack-zstd")]
        {
            let base = write_blob_via_serialize(b"delta base filler, not target-shaped");
            let base_hash = hash::hash(&base);
            let target = write_blob_via_serialize(&compressible_bytes(4096));
            let raw = write_blob_via_serialize(&compressible_bytes(8192));
            let mut w = PackWriter::new();
            w.push_raw(hash::hash(&raw), &raw).unwrap();
            w.push_raw(base_hash, &base).unwrap();
            w.push_delta(&base_hash, &delta::encode(&base, &target).unwrap())
                .unwrap();
            let pack = w.finish().unwrap();
            assert_eq!(pack[HEADER_LEN], 0x03, "sanity: zstd-raw entry");
            packs.push(pack);
        }
        packs
    }

    #[test]
    fn decode_with_no_external_bases_matches_reader() {
        for pack in self_contained_packs() {
            let (_dir, store) = fresh_store();
            let unpacked = PackReader::read(&pack, &store).unwrap();
            let (report, seen) = decode_collect(&pack, &mut NoExternalBases).unwrap();

            assert_eq!(report.ids, unpacked.stored);
            assert_eq!(report.raw_count, unpacked.raw_count as usize);
            assert_eq!(report.delta_count, unpacked.delta_count as usize);
            assert_eq!(
                seen.iter().filter(|s| s.2).count(),
                unpacked.delta_count as usize
            );
            for (id, bytes, _) in &seen {
                assert_eq!(&store.read(id).unwrap(), bytes, "same bytes under {id:?}");
            }
            assert_eq!(seen.iter().map(|s| s.0).collect::<Vec<_>>(), report.ids);
        }
    }

    #[test]
    fn decode_rejects_exactly_what_reader_rejects() {
        // The reader has no decode budget, so compare against an unbounded
        // decoder (the over-cap delta would otherwise trip the budget first).
        let unbounded = DecodeLimits::default().with_max_decoded_bytes(u64::MAX);
        // Every error-precedence pack pinned above must fail the same way
        // through the store-less decoder.
        let base_obj = write_blob_via_serialize(&[0u8; 64]);
        let target_obj = write_blob_via_serialize(&[1u8; 64]);
        let base_hash = hash::hash(&base_obj);
        let stream = delta::encode(&base_obj, &target_obj).unwrap();
        let mut w = PackWriter::new();
        w.push_delta(&base_hash, &stream).unwrap();
        for i in 0..200u32 {
            if i == 100 {
                w.push_raw([0xEE; 32], b"not a valid kit object").unwrap();
                continue;
            }
            let obj = write_blob_via_serialize(&i.to_le_bytes());
            w.push_raw(hash::hash(&obj), &obj).unwrap();
        }
        w.push_raw(base_hash, &base_obj).unwrap();
        let delta_first = w.finish().unwrap();

        let mut w = PackWriter::new();
        w.push_raw([0xEE; 32], b"not a valid kit object").unwrap();
        w.push_delta(&base_hash, &stream).unwrap();
        let raw_first = w.finish().unwrap();

        let mut w = PackWriter::new();
        w.push_raw(base_hash, &base_obj).unwrap();
        let oversized = {
            let mut s = stream.clone();
            s[5..9].copy_from_slice(
                &u32::try_from(MAX_RAW_OBJECT_SIZE + 1)
                    .unwrap()
                    .to_le_bytes(),
            );
            s
        };
        w.push_delta(&base_hash, &oversized).unwrap();
        let over_cap = w.finish().unwrap();

        let mut flipped = PackWriter::new().finish().unwrap();
        flipped[HEADER_LEN] ^= 0x01;

        for pack in [delta_first, raw_first, over_cap, flipped] {
            let (_dir, store) = fresh_store();
            let reader = PackReader::read(&pack, &store).unwrap_err();
            let decoder = decode_entries_with(&pack, &mut NoExternalBases, unbounded, |_| Ok(()))
                .unwrap_err();
            assert_eq!(reader.to_string(), decoder.to_string());
        }
    }

    #[test]
    fn external_base_outside_source_is_delta_base_missing() {
        // The base exists — in a store the decoder is not given. A
        // membership-scoped source that does not list it, and a source
        // with no external bases at all, must both fail exactly as a base
        // that exists nowhere does.
        struct Membership<'s> {
            store: &'s ObjectStore,
            members: std::collections::BTreeSet<Hash>,
        }
        impl DeltaBaseSource for Membership<'_> {
            fn base(&mut self, id: &Hash) -> Result<Option<Vec<u8>>, PackError> {
                if !self.members.contains(id) {
                    return Ok(None);
                }
                Ok(Some(self.store.read(id)?))
            }
        }

        let (_other_dir, other_repo) = fresh_store();
        let (base, base_hash, variants) = base_and_variants(1);
        other_repo.write(&base).unwrap();
        let mut w = PackWriter::new();
        w.push_delta(&base_hash, &variants[0].2).unwrap();
        let pack = w.finish().unwrap();

        let (_dir, empty) = fresh_store();
        let nowhere = PackReader::read(&pack, &empty).unwrap_err().to_string();
        assert_eq!(
            nowhere,
            PackError::DeltaBaseMissing(hash::to_hex(&base_hash)).to_string()
        );

        let mut sink_calls = 0usize;
        let no_ext =
            decode_entries_with(&pack, &mut NoExternalBases, DecodeLimits::default(), |_| {
                sink_calls += 1;
                Ok(())
            })
            .unwrap_err();
        assert_eq!(no_ext.to_string(), nowhere);

        let mut scoped = Membership {
            store: &other_repo,
            members: std::collections::BTreeSet::new(),
        };
        let not_member = decode_entries_with(&pack, &mut scoped, DecodeLimits::default(), |_| {
            sink_calls += 1;
            Ok(())
        })
        .unwrap_err();
        assert_eq!(not_member.to_string(), nowhere);
        assert_eq!(sink_calls, 0);

        // Once the base IS a member, the same pack decodes.
        scoped.members.insert(base_hash);
        let (report, seen) = decode_collect(&pack, &mut scoped).unwrap();
        assert_eq!(report.ids, vec![variants[0].0]);
        assert_eq!(seen[0].1, variants[0].1);
        assert!(seen[0].2);
    }

    #[test]
    fn untrusted_source_returning_wrong_bytes_is_rejected() {
        struct Lying {
            answer: Vec<u8>,
        }
        impl DeltaBaseSource for Lying {
            fn base(&mut self, _id: &Hash) -> Result<Option<Vec<u8>>, PackError> {
                Ok(Some(self.answer.clone()))
            }
        }

        let (base, base_hash, variants) = base_and_variants(1);
        let mut w = PackWriter::new();
        w.push_delta(&base_hash, &variants[0].2).unwrap();
        let pack = w.finish().unwrap();
        let expected = PackError::DeltaBaseMissing(hash::to_hex(&base_hash)).to_string();

        // A different, perfectly valid object; bytes that are not an
        // object; and a pack-only delta object: none may stand in.
        let impostor = write_blob_via_serialize(b"a different valid object");
        let delta_obj = crate::serialize::serialize(&Object::Delta(crate::object::Delta {
            base_hash,
            result_size: 0,
            instructions: vec![],
        }))
        .unwrap();
        for answer in [impostor, b"garbage".to_vec(), delta_obj] {
            let mut emitted = Vec::new();
            let err =
                decode_entries_with(&pack, &mut Lying { answer }, DecodeLimits::default(), |e| {
                    emitted.push(e.id);
                    Ok(())
                })
                .unwrap_err();
            assert_eq!(err.to_string(), expected);
            assert!(emitted.is_empty(), "no target may be emitted");
        }

        // The genuine bytes from the same untrusted source are accepted.
        let (report, _) = decode_collect(&pack, &mut Lying { answer: base }).unwrap();
        assert_eq!(report.ids, vec![variants[0].0]);
    }

    #[test]
    fn store_source_is_verified_once() {
        // `multiple_deltas_against_shared_external_base_read_store_once`,
        // through the store-less decoder with `&ObjectStore` as source.
        const N: usize = 5;
        let (_dir, store) = fresh_store();
        let (base, base_hash, variants) = base_and_variants(N);
        store.write(&base).unwrap();
        let mut w = PackWriter::new();
        for (_, _, stream) in &variants {
            w.push_delta(&base_hash, stream).unwrap();
        }
        let pack = w.finish().unwrap();

        let reads_before = store.read_call_count();
        let mut source = &store;
        let (report, seen) = decode_collect(&pack, &mut source).unwrap();
        assert_eq!(store.read_call_count() - reads_before, 1);
        assert_eq!(report.delta_count, N);
        for ((id, bytes, _), (want_id, want, _)) in seen.iter().zip(&variants) {
            assert_eq!(id, want_id);
            assert_eq!(bytes, want);
        }
        // Store-less: nothing was written.
        for (id, _, _) in &variants {
            assert!(!store.contains(id));
        }
    }

    #[test]
    fn corrupt_store_base_is_a_loud_store_error() {
        // The verified store path keeps its pre-seam behavior: a base whose
        // on-disk bytes no longer hash to its id is `Store(HashMismatch)`,
        // not a silent "missing".
        use std::io::{Seek, Write};
        let (_dir, store) = fresh_store();
        let (base, base_hash, variants) = base_and_variants(1);
        store.write(&base).unwrap();
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(store.path_for(&base_hash))
            .unwrap();
        f.seek(std::io::SeekFrom::End(-1)).unwrap();
        f.write_all(&[base[base.len() - 1] ^ 0xFF]).unwrap();
        drop(f);
        let mut w = PackWriter::new();
        w.push_delta(&base_hash, &variants[0].2).unwrap();
        let pack = w.finish().unwrap();

        let reader = PackReader::read(&pack, &store).unwrap_err();
        let mut source = &store;
        let decoder = decode_entries_with(&pack, &mut source, DecodeLimits::default(), |_| Ok(()))
            .unwrap_err();
        assert!(matches!(reader, PackError::Store(_)), "{reader:?}");
        assert_eq!(reader.to_string(), decoder.to_string());
    }

    /// The memory probe: one 64 KiB raw base, then `n`
    /// deltas, each a valid SPEC-DELTA stream that rebuilds a distinct
    /// `target_len`-byte blob purely by copying base bytes (a few bytes of
    /// wire per 64 KiB of result; `pack-zstd` shrinks it further).
    /// Returns the pack and the ids of the delta targets.
    fn delta_bomb(n: u32, target_len: usize) -> (Vec<u8>, Vec<Hash>) {
        let base = write_blob_via_serialize(&vec![0u8; 65536]);
        let base_hash = hash::hash(&base);
        let zeros_at = u32::try_from(base.len() - 65536).unwrap();
        // Blob prologue + length for a `target_len`-byte blob.
        let mut prologue = write_blob_via_serialize(&[]);
        let len_at = prologue.len() - 4;
        prologue[len_at..].copy_from_slice(&u32::try_from(target_len).unwrap().to_le_bytes());
        let total = prologue.len() + target_len;

        let mut w = PackWriter::new();
        w.push_raw(base_hash, &base).unwrap();
        let mut ids = Vec::new();
        for i in 0..n {
            let mut s = vec![delta::STREAM_VERSION];
            s.extend_from_slice(&u32::try_from(base.len()).unwrap().to_le_bytes());
            s.extend_from_slice(&u32::try_from(total).unwrap().to_le_bytes());
            s.push(u8::try_from(prologue.len()).unwrap());
            s.extend_from_slice(&prologue);
            // Four distinguishing data bytes, then zeros copied from base.
            s.push(4);
            s.extend_from_slice(&i.to_le_bytes());
            let mut left = target_len - 4;
            while left > 0 {
                let len = left.min(65535);
                s.push(delta::OP_COPY);
                s.extend_from_slice(&zeros_at.to_le_bytes());
                s.extend_from_slice(&u16::try_from(len).unwrap().to_le_bytes());
                left -= len;
            }
            w.push_delta(&base_hash, &s).unwrap();
            let mut data = vec![0u8; target_len];
            data[..4].copy_from_slice(&i.to_le_bytes());
            ids.push(hash::hash(&write_blob_via_serialize(&data)));
        }
        (w.finish().unwrap(), ids)
    }

    #[test]
    fn delta_bomb_is_rejected_before_any_delta_is_applied() {
        // 16 deltas declaring 128 MiB each (2 GiB in all) from a pack of a
        // few hundred KiB at most: over the default 1 GiB budget, so the
        // decode fails before it applies (allocates) a single target.
        let (pack, _) = delta_bomb(16, 128 << 20);
        assert!(pack.len() < 512 * 1024, "pack is {} bytes", pack.len());
        let mut sink_calls = 0usize;
        let err = decode_entries_with(&pack, &mut NoExternalBases, DecodeLimits::default(), |_| {
            sink_calls += 1;
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(err, PackError::PackfileTooLarge), "{err:?}");
        assert_eq!(sink_calls, 0, "rejected before the first entry is judged");
    }

    #[test]
    fn decode_budget_is_caller_set() {
        // The same construction at a small size decodes to real objects
        // under a budget that covers it, and fails under one just short of
        // the declared results alone. (Under `pack-zstd` the writer also
        // compresses the streams, whose claims are charged too, so the
        // exact boundary depends on the build.)
        const TARGET: usize = 256 * 1024;
        let (pack, ids) = delta_bomb(3, TARGET);
        let declared = 3 * (TARGET as u64 + 10);

        let fits = DecodeLimits::default().with_max_decoded_bytes(2 * declared);
        let (_dir, store) = fresh_store();
        let unpacked = PackReader::read(&pack, &store).unwrap();
        let mut seen = Vec::new();
        let report = decode_entries_with(&pack, &mut NoExternalBases, fits, |e| {
            seen.push(e.id);
            Ok(())
        })
        .unwrap();
        assert_eq!(report.ids, unpacked.stored);
        assert_eq!(seen[1..], ids[..]);

        let short = DecodeLimits::default().with_max_decoded_bytes(declared - 1);
        let err = decode_entries_with(&pack, &mut NoExternalBases, short, |_| Ok(())).unwrap_err();
        assert!(matches!(err, PackError::PackfileTooLarge), "{err:?}");
    }

    #[test]
    fn compressed_claims_are_charged_before_decompression() {
        // A v2 `0x03` entry claiming 512 MiB behind a bogus frame: a
        // decoder that decompressed first would fail on the frame; the
        // budget must reject on the claim alone.
        let claimed = u32::try_from(512usize << 20).unwrap();
        let mut buf = Vec::new();
        buf.extend_from_slice(MAGIC);
        buf.extend_from_slice(&VERSION_V2.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.push(0x03);
        let mut inner = claimed.to_le_bytes().to_vec();
        inner.extend_from_slice(&[0u8; 8]);
        buf.extend_from_slice(&u32::try_from(inner.len()).unwrap().to_le_bytes());
        buf.extend_from_slice(&inner);
        let pack = finish_pack_body(buf);

        let small = DecodeLimits::default().with_max_decoded_bytes(1 << 20);
        let err = decode_entries_with(&pack, &mut NoExternalBases, small, |_| Ok(())).unwrap_err();
        assert!(matches!(err, PackError::PackfileTooLarge), "{err:?}");
        // Within budget, the frame itself is what fails.
        let err = decode_entries_with(&pack, &mut NoExternalBases, DecodeLimits::default(), |_| {
            Ok(())
        })
        .unwrap_err();
        assert!(!matches!(err, PackError::PackfileTooLarge), "{err:?}");
    }

    #[test]
    fn payload_len_u32_max_is_a_clean_error() {
        // `pos + payload_len` used to overflow a 32-bit `usize` (wasm32)
        // here; the checks are now subtraction-based. 64-bit hosts get the
        // same clean `UnexpectedEof`; `kit-core-wasm-check` runs the
        // wasm32 lane.
        let blob = write_blob_via_serialize(&[1, 2, 3]);
        let mut w = PackWriter::new_raw_only();
        w.push_raw(hash::hash(&blob), &blob).unwrap();
        let mut pack = w.finish().unwrap();
        pack[HEADER_LEN + 1..HEADER_LEN + 5].copy_from_slice(&u32::MAX.to_le_bytes());
        let split = pack.len() - TRAILER_LEN;
        let trailer = hash::hash(&pack[..split]);
        pack[split..].copy_from_slice(&trailer);

        assert!(matches!(
            PackEntries::new(&pack).unwrap_err(),
            PackError::UnexpectedEof
        ));
        assert!(matches!(
            delta_base_hashes(&pack).unwrap_err(),
            PackError::UnexpectedEof
        ));
        let err = decode_entries_with(&pack, &mut NoExternalBases, DecodeLimits::default(), |_| {
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(err, PackError::UnexpectedEof), "{err:?}");
    }

    #[test]
    fn only_named_bases_stay_resident() {
        // Behavioral pin for the retention rule: an entry no delta names
        // is dropped after the sink, yet a later delta against an earlier
        // *named* entry (raw or delta target) still resolves.
        let (base, base_hash, variants) = base_and_variants(2);
        let unrelated = write_blob_via_serialize(b"never a base");
        let (t0_hash, t0, _) = &variants[0];
        let mut chained = t0.clone();
        let last = chained.len() - 1;
        chained[last] ^= 0x01;
        let mut w = PackWriter::new();
        w.push_raw(hash::hash(&unrelated), &unrelated).unwrap();
        w.push_raw(base_hash, &base).unwrap();
        w.push_delta(&base_hash, &variants[0].2).unwrap();
        w.push_delta(t0_hash, &delta::encode(t0, &chained).unwrap())
            .unwrap();
        let pack = w.finish().unwrap();
        let (_dir, store) = fresh_store();
        let unpacked = PackReader::read(&pack, &store).unwrap();
        let (report, _) = decode_collect(&pack, &mut NoExternalBases).unwrap();
        assert_eq!(report.ids, unpacked.stored);
    }

    /// A repository-membership source over in-memory objects, counting
    /// fetches (the `bomb ext` shape: bases live only here).
    struct Members {
        objects: std::collections::HashMap<Hash, Vec<u8>>,
        fetches: usize,
    }

    impl DeltaBaseSource for Members {
        fn base(&mut self, id: &Hash) -> Result<Option<Vec<u8>>, PackError> {
            self.fetches += 1;
            Ok(self.objects.get(id).cloned())
        }
    }

    /// Two 600 KiB member blobs and a tiny delta against each: `(source,
    /// [(base id, delta stream)])`. Each delta rebuilds a small blob, so
    /// its declared result is a few hundred bytes.
    fn large_member_bases() -> (Members, Vec<(Hash, Vec<u8>)>) {
        let mut objects = std::collections::HashMap::new();
        let mut deltas = Vec::new();
        for seed in [1u64, 2] {
            let base = write_blob_via_serialize(&incompressible_bytes(seed, 600 * 1024));
            let id = hash::hash(&base);
            let target = write_blob_via_serialize(&base[10..300]);
            deltas.push((id, delta::encode(&base, &target).unwrap()));
            objects.insert(id, base);
        }
        (
            Members {
                objects,
                fetches: 0,
            },
            deltas,
        )
    }

    fn pack_of_deltas(deltas: &[&(Hash, Vec<u8>)]) -> Vec<u8> {
        let mut w = PackWriter::new();
        for (base, stream) in deltas {
            w.push_delta(base, stream).unwrap();
        }
        w.finish().unwrap()
    }

    #[test]
    fn external_bases_are_charged_against_the_budget() {
        let one_mib = DecodeLimits::default().with_max_decoded_bytes(1 << 20);
        let (mut members, deltas) = large_member_bases();

        // A then B then A: A must stay cached while B is fetched, so the
        // two 600 KiB bases are held at once and pass the 1 MiB budget at
        // B's fetch. Only the first delta reaches the sink.
        let pack = pack_of_deltas(&[&deltas[0], &deltas[1], &deltas[0]]);
        let mut sink_calls = 0usize;
        let err = decode_entries_with(&pack, &mut members, one_mib, |_| {
            sink_calls += 1;
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(err, PackError::PackfileTooLarge), "{err:?}");
        assert_eq!(sink_calls, 1);

        // A single base larger than the budget fails before any sink call.
        let half_mib = DecodeLimits::default().with_max_decoded_bytes(512 * 1024);
        let pack = pack_of_deltas(&[&deltas[0]]);
        let mut sink_calls = 0usize;
        let err = decode_entries_with(&pack, &mut members, half_mib, |_| {
            sink_calls += 1;
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(err, PackError::PackfileTooLarge), "{err:?}");
        assert_eq!(sink_calls, 0);
    }

    #[test]
    fn external_base_charge_is_released_after_its_last_use() {
        // A, A, then B: A's last use comes before B is fetched, so A is
        // dropped and its charge credited back; the peak is one base, and
        // the same 1 MiB budget accepts the pack. A is fetched once.
        let one_mib = DecodeLimits::default().with_max_decoded_bytes(1 << 20);
        let (mut members, deltas) = large_member_bases();
        let pack = pack_of_deltas(&[&deltas[0], &deltas[0], &deltas[1]]);
        let report = decode_entries_with(&pack, &mut members, one_mib, |_| Ok(())).unwrap();
        assert_eq!(report.delta_count, 3);
        assert_eq!(members.fetches, 2);
    }

    #[test]
    fn sink_error_stops_decode() {
        let mut w = PackWriter::new();
        let mut ids = Vec::new();
        for i in 0..5u32 {
            let blob = write_blob_via_serialize(&i.to_le_bytes());
            ids.push(w.push_raw(hash::hash(&blob), &blob).unwrap());
        }
        let pack = w.finish().unwrap();

        let mut seen = Vec::new();
        let err = decode_entries_with(&pack, &mut NoExternalBases, DecodeLimits::default(), |e| {
            seen.push(e.id);
            if seen.len() == 2 {
                return Err(PackError::TrailingData);
            }
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(err, PackError::TrailingData), "{err:?}");
        assert_eq!(seen, ids[..2]);
    }

    #[test]
    fn pack_entries_is_raw_only_false_for_delta() {
        let base = write_blob_via_serialize(b"base-for-delta-scan");
        let base_hash = hash::hash(&base);
        let target = write_blob_via_serialize(b"target-for-delta-scan!");
        let stream = delta::encode(&base, &target).unwrap();
        let mut w = PackWriter::new();
        w.push_raw(base_hash, &base).unwrap();
        w.push_delta(&base_hash, &stream).unwrap();
        let pack = w.finish().unwrap();
        let entries = PackEntries::new(&pack).unwrap();
        assert!(!entries.is_raw_only());
        assert_eq!(entries.first_non_raw_index(), Some(1));
    }
}

/// Kani proof harnesses (`cargo kani -p kit-core --no-default-features
/// -Z stubbing --harness pack_`, see `delta.rs`; the reader-side zstd
/// call is stubbed either way and the writer never compresses below
/// `MIN_COMPRESS_LEN`, so the feature does not change what is checked),
/// the model-checked counterparts of the `pack` and `pack_entries` fuzz
/// targets.
///
/// BLAKE3 is stubbed with a cheap deterministic `toy_hash`: the trailer
/// bytes stay fully symbolic, so both the §8 trailer-match and -mismatch
/// paths are explored, and the writer/reader round-trip still agrees on
/// one function. zstd (C FFI, not modelable) is stubbed with a
/// nondeterministic "fail, or return any <= 2-byte buffer" — a sound
/// over-approximation for panic-freedom of the surrounding framing code.
/// `PackReader::read` itself needs an on-disk `ObjectStore`, which Kani
/// cannot model. A store-free harness over its per-entry steps (entry
/// parsing + the storability gate) ran out of memory even for one 5-byte
/// entry frame: CBMC's symbolic execution of the `PackError` →
/// `StoreError` → `std::io::Error` drop glue dominates (~13 min), so
/// that composition is left to the `pack` fuzz target.
///
/// The `pack_window_cursor_*` harnesses cover the one new decoder surface
/// of the windowed reader (SPEC-PACKFILE §11): the persisted resumable
/// cursor (`window::WindowCursor::from_bytes`). Its framing path shares
/// `decode_payload` with `PackEntries`; `rewrite::rewrite_excluding`
/// parses through `PackEntries`/`decode_entries_with` and adds no decoder.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Loop-free deterministic stand-in for BLAKE3: the first and last
    /// 16 bytes of `data` plus its length (loop-free so it does not
    /// interact with the global unwind bound).
    fn toy_hash(data: &[u8]) -> Hash {
        let mut h = [0u8; hash::HASH_LEN];
        let n = data.len().min(16);
        h[..n].copy_from_slice(&data[..n]);
        h[16..16 + n].copy_from_slice(&data[data.len() - n..]);
        #[allow(clippy::cast_possible_truncation)]
        {
            h[31] ^= data.len() as u8;
        }
        h
    }

    fn stub_zstd_claim(_frame: &[u8], _claim: usize) -> Result<(), PackError> {
        if kani::any() {
            return Err(PackError::ZstdDecompress(String::new()));
        }
        Ok(())
    }

    fn stub_zstd(_frame: &[u8], _capacity: usize, output: &mut Vec<u8>) -> Result<(), PackError> {
        if kani::any() {
            return Err(PackError::ZstdDecompress(String::new()));
        }
        let buf: [u8; 2] = kani::any();
        let n: usize = kani::any_where(|&n| n <= 2);
        output.clear();
        output.extend_from_slice(&buf[..n]);
        Ok(())
    }

    /// Symbolic pack with an entry area of exactly `BODY` bytes (header,
    /// body and trailer all symbolic). Harnesses call this once per
    /// concrete `BODY` so CBMC can constant-fold the pack length.
    fn any_pack<const BODY: usize>() -> Vec<u8> {
        let head: [u8; HEADER_LEN] = kani::any();
        let body: [u8; BODY] = kani::any();
        let trailer: [u8; TRAILER_LEN] = kani::any();
        let mut v = Vec::with_capacity(HEADER_LEN + BODY + TRAILER_LEN);
        v.extend_from_slice(&head);
        v.extend_from_slice(&body);
        v.extend_from_slice(&trailer);
        v
    }

    fn entries_at<const BODY: usize>() {
        let bytes = any_pack::<BODY>();
        let parsed = PackEntries::new(&bytes);
        let Ok(mut entries) = parsed else {
            kani::cover!(
                matches!(parsed, Err(PackError::PackfileCorrupted)),
                "bad_trailer"
            );
            kani::cover!(matches!(parsed, Err(PackError::TrailingData)), "trailing");
            return;
        };
        let split = bytes.len() - TRAILER_LEN;
        assert_eq!(&bytes[..4], MAGIC.as_slice());
        assert!(entries.version == VERSION || entries.version == VERSION_V2);
        assert_eq!(toy_hash(&bytes[..split]).as_slice(), &bytes[split..]);
        let count = entries.count;
        let raw_only = entries.is_raw_only();
        let v1 = entries.version == VERSION;
        let mut ok = 0u32;
        let mut failed = false;
        while let Some(item) = entries.next() {
            let r = entries.last_payload_range().expect("set after an item");
            assert!(HEADER_LEN + ENTRY_FRAME_LEN <= r.start && r.end <= split);
            match item {
                Ok(PackEntry::Raw { bytes: b }) => {
                    assert!(!v1 || matches!(b, Cow::Borrowed(_)));
                    ok += 1;
                }
                Ok(PackEntry::Delta { .. }) => {
                    assert!(!raw_only);
                    ok += 1;
                }
                Err(_) => {
                    assert!(!v1, "a v1 pack accepted by new() must iterate cleanly");
                    failed = true;
                }
            }
        }
        if !failed {
            assert_eq!(ok, count);
            assert_eq!(entries.pos, split);
        }
        kani::cover!(count == 2 && ok == 2, "two_entries");
        kani::cover!(!raw_only && ok >= 1, "delta_or_zstd_entry");
    }

    /// `pack_entries` target, 5-byte entry area (exactly one entry frame
    /// — type + length — with an empty payload, or a truncated/oversized
    /// one), header, frame and trailer all symbolic (so any magic,
    /// version, `entry_count` and trailer): `PackEntries::new` and full
    /// iteration never panic/overflow/read OOB. On `Ok`: magic/version
    /// valid (§1), trailer equals the hash of the preceding bytes (§8), a
    /// v1 pack yields exactly `entry_count` `Ok` items ending at the
    /// trailer with no gap (§3, §6), every payload range lies inside the
    /// entry area (§2), and `is_raw_only` ⇒ no delta item.
    ///
    /// Run with `-Z unstable-options --cbmc-args --unwindset memcmp.0:33`
    /// (the 32-byte trailer comparison); every other loop is bounded by
    /// the global unwind of 4, which keeps CBMC from unrolling the
    /// symbolic-`entry_count` loop 33 times. Unwinding assertions stay
    /// on, so a too-small bound fails loudly. One entry-area length per
    /// harness: 0..=6 (and 0..=12) in one harness did not finish within
    /// 15 min, and the empty (0-byte) area alone ran out of memory.
    #[kani::proof]
    #[kani::stub(crate::hash::hash, toy_hash)]
    #[kani::stub(zstd_decompress_into, stub_zstd)]
    #[kani::stub(check_zstd_claim, stub_zstd_claim)]
    #[kani::unwind(4)]
    fn pack_entries_one_frame() {
        entries_at::<5>();
    }

    /// As above for a 10-byte entry area: two empty-payload entries (or
    /// one with a 5-byte payload).
    #[kani::proof]
    #[kani::stub(crate::hash::hash, toy_hash)]
    #[kani::stub(zstd_decompress_into, stub_zstd)]
    #[kani::stub(check_zstd_claim, stub_zstd_claim)]
    #[kani::unwind(4)]
    fn pack_entries_two_entries() {
        entries_at::<10>();
    }

    fn writer_rt<const R: usize, const S: usize>(with_delta: bool) {
        let raw: [u8; R] = kani::any();
        let base: Hash = kani::any();
        let stream: [u8; S] = kani::any();

        let mut w = PackWriter::new();
        w.push_raw(hash::ZERO, &raw).expect("raw fits caps");
        if with_delta {
            w.push_delta(&base, &stream).expect("delta fits caps");
        }
        let pack = w.finish().expect("finish");

        let mut it = PackEntries::new(&pack).expect("own pack parses");
        assert_eq!(it.version, VERSION);
        assert_eq!(it.is_raw_only(), !with_delta);
        match it.next() {
            Some(Ok(PackEntry::Raw { bytes })) => {
                assert_eq!(bytes.as_ref(), raw);
            }
            _ => panic!("first entry must be the pushed raw payload"),
        }
        if with_delta {
            match it.next() {
                Some(Ok(PackEntry::Delta {
                    base: b,
                    stream: st,
                })) => {
                    assert_eq!(b, base);
                    assert_eq!(st.as_ref(), stream);
                }
                _ => panic!("second entry must be the pushed delta"),
            }
            assert_eq!(it.first_non_raw_index(), Some(1));
        }
        assert!(it.next().is_none());
    }

    /// Writer → reader round-trip (SPEC-PACKFILE §1–§3): a pack built by
    /// `PackWriter` from one raw entry of 1 symbolic byte is accepted by
    /// `PackEntries::new` as v1 (no compression below `MIN_COMPRESS_LEN`)
    /// and yields exactly the pushed entry. CBMC's symbolic execution of
    /// the `PackError` → `StoreError` → `std::io::Error` drop glue costs
    /// ~4 min per writer/reader pass here, so the bound is one entry
    /// shape (0..=2 bytes in one harness, and a raw + delta pack, ran out
    /// of memory; the delta writer path is covered by the unit tests).
    #[kani::proof]
    #[kani::stub(crate::hash::hash, toy_hash)]
    // Run with `-Z unstable-options --cbmc-args --unwindset memcmp.0:33`
    // (32-byte trailer / base-hash comparisons); <= 2 entries otherwise.
    #[kani::unwind(4)]
    fn pack_writer_roundtrip_raw() {
        writer_rt::<1, 0>(false);
    }

    /// Canary: with the trailer check in place, a single flipped body
    /// byte must be detectable — the checker has to falsify "every
    /// single-byte mutation of a valid pack still parses".
    #[kani::proof]
    #[kani::stub(crate::hash::hash, toy_hash)]
    // As above: `--cbmc-args --unwindset memcmp.0:33`.
    #[kani::unwind(4)]
    #[kani::should_panic]
    fn pack_canary_mutation_still_parses() {
        let mut w = PackWriter::new_raw_only();
        w.push_raw(hash::ZERO, b"ab").expect("raw fits caps");
        let mut pack = w.finish().expect("finish");
        let i: usize = kani::any_where(|&i| i < pack.len());
        let flip: u8 = kani::any_where(|&f| f != 0);
        pack[i] ^= flip;
        assert!(PackEntries::new(&pack).is_ok());
    }

    /// A checksum-valid symbolic cursor encoding (canonical v1 field
    /// order: see the `window::cursor` module doc) of `N` body bytes, all
    /// symbolic except the option tags (0/1) at the concrete `(offset,
    /// present)` positions in `tags` and the two tree depth bytes at
    /// `depths`, which are 0. A symbolic tag or depth byte (even one
    /// restricted to "valid or rejected") makes CBMC explore every
    /// layout after it (the reader's `Result` is merged at each return,
    /// so later field offsets become symbolic); that did not finish within
    /// 10 min. The (toy) checksum is appended
    /// so the checksum gate passes and every field parser and the
    /// geometry validation run on attacker-chosen values.
    fn cursor_bytes<const N: usize>(tags: &[(usize, bool)], depths: [usize; 2]) -> Vec<u8> {
        let mut body: [u8; N] = kani::any();
        for &(at, present) in tags {
            body[at] = u8::from(present);
        }
        for at in depths {
            body[at] = 0;
        }
        let mut out = Vec::with_capacity(N + hash::HASH_LEN);
        out.extend_from_slice(&body);
        out.extend_from_slice(&toy_hash(&body));
        out
    }

    /// Layout A (125-byte body): first-window boundary bound to the
    /// trailer anchor, no pack id requested, no first-non-raw index;
    /// current-window prefix commitment present; both trees empty.
    /// Offsets: version 0, four u64 + three u32 at 1..45, tags at 45
    /// (first-non-raw), 54 (expected), 55 (anchor) + digest, 88 (prefix)
    /// + digest, trees at 121/122 and 123/124.
    fn cursor_anchor() -> Vec<u8> {
        cursor_bytes::<125>(
            &[
                (45, false),
                (54, false),
                (55, true),
                (88, true),
                (122, false),
                (124, false),
            ],
            [121, 123],
        )
    }

    /// Resumable-cursor decoder (`window::WindowCursor::from_bytes`, the
    /// persisted state of the SPEC-PACKFILE §11 windowed reader) on a
    /// checksum-valid layout-A encoding whose every numeric field and
    /// digest is symbolic: decoding (field parsing, trailing-byte check,
    /// geometry validation) never panics, overflows
    /// or reads out of bounds; `cover` shows acceptance is reachable.
    /// (Also asserting that an accepted cursor re-encodes byte-exactly
    /// via `to_bytes`, and the pack-id-bound layout, each did not finish
    /// within 15 min; the round-trip stays with the `window` unit tests.)
    #[kani::proof]
    #[kani::stub(crate::hash::hash, toy_hash)]
    // Run with `-Z unstable-options --cbmc-args --unwindset memcmp.0:33`
    // (checksum comparison); the tree loops read no CVs.
    #[kani::unwind(7)]
    fn pack_window_cursor_decode() {
        let got = window::WindowCursor::from_bytes(&cursor_anchor());
        let ok = got.is_ok();
        // Skip the harness-side `PackError` drop glue (`Store` →
        // `std::io::Error`); nothing about dropping is checked here.
        core::mem::forget(got);
        kani::cover!(ok, "accepted_anchor_cursor");
    }

    /// A concrete, valid layout-A cursor (100-byte pack, 64 KiB windows,
    /// boundary right after the header, no entries; symbolic anchor and
    /// prefix digests) with `mask` XORed into the low byte of `pack_len`
    /// (offset 1, inside the checksummed body) after the checksum is
    /// computed. Every flipped `pack_len` in 44..=255 is still valid
    /// geometry for this cursor, so for those only the checksum rejects.
    fn flipped_cursor(mask: u8) -> Vec<u8> {
        let mut body = [0u8; 125];
        body[0] = 1; // cursor encoding version
        body[1..9].copy_from_slice(&100u64.to_le_bytes()); // pack_len
        body[9..17].copy_from_slice(&(64u64 << 10).to_le_bytes()); // window
        body[17..25].copy_from_slice(&12u64.to_le_bytes()); // pos
        body[33..37].copy_from_slice(&1u32.to_le_bytes()); // pack version
        body[55] = 1; // anchor present
        body[56..88].copy_from_slice(&kani::any::<Hash>());
        body[88] = 1; // window prefix present
        body[89..121].copy_from_slice(&kani::any::<Hash>());
        let mut out = body.to_vec();
        out.extend_from_slice(&toy_hash(&body));
        out[1] ^= mask;
        out
    }

    /// Checksum gate: the concrete cursor above decodes iff it is
    /// unmodified, i.e. every single-byte change to its `pack_len` field
    /// (most of which leave a still-valid cursor) is rejected. One
    /// `from_bytes` call per harness: each costs ~7 min of CBMC symbolic
    /// execution (~6.8M steps, much of it `PackError` → `StoreError` →
    /// `std::io::Error` machinery), so two calls did not finish within
    /// 15 min.
    #[kani::proof]
    #[kani::stub(crate::hash::hash, toy_hash)]
    // As above: `--cbmc-args --unwindset memcmp.0:33`.
    #[kani::unwind(7)]
    fn pack_window_cursor_flip_rejected() {
        let mask: u8 = kani::any();
        let got = window::WindowCursor::from_bytes(&flipped_cursor(mask));
        let ok = got.is_ok();
        core::mem::forget(got);
        assert_eq!(ok, mask == 0);
    }

    /// Canary: the checker must falsify "a flipped `pack_len` byte still
    /// decodes" (the negation of the property above).
    #[kani::proof]
    #[kani::stub(crate::hash::hash, toy_hash)]
    // As above: `--cbmc-args --unwindset memcmp.0:33`.
    #[kani::unwind(7)]
    #[kani::should_panic]
    fn pack_window_cursor_canary_flip_accepted() {
        let got =
            window::WindowCursor::from_bytes(&flipped_cursor(kani::any_where(|&m: &u8| m != 0)));
        let ok = got.is_ok();
        core::mem::forget(got);
        assert!(ok);
    }
}
