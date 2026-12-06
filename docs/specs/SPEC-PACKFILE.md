---
spec: SPEC-PACKFILE
version: 2
status: stable-normative
audience: implementers of compatible packfile readers and writers; transport implementers
---

# SPEC-PACKFILE: kit packfile format (v1 + v2)

Status: **Normative** for kit v1 and v2.
Scope: the byte layout of a `.kit`-produced packfile, used for
transport upload/download, bundle exchange, and local object storage.

This spec defines the pack format and its magic.
Version 2 (§3.3, §3.4) adds per-entry zstd compression;
it does not change header framing, caps, ordering, or trailer
semantics from v1 &mdash; only two new entry types.

---

## 1. High-level layout

```
offset  size          field
0       4             magic               "KIT\0"   (0x4B 0x49 0x54 0x00)
4       4             version             u32 LE, == 1 or 2
8       4             entry_count         u32 LE
12      …             entries             entry_count entries
…       32            trailer             BLAKE3(all preceding bytes)
```

The **trailer** is computed over bytes `[0 .. trailer_offset)` &mdash; that is,
everything written before the trailer itself. It is not a signature.
Its purpose is defense-in-depth against bit-rot on transports that do
not guarantee byte-exact delivery (for example S3 after a proxy).

The first four bytes MUST be the ASCII literal `"KIT\0"`. Any reader
encountering something else MUST fail with `InvalidMagic`.

**Version byte rule:** the first four bytes MUST remain `"KIT\0"` in
every future version. Format evolution is signaled by the `version`
field. A reader seeing `"KIT\0"` plus unknown version MUST fail
`UnsupportedPackVersion` (not `InvalidMagic`), so clients can
distinguish "wrong tool" from "too-new pack".

**Writer version-selection rule (v2):** `PackWriter` decides `version`
per pack, not per build. It emits `version = 1` when the finished pack
contains zero compressed entries (`0x03`/`0x04`), and `version = 2`
when it contains at least one &mdash; even if the pack is otherwise a mix of
compressed and uncompressed entries. This is the simplest correct
rule: a v1-capable reader can consume any pack that doesn't actually
use the v2-only entry types, and any pack that does is unambiguously
flagged v2 so an old reader fails closed (`UnsupportedPackVersion`)
instead of misinterpreting a `0x03`/`0x04` payload as something else.
Callers never choose the version explicitly; it falls out of whether
any pushed entry ended up compressed under the policy in §3.3.

---

## 2. Entry framing

**Protocol requirement.**

Each entry:

```
[u8 entry_type]
[u32 LE payload_len]                         0 .. 2^32 - 1
[payload_len bytes payload]                  type-specific, see §3
```

`payload_len` is the length of the payload only; it excludes the
1-byte `entry_type` and the 4-byte length field itself. Readers MUST
bounds-check every `payload_len` against the remaining packfile tail
(before the trailer) to avoid buffer over-read.

All 32 bits of the length field are significant. The maximum representable
value is `4,294,967,295`; the field has no signed interpretation or reserved
high bit. This does not waive §5's cumulative cap, deployment limits, or the
available bytes before the trailer. Readers MUST evaluate length, offset, and
sum arithmetic without wraparound, and MUST reject a payload extending past
the trailer. A representable length does not require an implementation to
allocate a buffer of that size.

---

## 3. Entry types

```
0x00    raw          payload = serialized kit object (see SPEC-OBJECTS)
0x02    delta        payload = [32 base_hash] [instructions]  (see SPEC-DELTA)
0x03    zstd-raw     v2 only. payload = [4 uncompressed_len][zstd frame]
0x04    zstd-delta   v2 only. payload = [32 base_hash][4 uncompressed_len][zstd frame]
```

Notes:

- `0x01` is **reserved** and MUST NOT be emitted by any writer. Readers
  MUST reject it with `InvalidEntryType`.
- `0x03` and `0x04` are legal ONLY inside a `version = 2` pack. A
  reader encountering `0x03`/`0x04` inside a `version = 1`-declared
  pack MUST reject it with `InvalidEntryType` &mdash; it is exactly as
  invalid there as any other unrecognized type, not silently accepted
  or reinterpreted. (§9 note: this is a stricter-than-strictly-necessary
  rule &mdash; nothing about the byte layout of `0x03`/`0x04` depends on the
  header version &mdash; but pinning entry-type legality to the declared
  version keeps "which entry types can appear here" a single,
  header-derived fact instead of something a reader has to discover
  per-entry.)
- Any other value → `InvalidEntryType`.

### 3.1 `raw` (0x00)

A raw-only v1 pack (every entry `0x00`, header `version = 1`) is the
closure-profile carrier in [SPEC-DISCLOSURE](SPEC-DISCLOSURE.md) §7:
wasm verifiers are built without `pack-zstd` and consume this shape
only.

Payload is exactly the bytes you would get from SPEC-OBJECTS
serialization, starting with the object prologue. Unpackers insert
these bytes into the object store verbatim after verifying the object's
type-dependent id and canonical encoding (SPEC-OBJECTS §10). The store
can keep the bytes loose or in a local pack (§3.1.1).

#### 3.1.1 Local packs

A local pack has the §1 header with `version = 1`, exactly one raw
(`0x00`) frame per distinct object id, and the §8 trailer. Readers MUST
reject other header versions and entry types in local packs. The
`0x03` entry remains exclusive to version-2 packfiles (§3.3).

A local reader MUST accept any canonical, storable SPEC-OBJECTS object
up to and including 1 GiB of serialized bytes, whatever its kind,
size, or use as a chunk. It enforces the §5 format caps of 10,000,000
entries and 4 GiB of payload. The transport's whole-body and decode
budgets apply to wire packs. Frame overhead can place local payload
offsets above 4 GiB. The 64 MiB fetch publication target and the
262,154-byte fetch selection limit are writer rules in
[SPEC-TRANSPORT](SPEC-TRANSPORT.md#pack-chain-fetch).

The pair lives in the common object directory under
`objects/pack/<key>.pack` and `objects/pack/<key>.idx`. The key is 64
lowercase hex digits encoding BLAKE3 of the entire pack, trailer
included (§7). Pack bytes are immutable. The index is a separate,
rebuildable locator. All integer fields are unsigned little-endian.

| Field | Size | Meaning |
|---|---|---|
| Magic | 4 bytes | ASCII `KITX` |
| Index version | 4 bytes | `1`, the same version as the pack header |
| Count | 4 bytes | Number of frames, `N` |
| Fanout | 256 × 4 bytes | Bucket `i` counts ids with first byte ≤ `i` |
| Object ids | `N` × 32 bytes | Binary ids in strictly increasing byte order |
| Payload offsets | `N` × 8 bytes | Absolute offsets from pack byte zero, past each five-byte frame header |
| Payload lengths | `N` × 4 bytes | On-disk payload bytes, including the object prologue |
| Pack key | 32 bytes | Binary key encoded by both filenames |
| Index checksum | 32 bytes | BLAKE3 of all preceding index bytes |

The letters after `bmt-v2\n` in the repository marker form a set of
required capabilities. If a reader encounters an unknown letter, it
MUST refuse to open the store with `IncompatibleRepoFormat` and tell the
user to update kit. The marker is exactly one of `bmt-v2\n`, `bmt-v2\n\0`
and `bmt-v2\nP`. The zero-tail form represents a lost activation and
selects loose storage. See
[SPEC-OBJECTS §10](SPEC-OBJECTS.md#10-storage).

On a live pair whose pack header version and index version are the same
unknown version, readers MUST raise `IncompatibleRepoFormat` and tell the
user to update kit. Readers check the version before using its declared
layout. Repair MUST preserve such a pair. A pair in which only one file has
an unknown version, or in which the two versions differ, is damage to that
pair, reported as such (SPEC-OBJECTS, "Object lookup"). A change to either
format therefore bumps both versions together, so that an older reader can
tell a newer pair from damage.

The exact version-1 index size is `1,100 + 44 × N` bytes. Before
allocating or following an offset, check the magic, version, key, count,
exact file size, fanout bounds, and arithmetic and integer conversions.
Ordinary lookups check the extent of each selected row, including the
five-byte frame header. Check the frame type and length before using
its payload. Full object reads check canonical encoding and recompute
the requested id. Bound cached row bytes and open file handles
independently of the number of local packs.

Integrity scans, repair, merge and retirement MUST verify the full index
checksum. Reject duplicate or unsorted ids, fanout inconsistent with the
ids, and overlapping or missing extents. Check the pack trailer and
whole-file key, walk the declared frames to the trailer with no gaps or
extra data, and check the one-to-one correspondence of frames and index
rows. Check canonical encoding and recompute each indexed id using
SPEC-OBJECTS §10. A writer performs these checks on the pair it seals
or on the rebuilt index and its verified pack.

See [SPEC-OBJECTS §10](SPEC-OBJECTS.md#10-storage) for marker activation,
discovery, publication, and the mixed local-pack conformance vector.

### 3.2 `delta` (0x02)

**Protocol requirement.**

Payload:

```
[32 bytes base_hash]
[all remaining payload bytes = SPEC-DELTA stream]
```

`base_hash` MUST be eligible at delta-resolution time under §4: either an
earlier successfully decoded and reconstructed object in the same pack, or
an eligible object already present in the destination. An earlier delta
result is eligible just as an earlier raw object is. If unresolvable →
`DeltaBaseMissing`.

Delta payloads reconstruct a full serialized object (with its
SPEC-OBJECTS prologue). The reconstructed bytes are then run through
the same type-dependent id rule as a `raw` entry (SPEC-OBJECTS §10 /
SPEC-MERKLE-OBJECTS) to produce the object's storage path &mdash; never a
flat `BLAKE3(bytes)` for a reconstructed `Tree` or `ChunkedBlob`.

Readers MUST validate every `raw` payload and every reconstructed delta
target as a canonical SPEC-OBJECTS object before storing it. Payloads
that fail object deserialization, or deserialize as pack-only
`Object::Delta`, are rejected and MUST NOT be written to the object
store.

### 3.3 `zstd-raw` (0x03, v2 only)

Payload:

```
[4 bytes uncompressed_len]     u32 LE
[remaining payload bytes]      one zstd frame
```

Decompressing the zstd frame MUST yield exactly `uncompressed_len`
bytes, and those bytes are byte-for-byte what a `0x00 raw` entry's
payload would be for the same object &mdash; a fully serialized SPEC-OBJECTS
object, prologue included. A `0x03` entry is otherwise handled
identically to `0x00`: the decompressed bytes are validated as a
canonical storable object and hashed to produce the storage path.

**Compression is per-entry, not whole-pack.** Each `0x03`/`0x04`
entry carries its own independent zstd frame; there is no shared
dictionary and no whole-pack compression stream. This keeps every
other section of this spec (§2 framing, §5 caps, §6 parsing model, §8
trailer) unchanged &mdash; a reader can still bounds-check, cap, and hash
the pack exactly as before, treating each entry's payload as an
opaque, independently-sized blob. It also bounds decompression memory
to one entry at a time regardless of pack size.

**Writer compression policy.** A writer MAY choose not to compress at
all (an all-`0x00`/`0x02` pack is always valid, and stays `version =
1`, see §1). When a writer does apply compression, this spec pins the
decision rule so independent implementations produce comparable
packs: compress a candidate payload of `raw_len` bytes only when
`raw_len >= 64` (skip tiny payloads &mdash; compression's per-entry framing
overhead and CPU cost isn't worth it below this) **and** `4 +
zstd_compressed_len < raw_len` (strictly smaller on the wire than
sending it uncompressed &mdash; the same "strictly smaller or don't bother"
posture as the delta-preference heuristic in §3, mirrored here for
consistency). A writer MUST NOT emit a `0x03` or `0x04` entry whose
`uncompressed_len` would exceed `MAX_RAW_OBJECT_SIZE`; it writes such a
payload uncompressed (`0x00` or `0x02`). Kit's writer also writes a payload
uncompressed when `uncompressed_len` plus the entry's wire `payload_len`
would exceed 1 GiB, the decoded-byte budget of `DecodeLimits::default()`: a
reader that carries a compressed entry across windows charges both.
kit's own writer uses zstd compression level 3 (the
library default); this spec does not mandate a specific level, since
the byte layout is level-independent &mdash; any level a compliant zstd
decoder can read is valid.

**Decoder bomb-guarding is normative, not a suggestion.** Before
allocating a decompression buffer, a reader MUST check the claimed
`uncompressed_len` against the object-store size cap
(`kit_core::store::MAX_RAW_OBJECT_SIZE`, 1 GiB) and reject
oversized claims before allocating anything for them. Decompression
MUST then be bounded to at most `uncompressed_len` bytes (for example via a
capacity-bounded decompress call, not an unbounded stream copy) so a
truncated `uncompressed_len` claim can't be used to force an
over-large allocation. After decompression, the reader MUST compare
the actual decompressed byte count against the claimed
`uncompressed_len` and reject on any mismatch (too few bytes &mdash; a
truncated/short frame &mdash; or too many). A pack that fails either check
MUST NOT have any of its entries written to the object store, exactly
like any other rejected pack (§6, §8).

Both decoder backends MUST cap the effective frame window at 8 MiB and
reject larger windows with `ZstdDecompress`, independently of the output claim.
Each block MUST obey RFC 8878 §3.1.1.2.4:
`Block_Maximum_Size = min(Window_Size, 128 KiB)`. The encoded block body and
regenerated output MUST fit that maximum. Claims and aggregate decode budgets
retain the same checks and stable error variants on both backends. A valid
multi-block frame MAY produce more than one window of output in total.

### 3.4 `zstd-delta` (0x04, v2 only)

Payload:

```
[32 bytes base_hash]           UNCOMPRESSED
[4 bytes uncompressed_len]     u32 LE
[remaining payload bytes]      one zstd frame
```

`base_hash` is identical in placement and semantics to `0x02`'s
`base_hash` (§3.2) and is deliberately left **uncompressed** &mdash; a
reader resolving delta-base ordering (§4) or pre-fetching bases
(`delta_base_hashes`-style scans) never needs to decompress an entry
just to discover which object it depends on.

Decompressing the zstd frame MUST yield exactly `uncompressed_len`
bytes, and those bytes are byte-for-byte what a `0x02` entry's payload
would be *after* its 32-byte `base_hash` prefix &mdash; that is, a SPEC-DELTA
stream (SPEC-DELTA). Once decompressed, a `0x04` entry is handled
identically to `0x02`: the same base-resolution rule (§4), the same
`DeltaBaseMissing` failure mode, and the same reconstruct-then-hash
storage path.

The writer compression policy and decoder bomb-guarding rules in §3.3
apply here identically, with one adjustment: the payload being
measured/compressed for the `raw_len >= 64`/`4 +
zstd_compressed_len < raw_len` decision is the delta **stream only**
(post-`base_hash`), matching what §3.3 says about the reconstructed
`0x02` payload &mdash; `base_hash` is never a candidate for compression
since it is fixed-size, already-random-looking (a BLAKE3 digest), and
needed uncompressed for cheap base discovery.

Writers MAY emit all-`raw` packs for simplicity; readers MUST handle
both mixes. `PackWriter`'s raw-vs-delta choice is policy-free at the
writer level &mdash; it accepts whatever entries the caller pushes and does
not itself decide raw vs. delta. That choice lives in callers above
the writer: kit's own transfer-planning path (`transfer.rs`'s
`try_delta`) already ships a "prefer delta when it is strictly smaller
on the wire than raw" gate (`HASH_LEN + delta_stream.len() <
target_bytes.len()`), so &mdash; correcting an earlier draft of this
section &mdash; that heuristic is not purely hypothetical future work; it is
live, informative (not normative) caller policy today. A future
revision MAY promote it to a normative rule; this document does not
pin its exact thresholds since a conforming writer is free to use a
different one, or none, and still produce a valid pack.

Compression (§3.3, §3.4), by contrast, IS writer-internal as of v2:
`PackWriter::push_raw`/`push_delta` decide per-entry whether to emit
the compressed or uncompressed variant, per the fixed rule in §3.3.
Callers do not choose compression per entry the way they choose
delta-vs-raw.

---

## 4. Ordering rule

**Protocol requirement.**

Base objects MUST precede their deltas. Specifically, for any
`0x02 delta` or `0x04 zstd-delta` entry with `base_hash = H` (§3.4's
`base_hash` field is uncompressed precisely so this rule never
requires decompressing anything to evaluate), at least one of:

1. An earlier successfully decoded and reconstructed entry in the same pack
   whose type-dependent object ID is `H`, or
2. An object of id `H` already present in the destination store at
   unpack time (SPEC-OBJECTS §10). Local fetch can also resolve an object
   from an earlier accepted pack in its open publication window
   ([SPEC-TRANSPORT](SPEC-TRANSPORT.md#pack-chain-fetch)).

Must hold. Readers MUST NOT buffer undefined delta chains.

The first case includes `raw`, `zstd-raw`, `delta`, and `zstd-delta` results;
it is not restricted to uncompressed raw entries. A later entry alone MUST
NOT make a base eligible. Repository admission additionally applies the
repository-scoped verified-membership requirements of the server to
external bases; naming another pack in the same operation does not establish
that membership.

**Delta-depth counting.** A verifier that enforces a delta-depth cap counts
depth as follows. An entry reconstructed directly from `raw` or
`zstd-raw` bytes has delta depth zero. An entry reconstructed from a `delta`
or `zstd-delta` instruction stream has depth one more than the depth of the
base it resolved against: an in-pack earlier object contributes its own
verified depth, and an external base contributes the supplier-provided depth
carried by its repository-scoped member fact. Depth therefore counts delta
edges on the longest chain that produced the object, and a chain at the
caller-selected cap refuses rather than wraps or silently truncates. The
readers of `kit-core` select no cap. They resolve each delta against the
full bytes of its base, so a long chain costs no more than its entries, which
the limits of §5 and §11.1 bound.

Writers SHOULD emit non-blob objects first (commits, trees,
chunked_blob, remix), then base blobs, then delta blobs. This lets a
streaming reader complete without buffering.

---

## 5. Size limits

Normative, for both v1 and v2 packs:

- `entry_count <= 10_000_000`.
- Sum of all `payload_len` <= **4 GiB**.
- Single entry `payload_len` must fit in a `u32` (≤ ~4 GiB).
- A frame's payload is at most `MAX_RAW_OBJECT_SIZE` (1 GiB) for a `0x00`
  entry, and at most the zstd compress bound of 1 GiB plus the 32-byte base
  and the 4-byte length prefix, 1,077,936,164 bytes, for a `0x02`, `0x03` or
  `0x04` entry (`MAX_FRAME_PAYLOAD`). A writer refuses to emit a larger frame;
  no writer needs one, as it keeps a compressed frame only when it is smaller
  than the object, and a delta only when it is smaller than its target. The
  file-backed reader (§11.1) refuses a larger frame from its header, having
  read no more than a 4 KiB scan buffer of the payload. The slice reader
  does not check this limit; the payload sum and its decoded budget bound
  what it holds.

These are policy caps, not wire limits. Implementations MUST fail with
`TooManyObjects`/`PackfileTooLarge` on violation rather than
silently truncating.

**A writer seals a pack within every reader's budget.** The caps above are the
format's. A reader also refuses a pack for its own limits, so a writer stops
adding entries to a pack before it passes any of them, and never relies on
the remote to advertise a limit:

- The whole pack, header and trailer included, is at most 4 GiB, the body
  limit of every transport (SPEC-TRANSPORT §6.4).
- The bytes a reader decodes are at most 1 GiB, the decoded-byte budget of
  `DecodeLimits::default()`, the smallest budget any kit reader applies
  (`PackReader::read` allows more, `clamp(pack_len × 32768, 2 GiB, 16 GiB)`).
  Decoded bytes are the uncompressed length of each `0x03` and `0x04` entry
  plus the result length of each delta. A reader with that budget also
  charges each delta base that is not in the pack while the base is needed,
  from its first delta to its last, so the writer counts the longest such
  base once more.
- A writer therefore writes the deltas that share a base next to each
  other, so a reader holds one such base at a time: the plan lists deltas
  ordered by base and then target. A writer that is handed a delta whose base
  other deltas have followed in the pack counts that base as held across them,
  beside the longest base, so the count holds for any order. A rewrite of a
  pack counts the bases from where the deltas lie, taking every base to be one
  the reader fetches.
- The entries are at most 1 GiB divided by the reader's per-entry memory
  charge of 896 bytes, which is 1,198,372. The reader charges that memory
  to the same cap as the bytes it decodes, and the cap is 2 GiB for a small
  pack, so half of it stays free for the objects of the pack. A longer pack
  raises the cap, but a writer does not rely on that.
- A compressed entry's frame is kept only when the bytes it decodes to plus
  its whole payload are at most 1 GiB (§3.3). A reader that carries the
  entry across windows charges both.

A writer puts a single entry that is over one of its caps alone in a pack of its own, except a delta whose result, stream and base together pass the decoded-byte budget: the planner sends the object raw instead, since no reader of that budget could take the delta, and `Plan::prepare` refuses a delta its caller supplies.

A pack that fits these limits is read by `PackReader::read`, by
`decode_entries_with` and `rewrite_excluding` with `DecodeLimits::default()`
and by the window reader with it. A caller of those that sets a larger
decoded-byte budget accepts more, never less. `rewrite_excluding` refuses
to write a changed pack that is beyond these limits, whatever limits its
caller decodes with.

**These caps are measured on the wire (compressed) size.** For a
`0x03`/`0x04` entry, `payload_len` is the on-wire length &mdash; the
`uncompressed_len` prefix plus the zstd frame &mdash; exactly as framed in
§2, not the decompressed size. §3.3's separate `MAX_RAW_OBJECT_SIZE`
(1 GiB) check applies only to the *decompressed* side and is enforced
independently at decode time; it is not folded into `MAX_TOTAL_PAYLOAD`
or `entry_count`.

**The per-pack cap is a format choice, not a transport ceiling.**
How a transport moves a pack, in one S3 `PUT` or in SSH chunk frames, is
its own concern and never touches this spec. The 4 GiB figure is the
bound this version chose to keep pack construction and
verification bounded in memory and time; it does not track any
transport's own object-size limits.

**A push whose payload exceeds one pack's cap is not blocked &mdash; it
splits.** `remote_dispatch::build_and_upload_packs` seals
and uploads a new pack the moment the next entry would exceed the cap,
chaining every pack one push produced onto a single packlist node
(`PackListNode.packs: Vec<Hash>`, in apply/build order &mdash; see the
packlist/packmap chain documentation in `kit_core::transfer`). The
fetch side needs no pack-count-specific handling: it already resolves
and unpacks every pack a node lists, in order, whether that's one pack
or several. A push whose plan fits in one pack &mdash; the overwhelming
common case &mdash; is completely unaffected.

**Known future relaxations** (not part of v1 or v2): a streaming pack
format that doesn't require `entry_count` or trailer position known in
advance, and removal of the 10M entry count. Each requires a `version`
bump.

---

## 6. Parsing model

The packfile itself contains no index. Local packs use a separate index
(§3.1.1). A reader knows a pack is whole only once it has checked the
trailer, which comes last. The slice
reader (`PackReader::read`) takes the entire packfile in memory and then
walks entries. The file-backed reader (`PackReader::read_verified`, §11.1)
takes a pack already verified in a file and reads it one window at a time.
Consequences for the slice reader:

- In addition to the buffered packfile, owned resident payloads are capped at
  `max(2 × MAX_RAW_OBJECT_SIZE, 16 × pack_len)`, charged before allocation.
- Random access to entries is O(n) scan since no entry index exists.

A future version may add a trailing index; neither v1 nor v2 does.

Readers MUST reject any bytes between the end of the declared entry list
and the 32-byte trailer. A pack with trailing data is malformed even if
the trailer hashes those extra bytes correctly.

### 6.1 Provisional retention and final acceptance

**Protocol requirement.**

Verification strategies other than whole-pack buffering are permitted and
MUST preserve the same observable outcomes. Whatever the execution
strategy, canonical object bytes, decoded results, and any derived evidence
are **provisional**: they may be emitted to the caller for private retention
or re-derivation, but they MUST NOT be published, stored as verified
objects, or treated as verified before **final acceptance**. Final
acceptance requires all of: the declared header, every declared entry
decoded and checked, the §8 trailer verified over the complete source, every
required signature checked, and every retained-evidence acknowledgment
completed. Only the terminal acceptance artifact confers verified status;
intermediate progress never does.

Error precedence is deterministic across execution strategies:

1. Source and binding inconsistencies, malformed header or trailer
   structure, and whole-source integrity failures precede every entry-level
   check.
2. Entry framing, declared-count, and wire-cap violations precede that
   entry's content checks. Caps are checked entry by entry in wire order, so
   a later entry's cap never outranks an earlier entry's content refusal.
3. Delta-base resolution, canonical decode and identity checks, edge
   extraction, and signature checks follow in wire order; a signature
   failure is recorded and prevents terminal acceptance but does not
   substitute for integrity or decode failures. Within one delta entry the
   order is: base resolution, then the depth check as soon as the base is
   known and before any decode work, then decode, identity, edges and
   signature. A chain one past the profile depth whose last delta is
   malformed is therefore a depth refusal.
4. Malformed content, caller-selected content-profile limits, execution
   resource exhaustion, and unavailable acquisition are distinct refusal
   classes and MUST NOT be collapsed into one another (see §6.2).
   Unavailable input is retryable and never
   produces absence; absence requires an authenticated answer to the exact
   request.

Denial by a global blocklist is a policy check, not a
content check. It is evaluated after whole-source integrity and after every
content refusal, including a bad signature, and a verifier MAY report it only
when no earlier refusal exists. A verifier that must stop at a denied object
to keep denied bytes out of its rows reports a content refusal it has already
seen in preference to the denial.

When one advance consumes several packs, packs are judged in ticket order: the
first ticket with a refusal wins, and the precedence above applies inside it.

The bytes of a delta base that the repository stores, but which do not match
its identity, are a repository fault, not a property of the submitted pack:
every strategy reports `unavailable`, and none records a content refusal.

A verifier that checks entries while hashing the source MUST defer an
entry-level refusal until the trailer and requested whole-pack identity have
been checked. It selects the first refusal in wire order, using the ordering
above within an entry. An authenticated absence of an external delta base
follows the same rule. A whole-source integrity failure takes precedence over
that deferred refusal. The verifier MAY stop decoding after recording a
refusal, but MUST finish the integrity checks before reporting a content
verdict. Unavailable acquisition remains an immediate retryable refusal; it
does not establish a content verdict or absence.

### 6.2 Refusal classification

**Protocol requirement.**

Refusals from pack verification classify as: *malformed content* (the bytes
violate this or a referenced specification), *content-profile limit* (the
caller-selected indexed ceilings, such as pack bytes, decoded bytes, or
delta depth, are exceeded), *execution limit* (caller resource ceilings —
work, residence, acquisition volume — are exceeded; retry with a larger
budget or fewer concurrent operations may succeed), *unavailable input*
(a bounded acquisition could not complete; retry or restart may succeed),
and *invalid response* (a reply mismatched its outstanding request). The
refusal for a given input MUST be identical whether entries are verified
inline, streamed, or fanned out across caller-driven workers. A cumulative
decoded-byte total above the content profile's ceiling is a content-profile
limit; the same total above a caller's own decoded-byte execution ceiling is
an execution limit, so a caller's smaller budget never reads as a defect of
the pack.

A refusal is *permanent* (a property of the submitted bytes alone, so a host
may record it and replay it) or *transient* (it depends on repository state,
time, a deployment limit or resources, so it is re-run, never replayed).
Malformed content, integrity failures, bad signatures and a delta chain too
deep inside the pack alone are permanent. Wire or profile ceilings,
decoded-byte budgets (a format-intrinsic per-object ceiling such as the
decompression limit is a property of the bytes and permanent), an external base's depth, membership misses and every
execution or acquisition failure are transient. The in-pack decoded-byte
budget is a deployment limit and is transient. A membership miss is retryable
while the input's age is below the relay-lag bound
([SPEC-TRANSPORT-CONNECT §5](SPEC-TRANSPORT-CONNECT.md#5-error-taxonomy--transporterror-to-connect-code),
[§7.9](SPEC-TRANSPORT-CONNECT.md#79-consistency-and-paging)) and a content
verdict afterwards.

---

## 7. Transport key layout

For all object-storage transports (S3, HTTP, file), packfile objects
are stored under the fixed key:

```
packs/<64-char-hex-of-BLAKE3(pack_bytes)>    — 70 bytes total
```

Writers and readers MUST use this exact layout. Lowercase hex only;
comparison is byte-exact.

The digest that names the pack is computed over the *entire packfile*
including the 32-byte trailer. It is distinct from the trailer, which hashes
only the preceding bytes. Readers fetching a pack MUST compare the whole-pack
digest to the caller's requested key before unpacking or recording it as
applied. A valid internal trailer alone does not establish requested identity.

---

## 8. Trailer computation detail

Let `P` be the packfile bytes from offset 0 through
`trailer_offset = len(packfile) - 32`. The trailer is
`BLAKE3(P)` written as 32 raw bytes, NOT hex.

Readers MUST:

1. Verify `len(packfile) >= 12 + 32 = 44`. (Minimum: header + empty
   entries + trailer.)
2. Slice `trailer = packfile[len-32 ..]`.
3. Compute `BLAKE3(packfile[0 .. len-32])`.
4. Compare byte-equal. Mismatch → `PackfileCorrupted`.

Step 3 MUST happen before any entry is stored to the destination.

Implementation note: the kit-core `PackWriter::finish` writes the
trailer over `header + entries`, and `PackReader::read` verifies it
before touching the store (`pack.rs::PackReader::read` step 4, which
runs after the magic+version checks but before any entry framing is
parsed). The check ordering means a corrupt trailer surfaces as
`PackfileCorrupted` even when later entry framing is also malformed.

---

## 9. Format versioning rule

kit v1 is the first version. The format rule going forward is:

- First 4 bytes MUST be ASCII `"KIT\0"`. Forever. (The magic is the
  format family marker, not a version marker.)
- Format changes MUST bump the `version` u32.
- `version` values are monotonically assigned; gaps are allowed but
  reservations SHOULD be documented here before use.
- Reserved version codes:
  - `0` &mdash; never emitted; reserved to distinguish "all-zero buffer" from
    a real pack.
  - `2` &mdash; **consumed.** Per-entry zstd compression, `0x03`/`0x04`
    entry types (§3.3, §3.4). A pre-v2 reader that has not
    taken this spec revision correctly fails closed on a `version = 2`
    header with `UnsupportedPackVersion` &mdash; it does not attempt to
    parse `0x03`/`0x04` entries it doesn't know about. That IS the
    intended behavior, not a bug to work around: v2 packs are only
    exchanged between peers that both understand them (for example after a
    capability negotiation at a higher layer), and there is
    deliberately no graceful degradation path in-band.
  - `3`, `4` &mdash; still reserved for future format work (streaming index,
    multipart, etc.).

---

## 10. Test vectors

The conformance vectors below are exercised in
`rust/crates/kit-core/tests/golden_pack.rs` and the unit tests in
`rust/crates/kit-core/src/pack.rs::tests` and `pack/zstd_tests.rs`.
They are inline byte pins rather than on-disk goldens, so any framing
drift fails the test suite immediately; vectors 20 to 22 are the exception,
sets of committed packs under `rust/tests/golden/pack-v2/`. Vector 20 gives
decode-only builds real C-encoded bytes. Vectors 21 and 22 pin framing
boundaries.
Reader-error vectors map to `PackError` variants on the Rust API
surface; the spec-level names below stay protocol-neutral.

1. **Empty pack**: header, `entry_count=0`, and trailer. Length
   = 12 + 32 = 44 bytes. Pinned by `empty_pack_pin_bytes` and
   `empty_pack_is_44_bytes`.
2. **Single-raw pack**: a `Blob{ data: b"hi" }` round-trips through
   `PackWriter` + `PackReader`; pinned by `pack_basic_pin_bytes_roundtrip`.
3. **Two-entry pack with delta**: raw base blob + delta entry resolving
   in the same pack. Covered by `raw_then_delta_resolves_in_pack`.
4. **Pack with non-`KIT\0` magic** → reader returns `InvalidMagic`
   (`rejects_invalid_magic`).
5. **Pack with version = 99** → reader returns `UnsupportedVersion(99)`
   (`rejects_unknown_version`). The Rust API spells the error
   `UnsupportedVersion`; the SPEC-level name `UnsupportedPackVersion`
   refers to the same condition.
6. **Bit-flipped trailer** → `PackfileCorrupted`
   (`rejects_bit_flipped_trailer`).
7. **Delta entry referring to unknown base** → `DeltaBaseMissing`
   (`delta_base_missing_is_loud`). Also covers the "resolve base
   from the destination object store" path (`delta_resolves_against_pre_existing_store_object`).
8. **Pack exceeding 4 GiB payload sum** → `PackfileTooLarge` emitted
   during parse, before any entry is stored. Enforced by
   `PackWriter::check_caps_for` and re-checked in `PackReader::read`
   while walking entries.
9. **Entry with `payload_len` pointing past trailer** → `UnexpectedEof`
   (`entry_payload_past_trailer_rejected`).
10. **Reserved entry type 0x01** → `InvalidEntryType(0x01)`
    (`rejects_reserved_entry_type_0x01`).
11. **`entry_count` over the 10M cap** → `TooManyObjects`
    (`entry_count_over_cap_rejected`).
12. **Pack key**: `pack_key(pack_bytes)` equals `BLAKE3(pack_bytes)`
    over the whole pack including the trailer
    (`pack_key_is_blake3_of_pack_bytes`).
13. **Minimal v2 pack, compressed-raw entry**: a highly-compressible
    synthetic object pushed with compression on ends up as a `0x03`
    entry, the pack header reads `version = 2`, and `PackReader::read`
    recovers byte-identical original content. Pinned by
    `compressed_raw_entry_roundtrips` (`pack.rs::tests`) and the
    golden byte-layout pin
    `pack_v2_compressed_raw_pin_bytes_roundtrip` (`golden_pack.rs`).
14. **Minimal v2 pack, compressed-delta entry**: same shape as vector 13 for
    a `0x04` entry &mdash; raw base plus delta stream compressed against a
    highly-compressible target. Pinned by
    `compressed_delta_entry_roundtrips` and
    `pack_v2_compressed_delta_pin_bytes_roundtrip`.
15. **`0x03`/`0x04` entry inside a `version = 1`-declared pack** →
    `InvalidEntryType` (`rejects_v2_entry_type_in_v1_pack`) &mdash; the
    entry-type/version legality rule in §3 is enforced, not just
    documented.
16. **Tampered zstd frame decompressing to the wrong length** →
    `DecompressedSizeMismatch` (`rejects_decompressed_len_mismatch`).
17. **`uncompressed_len` claim exceeding `MAX_RAW_OBJECT_SIZE`** →
    rejected before any decompression allocation
    (`rejects_decompressed_len_over_object_cap`).
18. **Pre-existing v1 golden vectors decode unchanged** after the v2
    writer/reader changes &mdash; `v1_pack_still_reads_bit_identical`
    re-runs vectors 1–12 above and asserts byte-identical output,
    the no-regression guardrail for the format this revision does not
    otherwise touch.
19. **`0x03`/`0x04` payload that is not exactly one zstd frame** &mdash;
    two concatenated frames, a valid frame plus one trailing byte, a
    lone skippable frame (magic `0x184D2A5?`), or a skippable frame
    before or after a valid one &rarr; rejected (`ZstdDecompress`) by
    the decoder (§3.3 "one zstd frame"). Pinned by
    `decoder_enforces_one_frame` and `rejects_adversarial_frames`
    (`pack/zstd_tests.rs`).
20. **C-encoded v2 fixtures decode to their sidecar objects**: the
    committed packs in `rust/tests/golden/pack-v2/` (`0x03`, `0x04`, a
    mixed pack with an in-pack delta chain, a compressed tree and signed
    commit, and 10 KiB / 64 KiB / 263 KiB literal-heavy blobs whose frames
    use the 4- and 5-byte literals-section headers), written by the C zstd
    encoder, recover the object ids and bytes their `.json` sidecars list
    through `PackEntries` and `PackReader::read`
    (`pack_v2_fixtures_decode`). Each sidecar records every frame's offset
    and length, so the reference `zstd -d` CLI can cross-check the decoded
    bytes.
21. **Unsigned length boundaries:** lengths `2^31` and `2^32 - 1` in a
    short, correctly checksummed pack are interpreted without sign extension
    or wraparound. The general reader returns `UnexpectedEof`; an indexed
    reader may first refuse its smaller encoded-entry ceiling. The committed
    packs `boundary_payload_high_bit.bin` and `boundary_payload_u32_max.bin` in
    `rust/tests/golden/pack-v2/` hold one `0x00` entry that declares the
    length and carries no payload. The test
    `unsigned_payload_boundaries_are_short_reads` exercises the
    general reader.
22. **Earlier reconstructed base:** raw A, delta B based on A, then delta C
    based on B resolves all three objects. Moving B after C fails base
    eligibility with `DeltaBaseMissing`. The committed packs
    `boundary_earlier_delta_base.bin` and `boundary_later_delta_base.bin` in
    `rust/tests/golden/pack-v2/` hold the two orders. The test
    `earlier_reconstructed_delta_is_an_eligible_base` exercises both.

---

## 11. Streaming hook (informative)

Implementations MAY provide a streaming unpack API that yields each
entry as it is parsed, for callers that want to pipe entries into a
content-addressable store without buffering. v1 does not require this.
Streaming implementations MUST still verify the trailer at end-of-stream
and retroactively reject partially-stored objects if trailer
verification fails.

### 11.1 Unpacking from a file

`PackReader::read_verified` unpacks a pack held in an unnamed file, one
window at a time, so its memory does not grow with the pack's length.

- **Only a verified pack is read.** The pack reaches the reader as a
  `VerifiedPack`, which only a `PackSpool` makes. The spool takes the bytes
  of a download as they arrive. It refuses a declared length over its limit
  before any byte, and any byte past the declared length or the limit. Its
  one BLAKE3 pass lags the input by the trailer's 32 bytes, so it gives both
  the trailer of the body and the key of the whole pack. The spool yields the
  pack only when the length is the declared one, the bytes hash to the
  requested key (§7) and the trailer matches (§8). The file is unnamed, so
  nothing else can change it after the check. The reader does not hash the
  trailer again.
- **Header.** The checks of §1 and §5 apply: magic, version, at most
  10,000,000 entries, and at most one entry per 5 body bytes, so a small file
  cannot claim millions of entries.
- **Budget.** Before it allocates anything for the entries, the reader
  reserves `320 × N` bytes (`PACK_ENTRY_READ_COST`) for a pack of `N`
  entries. It also reserves, for each of `min(N, 65,536)` window slots, 896
  bytes plus 2 per character of the store's path. Decoded bytes held at once
  get a share of `min(3 GiB, max(2 GiB, 16 × pack_len))` beside that. The
  most one entry decodes is a 1 GiB base, a 1 GiB decompressed delta stream
  and a 1 GiB target (`RESIDENT_ENTRY_MAX`). The largest budget, for a short
  store path, is about 6.04 GiB (`UNPACK_MEMORY_CAP`). The cumulative
  decoded cap of the slice reader applies unchanged.
- **Header scan.** The reader walks the frame headers through a small
  buffer and skips each payload. It checks each frame's type, the payload
  sum (§5), the frame limit (§5) and the frame's end against the trailer. It
  cuts the entries into windows of at most 65,536 entries and 64 MiB of
  frames (`STAGE_WINDOW_BYTES`); a larger frame gets a window of its own. It
  keeps only where each window starts and ends.
- **Windows.** Each window's frames are read into one buffer, charged
  before decompression, staged and committed, as the slice reader does per
  window. A base or delta target is kept only while a later entry of the same
  window names it. No decoded byte is held across a window boundary. A delta
  whose base an earlier window stored reads it back from the store, so a base
  shared across windows is read once per window that uses it. Each such read
  is charged to the decoded share while the base is held. It also counts
  toward what a fetch decodes (§12), where a pack has one, and not toward
  the cap of the pack, since a writer counts only the longest base. A window
  closes when the next frame would take it past 64 MiB,
  so two windows in a row hold more than 64 MiB of frames: there are at most
  the entry count over 65,536, plus twice the frame bytes over 64 MiB, plus
  one windows.
- **Report.** The report counts raw and delta entries and lists the
  commits, remixes and tags stored, with their lengths, for the signature
  check. It does not list every stored hash.

The reader refuses two kinds of pack that the slice reader may read, and no
kit writer produces either: a frame over the frame limit, and a window that
keeps more decoded bases alive than the decoded share. It reads every other
pack the slice reader reads, refusing what it refuses, though perhaps with
another error. It also reads short packs with millions of entries, which the
slice reader's charge of 896 bytes per entry refuses. A failure leaves the
windows committed before it in the store; they hold verified,
content-addressed objects. Fetch publication has its own acceptance and
durability rules in [SPEC-TRANSPORT](SPEC-TRANSPORT.md#pack-chain-fetch).

### 11.2 The window reader

The core window reader keeps a live incremental BLAKE3 digest of the consumed
current-window prefix. Checkpoints finalize it; cold resume authenticates that
prefix once and rebuilds it. Completed ranges use explicit subtree commitments,
and the cursor stores no library hasher state. This bookkeeping does not waive
the trailer or whole-pack identity checks in §§7–8.

A streamed or windowed verifier additionally follows §6.1: canonical entry
bytes it surfaces are provisional until final acceptance, and the host is
responsible for retaining or reproducing any canonical bytes the verifier may
re-request for delta-base resolution or evidence. Retention obligations are
exact and acknowledged; provisional bytes must never reach an object store or
publication path before the terminal acceptance step.

---

## 12. Invariants

| Invariant | Enforced by |
|---|---|
| A pack is unambiguously a kit pack of a known version | `"KIT\0"` magic → `InvalidMagic`; unknown `version` → `UnsupportedPackVersion`, distinguishably (§1) |
| Any bit-flip or truncation before the trailer is detected | 32-byte BLAKE3 trailer, verified **before** any entry is stored (§8) |
| No entry read past the pack tail | mandatory `payload_len` bounds-check against the remaining pre-trailer bytes → `UnexpectedEof` (§2) |
| Only known entry types are processed | anything but `0x00`/`0x02`/`0x03`/`0x04` (incl. reserved `0x01`) → `InvalidEntryType`; `0x03`/`0x04` additionally require `version = 2` or the same error fires (§3) |
| Every stored object's bytes match its id | verify the type-dependent id (SPEC-OBJECTS §10 / SPEC-MERKLE-OBJECTS) before publishing at either location. Apply the same rule after reconstruction or decompression (§3.1–§3.4) |
| No malformed or pack-only object reaches the object store | canonical SPEC-OBJECTS deserialization gate; `Object::Delta` payloads rejected (§3) |
| Every delta is resolvable when encountered | ordering rule: base precedes its delta in-pack or pre-exists in the store; else `DeltaBaseMissing`; no buffering of undefined chains; `0x04`'s uncompressed `base_hash` needs no decompression to check (§4) |
| Resource use is bounded on the wire | `entry_count ≤ 10M` → `TooManyObjects`; payload sum ≤ 4 GiB → `PackfileTooLarge`, never silent truncation (§5) |
| A wire writer seals only packs a transport reader accepts | serialized size ≤ 4 GiB, decoded bytes ≤ the reader's cap for the pack length, entries ≤ 1,198,372 (§5) |
| Resource use is bounded on decompression | claimed `uncompressed_len` checked against `MAX_RAW_OBJECT_SIZE` (1 GiB) before any decompression allocation; decompression capacity-bounded to the claim; actual decompressed length re-checked against the claim exactly → `DecompressedSizeOverCap`/`DecompressedSizeMismatch` (§3.3) |
| No hidden trailing data | bytes between the entry list and the trailer are rejected even if the trailer hashes them (§6) |
| Pack identity is deterministic and byte-exact | key = lowercase hex `BLAKE3(pack_bytes)` over the whole pack including the trailer; byte-exact comparison (§7) |
| Streaming unpack cannot leave corrupt state | trailer verified at end-of-stream; partially-stored objects retroactively rejected (§11) |
| A `version = 1` pack decodes identically whether or not the reader understands v2 | `0x03`/`0x04` are illegal under `version = 1`; a v1 pack contains only entry types every reader has always understood (§1, §3, §9) |

The trailer detects accidental corruption; it is not a signature (§1).
Authenticity rests on the caller-supplied content address (§7) and the
per-object hash verification of §3.

### Fetch resource limits

The CLI downloads and applies the packs of a chain one at a time, in chain
order, with no repository lock and no staging on disk (SPEC-TRANSPORT,
"Pack-chain fetch"). It retains at most one pack payload buffer, plus bounded
chain metadata: one million packs and 100,000 pack-list nodes. Application
uses one pack and one pack's stored-object IDs at a time. Ref publication
follows signature and closure checks. Unpack allocations are additional
one-pack working memory.

A fetch also bounds what all its packs decode together: 1 TiB, and 2 Mi
decoded bytes more for each wire byte of each pack it reads. A kit writer stays
under that ratio. A zstd entry expands at most 32,768 times (a 128 KiB block of
one byte takes 4 bytes). A delta stream expands at most 9,362 times (a COPY of
65,535 bytes takes 7, SPEC-DELTA §7). The most a pack counts per wire byte is a
zstd delta entry whose stream is 256 COPYs of one block: a result of about 16 MiB,
the most the planner deltas, with a base of 16 MiB read from the store, about
32 MiB counted for about 70 bytes of pack, or 480,000 times, which is under
half of 2 Mi. A fetch of packs a writer makes is never refused, however much it
holds. Packs of older writers, which paired a changed same-path blob of any
size as a delta, can pass the ratio, and the 1 TiB absorbs them: each such
delta over a base of 1 GiB drains about 1 GiB, so a fetch would need over a
thousand of them, over a TiB of stored merged blobs that were each cut short. A hostile pack that claims 2 GiB from a hundred bytes is 21
million times, and a fetch of about 570 of them runs out. Each pack still obeys its
own cap, and the bytes it decodes, a pack that fails included, come off what
the fetch has left for the next pack. A retry of a chain decodes its packs
again, is charged again and adds their lengths again. A delta base read from
the store counts toward what the fetch decodes each time the file reader reads
it, and not toward the cap of the pack.

A caller that unpacks a pack from a verified file (§11.1) instead holds no
pack payload buffer. The reader holds one window of at most 64 MiB of
frames, or one frame of at most `MAX_FRAME_PAYLOAD`, and the budget of
§11.1: 320 bytes per entry, the window slots' charge and a decoded share of
at most 3 GiB. The budget is about 6.04 GiB for any pack, and about
7.04 GiB with a window of one largest frame. A pack of small objects peaks
near the window, about 42 MB of window state, and under 320 bytes per
entry. The spool that holds the pack takes a 1 MiB buffer and one pack of
disk.
