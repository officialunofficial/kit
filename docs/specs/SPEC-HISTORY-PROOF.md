---
spec: SPEC-HISTORY-PROOF
version: 2
status: draft-normative
audience: implementers of first-parent ancestry proofs and local history recovery
---

# SPEC-HISTORY-PROOF — first-parent ancestry snapshots

Normative for the opt-in `history-mmr` feature (the feature and directory
names predate this document's move to a Merkle Mountain **Belt**; they are
identifiers, not a claim about the tree shape below). Existing object IDs,
commit signatures, and the frozen digest/bagging parameters of §2 are unchanged.
v1 introduces an auxiliary namespace and context descriptor for verified
first-parent ancestry.

## 1. Membership and generations

A proof establishes membership in the **first-parent chain ending at an exact
tip**, ordered root to tip. It does not establish all-parent DAG membership,
author identity, or freshness after that tip was observed. A merge contributes
its first parent and the merge commit; commits reachable only through another
parent do not belong to this sequence.

Sequential updates, one multi-commit first-parent fast-forward, and backfill of
the same tip MUST yield identical MMB roots, leaf counts, and positions.
A no-op write appends nothing. First-parent fast-forwards retain the generation
and include every missing commit. Reset/other rewrites, delete/recreate, rename,
and first ancestry publication create a fresh random 32-byte generation. A raw ref write
that changes a tip invalidates its active snapshot, including in builds without
`history-mmr`; writing away and back cannot revive an old generation.

Generation and repository identities are outside the MMB digest. Two branch
incarnations with the same ancestry may therefore share an MMB root; their
context descriptors distinguish them.

The primitive is a Merkle Mountain Belt (MMB) over BLAKE3 with forward-fold
peak bagging, defined byte for byte in §2. An MMB is an append-only forest of
perfect binary trees, like a Merkle Mountain Range (MMR), but without the
MMR's constraint that peak heights strictly decrease: an MMB allows up to two
consecutive peaks of the same height, so appending a leaf merges at most one
pair of peaks and creates at most one new internal node. An MMR append can
cascade up to `O(log N)` merges (whenever a run of same-height peaks all
collapse at once, e.g. crossing a power-of-two leaf count) — MMB bounds that
worst case to a constant, which matters for `kit commit`'s
one-append-per-publish pattern. <https://arxiv.org/abs/2511.13582> describes
the construction; kit uses the base MMB structure with forward-fold bagging
(what that paper calls F-MMB), not its "Pyramid" P-MMB bagging variant.

## 2. Wire format

This section defines the tree, its root and its inclusion proof completely.
An implementation needs nothing else to produce or check them. `H(x)` is the
32-byte BLAKE3 digest of `x`, `be64(x)` is `x` as 8 big-endian bytes, `||`
is concatenation and `ilog2(x)` is `floor(log2(x))`.

### 2.1 Tree shape and node digests

The leaves are the commit hashes of the first-parent chain, root to tip. Leaf
`i` (0-based) is the `i`-th commit. A history of `N` leaves is a sequence of
`k = ilog2(N + 1)` perfect binary trees, the **mountains**, listed oldest
first. An empty history (`N = 0`) has no mountain. Mountain `j`
(`j = 0 .. k-1`) has height

```text
h_j = i + (((N + 1) >> i) & 1),   where i = k - 1 - j
```

and covers the next `2^h_j` leaves: mountain 0 starts at leaf 0, and each
later mountain starts where the one before it ends. The mountains cover the
leaves `0 .. N` exactly. Heights do not increase from one mountain to the
next. The root node of a mountain is its **peak**.

A node of height `h` that covers the leaves `a .. a + 2^h` has two children
when `h > 0`: the left child covers `a .. a + 2^(h-1)` and the right child
covers `a + 2^(h-1) .. a + 2^h`. Each node has a **position**:

```text
leaf (h = 0):      pos(a, 0) = 2a - ilog2(a + 1)
inner (h > 0):     s = a + 2^h + 2^(h-1) - 2
                   pos(a, h) = 2s - ilog2(s + 1) + 1
```

The position is the node's index in append order: each append adds a leaf
and then at most one parent, and a parent's append is delayed so that no
append adds more than one. Positions depend only on `a` and `h`, never on
`N`, so a node keeps its position and digest as the history grows.

Node digests bind the position:

```text
leaf digest  = H(be64(pos(a, 0)) || commit_hash[32])
inner digest = H(be64(pos(a, h)) || left_digest[32] || right_digest[32])
```

Example, `N = 8` (three mountains of heights 2, 1 and 1; node positions in
the tree):

```text
   Height
     2        7
            /   \
     1     2     5      9      12
          / \   / \    / \    /  \
     0   0   1 3   4  6   8  10  11

Leaf     0   1 2   3  4   5  6   7
```

### 2.2 Root

The root is a 32-byte digest:

```text
root = H(u8(1) || u8(0) || be64(N) || fold(peak_0, ..., peak_{k-1}))
fold(p0)              = p0
fold(p0, p1, ..., pm) = H(fold(p0, ..., p_{m-1}) || pm)
```

The peaks are taken oldest first. The two leading bytes bind the tree family
and the bagging policy: `u8(1)` is the MMB family tag (an MMR uses `u8(0)`)
and `u8(0)` is the forward-fold bagging tag. A root therefore never equals
the root of another family or bagging policy over the same peaks. For an
empty history the fold term is absent and the root is
`H(u8(1) || u8(0) || be64(0))`.

Snapshot format version 1 (§4.2) stored roots under an earlier formula,
`H(be64(N) || fold(peak digests))`, without the two tag bytes. That formula
is retired. No producer emits it and no verifier accepts it.

### 2.3 `InclusionProof`

An inclusion proof shows that a commit hash is leaf `x` of a history of `N`
leaves with a given root. It has three fields:

| Field            | Encoding         | Meaning                                   |
| ---------------- | ---------------- | ----------------------------------------- |
| `leaves`         | `uvarint64`      | `N`, the leaf count at proof time         |
| `inactive_peaks` | `uvarint64`      | Always `0`                                |
| `digests`        | `Vec<[u8; 32]>`  | The digests below, in order               |

The encoding follows the big-endian varint profile of SPEC-CONVENTIONS §3.1:

```text
InclusionProof ::= uvarint64(leaves)
                || uvarint64(inactive_peaks)
                || uvarint32(digests.len())
                || digests.len() × digest32
```

`inactive_peaks` is reserved for a structure with an inactivity floor, which
kit does not have. A producer MUST write `0`, and a verifier MUST reject any
other value.

Let mountain `t` be the one that holds leaf `x`, with peak height `h_t`.
`digests` holds, in this order:

1. When `t > 0`, one digest: `fold(peak_0, ..., peak_{t-1})` (§2.2). When
   `t = 0` this entry is absent.
2. The peaks of the mountains after `t`, oldest first: `peak_{t+1}` to
   `peak_{k-1}`.
3. The `h_t` siblings on the path from leaf `x` up to `peak_t`: at each
   inner node on the path, the digest of the child that does not hold `x`.
   They are listed left to right by the leaves they cover. Equivalently: the
   left siblings from the top of the path down, then the right siblings from
   the bottom of the path up.

The digest count is therefore `[t > 0] + (k - 1 - t) + h_t`.

A verifier, given the proof bytes, a commit hash, a leaf index `x` and a
trusted root, MUST:

1. Decode `leaves` and `inactive_peaks` and reject a nonzero
   `inactive_peaks`.
2. Reject `leaves = 0` and `x >= leaves`.
3. Compute the digest count above from `leaves` and `x`, and reject a
   decoded count that differs, before reading or allocating the digests.
4. Reject input that does not end exactly after the last digest.
5. Compute the leaf digest of the commit hash at `pos(x, 0)`, then combine it
   with each sibling from the bottom of the path up, placing the sibling on
   the side that its leaves lie on, at each inner node's position (§2.1).
   The result is `peak_t`.
6. Compute the root of §2.2 from `leaves` and the peak sequence
   `[prefix] || peak_t || after-peaks`, where `[prefix]` is the step-1 digest
   when present. Because `fold` is left-associative, folding the prefix digest
   in place of `peak_0 .. peak_{t-1}` gives the same value.
7. Accept only when that root equals the trusted root.

The most recently appended leaf's proof is at most 2 digests regardless of how
large the history grows, versus an MMR proof for the newest leaf, which grows
with `O(log N)`.

For example, the proof of leaf 0 in a 2-leaf history encodes as `02 00 01`
followed by one 32-byte digest (35 bytes): one mountain of height 1, no prefix
or later peak, and the sibling leaf digest.

### 2.4 Position semantics

A commit's `Position(n)` is its **0-based leaf index** &mdash; the value
returned by `CommitHistory::append`. It is NOT the node position of §2.1;
kit exposes only leaf indices. The first append on
an empty history returns `Position(0)`; the *n*-th append returns
`Position(n − 1)`. Positions are stable within a generation while its first-parent chain
only extends. A rewrite establishes a different generation.

### 2.5 Test vectors

`rust/tests/golden/history/` pins the root for several leaf counts and the
bytes of accepted and rejected inclusion proofs. Leaf `i` of every vector is
`H(be64(i))`. `scripts/golden/history_ref.py` checks them from this section
alone, and the Rust test `kit-core/tests/golden_history.rs` checks them
against the implementation.

> **Implementation note.** kit builds the tree with the MMB of
> `commonware-storage` and encodes proofs with `commonware-codec`, at the
> version pinned in `rust/Cargo.toml`. That library defines the same
> construction. The vectors above catch a library release that changes it.

---

## 3. Trust and verification

`AncestryDescriptor` binds all of:

- repository identity (32 random bytes, locally persisted);
- full ref name, including `refs/heads/`;
- generation (32 random bytes);
- exact tip hash;
- leaf count;
- MMB root.

`AncestrySnapshot::load` is the supported trust-anchor path. Under the history
and ref-mutation locks it reads the active snapshot, rejects an unfinished
transaction, checks repository/ref/generation/tip context, and reconstructs the
first-parent chain from verified local objects. Only after all checks pass may
it return a `TrustedAncestryDescriptor`. This trusts the local repository and
its authoritative ref, not a remote server's claim about that repository.

`verify_ancestry` requires the supplied descriptor to equal BOTH an independently
trusted descriptor and the caller's explicit expected descriptor. It then checks
the leaf position and the existing `verify_inclusion` proof against that root.
Wrong repository, ref, generation, tip, leaf count, root, leaf or proof MUST fail.
An untrusted remote descriptor has no constructor for the trusted wrapper. A
remote root cannot authenticate itself; remote authenticated descriptors and
freshness policy require a separately specified trust mechanism and are not
implemented by v1. The low-level `verify_inclusion` API only establishes an MMB
mathematical relation and MUST NOT itself be called verified branch membership.

`kit reflog` remains a first-parent-chain view, not a Git event reflog. With the
feature enabled its summary reports first-parent commits and cross-checks them
against the trusted local snapshot. Missing or pending state yields
no verified ancestry marker. Intermediate rebase commits are included when the
final branch tip is published.

## 4. Versioned durable state and publication

### 4.1 Layout

All paths are under the common directory, shared by linked worktrees:

```text
history-v1/repository-id                 # strict 65-byte lowercase hex + LF
history-v1/branches/<ref-key>/
  current                              # generation, strict 65-byte hash wire
  transaction                          # durable publication intent, below
  pending-snapshot                     # prepared target snapshot
  generations/<generation>.snapshot    # latest ancestry for this generation
  scrub                                # advisory re-verification schedule, §4.5
```

`ref-key` is lowercase BLAKE3 hex of the UTF-8 full ref name. The snapshot and
transaction also contain that full name and readers check it against the path.
The repository ID is created with atomic no-replace semantics. Renames and
creates are followed by the directory durability barriers needed for their
containing paths. Prior generations remain evidence; their mere presence is not
a GC retention root or a freshness assertion.

### 4.2 Snapshot encoding

Integers are little-endian. Exact bytes:

```text
"KHAN" || u8(2)
repository[32] || generation[32] || tip[32]
u64(leaf_count) || root[32]
u16(ref_name_byte_length) || full_ref_name
leaf_count * commit_hash[32]             # root-to-tip first-parent order
BLAKE3(all preceding bytes)[32]
```

Readers MUST check the checksum, exact length/no trailing bytes, valid branch
ref name, nonzero count, last leaf equals tip, and the recomputed MMB root.

Writers MUST write version 2. Readers MUST also accept version 1, which has
the same layout but stores a root under the retired formula of §2.3. For a
version 1 snapshot a reader checks everything above except the stored root,
then replaces it with the root it recomputes under §2.3. The checksum still
covers the whole payload. The next publication that moves the branch tip
writes version 2.
Any other version byte is an error.
Traversal and allocation are capped at 1,000,000 leaves; persisted input is
bounded at `32 * 1,000,000 + 8192` bytes. Cycles, missing ancestors, non-commit/
non-remix nodes and excessive depth fail before publication. No existing
object identity is changed by this encoding.

The first implementation persists a complete bounded ancestry snapshot and
reconstructs its in-memory proof index on load. Publication and verified loads
therefore cost O(chain length) work and snapshot I/O, including a fast-forward;
this is a deliberate recovery-first implementation, not an incremental-journal
performance claim. It retains one latest snapshot per generation. §4.5's scrub
state is the one deliberate exception, bounding a fast-forward's *store-read*
cost without changing this encoding or what gets persisted; any other future
incremental storage representation must preserve this descriptor/proof
contract and independently version any changed auxiliary bytes.

### 4.3 Transaction encoding and roots

UTF-8, exactly eight LF-terminated lines (no extra whitespace):

```text
kit-history-transaction-v1
<repository lower-hex>
<full ref name>
<previous ref lower-hex or ->
<previous generation lower-hex or ->
<target ref lower-hex>
<target generation lower-hex>
<BLAKE3 of every preceding byte, including LFs, lower-hex>
```

The file is capped at 8192 bytes. Both previous and target ref values contribute
GC roots until the transaction is removed, including on builds without the
history feature. Corrupt transaction metadata aborts GC. Raw writers refuse to
step over a pending intent and tell the caller to recover with the feature
enabled. These rules prevent a pending target from being pruned or overwritten
before recovery.

### 4.4 Update and recovery state machine

The caller holds its normal worktree/registry guards, then acquires the branch
history lock and the full-ref mutation lock (SPEC-CONCURRENCY §4). Both remain
held throughout validation, publication and recovery.

1. Finish any recorded transaction, then check the new CAS condition.
2. Determine the target's first-parent chain and select the retained
   generation for an extension, otherwise a fresh generation. A true no-op
   (target already the live, already-published tip) leaves the descriptor
   untouched and performs no store read. Otherwise: when the target is a
   fast-forward of the live, already-published tip, verify only the new
   suffix in full plus a bounded, scheduled window of the reused prefix
   (§4.5) — not the whole prefix, unless the schedule requires it. Any other
   case (a new branch, or a target that is not a fast-forward of the live
   tip) verifies the complete first-parent ancestry from scratch, as before.
3. Atomically persist and sync the transaction, including previous/target ref
   and generation. This is the durable intent to finish that exact target.
4. Write and sync `pending-snapshot` built from verified authoritative objects.
5. Publish the target ref with the already-held guard.
6. Rename the pending snapshot into its generation path and sync directories.
7. Atomically publish `current`, sync it, then remove/sync `transaction`.

An error may leave intent or target state on disk; proofs MUST be withheld while
an intent exists. Recovery accepts only the recorded previous or target ref,
rebuilds the entire recorded target from verified objects, and completes steps
4–7. It never heals a multi-commit fast-forward by appending only the tip. A ref
that disagrees with both recorded values fails closed. A raw writer cannot
create that divergence through the supported APIs.

Deletion recovers any pending publication, invalidates/syncs `current`, then
removes/syncs the ref under the same mutation guard. Recreating that name starts
a new generation; archived snapshots are retained. A crash
between invalidation and ref deletion leaves a ref needing an ancestry rebuild,
not a trusted descriptor for a different incarnation.

### 4.5 Scrub state

A fast-forward publish still verifies its new suffix in full, every time, by
reading and content-hash-checking every new commit/remix object from the
store. What it does not do on every publish is re-read and re-hash the
*entire* reused prefix — that cost is bounded and scheduled instead, tracked
per branch in an advisory auxiliary file, `scrub`, alongside `current`:

```text
"KSCR" || u8(2)
generation[32]
u64(cursor) || u64(verified_through) || u64(last_full_verify_unix)
BLAKE3(all preceding bytes)[32]
```

The file is exactly 93 bytes, and its integers are little-endian (§4.2).
`generation` is the generation the state was computed against. A file
whose `generation` differs from the generation being fast-forwarded is
treated as missing, so a scrub state left behind by a rewrite that
crashed before the scrub write cannot be applied to a different chain.
A version-1 file (no `generation`) fails the length and magic checks and
is also treated as missing.
`cursor` is the next scrub window's start index into the prefix.
`verified_through` is the prefix length as of the last full verification —
the range `cursor` rotates through; leaves published after that were each
freshly verified when first appended and are not re-scrubbed until the next
full verification folds them in. `last_full_verify_unix` is Unix seconds.

On a fast-forward, when the on-disk `scrub` file parses and its checksum
matches, and fewer than 604800 seconds (7 days) have elapsed since
`last_full_verify_unix`: verify `prefix[cursor .. min(cursor + window,
verified_through)]` from the store, where `window` is
`max(512, verified_through / 64)`, and persist the advanced cursor once the
publish durably succeeds. When that window would reach `verified_through`
(a completed rotation), or the window's end exceeds the generation's
stored prefix length (for example, a rolled-back snapshot paired with a
newer `scrub` file), or the file is missing, fails to parse, fails its
checksum, belongs to another generation, or the 7-day bound has elapsed,
verify the complete first-parent
ancestry instead, exactly as a non-fast-forward publish does, and persist a
reset `scrub` reflecting that fresh full verification (`cursor` 0,
`verified_through` the new chain length, `last_full_verify_unix` now). Either
way the *persisted* chain and root are unaffected: this file changes only how
much of an already-published prefix gets re-verified against the live store
on a given publish, never what gets published. A missing, corrupt, or stale
`scrub` file MUST always be treated as "no prior full verification on
record" — implementations MUST fail closed toward more verification, never
less.

A rotation started at `verified_through = vt` takes
`floor((vt - 1) / window)` window publishes followed by one publish that
walks the whole chain again, so `floor((vt - 1) / window) + 1` fast-forward
publishes in all. The largest value of that count is 65, not 64: for
example, `vt = 32769` has `window = 512` and needs 64 window publishes plus
the full walk. Every leaf appended during a rotation is verified when it is
appended and again by the full walk that ends the rotation. So, when every
advisory `scrub` write lands, no leaf goes more than 65 fast-forward
publishes, or more than 7 days of wall-clock time as measured at a
publish, without being re-read from the store, whichever comes first.

Both bounds are evaluated only when a fast-forward publish runs. An idle
branch is not re-verified in the background, and a publish is the only
event that checks the 7-day bound. Proof serving does not depend on the
scrub: `AncestrySnapshot::load` re-walks the whole chain from the store
on every verified load.

The publish-count bound does **not** hold when the advisory `scrub` write
is lost. The write is best-effort and not synced: an I/O failure is
ignored, and a crash after the publish commits but before the write
reaches disk leaves the previous `cursor` in place. The next fast-forward
then re-reads the same window, and repeated loss can defer the rest of the
rotation indefinitely. In that case only the 7-day bound applies. It fails
toward more verification, because a lost write after a full walk leaves
the older `last_full_verify_unix` on disk. The 7-day bound also assumes a
wall clock that does not step backwards: elapsed time is computed with a
saturating subtraction, so a `last_full_verify_unix` in the future counts
as zero elapsed seconds and delays the full walk.

The schedule does not, and is not intended to, defend against deliberate
same-process tampering (out of scope per the threat model) — only against
accidental local corruption (bit rot, a bad GC, a torn write) between two
publications, which content addressing guarantees is always detectable,
never silently wrong, whenever it is eventually re-read.

## 5. Format and scope

The auxiliary namespace and descriptor are version 1. No native journal
reader or executor bridge is supported. `CommitHistory` is an
in-memory MMB used to construct canonical snapshots. Its forward-fold bagging
(§2.2) is a cryptographic format parameter shared by producers and verifiers.

No change to SPEC-OBJECTS, signing bytes, object IDs or frozen RPC messages is
required. The feature remains opt-in. Builds without it still recognize pending
intent roots and invalidate snapshots on raw mutations. No network trust
bootstrap, signed descriptor predicate, shallow ancestry, or all-parent DAG
proof is claimed.

## 6. Conformance and recovery tests

- `sequential_fast_forward_and_backfill_have_identical_roots_and_positions`
- `generation_changes_on_reset_and_recreation_but_not_noop_or_fast_forward`
- `merge_ancestry_uses_only_first_parent`
- `proof_cannot_substitute_repository_ref_generation_tip_count_or_root`
- `every_publication_boundary_recovers_the_whole_fast_forward`
- `missing_ancestor_fails_before_publication`
- `raw_aba_mutation_invalidates_the_old_generation`
- `tampered_snapshot_and_transaction_fail_closed`
- CLI `a_noop_ref_write_keeps_the_same_ancestry_root`, branch lifecycle and
  reflog/rebase/amend tests.

The fault-injection test stops after each persisted boundary (intent, prepared
snapshot, ref, generation snapshot, active pointer, intent removal), checks
proof withholding and pending GC roots, then requires complete ancestry after
recovery. It does not assert that an arbitrary host filesystem survived an
actual power loss.
