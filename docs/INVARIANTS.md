# Invariants

This enforcement index summarizes properties of the kit repository. The
linked specs remain authoritative. These entries add code and regression-test
pointers. They are not a separate contract.

## Cached imports and gc agree on object retention

**Always:** gc's final age check and unlink exclude bulk refresh/write on the
same store. A cached import refreshes every object in its stored history
closure, including chunk leaves, once per run before publication; missing
cached objects refuse publication. The strict per-object grace bound remains
required for writers outside gc's worktree locks.

**Because:** a stale candidate read or a skipped cached descendant must not
turn a successful reuse into a dangling ref.

**If violated:** gc can delete an object after its writer refreshed it, or
prune an old descendant hidden behind a map-cache hit.

**Enforcement status:** shared/exclusive locks on the same format inode,
`ObjectStore::prune_if_old`, `BulkWriter::reuse_object`, and import-run memoization.
Deterministic sweep interleaving, killed-sweeper restart, read-only reuse and
cached chunk-closure refresh regressions cover the boundaries. SPEC-GC states
the remaining zero-grace and long-import restrictions.

## Local pack publication preserves object identity

A local pack is visible through its index and pack names. The store syncs
both staged files and the packed marker before publication. The pack
name is durable before the index name is published. Readers treat the
exact zero-tail marker as loose storage. Activation writes and syncs the
capability byte at offset seven on the existing format inode.

Verified readers recompute the id of the selected copy and try other
locations if it fails. Pack repair scans the full pack before replacing
an index. The store tests exercise staged files, lone packs, complete
pairs, concurrent publication, corruption, and index repair.

## Connect retries preserve identity and durable acknowledgements

**Always:** `kit-client` owns Connect encoding and decoding. The host selects
credentials, grants, admission helpers, retry scheduling, and receipt storage.
Ambiguous writes retain their authenticated identity until expiry. A durable
part receipt is stored before progress or the next part. Fresh clients reuse
acknowledged parts only when destination, signer, ticket, pack, and geometry
match. Signing and exchange time consume the same attempt budget.

**Because:** retrying a logical write must not duplicate mutation or charge,
and a process restart must not discard an acknowledged upload part.

**If violated:** a retry could execute a second write, reuse another upload's
receipt, resend durable parts, or exceed the operation deadline.

**Enforced by:** `ClientSource` write recovery and caller-owned `ClientSession`,
host request policy, `NativeHttp` budgets, both-backend push and policy tests,
the multipart process-kill test, and native streaming and response bound
tests. Session locks release before host callbacks; receipt observation precedes
successful ticket cleanup.

## Native connection reuse never replays a started request

**Always:** reads and signed writes reuse at most one idle HTTP connection per
origin for ten seconds on the same current-thread runtime. Automatic connection
recovery uses only hyper's recovered, untouched request, before writing starts;
signed headers, nonce, and buffered or streamed body remain identical. Failures
after writing starts return to caller-owned recovery. Partial responses and
cancellation do not make an incomplete exchange eligible for reuse.

**Because:** connection reuse removes repeated TLS handshakes, while only an
untouched request establishes that no mutation could have reached the server.

**If violated:** a pooled retry could duplicate a write, change its identity,
reuse an expired connection, or expose bytes from an interrupted response.

**Enforced by:** `NativeHttp`'s bounded idle pool, hyper's pre-start cancellation
retry, native connection reuse/idle expiration/post-write disconnect/streamed
idle-close/partial-response tests, and the real HTTPS CLI latency comparison.

## Git audit establishes correspondence without a signing key

**Always:** imported graph edges and translated unsigned fields are derived
from retained Git bytes and checked under the pinned public key. A head's
provenance claim must match its exact subject, ref, source and versions.

**Because:** valid signatures on unrelated twins do not authenticate a mutable
Git-to-kit mapping cache.

**If violated:** swapped mappings or unrelated attestations can pass an audit.

**Enforced by:** `rust/crates/kit-bin/tests/git_import_integration.rs` mapping
swap, unrelated attestation and private-key removal regressions; the full
45-test integration suite passes. Golden translated bytes remain unchanged.

## File equality survives valid representation changes

**Always:** different file object IDs compare by verified byte streams; modes
remain separate. Restaging identical content keeps the staged ID only when its
representation is valid for the new entry type; symlink targets use a single
Blob. Chunk failures remain errors, including after the first differing byte.

**Because:** an inline Blob, fixed-size manifest and CDC manifest may describe
the same bytes with different immutable object identities.

**If violated:** clean worktrees appear modified, restaging changes identity,
and merge or overwrite decisions depend on chunk boundaries. Retaining a chunked
file object for a symlink produces an index that cannot be committed.

**Enforced by:** core `worktree::blob::equality_tests`,
`ops::diff::tests::equal_content_different_chunk_layout_is_clean`, and
`rust/crates/kit-bin/tests/content_representation_integration.rs`. Comparison
holds at most one chunk per side plus manifests; rename fingerprints are
memoized for one diff and confirmed by byte comparison.

## The line diff has a fixed search budget

**Always:** the line diff search stops at 4096 edits and keeps at most one
position per diagonal per edit step, about 64 MiB. Up to the limit its output is
the minimal Myers result. Past the limit a diff keeps the point of the last step
that retains the most lines, with the common trailing lines it has not passed,
and marks the rest changed. That script still turns the old side into the new
side. A text merge reports a conflict when the diff of a side stops at the limit
or an input is above the chunk threshold, so it never merges on a non-minimal
script. The line tables and output of a diff still grow with the file.

**Because:** edit distance and line count come from the content. A search that
grows with either lets a small file exhaust memory. The limit is a constant, so
every machine produces the same output.

**If violated:** a rewritten file can exhaust memory in `diff`, `show`, `merge`,
`cherry-pick`, `rebase` or `revert`, or the result can depend on the machine. A
merge on a non-minimal script could be clean where a minimal script conflicts.

**Enforced by:** core `rust/crates/kit-core/tests/line_diff_memory.rs`,
`ops::diff::tests::proptest_search_matches_unbounded_reference`,
`ops::diff::tests::proptest_script_stays_correct_at_any_limit`,
`ops::diff::tests::proptest_merge_limit_only_adds_conflicts`,
`ops::diff::tests::merge_refuses_a_blob_above_the_chunk_threshold`, and
`ops::revert::tests::reverting_over_rewritten_short_lines_conflicts`.

## Blame bounds its line comparison table

**Always:** blame checks loaded line counts, including file-history roots.
After trimming the common prefix, the LCS table is capped at 64 MiB before
allocation. Larger comparisons use the line diff's bounded Myers search,
which stays minimal up to 4096 edits. Beyond that, unmatched lines keep the
newer origin. Within the LCS budget, duplicate-line matching is unchanged.
Both paths honor whitespace normalization. Reassembly, line buffers, and
attribution memory grow linearly with file size; the table cap does not
bound the whole call.

**Because:** a per-side line limit alone allows a quadratic table of tens of
GiB for short lines. A bounded fallback preserves ordinary small edits to
large files without allocating that table.

**If violated:** a rewritten file can exhaust comparison memory during blame,
or a small edit to an ordinary file can fail instead of retaining its origins.

**Enforced by:** `ops::blame::tests::blame_attributes_a_rewritten_file_above_the_table_budget`,
`blame_keeps_unchanged_origins_after_a_first_line_edit`,
`blame_checks_the_line_limit_at_a_root`, `blame_table_budget_accepts_the_boundary`,
and the counting allocator in `rust/crates/kit-core/tests/line_diff_memory.rs`.

## Requested transport identities are checked before effects

**Always:** fetched packs and metadata match their requested keys. Sparse selections are
derived from canonical Tree witnesses verified against independently known IDs.

**Because:** internally valid content can still be a substituted response.

**If violated:** transports can publish unrequested objects or incomplete paths.

**Enforced by:** packmap substitution tests, core sparse
v2 mutation/completeness tests and `rust/tests/golden/sparse/response_v2.bin`.

## Every ref mutation participates in its lock protocol

**Always:** local Any, Missing, Match and deletion take the same full-ref guard.
The order is registry, worktrees, history, then ref mutation locks; peers within
a class use canonical order. The file transport and `kit serve` use their own
lock domain: every condition variant holds the repo lock shared and the lock of
the ref's stripe, one of 256, so writes to one ref serialize and writes to
refs in different stripes run in parallel.
Ref lock filenames use a fixed-length digest of the complete ref identity,
including its namespace, so valid long ref names remain writable.

**Because:** an unconditional writer can invalidate a conditional writer's
observation just as another CAS writer can.

**If violated:** reported successful updates lose writes or expose invalid
history publication states.

**Enforced by:** core refs and file-transport contention regressions, CLI
history lifecycle and publication retry tests, core long-ref mutation and
lock-identity regressions, and the `refs2` and `refs3` models in
`formal/quint/refs/refs.qnt` (TLC, `NoLostUpdateFile`, `OneFileWriterPerRef`,
`NoNestedPair`, `NoDeadlock` and `LockOrderRespected`).

## History evidence binds ancestry, generation and context

**Always:** a trusted proof describes the canonical first-parent chain for the
expected repository, ref, tip and generation. Pending durable intents pin both
previous and target tips as GC roots even without the history feature enabled.

**Because:** a mutation journal is not an ancestry proof, and publication spans
multiple durable files.

**If violated:** rewinds, resets, ABA or interrupted writes can issue misleading
proofs or let GC remove objects needed to recover.

**Enforced by:** `history/ancestry.rs` chain/context/generation and six-boundary
failure tests, core GC intent-root tests, and the `history` model in
`formal/quint/history/history.qnt` (TLC, `NoProofWhileIntent` and
`IntentRootsRetained`). Current descriptors establish
local trust only; snapshots/reconstruction cost O(chain length), capped at one
million leaves. Only canonical ancestry snapshots are supported.

## Staging selections are durable; stat caches are disposable

**Always:** current index data preserves path, mode, staged object and deletion
intent. Only checksummed v3 is accepted. Unknown, empty or corrupt index data
stops operations that rely on staging, including GC; it is never converted or
rebuilt from working files.

**Because:** HEAD and the working file cannot reconstruct a partial selection.

**If violated:** recovery silently replaces staged A with working B or garbage
collect the only copy of staged content.

**Enforced by:** current index checksum/round-trip and unsupported-version
rejection tests, current golden fixtures, and GC no-sweep-on-corruption coverage.

## Pending verification preserves the advance identity

**Always:** a typed pending `AdvanceRefs` response causes a clamped poll, not
a retry-ladder step. Every attempt keeps the same nonce, timestamps and
signature while the envelope remains valid; before the next poll it is renewed
when less than 30 s of validity remains (or the unary timeout, if longer). An
ambiguous retry retains its identity until the envelope actually lapses.
Polling ends before the consumed ticket expires.

**Because:** a pending answer is never stored for replay, and the next attempt
must observe verification progress without changing the logical operation.

**If violated:** an advance can fail after the ordinary retry ladder, use an
expired signature, or keep polling after its ticket is invalid.

**Enforced by:** `ConnectTransport::advance_refs_with_deadline` and its pending
response, renewal and deadline tests. An advance that consumes upload tickets
polls until the earliest expiry among them. An advance that consumes none, or
none that carries an expiry, has no ticket deadline, and the seven-day maximum
lifetime bounds it.

## External signer capabilities precede signing material

**Always:** the external signer returns compatible protocol, algorithm,
message-size and interaction capabilities before receiving SignRequest bytes.
The request uses a supported key form selected from that response, including
opaque handles for hardware signers with a configured default key.
All subprocess I/O retains frame and wall-clock bounds.

**Because:** advertising capabilities after signing cannot enforce them.

**If violated:** an incompatible signer can perform a request before rejection.

**Enforced by:** external signer no-sign-on-incompatible-handshake regressions,
opaque-handle request-frame and unsupported-key-form regressions, PIN/timeout
subprocess tests and the bundled file signer's end-to-end test.

## Single crypto-stack version across workspaces

**Always:** `ed25519-dalek` and `sha2` are pinned to the same
Cargo-semver-compatible version (for a `0.y.z` crate, `y` is the breaking
component; for `x.y.z` with `x >= 1`, `x` is) in every Cargo workspace that
declares them.

**Because:** several crates independently re-verify signatures/digests the
same byte-for-byte way another crate already does, and the golden-vector
tests (for example `kit-keystore`'s `*_matches_golden_vectors`) assert that
stays true. A
drifted major/breaking version of the same crypto crate across workspaces
can silently diverge in wire-visible behavior (ed25519-dalek 2->3 dropped
the `std` feature and moved error types to `core::error::Error`; a future
bump could change verification semantics) with nothing forcing every
workspace to move together.

**If violated:** nothing fails to compile — each workspace has its own
lockfile, so two incompatible versions of the same crypto crate can coexist
silently. A behavior difference between them (a stricter/laxer signature
check, a different digest padding) would only surface as a hard-to-trace
cross-service inconsistency, not a build error.

**Enforced by:** `scripts/check-crypto-stack-version.sh`, run by the
"Meta: crypto-stack version" workflow on any change to a `Cargo.toml`.

## A live `kit serve` is detectable by local worktree commands

**Always:** every live server process on a root holds a **shared** kernel
lock (`kit_core::repo_lock::acquire_shared`) on `<common_dir>/serve.lock`
for its entire lifetime: `kit serve <path>` (stdin SSH-frame, its only
mode) and any other server process that embeds the same filesystem layout. Every command that acquires `worktree.lock`
or `worktrees.lock` immediately probes that same `serve.lock`
non-blocking-exclusive (`kit_core::repo_lock::probe_exclusive`) and, if it
finds the lock busy, prints a warning to stderr naming the served root
before proceeding. Most commands do this through
`libkit::lock::acquire_worktree` / `libkit::lock::acquire_registry`; the
paths that take `worktree.lock` directly (the `fetch`/`pull` publish step and
the fast-forward phase of `pull` in `kit-sync`, and `status`'s index refresh)
run the same probe, `kit_core::repo_lock::is_served`, through `kit-sync`'s own
`warn_if_served` or `libkit::lock::warn_if_served` (SPEC-CONCURRENCY §3.1). The one exclusive holder: at startup
`kit serve` tries `serve.lock` exclusively without waiting, and only
while it holds it (no other server is up) sweeps the temp files crashed
uploads left in `packs/` (`.<hex>.tmp.<pid>.<seq>`, at least an hour
old), then takes it shared as above.

**Because:** `kit-transport-file`'s locks (`<root>/.kit/refs/.lock` and
`<root>/.kit/refs/refs-<hh>.lock`) serialize file-transport instances against *each other*, not against
local worktree mutation or `gc` (SPEC-CONCURRENCY §3.1). Running `kit
gc` or a worktree-mutating command directly against a root a live `kit
serve` is also operating on is unsupported and uncoordinated; without
this invariant, nothing distinguishes that misuse from an ordinary,
safe invocation, and the failure (a `gc` sweep racing a concurrent
push's object write, or a lost ref update) surfaces only as
after-the-fact corruption with no diagnostic pointing at the cause.

**If violated:** a `gc` can silently sweep objects a concurrent `kit
serve` client just uploaded, or a local commit/checkout can silently
lose a race against a client push — both without any warning ever
appearing, leaving an operator no reason to suspect the concurrent-serve
misconfiguration until data is already gone. This is detection only,
not coordination: a direct `kit push kit+file:///path` (bypassing
`kit serve`) and a `serve` that starts *during* an already-in-flight
local critical section both remain undetected — see SPEC-CONCURRENCY
§3.1 for the full statement of what this warning does and does not
cover. Detection does not make a concurrent `gc` safe: SPEC-GC
("Concurrent writers and the grace window") states the condition a
writer outside gc's lock set must meet, which a dedup hit on an old
unreachable object does not meet today.

**Enforced by:** `kit-bin/tests/serve_guard.rs`.

## Single commonware release train across every manifest and lockfile

**Always:** Commonware requirements use the same lower bound (`2026.11.0`)
across manifests. Committed lockfiles select the same release. A move to a
new release changes every manifest and lockfile in one commit.

**Because:** Cargo.lock holds the exact audited version. Commonware-backed kit
wire encodings must retain their pinned bytes when the resolved dependency
changes. A change of the lower bound makes each change of release a reviewed
change.

**If violated:** a compatible release can silently change kit bytes without an
encoder regression.

**Enforced by:** `scripts/check-crypto-stack-version.sh` audits the version
across manifests and committed lockfiles. `scripts/check-dependency-versions.py`
fails when a requirement is not a caret requirement whose lower bound equals the
version in Cargo.lock.

## Windows is not a build, test, or release target

**Always:** no workflow, action, crate manifest, or
installer targets Windows — no `windows-latest` / `pc-windows-msvc` CI
runner, no `backend-windows-credential` / `windows-credential` keystore
feature, no `install.ps1` or Scoop packaging, and no
`[target.'cfg(windows)'.dependencies]` stanza in any `Cargo.toml`.
`BackendKind` has no Windows Credential Manager variant.

**Because:** the Commonware library, which kit builds on, states that
Windows is not a supported target and that running it there may result in
undefined behavior. Maintaining a Windows CI/release leg for a workspace
built on an unsupported base would ship a binary that no test can vouch
for, so Windows was dropped as a supported target rather than worked
around. Windows users run kit under WSL, which uses the Linux binary.

**If violated:** a reintroduced Windows CI leg tests a target that the
Commonware library does not support; a reintroduced Windows release leg ships
a binary no test ever exercised; a reintroduced
`backend-windows-credential` feature reopens a semver-breaking
`BackendKind` variant on a published crate (`kit-keystore`) without the
required major bump.

**Enforced by:** `kit-keystore`'s `windows_credential_backend_name_is_not_recognized` test
(`crates/kit-keystore/src/lib.rs`) pins that `"windows-credential"` is an
unrecognized `BackendKind`/`KeyRef` backend string, not a fail-closed one.

## The default `kit` CLI is server-free

**Always:** the normal dependency graph of `kit-bin` with its default
features, on every target, contains no `axum`, `rusqlite` or `libsqlite3-sys`; it enables no hyper `server` feature, no
hyper-util `server*` feature and no connectrpc `server` or `axum` feature;
and it has `kit-serve` (the engine of `kit serve`), whose own graph has no
`tokio` and no `futures` package. `kit serve` builds no async runtime: it
runs the ssh session on the main thread, and its code names no tokio.
tokio itself is allowed: it is the runtime of the Connect and reqwest
*clients* in the default graph.

**Because:** the CLI is what every user installs (`cargo install
kit-bin`, the release archives). The HTTP server, the
`SQLite` metadata store and their dependencies belong outside the CLI. The
CLI serves only over ssh, through the small `kit-serve` crate. A server stack in the CLI
graph grows the published crate's supply chain, its build time and its
binary, and invites serving code paths the CLI was never reviewed for.

**If violated:** the published `kit` compiles an HTTP server, a C
`SQLite` build or a second async stack that no CLI command needs; the
release check (`scripts/check-release-artifact-features.sh`) then fails
only at release time, where this check fails at the PR.

**Enforced by:** `scripts/check-cli-baseline.sh` (a `cargo tree` model of
the graph plus a grep of `commands/serve/`), run by the
`cli-baseline` job of `.github/workflows/gates.yml`. The release build's real compiler
artifacts are checked by `scripts/check-release-artifact-features.sh` against
`scripts/release/kit-packages.golden`.

## The zstd decoder accepts exactly one frame per entry

**Always:** a `0x03`/`0x04` entry's payload after `uncompressed_len` is
exactly one RFC 8878 Zstandard frame (SPEC-PACKFILE §3.3). The decoder
(`pack-zstd`) rejects a skippable or pre-RFC frame magic, a second
concatenated frame and any trailing byte, with `PackError::ZstdDecompress`.
It applies the §3.3 bomb guards: the claim is at most `MAX_RAW_OBJECT_SIZE`
before decoding, the output is bounded to the claim, and the decoded length
is checked against the claim. The decoder reserves output fallibly without
zero-filling the claim, and unpack charges the resident budget first. The
decode window is capped at 8 MiB independently of the claim. An
allocation-free preflight checks the frame window, the encoded block sizes,
the reserved descriptor bit and the reserved sequence-mode bits before the
decoder starts. A build without `pack-zstd` fails closed on a compressed
entry.

**Because:** a pack must mean the same objects on every build. A frame one
build accepts and another rejects splits pushes and fetches between them.

**If violated:** a runtime decodes bytes the spec forbids, such as a second
frame's content.

The hand-written frame parsing assembles header fields in `u64`, never
`usize`, so it behaves the same on 32-bit and 64-bit targets.

**Enforced by:** `kit_core::pack::zstd_tests` (`decoder_enforces_one_frame`,
`rejects_adversarial_frames`, `rejects_reserved_sequence_mode_bits`,
`enforces_window_and_block_limits` and
`rejects_oversized_literals_and_block_bodies`), plus
`golden_pack::pack_v2_fixtures::pack_v2_fixtures_decode` over the zstd packs
of `rust/tests/golden/pack-v2/`. The `boundary_` packs there hold no zstd frame.

## BMT inclusion-proof bytes and sibling selection match commonware exactly

**Always:** `kit_core::merkle::Proof`'s wire bytes (`u32 BE leaf_count ‖
varint(n) ‖ n × 32-byte digest`) and its level-major, self-duplicate- and
already-proven-sibling-omitting selection rule are byte-identical to
`commonware_storage::bmt::Proof` at the pinned `2026.11.0` train, for
single, range, and multi-leaf proofs alike — both directions: kit
decodes and accepts upstream's proof bytes, and upstream decodes and
accepts kit's.

**Because:** SPEC-MERKLE-OBJECTS §5.7 makes this byte-identity a
normative compatibility promise, so a commonware-based verifier (for
example, any other client) can decode and verify a kit proof with the
upstream type directly, applying only kit's outer type-domain wrap
(`wrap_id`) on top. kit does not call `commonware-storage`'s `bmt`
module for this: its verifiers take a root and do not return the rebuilt
one, and its empty-tree proof differs from SPEC-MERKLE-OBJECTS §5.4 (see
`merkle.rs`'s module docs). The construction is implemented in `kit-core`,
and only the tests that compare it with upstream enforce the byte-identity
claim.

**If violated:** a proof kit produces would fail to decode, or would
decode but fail to verify, against an otherwise-correct commonware-based
verifier (and vice versa) — silently breaking cross-implementation
verification with no local test failure, since every kit-only
round-trip test would still pass.

**Enforced by:** `kit_core::merkle::tests::proofs_match_commonware`
(native-only, dev-dependency on `commonware-storage`/`commonware-cryptography`),
which builds many randomised trees and single/range/multi position sets,
asserts kit's encoded bytes equal upstream's `commonware_codec::Encode`
output, cross-decodes each side's bytes with the other's type, and
confirms both verifiers reject a mutated proof (flipped sibling byte,
dropped/added sibling, wrong `leaf_count`). The same test checks that
both builders and both verifiers reject a position list that is repeated or
not ascending (next entry).

## Chunked files stay within one bound, and ids need O(log n) memory

**Always:** a `ChunkedBlob` holds at most 8,388,608 chunks and at most
128 GiB (`serialize::MAX_CHUNKS`, `serialize::MAX_CHUNKED_TOTAL_SIZE`).
The reader checks both from the header before it reads a chunk id, and
the writer refuses any manifest the reader would refuse. A reader that
holds a whole file in memory refuses content above 1 GiB
(`worktree::MAX_FILE_BYTES`) with a typed error before it reads a chunk,
and stops at the first chunk that takes its running length past
`total_size`, so a manifest that repeats one chunk cannot grow it.
Every `Tree` and `ChunkedBlob` id comes from a streaming fold that holds
one node per level, and it equals the level build of
SPEC-MERKLE-OBJECTS §1.1 for every leaf count.

**Because:** SPEC-OBJECTS §7 sets the bound, and readers size work from
the header. A writer that skipped the checks would store a manifest under
an id no reader can decode. A level build holds about 96 bytes per chunk
on every manifest read and write, 768 MiB at the chunk cap.

**If violated:** an over-cap manifest becomes an unreadable object, a
whole-file reader allocates up to 128 GiB, or a changed fold gives
existing objects new ids.

**Enforced by:** `serialize::tests::serialize_refuses_a_manifest_the_reader_refuses`,
`serialize::tests::rejects_each_bad_entry_with_its_own_error`,
`serialize::tests::a_manifest_is_laid_out_as_22_plus_40_per_chunk`,
`golden::chunk_count_cap_matches_spec` (with
`scripts/golden/objects_ref.py`) and `golden_chunk_offsets`, `merkle::tests::fold_root_matches_level_build`,
`merkle::tests::root_matches_commonware`, the pinned ids of
`merkle::tests::chunked_id_at_1_000_001_chunks_is_pinned` and
`merkle::tests::chunked_id_at_the_chunk_cap_is_pinned` (ignored lane), every
merkelized id in `rust/tests/golden/`, and
`worktree::blob::equality_tests::into_content_refuses_content_above_the_memory_limit`,
`ops::blame::tests::blame_refuses_a_file_above_the_memory_limit`,
`ops::blame::tests::blame_stops_a_repeated_chunk_at_its_span`,
`verify::tests::range_disclosure_refuses_a_chunk_that_is_not_its_span` and
`round_trip::manifest_above_the_blob_cap_is_refused_before_any_read`.

## A worktree file up to the chunked bound ingests in bounded memory

**Always:** `add`, `status`, `diff --stat` (of binary content) and `stash` hash a worktree file up
to `serialize::MAX_CHUNKED_TOTAL_SIZE` (128 GiB) by streaming it. A file above
that bound fails with `WorktreeError::FileTooLarge` before any byte is read or
stored, and the error names the bound. Only a reader that holds a whole file in
memory (`read_regular_file_bounded`, and `add -p`) keeps the 1 GiB limit
(`worktree::MAX_FILE_BYTES`). The manifest is serialized once, and its list of
chunk ids is freed before the bytes are stored.

**Because:** the streaming paths hold one window of chunks and a few copies of an
id and an end offset (40 bytes) per chunk, however large the file. The old 1 GiB check refused files that
those paths handle.

**If violated:** a file between 1 GiB and 128 GiB cannot be added, or an ingest
holds a whole file in memory.

**Enforced by:** `large_file_ingest::a_two_gib_file_ingests_in_bounded_memory_and_status_stays_clean`,
`large_file_ingest::a_file_above_the_chunked_bound_is_refused_before_anything_is_written`,
`large_file_ingest::the_whole_file_reader_keeps_its_smaller_limit` and
`large_file_worktree::a_two_gib_file_adds_reports_changes_and_stashes`.

## A fast-forward pull writes only what the new tip changed

**Always:** `pull` passes the tree of HEAD to the restore only after
`ensure_restore_safe` has proved that the index equals that tree, that no
tracked file differs from the index, and that no untracked path outside the
ignore rules exists, apart from real directories. The restore then skips every entry whose mode and object
id equal the entry in that tree, and sweeps the directories it enters. A
resumed pull passes no base tree. The refusal messages of the safety check do
not change.

**Because:** a skipped entry is correct only while the worktree holds the
base tree's content. Without the skip, a pull of one small file rewrites a
64 GiB file.

**If violated:** a changed file stays stale in the worktree after a pull, or an
untracked file survives a sweep that should have refused.

**Enforced by:** `sync::a_pull_leaves_the_worktree_and_index_equal_to_a_fresh_checkout_of_the_tip`,
`sync::a_pull_does_not_rewrite_the_files_the_tip_left_unchanged`,
`sync::the_restore_safety_messages_are_unchanged` and
`restore::tests::incremental_restore_with_clean_skips_unchanged_and_sweeps_dropped`.

## Multi-leaf proof positions are strictly ascending

**Always:** `merkle::BmtTree::multi_proof`, `proof_encoded_size` and every
multi-leaf verifier (`verify_tree_entries_multi`)
read the positions once, in input order. `verify_chunk` first rejects
position 0, the metadata leaf. Each then rejects the first position that
is out of range (`PositionOutOfRange`), equals the position before it
(`DuplicatePosition`) or is lower than the position before it
(`UnsortedPosition`). No code path sorts the positions.

**Because:** SPEC-MERKLE-OBJECTS §5.4 and §5.7 promise that a
commonware-based verifier and kit accept the same inputs. Upstream
rejects a position list that is not strictly ascending. A kit that sorted
would accept a non-canonical form that upstream rejects, and the two
verifiers would disagree on the same bytes.

**If violated:** one verifier accepts a proof request that the other
rejects, so a caller that checks with kit and relays to an upstream-based
verifier (or the reverse) sees different results for the same input.

**Enforced by:** `merkle::tests::multi_proofs_require_strictly_ascending_positions`,
the descending and repeated cases of `proofs_match_commonware` (which also
compare the upstream errors), the negative vector
`neg_multi_positions_unsorted` under `rust/tests/golden/proofs/`, and the
independent check `scripts/golden/proofs_ref.py`.

## Disclosure verification is against object ids only

**Always:** every check `kit_core::verify` performs — a path step, a
chunk, a byte range — is stated against an authenticated object id
(a commit id, a step's `child_id`, a `ChunkedBlob`/chunk id). A v3
bundle carries a bare inner root on each step and chunk header; that
field is wrap-checked against the trusted id (`domain_digest(TYPE_DOMAIN,
inner_root) == expected_id`) **before** it is used for anything, then
cross-checked against the proof fold. No verification step ever treats
a bare inner root, a caller-claimed path string, or an unauthenticated
length/offset as a trust anchor.

**Because:** an inner root is not type-distinct (SPEC-MERKLE-OBJECTS §2),
so accepting one directly would let a `Tree` proof pass for a
`ChunkedBlob` id or vice versa; and a caller-claimed path or offset that
was never itself checked against a proof is exactly the kind of
unauthenticated metadata a disclosure bundle exists to replace with a
proof.

**If violated:** a verifier could be tricked into accepting content at
the wrong path, or into reporting an offset/length nothing in the bundle
actually proves — silently, since the disclosed bytes themselves might
still be genuine content from *somewhere* in the repository, just not at
the claimed location.

**Enforced by:** `kit_core::verify::tests` (`verify_path_rejects_*`,
`a_chunk_payload_with_a_forged_header_field_is_refused`, `commit_id_mismatch_is_rejected`) and
`rust/tests/golden/disclosure/`'s negative vectors (swapped steps, a
wrong-position proof, a forged `ChunkedBlob` meta pair) — SPEC-DISCLOSURE
§4 states this as a numbered MUST at every dispatch point.

## Declared disclosure inner roots wrap and match the proof fold

**Always:** for every v3 disclosure `Step` and chunk header,
`domain_digest(TYPE_DOMAIN, inner_root)` equals the parent Tree id or
ChunkedBlob leaf id, and the proof folds to exactly that declared
`inner_root`. Version byte `1` is rejected.

**Because:** a commonware-native verifier runs upstream
`verify_element_inclusion` / `verify_multi_inclusion` against the
declared root. Without wrap-check-first, a prover could substitute any
tree whose proof verifies against a forged root. Without the fold
cross-check, a bundle could declare a wrap-correct root while attaching
a proof built for a different tree.

**If violated:** an external verifier that trusted the field would
accept content from the wrong tree, or kit and a commonware-native
verifier would disagree on the same bundle.

**Enforced by:** `rust/crates/kit-core/tests/native_commonware_disclosure.rs`
(every accept golden verified with only bundle fields, upstream
`commonware_storage::bmt::Proof`, and `hash::domain_digest`; the
negatives fail at wrap or upstream verify) and
`rust/tests/golden/disclosure/neg_inner_root_forged.*`,
`neg_inner_root_fold_mismatch.*`, `neg_bundle_version_1.*`.

## A disclosed chunk's span is committed by its leaf

**Always:** `DisclosedPayload::Chunk` and `DisclosedPayload::Range` report
the span `[start, end)` of the chunk, and the verifier accepts it only when
the leaf at the chunk's position is `domain_digest("kit-cblob-chunk-v1",
le64(start) || le64(end) || chunk_id)` and it folds into the authenticated
leaf. The span is also possible: it lies inside the file, it is no longer
than one Blob can be, the first chunk starts at 0, the last ends at
`total_size`, and a fixed-size layout gives the span. The chunk bytes are
one Blob whose content length is `end - start`, and a range lies inside
that span. `absolute_offset` is `start + offset_in_blob`, always present for
a chunked range.

**Because:** the manifest binds each chunk's end, so the file offset of a
byte follows from one chunk's proof. A length the leaf does not commit
would let a builder move a chunk to another offset, or claim a chunk
longer than its bytes.

**If violated:** an application that trusts `absolute_offset` for
byte-accurate indexing would take a value that no manifest commits.

**Enforced by:** `kit_core::verify` span-rule tests, the golden vectors
`rust/tests/golden/disclosure/neg_span_*`, `neg_chunk_bytes_not_blob`,
`neg_chunk_length_differs_from_span` and `neg_range_past_span`, and the
independent reference `scripts/golden/chunk_offsets_ref.py`
(SPEC-DISCLOSURE §4).

## KDSP spans bind every chunk to one authenticated byte range

**Always:** an accepted KDSP container (version 2) has one trusted commit,
authenticated path and leaf, and consecutive chunk bundles. Each bundle
proves its chunk's span, and the spans chain: the first included chunk's
`start` is at or before the requested offset, each next chunk starts where
the previous one ended, and the last chunk's `end` reaches the end of the
range, with no unnecessary last chunk. No preceding chunk is proven. A
malformed container returns its first SPEC-DISCLOSURE §8.2 reason
(`span_chunk_chain` for a chain that breaks) and no partial output bytes. A
range-proof builder reads only the chunks the range touches, finding them
by binary search over the manifest's ends, and does not read a chunk after
the span.

**Because:** the span a leaf commits is a proof of a content boundary, and
combining individually valid bundles from different contexts would not
authenticate their concatenation as one requested range.

**If violated:** a caller can receive bytes at the wrong absolute offset or
from the wrong leaf, or accept an incomplete range as a valid disclosure.

**Enforced by:** `kit_core::verify::span` and its unit tests,
`rust/crates/kit-core/tests/golden_http_objects.rs` product/reference parity
and builder byte-identity checks, and the vectors `neg_chunk_chain` and
`neg_span_*`
(SPEC-DISCLOSURE §8 and SPEC-HTTP-OBJECTS §5.2).

## Closure walks share one `children` function

**Always:** every reachability walk &mdash; store-backed
`reachable_objects` / `reachable_snapshot`, the
store-less `verify_closure` BFS, the pull-based `verify_closure_streaming`
walk, push verification (`verify_push`), fetch pack planning, and the
`kit gc` mark (`ops::gc::mark_live`) &mdash; takes
its edges from `ops::graph::children(obj, mode)`. The push walk compares the
trees of a commit and its parents entry by entry, and takes the edges of any
other object from `children`. The verifiers
(`verify_closure*` and `verify_push`) share one BFS, `verify::closure::walk`;
none keeps a walker of its own. Snapshot mode omits
commit/remix parents; history mode includes them; remix `sources` and
`Delta.base_hash` are never followed.

**Because:** a snapshot-vs-history disagreement, or a walker that
followed foreign remix sources, would let two "closures of the same
commit" disagree on the object set, so a DA-layer verifier and a push
could not be checking the same thing.

**If violated:** a history export verified in snapshot mode (or the
reverse) would silently drop or invent objects, and a verifier
walking a hand-rolled map would accept a different set than
`reachable_objects`.

**Enforced by:** `kit_core::ops::graph::tests::children_snapshot_omits_parents_history_includes_them`,
`reachable_snapshot_excludes_parent_commit`,
`kit_core::verify::closure::tests::history_on_snapshot_reports_parent_missing`
/ `snapshot_on_history_reports_parent_unreferenced`, and
`kit_core::verify::push::tests::history_vs_snapshot` /
`remix_sources_never_followed`.

## Streaming closure verification reads only reachable objects, each once except a manifest's re-check

**Always:** `verify_closure_streaming` and `verify_push` queue and fetch each visited id at
most once (so repeated references do not grow the queue), except a
chunked-file manifest, which is fetched a second time when its chunks are
checked (so a source must serve a manifest again). They fetch no id outside the
selected snapshot/history closure, and drop an
object's bytes after extracting its child ids. `verify_closure_streaming`
reports `unreferenced_checked = false` because it cannot enumerate objects it
never requested.

**Because:** local closure verification must scale with the checked closure,
not with the size of the repository's unrelated object store, while a
duplicate (beyond each manifest's one re-fetch) or out-of-closure fetch would defeat the source's bounded,
pull-based contract.

**If violated:** a large local store can turn a small closure check into an
O(store-size) memory operation, or a buggy mode walk can silently inspect
foreign/unreachable objects and misrepresent what was verified.

**Enforced by:**
`kit_core::verify::closure::tests::streaming_fetches_each_reachable_object_once_and_only`,
which uses a counting source that panics on unknown ids and checks the exact
snapshot/history fetch sets, and
`kit_core::verify::push::tests::each_object_fetched_once_across_multiple_tips`
and `kit_core::verify::closure::tests::repeated_child_ids_are_queued_once`;
`kit_core::verify::push::tests::each_object_of_a_push_with_a_chunked_file_is_fetched_once_and_its_manifest_twice`
covers a closure with a manifest.

## Push verification and delta bases resolve only within the pushing repository

**Always:** `verify_push` reads objects only through the `ObjectSource` its
caller supplies, and stops only at ids the caller's `known` accepts; a
`known` id is neither fetched nor descended. A server supplies a source
limited to the pushing repository's members plus the pushed objects, and
`known` holds only for objects whose whole closure (in the walk's mode) was
already verified in that repository. Every fetched object is re-hashed, and
every commit, remix and tag has its signature checked
(`sign::verify_object_signature`), before any ref moves. Likewise a delta's
external base comes only from the `pack::DeltaBaseSource` the decoder is
given: the local `ObjectStore` on a client, the repository's membership on a
server, never a global content store. A source that does not have a base
and a source that may not serve it give the same `DeltaBaseMissing` error;
an unverified source's bytes are re-derived, so a wrong object is never
used as a base.

A chunk the `known` callback answers `Known::Yes` has no length, so
its manifest is reported corrupt; answer `Known::Blob(len)` and the walk
checks the chunk against its span
(`verify::push::tests::a_known_chunk_is_checked_against_its_span`).

A `known` tip is skipped whole, including the commit/remix/tag type check
`verify_push` applies to every fetched tip. Callers MUST type-check known
tips themselves (from their index) before moving a ref to one.

`decode_entries_with` is bounded by the caller's `DecodeLimits`: every
`0x03`/`0x04` claim and every delta's declared result length is charged
before it is materialised, and every external base from the
`DeltaBaseSource` as it is fetched. An entry or external base stays
resident only until the last delta that names it; an external base's
charge is then credited back. The budget is per call: a server sizes it
from its isolate limit and decode concurrency. `PackReader::read` instead
uses the separate peak resident cap below. Compressed and delta claims
accumulate under `DecodeLimits`; resident reservations are released on
last use. `ObjectStore` base admission charges before allocation through
the provided `DeltaBaseSource` method; existing sources default to charging
the bytes returned by `base()`.

**Because:** repository isolation forbids existence oracles. If a push could close its
history, or resolve a delta, over objects held only by another repository or
the global store, the push's success would reveal that some other repository
holds those objects, and the repository would reference objects it never
held. A `known` that meant "exists somewhere" would skip verification of
content this repository never checked.

**If violated:** a pusher could probe for private content by pushing deltas
or commits over guessed ids, or land a ref whose history includes unverified,
unsigned or foreign objects.

**Enforced by:** `kit_core::verify::push::tests` (`frontier_stop` and
`known_tip_is_noop`, whose source panics on any fetch past the frontier;
`unsigned_commit_rejected`, `forged_tag_rejected`, `remix_signature_checked`,
`wrong_bytes_for_id_is_corrupt`) and `kit_core::pack::tests`
(`external_base_outside_source_is_delta_base_missing`,
`untrusted_source_returning_wrong_bytes_is_rejected`,
`decode_with_no_external_bases_matches_reader`,
`delta_bomb_is_rejected_before_any_delta_is_applied`,
`compressed_claims_are_charged_before_decompression`,
`external_bases_are_charged_against_the_budget`). The server-side wiring and
the cross-repository uniform-error conformance test belong to the server.

## Closure profile is raw-only

**Always:** a closure pack is SPEC-PACKFILE v1 with only `0x00` entries.
`PackWriter::new_raw_only` never compresses and rejects deltas.
`verify_closure_packs` treats any delta or compressed entry as
`VerifyError::ClosureProfileViolation` after a type scan that does not
decompress.

**Because:** a verifier can build `kit-core` with `default-features =
false` (no zstd). A compressed or delta pack would be unreadable there,
so the profile that such a verifier consumes has to be raw-only by
construction.

**If violated:** a native exporter could emit a v2 pack that a
verifier without zstd rejects (or, without the type scan, tries to decompress and
hits the `pack-zstd` stub), splitting the verifier kit into two
incompatible carriers. The type scan runs first, so a compressed entry is a profile violation,
not a decoded object.

**Enforced by:** `kit_core::pack::tests::raw_only_writer_emits_v1_raw_for_compressible_payload`,
`raw_only_writer_rejects_deltas`,
`kit_core::verify::closure::tests::delta_pack_is_profile_violation`,
and `rust/tests/golden/closure/neg_delta_entry.*` /
`neg_compressed_entry.*`, and
`golden_pack::pack_v2_fixtures::closure_profile_still_rejects_compressed_entries`
(every feature combination, including a frame corrupted past decoding).

## Windowed pack entries stay provisional until complete verification

**Always:** `pack::window` yields the same entry values as `PackEntries` when
resource limits do not bind, and returns `Done` only after framing, the trailer,
and any expected whole-pack id pass. Drivers discard all staged entries on
any error, including entries yielded before a checkpoint.

**Binding.** `Done` means every entry yielded across the whole run chain (the original run and every resume
through its cursors) is an entry, in order, of the one pack whose bytes hash to the verified pack id: the trailer,
and `expected_pack_id` when set. A cursor from pack A used on a source that yields different bytes for any
not-yet-verified range fails with `PackfileCorrupted`, never `Done`. The reader does not re-read ranges it has
already verified. **Keeping the source immutable across resumes is the caller's job**;
for example, an object-store adapter can pin range reads to one object version. A source whose already-verified prefix changed after verification can still
reach `Done`, but only with entries of the verified pack.

A `None` checkpoint means keep the previous cursor. After a boundary-state `None` (the trailer phase), resuming re-reads at most one window plus the trailer; after a mid-entry `None`, it re-reads every window the unfinished entry spans.

**Because:** a streaming trailer check occurs after entries have been delivered;
completed-window CVs and the incremental current-window prefix commitment bind the
entries staged across resumes without re-reading completed ranges.

The live prefix state has two fixed-size BLAKE3 hasher slots and a window-relative
length bounded by 64 MiB. Each checkpoint absorbs only newly consumed bytes;
repeated checkpoints finalize that state without rereading the prefix. Callers
that never checkpoint do no prefix hashing. An inline once-cell preserves
concurrent read-only checkpoint calls. Advancing the reader moves its cached
incremental state forward and clears the boundary cache. Cold resume
authenticates the prefix once and reconstructs this state. Only the existing
explicit subtree commitments and prefix digest enter the cursor encoding.

The opt-in one-pass reader keeps acquired windows through carried-frame decode.
Its exact-boundary cursor instead retains explicit subtree frontiers through
the acquired end, the collected trailer, and a commitment to the unconsumed
suffix. Cold resume requests that suffix from the entry boundary and verifies
it without hashing it into the frontiers again. Integrity-only drain checkpoints
resume at the acquired end. Both forms keep private hash-library memory out of
their encodings. Exact checkpoint creation charges suffix hashing as work;
decoder reservations use the next frame's actual wire geometry and scratch
requirement before allocation.

**If violated:** malformed packs or mismatched cursor/source pairs can publish
partially verified data.

**Enforced by:** `rust/crates/kit-core/src/pack/window/tests.rs` differential,
resume, cursor-binding, released-window, resource-budget, and trailer-split tests.
Caller staging rollback and
source immutability remain obligations of the caller; the core reader does not store objects.

## Cursor metadata preserves validation and private state

**Always:** `WindowCursor::metadata` applies the existing cursor geometry and
frontier validation before returning copied bindings through read-only accessors.
Inspection leaves cursor bytes unchanged and exposes no constructor or mutable
cursor state.

**Because:** outer checkpoints must bind opaque reader progress without copying
the cursor grammar or bypassing its validation.

**If violated:** callers could restore progress under mismatched source geometry
or mistake a metadata snapshot for source authentication.

**Enforced by:** cursor metadata boundary/round-trip, fixed-byte and invalid-state
regressions in `pack/window/tests.rs`, plus private-field compile-fail rustdoc
examples. Source binding and final reader verification remain required.

## Pack exclusions preserve surviving objects and delta bases

**Always:** a pack rewrite drops every excluded entry and rawifies a surviving
delta only when its direct base is excluded. Surviving bytes and entry order
are preserved; an unchanged pack keeps its original bytes. Rewrites use the
existing `DecodeLimits` charged-payload accounting; the caller supplies
repository-scoped bases.

**Because:** deleting a delta base otherwise makes retained objects undecodable;
transitive rawification adds size without improving decodability.

**If violated:** a takedown can corrupt unrelated objects or reveal external
object membership.

**Enforced by:** `pack::rewrite::tests` (128 property cases, chains of depth 1–5,
external bases, duplicates, compressed fixtures and budget/error checks).

## Client repository addressing and capabilities remain stable

**Always:** the Connect client validates the literal remote path without repairing
its spelling and sends the resulting identity on every RPC. Signed writes bind
that same value. A transport caches its first capability discovery outcome and
claims atomic advance only for a validated v2 advertisement with an explicit
true value. Ref hints never enter the signed canonical string.

**Because:** routing must agree with authentication, and a push must not reset a
packmap based on an unsupported or changing atomicity assumption.

**If violated:** a client can address an unintended repository or strand a head
behind a packmap reset that was not committed atomically.

**Enforced by:** Connect `client::tests::url_identity_table_preserves_literal_paths`,
`envelope::tests::parity`, `tests/v2_client.rs` discovery and paging regressions,
and CLI `tests/remote_dispatch_connect.rs` header capture.

## A head resolves only to what its packmap rebuilds

**Always:** in every state a reader without locks, or a crash, can expose, a
branch head that resolves to `T` has a packmap chain that reconstructs the
closure of `T`. The push driver replaces a deep chain only with a node that
lists every pack of that chain. A client resets a chain it can read only on
an atomic advance with a conditioned head, or on a serialized advance (the
file transport) for a push whose head condition is `Match(h)` with `h` an
ancestor of the new tip in the local store. A conditioned push plans only
against a head its
condition holds for, and is refused when the head it reads differs. Force
pushes never reset a valid chain. On a serialized or atomic advance they
re-plan when a concurrent reset drops the chain node their plan depended on.
On an ordered or serialized advance they lease the head they read and re-plan
if a concurrent writer moves it. A push that recreates a missing head moves
the packmap even when the chain already lists all of its packs. A push of the
current tip restores a missing packmap from the tip's full closure. A push
whose plan depends on a previous head cannot start a new packmap chain.

**Because:** a serialized advance writes the packmap before the head, so the
new packmap and the old head are visible together, and stay together after a
crash. A node that lists every pack of the chain it replaces rebuilds every
head that chain rebuilt. A reset holds only the new tip's closure: it contains the old head's
closure exactly when the push fast-forwards that head. An ordered force
append after a reset would publish packs whose bases the reset dropped. A
lease that differs from the planned head can hold again after the head moves
away and back while a reset drops what the plan left out. A delete's packmap
CAS cannot remove the newer node published by a push that observed the head
gone. A force push that loses its head lease must re-plan before it can recreate
the branch.

**If violated:** every fetch and clone of the branch fails with a missing
object until another push repairs the chain.

**Enforced by:** `kit-sync` `push::rebaseline_tests` (the re-baseline per
advance kind, a crash between the two writes, a force push racing a reset
and a re-baseline, a lease that differs from the head the push reads),
`kit-transport-file` `push_tests` (the advance's crash hook under the push
driver), `kit-sync` `tests/ref_delete.rs`, CLI `tests/pack_rebaseline.rs` and
`tests/ssh_ref_delete.rs`, and the `advance3` models in
`formal/quint/refs/advance.qnt` (TLC, with mutants `advance3_noAncestry`,
`advance3_forceOrdered`, `advance3_atomicForceOrdered`,
`advance3_leaseUnchecked` and `advance3_atomicLeaseUnchecked`, and the canary
`CanaryNoLeaseRefusal`, which shows a lease push is refused).

## Pack unpack bounds owned payload residency

**Always:** unpack charges decompressed payloads, delta targets and cached store
bases before allocation against `max(2 × MAX_RAW_OBJECT_SIZE, 16 × pack_len)`.
Raw wire payloads stay borrowed; a base is released after its final delta use.
Decompression writes into reserved capacity without initializing the claimed
size first. Raw staging skips positions after its earliest permanent failure;
transient worker admission failures are retried strictly in pack order.
Framing arithmetic rejects out-of-bounds lengths.

**Because:** authenticated or malicious packs must not exhaust memory through
entry decompression or retained delta targets.

**If violated:** fetch, clone or pull can deny service.

**Enforced by:** `pack::tests` resident-peak, bomb, retention-equivalence and
maximum-wire-length regressions.

## gc marks every chunk and fails closed before any delete

**Always:** `kit gc` counts no chunk of a chunked file toward its 10,000,000
object cap. Its live set holds the chunks apart, as a sorted vector of ids
that holds no duplicate and no id that is also an object. Every chunk is a
blob. A chunk of another kind, a missing or corrupt object, a distinct
chunk count past 134,217,728 and a walk past the object cap each end the mark
with an error. The whole mark, every chunk type read included, ends before gc
lists or deletes an object. The sweep lists one `objects/<2 hex>/` directory at
a time.

**Because:** a chunk the mark missed is a live object gc deletes, and a mark
that gave up half way is the same loss. Holding every chunk in the tree set
that the walk uses costs a node per chunk, and a cap that a few large files
reach.

**If violated:** gc deletes data that a branch still reaches, or it refuses a
repository that holds a few large files.

**Enforced by:** `ops::gc::mark_tests`: a property test against a copy of the
old one-set walk (equal live set, or an error and a byte-identical store), the
fail-closed, cap, boundary and dry-run tests, and the reference walk run again
after every gc.

## A fetch holds a prune guard, not the repository lock

**Always:** a fetch downloads and authenticates one wire pack at a time in chain
order. It decodes to private storage and checks required signatures before
any of that pack's objects can publish. A publication window can hold objects
from several accepted packs. The final closure and history checks can read
both the durable store and that window. The fetch tries activation before
`ObjectStore::prune_guard`. It reads the applied-packs record under the guard
and holds it until after its last ref publish. While any guard is held, gc deletes no object at any grace period.
`worktree.lock` is taken only around the tracking-ref write and the checkpoint.
That wait has no deadline, reports itself once, and ends on an interrupt. No
process ever blocks on the exclusive lock of the `format` file: gc only tries it.
A wire pack is recorded as applied after the window that completes it is
durable. A later fetch can skip the completed packs of an interrupted clone. When a
run that skipped a recorded pack finds a delta base or a closure object
missing, it clears the record and applies the whole chain again, once.
A push holds the same guard from before it plans until after its last
remote-tracking ref write, and writes each of those refs under
`worktree.lock`.

**Because:** one large file is many packs, so a clone can take hours. A lock
held that long stops `add`, `commit` and `checkout`. The prune guard protects
the objects of every reused and newly applied pack until the ref names them,
including old objects past the grace period. The guard relies on a local
filesystem, as every lock does (SPEC-CONCURRENCY §3.4).

**If violated:** commands fail as busy during a clone, or gc deletes an object
a running fetch has written or reused, and the fetch publishes a ref to a broken
closure or fails on a missing object. A process that blocked on the exclusive
lock would wait as long as the longest fetch.

**Enforced by:** `kit-core` `prune_guard` tests; `kit-sync` `fetch_unlocked`
(the lock free mid-download and mid-apply, the publish wait and its interrupt,
gc during a fetch with and without a reused old object, a fetch killed in each
download, gc after a killed fetch then a fetch, two fetches at once, a resumed
clone equal to an uninterrupted one); `kit-sync` `push_tracking` (gc during a
push); `kit-bin` `fetch_pull_lock_scope`
(`add` and `commit` during a paused fetch); and `stage::tests`.

## A fetch closure check counts no chunk

**Always:** the closure check before a fetch publishes a ref reads each chunk's
type and never queues a chunk ID, so its `MAX_REACHABLE` cap counts commits,
trees, blobs and manifests only. It remembers at most `MAX_CHECKED_CHUNKS`
checked chunk IDs. A missing chunk fails the check as before.

**Because:** one large file is about a million chunks. Counting them would make
a few large files exceed the cap and fail every fetch of the repository.

**If violated:** a clone of a repository with several large files fails as too
large to verify, or its memory grows with the chunk count.

**Enforced by:** `kit_core::ops::graph::tests::presence_check_does_not_count_chunks_toward_the_cap`
and `presence_check_reports_a_missing_chunk`.

## A push plan omits nothing the remote lacks and counts no chunk

**Always:** the push walk keeps every object that the new tip reaches and the
remote head does not. It treats a commit as held only if it is an ancestor of
the remote head. For each new commit it skips a tree entry only when a parent
has the same id at the same path. The held filter removes only ids found in the
remote head's own snapshot. A chunk is skipped only when the manifest at the
same path in a parent lists it, or when the plan already lists it. A chunk
whose delta encode returns nothing is sent raw. Held commits, new commits and
kept objects count toward one cap of 10,000,000, no chunk counts, and no path
returns a partial plan. A plan may send an object the remote holds.

**Because:** the remote holds the history closure of its head
(see "A head resolves only to what its packmap rebuilds"), and every object a
new commit adds sits in its tree. A plan that omits an object the remote lacks
loses pushed data, and a walk that counts a chunk makes a repository of a few
large files impossible to push.

**If violated:** a branch is published whose closure the remote cannot
reconstruct, or a push of a repository of large files fails as too large.

**Enforced by:** `kit_core::transfer::push_walk_tests`: a property test against
the closure difference the plan replaced (random merge graphs with shared and
repeated chunks; the plan holds every object of the old answer and none outside
the closure, and the pack applied over the remote's closure passes
`check_closure_present`), the cases for renames, type changes, merges, a
missing held commit, a missing new commit, a Remix tip and a tag tip, the cap
and held-scan boundaries, and the test that no chunk id enters a counted set;
`kit-sync` `push::split::tests` for the split weights and the cap.

## Connect read authentication is scoped to one attempt

**Always:** a Connect client with a signer signs each repository read over
the exact HTTP request body, including streaming-request framing. Each retry
has fresh identity headers. Writes retain their logical-operation nonce, and
the grant header stays outside the signed canonical string. Discovery and
grant-epoch RPCs are never signed; grant-epoch RPCs carry no repository.

**Because:** read authentication selects the writer or private-reader view,
while replay protection applies only to writes. A grant is selected locally
and may change without changing the authenticated operation.

**If violated:** a private read can become anonymous, a retry can use an
expired identity, or a write can silently mint a new nonce.

**Enforced by:** the Connect procedure classification and envelope tests,
client retry tests, and `kit_core::write_auth::verify_headers` checks over
captured request bodies.

## Native HTTPS extra trust

**Always:** Native Connect HTTPS retains the compiled Mozilla roots and verifies
both the certificate chain and hostname. `KIT_SSL_CA_FILE` overrides the merged
`http.sslCAInfo` path; selected invalid files fail before any request dispatch.
**Because:** Extra local trust must authorize certificates explicitly without
silently downgrading verification or losing the normal public trust store.
**If violated:** A local trust option could admit an impersonated remote, or a
bad file could silently use another trust configuration.
**Enforcement:** `kit-transport-connect::tls::client_config` builds rustls with
augmented roots and its standard verifier. Real TLS Connect/streaming tests
cover trusted CA, hostname mismatch and default refusal; subprocess tests cover
selection and CLI config layering. Browser clients keep browser-managed trust.

## Timestamp-priority history traversal is bounded and exact

**Always:** the shared `TimestampDiscovery` reducer emits all-parent history in
decreasing canonical `Commit.timestamp`/`Remix.timestamp` order with
retained-discovery ties — never a hash tiebreak, never a topological gate. The
pending frontier never exceeds 256 verbatim slots and the emitted set never
exceeds 192 ids; crossing either bound fails the operation with no partial
state. Dedup goes live with the first revisitable emission (a
multi-local-parent node, or any emission while candidates remain pending) and
records every later emission; decoded is not emitted, and parent enqueue
completes before any snapshot. Seeding closes at the first completed emission
so a late seed cannot descend into the unrecorded linear prefix.

**Because:** server issuance/redemption and embedder page loops must produce
byte-identical pages from the same state without re-walking the emitted
prefix; a skipped ancestor or duplicate emission is a conformance break, and
unbounded seen state cannot travel in a bounded token.

**If violated:** pages could repeat or drop commits, drift between
implementations, or grow a continuation token without bound.

**Enforced by:** `kit-core::history_order` reference reducer and
[SPEC-HISTORY-ORDER](specs/SPEC-HISTORY-ORDER.md); fixture, page-boundary,
snapshot round-trip and explicit cap tests, plus proptest
split-vs-single-run equivalence.

## Native client headers and request budgets

**Always:** `NativeHttp` preserves supplied user-agent and gzip/identity-only
accept-encoding values, refuses unsupported or malformed negotiation before
connecting, and bounds each HTTP exchange through response receipt. Metadata
uses a 30-second default. UploadPack, UploadPart and DownloadPack have no total
bound of their own: they fail once 60 seconds pass with no data moving either
way. The two budgets can be configured independently.

**Because:** observer headers replace transport defaults, and metadata work
must not inherit a pack-transfer deadline.

**If violated:** host attempt policy could be silently replaced, unsupported
responses negotiated, or metadata connections held open for too long.

**Enforced by:** `kit-sync::NativeHttp::send_typed`, `request_headers`, and the
`native_http` header-preservation, negotiation-refusal and timeout tests.

## Complete ref listings retain bounded, strictly ordered state

**Always:** all three listing drivers use `kit_core::ref_listing::RefListing`.
Names increase strictly within and across pages, including empty intervening
pages. Each nonempty cursor is at most 4 KiB and appears once. Cursor history
retains only BLAKE3 digests. A listing accepts at most 100,000 pages and charges
names, ref entries, digest history, and the active cursor to 128 MiB. A caller's
lower page limit still applies. Invalid state fails before the page is retained.

**Because:** a remote server controls page contents and continuation tokens.
Empty pages must not bypass resource limits or cursor-cycle detection.

**If violated:** a remote can exhaust memory, loop a listing, or expose duplicate
or inconsistent refs to a caller.

**Enforced by:** the shared accumulator, `Client::list_refs` page validation,
core budget/page-cap tests, and `shared_listing_adversaries` in each driver.

## Fetch checkpoints follow verified tracking publication

**Always:** a native fetch checkpoint binds its remote branch to a repository
identity and origin, and records only a fully applied, verified packmap chain.
Fetch publishes the tracking ref durably before the checkpoint under the same
worktree lock. An unchanged remote tip and head download nothing. Every listed
tip still passes closure verification under the fetch's prune guard; new nodes
retain digest and signature checks.
Missing local objects trigger full-chain recovery before publication.

**Because:** immutable packmap nodes permit skipping verified ancestors, but
an unpublished or differently addressed checkpoint cannot establish local safety.

**If violated:** fetch could skip new content, fail to restore missing objects,
or publish an unverified branch after a crash or concurrent operation.

**Enforced by:** `kit-sync::fetch`, checksummed `checkpoint` records, bounded
`walk_pack_chain_until`, counting-source regressions on both backends, and crash,
concurrent-pull, identity-change, and signature-failure regressions.

## Sync source outcomes retain host scheduling evidence

**Always:** `RemoteSource` returns backend-neutral `SourceError`. Verification
and visibility waits, retry hints, payment challenges, signing failures, and raw
Connect code/message/details/status/headers survive the client adapter and
`SyncError::Source`. Classified core transport errors map explicitly. Sync
returns resumable outcomes without sleeping or retrying; refusal and transient
failure remain distinct. Observed signed clients compose without read callbacks.

**Because:** the host owns scheduling and admission policy, and deterministic
channel refusals must not become retryable connection failures.

**If violated:** hosts lose recovery evidence or retry terminal refusals, and
configured clients cannot be used through the sync adapter.

**Enforced by:** `kit-sync` source adapter tests for both backends, remote
metadata/overload tests, and `observed_signed_client_composes_as_source`.
CLI transport display parity and the existing CLI golden suites retain output
and exit-code behavior. No authorization, wire, or stored-format boundary moves.


## Client source writes keep policy and receipt durability in the host

**Always:** signed source writes use `kit-client` per-RPC calls. The host
selects grants on each signed envelope and schedules typed failures through
`WriteRecovery`. Ticket-consuming writes never run admission recovery. Each
part receipt finishes caller-owned durable `put` before progress or the next
part. Fresh instances recover the open ticket and reuse only matching receipts.

**Because:** wire ownership belongs to the protocol client, while credential
trust, helpers, scheduling, and filesystem durability depend on the caller.

**If violated:** policy could authorize the wrong request, or a restart could
resend an acknowledged part or advance refs without its upload commitment.

**Enforced by:** request-policy seam tests and both-backend native push tests,
including multipart interruption and receipt reuse across fresh instances.

## A shallow repository's walks stop at its record

**Always:** `.kit/shallow` is canonical: sorted 64-hex lines with no
duplicates, each ending in a newline, never empty, at most 1 MiB. A reader
refuses any other file with a typed error, and a writer replaces it under
`shallow.lock` by an atomic rename, removing it when the boundary is empty.
Every history walk (`log`, `rev-list`, `shortlog`, `gc`, `blame`, `bisect`,
the history check of `closure verify` and of `verify`) treats a commit in the
record as having no parents. A merge base search, and the search of `rebase`
for the commits to replay, fails with "the merge base is beyond the shallow
boundary" when a common ancestor past the record could be nearer than the
base it found, so it never returns a base it could not prove.
`closure verify --history` refuses a record that names a reachable commit
whose parents are all present, or that leaves out a reachable commit with a
missing parent (SPEC-SHALLOW SH1 and SH2: every object the window reaches
is present, and the record is exact).

**Because:** a shallow repository lacks the parents of its boundary commits.
A walk that followed them would fail on a missing object, and a merge that
guessed a base would merge against the wrong history.

**If violated:** `log` fails or lies about where history starts, `gc`
refuses a shallow repository or keeps history it was told to drop, and a
merge runs against a base the repository never saw.

**Enforced by:** `kit_core::shallow` unit and property tests (the parser
against its encoder, the exact record of SH2 on random graphs), the
`shallow_record` fuzz target, and `kit-bin/tests/shallow.rs` for each command.

## A shallow window is a function of the commit graph

**Always:** the window of a set of `(tip, depth)` pairs holds exactly the
commits at a shortest parent distance of less than the depth from some tip,
and its boundary is the window's commits with a parent in no window, which is
the record SH2 demands for a repository that holds exactly the window. A
depth at or above the longest parent path from the tip gives the whole
history and an empty boundary. The objects sent for a window are each window
commit and its snapshot closure, less the snapshot closure of each commit the
client holds (SPEC-SHALLOW SH3 and SH4).

**Because:** the client computes the boundary again from the objects it
receives and refuses a response whose list differs. That check needs the
server and the client to compute one answer from one graph.

**If violated:** two servers with the same objects send different windows, a
client refuses an honest response, or a full-depth clone lacks part of the
history.

**Enforced by:** `kit_core::shallow::window` property tests against a
breadth-first reference on random graphs, the SH2 cross-check with
`exact_record`, and unit tests of `window_objects` and `window_packs` over a
store.

## A shallow fetch writes objects, then the record, then refs

**Always:** a clone or fetch with a depth, and any fetch in a shallow
repository, receives and checks every window, checks the signature of each
window commit when signatures are required, writes the record, and only then
writes the tracking refs. The record it writes holds each commit of the old
record or of a new boundary that has a parent outside the store. A deepen
never removes an object or a ref, and an unshallow ends with every object of
the remote's history and no record (SPEC-SHALLOW SH5, SH6 and SH8). A crash
between the objects and the record can leave a record entry whose parents
all arrived; the walk still stops there, and the next fetch drops it.

**Because:** a ref that names a window before the record lists its boundary
makes every walk from it fail on a missing parent, and a record written for a
window that failed its check names commits the store does not hold.

**If violated:** a crash or a hostile remote leaves a ref whose history
cannot be walked, a commit beyond the boundary counts as checked, or a deepen
drops history the repository had.

**Enforced by:** `kit-sync/tests/shallow_fetch.rs` (the window and record of a
shallow clone, deepen, unshallow, a plain fetch that keeps the depth, the
signature check that stops at the boundary, and a refused window or signature
that writes no record and no ref, and a fetch killed after each write it
makes) and `kit-bin/tests/ssh_shallow.rs` over a real `kit serve`, which also
compares the window and boundary of each depth with `git clone --depth`.

## A push from a shallow repository never leaves the remote short

**Always:** in a shallow repository, every branch push plans its packs only
after it checks that the remote head of the target branch is present locally
and is an ancestor of the pushed tip by a walk inside the window. A push with
no remote head (a new branch or an empty remote), or whose remote head is not
in the window (a forced push over a remote that moved), fails with a typed
error before it uploads a pack (SPEC-SHALLOW §7, SH7).

**Because:** a push sends only the objects the remote lacks, judged from its
head. The remote holds the closure of its own head, so every object the push
leaves out is there only when that head is in the local window.

**If violated:** the remote publishes a head whose history it cannot rebuild,
and every clone of it fails on a missing object.

**Enforced by:** `kit-bin/tests/ssh_shallow.rs` (a push onto the clone's own
window lands with the whole history on the remote; a forced push over a moved
remote and a push of a new branch are refused, and the remote is unchanged).

## No output names a commit beyond the boundary as verified

**Always:** in a shallow repository, `verify` checks each commit of the window
below the revision and prints a line that names the boundary, `verify --full`
fails with `DATAERR`, and `verify-attest` reports an attestation about a commit
beyond the boundary as beyond it, in its final line and in the JSON
`beyond_shallow_boundary` field. `git export` refuses a shallow repository
(SPEC-SHALLOW §3.3, §10, SH9).

**Because:** a shallow repository has not seen the commits beyond its
boundary, so it cannot have checked their signatures.

**If violated:** a user reads "verified" for history no check covered, or a
git mirror is written with parents kit never translated.

**Enforced by:** `kit-bin/tests/shallow.rs` (the verify line, `--full`, the
export refusal) and `kit-bin/tests/attest_roundtrip.rs` (the attestation
report).
