# ARCHITECTURE &mdash; kit code map

Status: **Informative**. Audience: contributors and integrators who
need to find where something lives and how the pieces connect.

This document is the index. Normative shape lives in `SPEC-*.md`.

---

## 1. Workspace layout

The Rust workspace lives under `rust/`. Start with the caller and follow its dependencies down to the code that owns each guarantee.

| Crate                          | Path                                  | Purpose                                                                |
|--------------------------------|---------------------------------------|------------------------------------------------------------------------|
| `kit-core`                    | `rust/crates/kit-core/`              | Object store, packs, refs, index, worktree, ignore, repo lock, ops, signing, protocol framing, `verify`/`verify::closure` (partial/full disclosure) |
| `kit-attest`                  | `rust/crates/kit-attest/`            | JCS canonical JSON, in-toto v1 Statement, DSSE envelope, signers, verifiers |
| `kit-keystore`                | `rust/crates/kit-keystore/`          | Key vault interface and backends (`specs/SPEC-KEYSTORE.md`)                  |
| `kit-git-bridge`              | `rust/crates/kit-git-bridge/`        | Git import/export bridge incl. fork mode (`specs/SPEC-GIT-BRIDGE.md`)        |
| `kit-rpc`                     | `rust/crates/kit-rpc/`               | Shared stdio framing for subprocess protocols (`specs/SPEC-RPC.md`)          |
| `kit-transport-memory`        | `rust/crates/kit-transport-memory/`  | In-process transport, used by tests                                    |
| `kit-transport-file`          | `rust/crates/kit-transport-file/`    | Local-filesystem transport; CAS under per-ref stripe locks, a create through `link(2)` |
| `kit-client`                  | `rust/crates/kit-client/`            | Runtime-independent async protocol client for kit servers: reads, signed writes and ticketed push, native and wasm |
| `kit-transport-connect`       | `rust/crates/kit-transport-connect/` | ConnectRPC client implementing `kit.transport.v1.TransportService` (`specs/SPEC-TRANSPORT-CONNECT.md`); the transport `kit-bin` actually constructs for `kit+https://` / `kit+http://` |
| `kit-transport-s3`            | `rust/crates/kit-transport-s3/`      | Hand-rolled SigV4 transport (S3-compatible conditional writes)           |
| `kit-transport-ssh`           | `rust/crates/kit-transport-ssh/`     | Spawns system `ssh(1)`; framed protocol over stdio                     |
| `kit-serve`                   | `rust/crates/kit-serve/`             | Self-host server: the `kit.rpc.v1.ssh` frame session over a repository on disk; `kit serve` is a thin wrapper |
| `kit-sync`                    | `rust/crates/kit-sync/`              | Native clone/fetch/pull for `.kit` repositories as a library: typed reports, no printing, no ambient config; `kit clone`/`fetch`/`pull` are thin wrappers over it |
| `libkit`                      | `rust/crates/libkit/`                | The facade crate for embedders. It re-exports `kit-core`, `kit-attest` and `kit-keystore` always. It re-exports `kit-sync` under the default feature `sync`. The features `git-bridge`, `transport-file`, `transport-ssh`, `transport-s3` and `transport-connect` add one crate each. The features `history-mmr` and `sparse-checkout` forward to `kit-core`. |
| `kit-bin`                     | `rust/crates/kit-bin/`               | The `kit` binary; thin glue over the library crates                   |
| `kit-wasm`                    | `rust/crates/kit-wasm/`              | WebAssembly bindings for the byte-format and crypto paths; published to npm as `@officialunofficial/kit-wasm`, not to crates.io |
| `kit-fuzz`                    | `rust/fuzz/`                          | cargo-fuzz harnesses (`docs/FUZZ.md`)                                  |
| `kit-sign-file`               | `rust/crates/kit-sign-file/`         | Reference external signer; protocol conformance baseline               |
| `kit-formal-conformance` | `rust/crates/kit-formal-conformance/` | Replays ref operations against the local, memory and file implementations |
| `kit-test-util` | `rust/crates/kit-test-util/` | Shared test fixtures and process helpers |
| `kit-benches` | `rust/benches/` | Benchmarks and concurrent writer workloads |
| `kit-rpc-codegen` | `rust/crates/kit-rpc-codegen/` | Regenerates the protocol bindings outside the normal build |

The `libkit` crate does not re-export `kit-bin`, `kit-serve` or `kit-rpc`.
[`LIBKIT.md`](LIBKIT.md) is the usage guide.
`kit-bin` is the command line. `kit-serve` is the self-hosted server. `kit-rpc`
holds the wire framing for the signer and server protocols. `kit-client`,
`kit-transport-memory` and the test crates are not re-exported either.

The `kit-sign-file` crate is the only external signer that ships. It
communicates with `kit` over the protocol defined in
`specs/SPEC-EXTERNAL-SIGNER.md`.

### 1.1 Optional kit-core features

| Feature | Default | Why it exists |
|---|---|---|
| `pack-zstd` | On | Native readers can open compressed pack entries. `kit-wasm` disables the default to avoid a native compression dependency. A reader built without compression refuses compressed entries. |
| `history-mmr` | Off | A first-parent snapshot supports ancestry proofs. Ref publication must coordinate the snapshot and recovery journal. See [History proofs](specs/SPEC-HISTORY-PROOF.md). |
| `sparse-checkout` | Off | A witness lets a reader verify selected paths without materializing every file. See [Sparse checkout](specs/SPEC-SPARSE-CHECKOUT.md). |
| `fault-injection`, `fuzzing` | Off | Exercise failure paths and expose internals to test harnesses. |

### 1.2 Owner signature schemes

The grant owner schemes `secp256k1-eip191` and `webauthn-p256` stay.
The decision is to keep the code and the spec text together.

- `kit-attest` `eth.rs` (Keccak-256, EIP-191 digest, address derivation)
  is the base of both schemes and of the `0x` namespace address.
- `kit-attest` `grant/owner.rs` and `grant/webauthn.rs` verify the
  schemes. `kit-bin` `grants/owner.rs` signs with them.
- `kit grant`, `kit epoch` and `kit visibility` use them. `docs/CLI.md`
  and `docs/specs/SPEC-WRITE-GRANTS.md` section 4 describe them.
- The grant golden vectors and `scripts/golden/grants_ref.py` check them.

A removal has to take out all of these in one change, with the
`0x` namespace rule in `repo_identity`. No code is dead today, so the
spec text stays.

### 1.3 Build boundaries

For the dependency graph of a specific build, run `cargo tree --locked
-p kit-bin -e normal,features` from `rust/`. Use `-p libkit` for the
embedding API. The default `sync` feature supplies shared worktree
and index operations. Disabling it also removes local commands such as
`status`, `add` and `commit`. Transport adapters have separate features
so that using the file transport need not pull in an HTTP client.
See the [library feature map](LIBKIT.md).

Generated code is a documented exception to the rule against checked-in
generated output. The code generator needs `protoc`, and many hosts ship a `protoc` too old
for protobuf edition 2023. A normal build needs neither, because
`rust/crates/kit-rpc/generated/` stays in the tree and compiles as ordinary
source. The generators live in the `kit-rpc-codegen` tool crate. The
README in the generated directory gives the reason.
`scripts/check-generated-fresh.sh` regenerates the code and fails when the
checked-in copy differs. Only `kit-rpc` holds generated code.

### 1.4 What stays in the CLI

The CLI owns the terminal, the running process and its exit codes.
These examples show where that boundary matters.

| Item | Why it stays |
|---|---|
| `kit mcp` | It speaks a protocol on stdin and stdout. It runs each tool by starting this same binary, so it needs the CLI. The optional `mcp-v2` feature adds a network runtime. `libkit` stays free of it. |
| `kit serve` | It is a thin wrapper over `kit-serve`. It owns the process stdin, stdout and idle timer. An embedder that wants the server depends on `kit-serve` directly. |
| `kit self` | It replaces the running executable. It reads the installer receipt and calls `cosign`. A library has no executable to replace. |
| `progress` | It prints to the terminal. It is the CLI implementation of `Observer`. `libkit` exposes the `Observer` trait. The embedder supplies its own observer. |

For a history query, `kit-bin` parses the arguments and builds a
`libkit::log::Query`. The library walks history and returns entries.
The command formats the entries. Keeping the walk in one place lets
embedders use the same ordering without parsing terminal output.

For a clone, `kit-bin` selects the destination, reads configuration and
calls `kit_sync::init_clone_dir`. It opens the source through
`remote_dispatch` and passes the requested branch, depth, verification
policy and checkout choice to the pull operation. An embedder supplies
those choices directly. Moving process configuration into the shared
walk would make the same library call depend on the host environment.

The conflict workflow of a paused operation is in `libkit::conflict`. The key code of
`kit commit`, `kit tag` and the other signing commands is in
`libkit::signer`. `libkit::merge` and `libkit::rebase` never load a key. The
command gives them a `libkit::signing::Signing`, and the library asks that
value for the key when it writes a commit. The plan of
`kit push` is in `libkit::push`. The transfer of `kit push`, `kit pull`,
`kit fetch` and `kit clone` is in `libkit::transfer`. It holds the transfer
operations, the one error type of a transfer, the reading of a remote URL, the
opening of a transport, the signer of a request envelope and the
credential-trust gate. The header checks, the field spellings, the grant store
and the grant choice of a Connect client are in `libkit::grants`. The owner
signing of `kit grant`, `kit epoch` and `kit visibility` stays in `kit-bin`.

`kit-bin` also owns these transfer decisions in `remote_dispatch`.

| Item | Why it stays |
|---|---|
| The assembly of a Connect transport | It connects the transport to the terminal progress, to the shutdown signal, to the admission helper process and to the warnings on stderr. These are the process of the CLI. `libkit::transfer` gives it the parts: the opener, the signer, the grant choice and the trust gate. |
| The cache of upload receipts | It writes its cleanup problems to stderr while an upload runs, and it has no caller to return them to. The path under the repository is a choice of the CLI. An embedder passes any `PartReceiptStore` to the transport. |
| The reading of `KIT_PACK_REBASELINE_DEPTH` | The library never reads the environment. The CLI reads the variable and passes the depth in `PushSettings`. |

`kit-wasm` exposes a separate set of byte and signature operations.
It does not bind the entire `libkit` API. A change to CLI presentation
therefore need not change browser bindings. A change to canonical bytes
must preserve identity across both readers.

---

## 2. Data flow: object → pack → ref → transport

```
write path                                read path
==========                                =========

bytes                                     transport
  │                                         │
  ▼                                         ▼
chunker (FastCDC)                         pack reader
  │   SPEC-FASTCDC                          │   SPEC-PACKFILE
  ▼                                         ▼
object encoder                            object decoder + verify
  │   SPEC-OBJECTS §2 prologue              │   BLAKE3 verify on read
  ▼                                         ▼
content-addressed store                   refs
  │   loose files and local packs          │   SPEC-REFS
  ▼                                         ▼
pack writer                               worktree materialize
  │   SPEC-PACKFILE                          │   symlink containment
  ▼                                         ▼
transport                                 user
  └─── SPEC-TRANSPORT protocol   ──────────┘
```

A local commit does not require a transport. The index records the
user's staged choices. The writer builds the tree from those entries,
signs the commit, stores it and updates the branch under its ref lock.
A failed ref update can leave an unreachable object. Publishing first
could leave a visible ref whose object is missing. Recovery therefore
protects the ref and its roots, while [collection](specs/SPEC-GC.md)
can reclaim unreferenced bytes after the grace window.

A push transfers objects and requests a ref change. The receiver
applies its write policy and checks the ref condition. A valid commit
signature alone cannot authorize moving a branch. A ref condition
prevents overwriting a concurrent update when the writer requires
the advertised tip to match. See [verification and trust](VERIFY.md#2-trust-model).

The local store resolves ids from raw indexed packs and loose files. The
common directory's `format` inode declares packed-read capability `P`.
Once the store is packed, fetch and clone write small non-chunk objects
into local packs and leave the rest loose. A batched add packs the chunks
of large files and, past its first 64, its small files. Local pack format and durability are specified in [SPEC-OBJECTS §10](specs/SPEC-OBJECTS.md#10-storage).

---

## 3. Merkle-root object identity

`Blob`, `Commit`, `Remix`, and `Tag` take their object ID from a flat
BLAKE3 digest of their canonical bytes. `Tree` and `ChunkedBlob` do
not: their ID is the domain-bound root of a Binary Merkle Tree (BMT)
built over their parts &mdash; one leaf per entry for a `Tree`, and a
metadata leaf plus one leaf per chunk for a `ChunkedBlob`. The
construction is normative in `docs/specs/SPEC-MERKLE-OBJECTS.md`; the
BMT code lives in `rust/crates/kit-core/src/merkle.rs`.

Why use two addressing rules? A flat digest requires the whole object
to verify its bytes. A Merkle root lets a reader verify a single entry
or chunk using a short inclusion proof. A tag or commit is small enough
to verify as a whole. Type-specific domains distinguish tree roots from
chunked file roots.

A commit binds a tree ID. Each tree binds the ordered names, modes and
child IDs. The tree can verify even when a child is absent. To establish
that a snapshot is complete, walk the reachable objects and check each
one against its expected ID. A partial proof establishes only the
disclosed path or range. Neither check tells you whether a remote
supplied the latest tip.

`ObjectStore::init` writes `bmt-v2\nP` to `format` in the common
directory. The prefix selects the object addressing rule. A change to
an object type's identity changes both the prefix and its `schema_version`.
For example, a span-committed chunked blob uses `bmt-v2` and version `0x02`.
The `P` suffix requires local pack support and leaves object IDs unchanged.
`ObjectStore::open` also accepts `bmt-v2\n` (a loose store) and
`bmt-v2\n\0` (an interrupted activation, also loose). It returns
`IncompatibleRepoFormat` for a missing marker or any other bytes.

Each loose store handle tries to set `P` before its first object write,
even for a duplicate. A busy lock, denied permission or read-only
filesystem leaves that handle writing loose objects. A new handle can
try again. Readers and ref writes leave the marker alone. Activating
before the write lets the writer choose loose or packed storage before
it takes the shared lock that would block activation. A publisher
must sync the packed marker before publishing a pack so older clients
cannot open a store whose objects they might miss. Activation is permanent,
even if the store holds no packs. See [the marker rules](specs/SPEC-OBJECTS.md#repository-marker)
and [upgrade precautions](INSTALL.md#updating).

See [verification](VERIFY.md) for worked examples and the
[Merkle object](specs/SPEC-MERKLE-OBJECTS.md) and
[disclosure](specs/SPEC-DISCLOSURE.md) specifications for the formats.

---

## 4. Attestation flow

Attestations are a separate resource class from objects. A commit
without attestations and a commit with five are indistinguishable
at the commit layer.

```
predicate JSON  ── caller-supplied
       │
       ▼
in-toto v1 Statement   (subject = commit BLAKE3, predicateType = URI)
       │   SPEC-ATTESTATIONS §4.2
       ▼
JCS canonical bytes    (RFC 8785; kit-attest hand-rolled writer)
       │
       ▼
PAE("application/vnd.in-toto+json", payload)
       │   SPEC-ATTESTATIONS §2.1
       ▼
Signer ────► signature (repo-key, keystore or external)
       │
       ▼
DSSE envelope ─► JCS ─► BLAKE3 → attestation id
       │
       ▼
.kit/attestations/<commit-hex>/<att-id>.dsse
       │
       ▼
transport (OP_UPLOAD_ATTESTATION / DOWNLOAD / LIST)
```

`kit verify-attest` walks the envelope, dispatches each signature
to a verifier keyed on `keyid`, and consults trust roots from
`$XDG_CONFIG_HOME/kit/trust-roots.toml` (see
`THREAT-MODEL.md` §5).

---

## 5. External signer protocol

The [signer protocol](specs/SPEC-EXTERNAL-SIGNER.md) uses protobuf
`SignerFrame` messages over stdin and stdout. Each frame starts with
a four-byte little-endian length. The receiver checks the 1 MiB limit
before reading the body. See [framing](specs/SPEC-RPC.md#1-wire-framing).

```text
kit     → signer   Hello requesting capabilities
signer  → kit      HelloResponse selecting the protocol and capabilities
kit     → signer   SignRequest
signer  → kit      SignResponse or Error
```

The host checks the version, algorithm, key form and payload limit
before sending the request. A signer can request a PIN during signing.
The exchange shares one deadline. See the
[capability invariant](INVARIANTS.md#external-signer-capabilities-precede-signing-material).

Argv comes from `attest.external_signer_args` (user-scoped config &mdash;
see `THREAT-MODEL.md` §4) or per-invocation flags. The `kit-sign-file` signer is the conformance baseline for this
contract.

---

## 6. Where to start reading

Pick the closest match.

### "I'm modifying the parser for an on-disk object."
Start at `rust/crates/kit-core/src/serialize.rs`, then read
`docs/specs/SPEC-OBJECTS.md`. Run the existing vectors under
`rust/tests/golden/`. Give any new encoding a new version and its own vectors.

### "I'm adding a new transport."
Start at `rust/crates/kit-core/src/protocol.rs` for the `Transport`
trait, then read `docs/specs/SPEC-TRANSPORT.md` for the verb set. Use
`kit-transport-memory` as the smallest implementation reference.

### "I'm adding a new signer algorithm or implementation."
For an in-tree algorithm, edit `kit-attest`'s `Algorithm` enum and
the verifier dispatch. For an out-of-tree signer (HSM, KMS, hardware
token), implement `docs/specs/SPEC-EXTERNAL-SIGNER.md` and ship a binary &mdash;
see `rust/crates/kit-sign-file/` for a minimal example.

### "I'm changing the wire format."
Bump the spec version in the relevant `docs/specs/SPEC-*.md`, write a
new golden vector alongside the old one, and gate the new shape
behind a version field. Keep every released reader and its vectors.
See [Formats stay readable](../CONTRIBUTING.md#formats-stay-readable).

### "I'm changing key handling, signing, or trust roots."
Read `docs/THREAT-MODEL.md` first. Crypto and key-handling changes
require a second reviewer, a CHANGELOG
entry under `### Security` and a note on which threat-model section
the change affects.

---

## 7. Cross-references

- `specs/SPEC-OBJECTS.md` &mdash; on-disk object format
- `specs/SPEC-MERKLE-OBJECTS.md` &mdash; `Tree`/`ChunkedBlob` BMT-root addressing
- `specs/SPEC-PACKFILE.md` &mdash; packfile wire format
- `specs/SPEC-DELTA.md` &mdash; delta encoding
- `specs/SPEC-FASTCDC.md` &mdash; content-defined chunking
- `specs/SPEC-REFS.md` &mdash; ref names, CAS variants
- `specs/SPEC-INDEX.md` &mdash; repo-local index
- `specs/SPEC-TRANSPORT.md` &mdash; seven-verb wire protocol
- `specs/SPEC-SIGNING.md` &mdash; commit / remix signing
- `specs/SPEC-ATTESTATIONS.md` &mdash; DSSE plus in-toto v1
- `specs/SPEC-EXTERNAL-SIGNER.md` &mdash; external signer subprocess protocol
- `SSH-SECURITY.md` &mdash; SSH trust model (informative)
- `THREAT-MODEL.md` &mdash; security boundaries (informative)
- `FUZZ.md` &mdash; fuzz harness conventions
