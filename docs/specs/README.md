# kit specifications

The authoritative wire-format, on-disk, and subsystem specifications.
Each spec declares its [status](SPEC-CONVENTIONS.md#21-frontmatter-status)
in the front matter. `draft` or `stable` describes maturity. `normative` or
`advisory` describes whether the requirements bind implementations.
A draft can define required behavior. A local record can be authoritative
even when peers never exchange it.

[FORMAL.md](../FORMAL.md) maps spec clauses to the formal models and
proofs that check them, with each result's bounds.

- [SPEC-ATTESTATIONS](SPEC-ATTESTATIONS.md) &mdash; native attestations: in-toto v1 statements in DSSE envelopes.
- [SPEC-CONCURRENCY](SPEC-CONCURRENCY.md) &mdash; the total kit lock order across worktree, ref-history, and CAS locks.
- [SPEC-CONFIG-SECURITY](SPEC-CONFIG-SECURITY.md) &mdash; user-vs-repo config trust boundary and key classification rules.
- [SPEC-CONVENTIONS](SPEC-CONVENTIONS.md) &mdash; shared vocabulary (RFC 2119 keywords, status vocabulary, encoding notation) for the SPEC-*.md corpus.
- [SPEC-DELTA](SPEC-DELTA.md) &mdash; delta encoding for packfile objects.
- [SPEC-DISCLOSURE](SPEC-DISCLOSURE.md) &mdash; partial-disclosure bundle (path/chunk/byte-range proofs) and the closure profile (full disclosure against a commit id).
- [SPEC-EXTERNAL-SIGNER](SPEC-EXTERNAL-SIGNER.md) &mdash; subprocess protocol for out-of-process signers (HSM, TPM, WebAuthn, …).
- [SPEC-FASTCDC](SPEC-FASTCDC.md) &mdash; deterministic content-defined chunking for chunked blobs.
- [SPEC-GC](SPEC-GC.md) &mdash; garbage collection, object pruning, and recovery.
- [SPEC-GIT-BRIDGE](SPEC-GIT-BRIDGE.md) &mdash; kit→git export bridge (fork mode) and its verifiers.
- [SPEC-GIT-IMPORT](SPEC-GIT-IMPORT.md) &mdash; git→kit import bridge (one-way fork) and its verifiers.
- [SPEC-HISTORY-ORDER](SPEC-HISTORY-ORDER.md) &mdash; bounded timestamp/discovery all-parent traversal order and reducer snapshot format.
- [SPEC-HISTORY-PROOF](SPEC-HISTORY-PROOF.md) &mdash; MMB-based history proofs for light-client verification.
- [SPEC-HTTP-OBJECTS](SPEC-HTTP-OBJECTS.md) &mdash; HTTP object serving, published-view access, and disclosure proofs.
- [SPEC-INDEX](SPEC-INDEX.md) &mdash; durable local staging choices and disposable stat data.
- [SPEC-KEYSTORE](SPEC-KEYSTORE.md) &mdash; key vault interface, backends, and `kit key` CLI surface.
- [SPEC-MERKLE-OBJECTS](SPEC-MERKLE-OBJECTS.md) &mdash; merkelized ChunkedBlob and Tree object hashing.
- [SPEC-OBJECTS](SPEC-OBJECTS.md) &mdash; on-disk object model and canonical serialization over BLAKE3 IDs.
- [SPEC-PACKFILE](SPEC-PACKFILE.md) &mdash; packfile and local pack index formats.
- [SPEC-REFS](SPEC-REFS.md) &mdash; ref names, storage, and CAS update variants.
- [SPEC-RELEASE-THRESHOLD](SPEC-RELEASE-THRESHOLD.md) &mdash; proposed BLS threshold release signatures. This repository does not implement them.
- [SPEC-RERERE](SPEC-RERERE.md) &mdash; draft local cache of recorded conflict resolutions (`rr-cache/`).
- [SPEC-PATCH](SPEC-PATCH.md) &mdash; draft patch text, application and mailbox rules for `kit apply` and `kit am`.
- [SPEC-RPC](SPEC-RPC.md) &mdash; shared stdio protobuf framing for subprocess protocols.
- [SPEC-SHALLOW](SPEC-SHALLOW.md) &mdash; shallow clone and fetch with the hash-anchored history boundary, `.kit/shallow`, and the window request.
- [SPEC-SIGNING](SPEC-SIGNING.md) &mdash; commit / remix / tag signing hashes and verification.
- [SPEC-SIGNING-HYBRID](SPEC-SIGNING-HYBRID.md) &mdash; draft: hybrid post-quantum signatures for commits, remixes and tags.
- [SPEC-SPARSE-CHECKOUT](SPEC-SPARSE-CHECKOUT.md) &mdash; verifiable server-side sparse checkout over HTTP/S3.
- [SPEC-TRANSPORT](SPEC-TRANSPORT.md) &mdash; transport verbs and wire protocols (file, SSH, HTTP via SPEC-TRANSPORT-CONNECT, S3, memory).
- [SPEC-TRANSPORT-CONNECT](SPEC-TRANSPORT-CONNECT.md) &mdash; draft `kit.transport.v1` Connect service, the canonical remote protocol for `kit+https` remotes.
- [SPEC-WORKTREE](SPEC-WORKTREE.md) &mdash; linked working trees: common-dir/per-tree state split, discovery, and cross-worktree locking.
- [SPEC-WRITE-GRANTS](SPEC-WRITE-GRANTS.md) &mdash; draft owner-signed grants that let Ed25519 keys write to, or read from, a namespace's repositories.
