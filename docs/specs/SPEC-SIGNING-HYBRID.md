---
spec: SPEC-SIGNING-HYBRID
version: 0
status: draft
audience: implementers of kit signers and verifiers; reviewers of the signature format
---

# SPEC-SIGNING-HYBRID &mdash; hybrid post-quantum signatures

Status: **Draft**. Nothing here is normative until the open questions in §7
close and golden vectors exist. SPEC-SIGNING stays the only normative
signing spec for kit v1. See SPEC-CONVENTIONS §1 for the RFC 2119 keywords.

## 1. Problem

Commit, remix and tag signatures are Ed25519 (SPEC-SIGNING §1). The 32-byte
signer key and the 64-byte signature sit inside content-addressed objects.
A large quantum computer breaks Ed25519. Anyone could then sign new commits
under an old key, and history would stop proving authorship. BLAKE3 object
ids are not affected.

The NSA advisory on post-quantum migration (December 2026) lists EdDSA among
the algorithms to move off and names ML-DSA-87 as the end state. Kit needs a
signature format that can carry a post-quantum algorithm without breaking
any object that exists today.

## 2. Invariants

These hold for every algorithm kit ever supports. Each one needs a test
before an implementation merges (§6).

- **HS-1 Old objects stay valid.** An object that verifies today verifies
  after the change, byte for byte, with the same id.
- **HS-2 No cross-algorithm replay.** A signature made under algorithm A
  never verifies under algorithm B, even over the same bytes and key bytes.
  The algorithm id is part of the signed digest.
- **HS-3 Hybrid means all.** A hybrid signature verifies only when every
  component verifies. Dropping or replacing one component fails.
- **HS-4 Fail closed.** An unknown algorithm id, schema version or length
  is an error. No verifier downgrades to a weaker algorithm.
- **HS-5 Bounded before allocation.** Every key and signature length comes
  from the algorithm id and is checked before any buffer is allocated.
- **HS-6 Canonical.** One byte string encodes one signed object. Trailing
  bytes and non-canonical encodings are rejected.
- **HS-7 Domain separation.** Commit, remix and tag keep separate domains
  under every algorithm.

## 3. Format

Object schema version 2 replaces the fixed `signer` and `signature` fields
of commit, remix and tag with tagged fields:

```
signer    = [alg:u8][key:len(alg) bytes]
signature = [alg:u8][sig:len(alg) bytes]
```

The `alg` byte in `signer` and in `signature` MUST be equal. Length comes
from the registry in §4, not from the input (HS-5). Version 1 objects keep
their layout and their Ed25519-only reader (HS-1). A version 2 object with
`alg = 0x01` is invalid: Ed25519 alone stays a version 1 format.

Signed digest for version 2:

```
digest = BLAKE3(len_le16(domain) || domain || alg || signing_bytes)
```

`domain` is a new value per object type (HS-7), for example
`kit.commit.v2\x00`. Each component signs `digest`. A component with a
context parameter uses `domain` as the context.

## 4. Algorithm registry

Sizes follow FIPS 204, SEC 1 (compressed point) and RFC 8032.

| `alg` | Name | Key bytes | Signature bytes | Note |
|---|---|---|---|---|
| `0x01` | Ed25519 | 32 | 64 | Version 1 only. |
| `0x02` | ECDSA P-384 + ML-DSA-87 | 49 + 2592 | 96 + 4627 | The first hybrid. Highest NIST category for both components. |

Key and signature fields concatenate the components in the order shown.
The identity payload limit (4 KiB) holds the key. The P-384 signature is
the 96-byte `r || s` form. A later registry row needs its own review.

Kit does not target national security systems. The choice of ML-DSA-87 and
P-384 is for one uniform, high strength level, not for a compliance regime.

## 5. Keys

A signing key for a hybrid algorithm is a set of component keys. The
keystore (SPEC-KEYSTORE) already tags records with an algorithm id, so new
ids add to it.

A platform key store may hold ML-DSA keys but not P-384 keys. Then the
P-384 component stays in software and the ML-DSA component stays in
hardware. The signer MUST NOT drop a component to fit the platform. A
platform key that cannot hold a hybrid key keeps signing under version 1
until it can.

## 6. Test plan

| Invariant | Test that must exist first |
|---|---|
| HS-1 | `formats_stay_readable.rs` keeps every version 1 vector. A hybrid object next to them does not change a v1 id. |

| HS-3 | For each hybrid: corrupt one component, then the other, then drop one. All fail. |
| HS-4 | Unknown `alg`, unknown schema version, `alg = 0x01` in version 2: all rejected. |
| HS-5 | A declared length that disagrees with the registry fails before allocation. A fuzz target covers the parser. |
| HS-6 | Trailing byte and a non-canonical length fail. |
| HS-7 | A commit signature fails as a remix and as a tag under every algorithm. |

Golden vectors for each registry row MUST pass in the Rust code and in an
independent reference check before the status moves to normative.

## 7. Open questions

1. Should version 2 also change `author` identity kinds, or only `signer`?
2. How does a repository that already holds version 1 history add a hybrid
   key: a new signer, a rotation statement, or both?
3. Do release attestations (SPEC-ATTESTATIONS) take the same registry? They
   already carry an algorithm field, so the change there is additive.
4. When does a version 1 signature stop being accepted for new objects in a
   repository that has a hybrid signer?
