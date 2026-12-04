#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Independent reference check of the first-parent ancestry golden vectors:
#   rust/tests/golden/history/
#
# The check shares no code with the Rust crates. It reads only
# SPEC-HISTORY-PROOF section 2 and the varint rules of SPEC-CONVENTIONS
# section 3.1. BLAKE3 comes from blake3_subtree_ref.py.
#
# The check:
#   * rebuilds every root in roots.json from the leaf rule;
#   * compares each proof file with MANIFEST.txt;
#   * decodes each proof strictly (minimal varints, inactive_peaks of zero,
#     the exact digest count for the claimed leaf count and index, no
#     trailing byte), folds it to a root and compares that root with the
#     sidecar;
#   * for an accepted vector, also builds the proof from the full leaf list
#     and requires the same bytes;
#   * checks that the outcome (accept or reject) matches the sidecar.
#
# Usage:
#   python3 -I -B scripts/golden/history_ref.py rust/tests/golden
#
# Exit 0 and print "OK" when every check passes; exit 1 otherwise.

import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from blake3_subtree_ref import blake3  # noqa: E402

FAMILY_TAG = b"\x01"
BAGGING_TAG = b"\x00"


class Reject(Exception):
    pass


def be64(x):
    return struct.pack(">Q", x)


def ilog2(x):
    return x.bit_length() - 1


def leaf(i):
    return blake3(be64(i))


# Section 2.1: node positions.
def node_pos(a, h):
    if h == 0:
        return 2 * a - ilog2(a + 1)
    s = a + (1 << h) + (1 << (h - 1)) - 2
    return 2 * s - ilog2(s + 1) + 1


# Section 2.1: mountains, oldest first, as (first leaf, height).
def mountains(n):
    out = []
    if n == 0:
        return out
    a = 0
    k = ilog2(n + 1)
    for i in range(k - 1, -1, -1):
        h = i + (((n + 1) >> i) & 1)
        out.append((a, h))
        a += 1 << h
    if a != n:
        raise AssertionError("mountains do not cover the leaves")
    return out


def node_digest(leaves, a, h):
    if h == 0:
        return blake3(be64(node_pos(a, 0)) + leaves[a])
    half = 1 << (h - 1)
    return blake3(
        be64(node_pos(a, h))
        + node_digest(leaves, a, h - 1)
        + node_digest(leaves, a + half, h - 1)
    )


def fold(digests):
    acc = digests[0]
    for d in digests[1:]:
        acc = blake3(acc + d)
    return acc


# Section 2.2.
def root_from_peaks(n, peaks):
    pre = FAMILY_TAG + BAGGING_TAG + be64(n)
    if not peaks:
        return blake3(pre)
    return blake3(pre + fold(peaks))


def root(leaves):
    peaks = [node_digest(leaves, a, h) for a, h in mountains(len(leaves))]
    return root_from_peaks(len(leaves), peaks)


def locate(n, x):
    ms = mountains(n)
    for t, (a, h) in enumerate(ms):
        if a <= x < a + (1 << h):
            return ms, t
    raise Reject("index is not below the leaf count")


def expected_count(n, x):
    ms, t = locate(n, x)
    return (1 if t > 0 else 0) + (len(ms) - 1 - t) + ms[t][1]


# Section 2.3: the digests of a proof, built from the full leaf list.
def build_digests(leaves, x):
    n = len(leaves)
    ms, t = locate(n, x)
    peaks = [node_digest(leaves, a, h) for a, h in ms]
    out = []
    if t > 0:
        out.append(fold(peaks[:t]))
    out.extend(peaks[t + 1 :])
    a, h = ms[t]
    siblings = []
    while h > 0:
        half = 1 << (h - 1)
        if x < a + half:
            siblings.append((a + half, node_digest(leaves, a + half, h - 1)))
        else:
            siblings.append((a, node_digest(leaves, a, h - 1)))
            a += half
        h -= 1
    # Left to right by the leaves each sibling covers.
    siblings.sort(key=lambda s: s[0])
    out.extend(d for _, d in siblings)
    return out


# SPEC-CONVENTIONS section 3.1.
def read_varint(buf, off, bits):
    value = 0
    shift = 0
    start = off
    while True:
        if off >= len(buf):
            raise Reject("varint runs past the end")
        b = buf[off]
        off += 1
        if b == 0 and off - start > 1:
            raise Reject("varint is not minimal")
        value |= (b & 0x7F) << shift
        if value >> bits:
            raise Reject("varint exceeds its width")
        if b & 0x80 == 0:
            return value, off
        shift += 7
        if shift >= bits:
            raise Reject("varint is too long")


def encode_varint(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def encode(n, digests):
    return encode_varint(n) + b"\x00" + encode_varint(len(digests)) + b"".join(digests)


# Section 2.3: decode and fold one proof to a root.
def verify(buf, x, commit, expected_root):
    n, off = read_varint(buf, 0, 64)
    inactive, off = read_varint(buf, off, 64)
    if inactive != 0:
        raise Reject("inactive_peaks is not zero")
    count, off = read_varint(buf, off, 32)
    if n == 0 or x >= n:
        raise Reject("index is not below the leaf count")
    if count != expected_count(n, x):
        raise Reject("wrong digest count")
    if len(buf) != off + 32 * count:
        raise Reject("length differs from the digest count")
    digests = [buf[off + 32 * i : off + 32 * (i + 1)] for i in range(count)]

    ms, t = locate(n, x)
    cur = 0
    prefix = []
    if t > 0:
        prefix = [digests[cur]]
        cur += 1
    after = digests[cur : cur + len(ms) - 1 - t]
    cur += len(after)
    siblings = digests[cur:]

    a, h = ms[t]
    # Walk down to find each sibling's place, then fold upward.
    path = []
    while h > 0:
        half = 1 << (h - 1)
        right = x >= a + half
        path.append((a, h, right))
        if right:
            a += half
        h -= 1
    # Siblings are listed left to right: the left siblings (where the path
    # went right) top-down, then the right siblings bottom-up.
    lefts = [p for p in path if p[2]]
    rights = [p for p in path if not p[2]]
    order = lefts + list(reversed(rights))
    sib = {}
    for (pa, ph, _), d in zip(order, siblings):
        sib[(pa, ph)] = d

    node = blake3(be64(node_pos(x, 0)) + commit)
    for pa, ph, right in reversed(path):
        s = sib[(pa, ph)]
        pair = s + node if right else node + s
        node = blake3(be64(node_pos(pa, ph)) + pair)

    got = root_from_peaks(n, prefix + [node] + list(after))
    if got != expected_root:
        raise Reject("root mismatch")


def main(golden):
    d = os.path.join(golden, "history")
    fail = []

    doc = json.load(open(os.path.join(d, "roots.json")))
    if doc["leaf_rule"] != "leaf i is BLAKE3(be64(i))":
        fail.append("roots.json: unknown leaf rule")
    for entry in doc["roots"]:
        n = entry["leaves"]
        got = root([leaf(i) for i in range(n)]).hex()
        if got != entry["root_hex"]:
            fail.append(f"roots.json: root over {n} leaves is {got}")

    count = 0
    for line in open(os.path.join(d, "MANIFEST.txt")):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, digest = line.split()
        buf = open(os.path.join(d, name + ".bin"), "rb").read()
        if blake3(buf).hex() != digest:
            fail.append(f"{name}: manifest digest")
        side = json.load(open(os.path.join(d, name + ".json")))
        x = side["index"]
        commit = bytes.fromhex(side["commit_hex"])
        want_root = bytes.fromhex(side["root_hex"])
        n = side["leaves"]
        if root([leaf(i) for i in range(n)]) != want_root:
            fail.append(f"{name}: sidecar root is not the root over {n} leaves")
        try:
            verify(buf, x, commit, want_root)
            outcome = "accept"
        except Reject as e:
            outcome = "reject"
            why = str(e)
        if outcome != side["expect"]:
            extra = f" ({why})" if outcome == "reject" else ""
            fail.append(f"{name}: {outcome}{extra}, sidecar says {side['expect']}")
        if side["expect"] == "accept":
            built = encode(n, build_digests([leaf(i) for i in range(n)], x))
            if built != buf:
                fail.append(f"{name}: proof built from the spec differs")
        count += 1

    if count == 0:
        fail.append("no vectors")
    for f in fail:
        print("FAIL", f)
    if fail:
        sys.exit(1)
    print(f"OK ({len(doc['roots'])} roots, {count} proofs)")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "rust/tests/golden")
