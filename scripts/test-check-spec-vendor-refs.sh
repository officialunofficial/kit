#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Test scripts/check-spec-vendor-refs.py. Each case writes one spec into a
# scratch directory and checks that the script passes or fails.
#
# Run from any directory:  bash scripts/test-check-spec-vendor-refs.sh

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0
cases=0

# expect <pass|fail> <name> <spec text>
expect() {
    local want=$1 name=$2 text=$3 got
    rm -rf "$work/specs"
    mkdir -p "$work/specs"
    printf '%s\n' "$text" >"$work/specs/SPEC-TEST.md"
    if python3 -I -B "$root/scripts/check-spec-vendor-refs.py" "$work/specs" >"$work/out" 2>&1; then
        got=pass
    else
        got=fail
    fi
    cases=$((cases + 1))
    if [ "$got" != "$want" ]; then
        printf 'FAIL %s: want %s, got %s\n' "$name" "$want" "$got"
        sed 's/^/    /' "$work/out"
        failures=$((failures + 1))
    fi
}

expect pass 'clean spec' '# Spec

The root is H(u8(1) || leaves).'

expect fail 'library named in prose' '# Spec

The root is the root of commonware-storage.'

expect fail 'library type in a code block' '# Spec

```rust
pub type Proof = commonware_storage::merkle::mmb::Proof<D>;
```'

expect fail 'library named in any case' '# Spec

The Commonware library defines it.'

expect pass 'library named in an implementation note' '# Spec

The root is H(u8(1) || leaves).

> **Implementation note.** kit builds the tree with
> `commonware-storage`.'

expect fail 'library named after the note ends' '# Spec

> **Implementation note.** kit builds the tree with a library.

The bytes come from commonware-codec.'

expect fail 'keyword inside an implementation note' '# Spec

> **Implementation note.** A reader MUST use
> `commonware-codec`.'

expect fail 'blockquote without the marker' '# Spec

> kit builds the tree with `commonware-storage`.'

expect pass 'marker shown in a code block' '# Spec

```text
> **Implementation note.** <text>
```'

if [ "$failures" -ne 0 ]; then
    printf '%d of %d cases failed\n' "$failures" "$cases"
    exit 1
fi
printf 'ok: %d cases\n' "$cases"
