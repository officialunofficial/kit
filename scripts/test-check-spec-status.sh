#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Test scripts/check-spec-status.sh. Each case writes one spec into a scratch
# directory and checks that the script passes or fails.
#
# Run from any directory:  bash scripts/test-check-spec-status.sh

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0
cases=0

# expect <pass|fail> <name> <status line>
expect() {
    local want=$1 name=$2 line=$3 got
    rm -rf "$work/specs"
    mkdir -p "$work/specs"
    printf -- '---\nspec: SPEC-OBJECTS\n%s\n---\n\n# SPEC-OBJECTS: case\n' "$line" >"$work/specs/SPEC-OBJECTS.md"
    if bash "$root/scripts/check-spec-status.sh" "$work/specs" >"$work/out" 2>&1; then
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

expect pass 'stable normative' 'status: stable-normative'
expect pass 'draft normative' 'status: draft-normative'
expect pass 'stable advisory' 'status: stable-advisory'
expect pass 'draft advisory' 'status: draft-advisory'
expect fail 'maturity only' 'status: stable'
expect fail 'bindingness only' 'status: normative'
expect fail 'unknown word' 'status: final-normative'
expect fail 'no status' 'version: 1'

if [ "$failures" -ne 0 ]; then
    printf '%d of %d cases failed\n' "$failures" "$cases"
    exit 1
fi
printf 'test-check-spec-status: %d cases passed\n' "$cases"
