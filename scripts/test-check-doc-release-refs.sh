#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Test scripts/check-doc-release-refs.py. Each case builds a small git
# repository with the pinned docs, a release tag and a commit, changes one
# thing, and checks that the script passes or fails.
#
# Run from any directory:  bash scripts/test-check-doc-release-refs.sh

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0
cases=0

g() { git -C "$work/repo" -c user.name=t -c user.email=t@t -c commit.gpgsign=false -c tag.gpgsign=false "$@"; }

# setup VERSION TAG: a repository whose docs name VERSION, tagged TAG.
setup() {
    local v=$1 tag=$2 r="$work/repo"
    rm -rf "$r"
    mkdir -p "$r/rust" "$r/docs"
    git init -q "$r"
    printf '[workspace]\nmembers = []\n\n[workspace.package]\nversion = "%s"\n' "$v" >"$r/rust/Cargo.toml"
    printf 'curl -sSfL https://kit.storage/install.sh | sh -s -- --version v%s\n' "$v" >"$r/README.md"
    printf '`libkit = "%s"`\n\nVERSION=%s\n\nkit %s\n\nkit self update --version v%s\n' "$v" "$v" "$v" "$v" >"$r/docs/INSTALL.md"
    printf 'libkit = "%s"\nlibkit = { version = "%s", features = [] }\n' "$v" "$v" >"$r/docs/LIBKIT.md"
    printf 'A kit-* requirement is `"=%s"`.\n' "$v" >"$r/CONTRIBUTING.md"
    printf '# sh -s -- --version v%s\n# (e.g. v%s)\n# gh release download v%s\n' "$v" "$v" "$v" >"$r/install.sh"
    g add -A
    g commit -q -m init
    g tag "$tag"
}

# expect <pass|fail> <name>
expect() {
    local want=$1 name=$2 got
    g add -A
    g commit -q --allow-empty -m change
    if python3 -I -B "$root/scripts/check-doc-release-refs.py" "$work/repo" >"$work/out" 2>&1; then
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

setup 1.2.3 v1.2.3
expect pass 'docs name the released workspace version'

setup 1.3.0 v1.2.3
expect pass 'a bumped workspace version ahead of the newest tag'

setup 1.2.3 v1.2.3
g tag v1.3.0
expect fail 'workspace version older than the newest release'

setup 1.2.3 v1.2.3
g tag v1.4.0-rc.1
expect pass 'a pre-release tag does not count'

setup 1.2.3 v1.2.3
sed -i.bak 's/VERSION=1.2.3/VERSION=1.2.2/' "$work/repo/docs/INSTALL.md" && rm "$work/repo/docs/INSTALL.md.bak"
expect fail 'a lagging pinned version'

setup 1.2.3 v1.2.3
printf 'libkit = "1.2.3"\n' >"$work/repo/docs/LIBKIT.md"
expect fail 'a pinned site that no longer matches'

setup 1.2.3 v1.2.3
printf '\nMeasured at commit `%s`.\n' "$(g rev-parse --short=7 HEAD)" >>"$work/repo/README.md"
expect fail 'a short hash of a commit of the repository'

# Fixed metadata gives one digits-only prefix and one letters-only prefix.
for seed in 12 962; do
    setup 1.2.3 v1.2.3
    tree=$(g mktree </dev/null)
    id=$(GIT_AUTHOR_DATE='1700000000 +0000' GIT_COMMITTER_DATE='1700000000 +0000' \
        g commit-tree "$tree" -m "fixture $seed")
    printf '\nMeasured at commit `%.7s`.\n' "$id" >>"$work/repo/README.md"
    expect fail "a uniform hexadecimal prefix ($seed)"
done

setup 1.2.3 v1.2.3
printf '\nhttps://github.com/o/r/commit/%s\n' "$(g rev-parse HEAD)" >>"$work/repo/docs/INSTALL.md"
expect fail 'a full hash of a commit of the repository'

setup 1.2.3 v1.2.3
printf '\nThe proof covers src/lib.rs @ 64ccb22e, signer 0a486e59affe8fb5.\n' >>"$work/repo/README.md"
expect pass 'example ids that are not commits of the repository'

setup 1.2.3 v1.2.3
printf '\nMeasured at `v1.2.3`, the release tag.\n' >>"$work/repo/README.md"
expect pass 'a release tag in place of a hash'

setup 1.2.3 v1.2.3
git -C "$work/repo" tag -d v1.2.3 >/dev/null
expect fail 'no release tag'

printf '%d cases, %d failed\n' "$cases" "$failures"
[ "$failures" -eq 0 ]
