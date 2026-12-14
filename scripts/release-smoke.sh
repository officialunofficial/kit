#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Mechanizes docs/RELEASE.md's "Smoke test" checklist for a Linux/macOS
# release archive (`.tar.gz`): verify the cosign signature and the
# SHA256SUMS entry, extract it, check the `kit version` contract and the
# bundled man page/completions, run a basic init/keygen/add/commit flow.
#
# For a local unsigned build, explicitly skip each unavailable check.
# Keep both checks enabled for every downloaded archive.
#
# Usage:
#   scripts/release-smoke.sh --archive <path/to/kit-X.Y.Z-<triple>.tar.gz> \
#     --version X.Y.Z [--skip-cosign] [--skip-sha256sums]
#
# Required alongside the archive unless explicitly skipped:
#   <archive>.cosign.bundle   cosign signature bundle
#   SHA256SUMS                aggregate hash file, same directory as <archive>

set -euo pipefail

archive=""
version=""
skip_cosign=0
skip_sha256sums=0

while [ $# -gt 0 ]; do
  case "$1" in
    --archive) archive="$2"; shift 2 ;;
    --version) version="$2"; shift 2 ;;
    --skip-cosign) skip_cosign=1; shift ;;
    --skip-sha256sums) skip_sha256sums=1; shift ;;
    *)
      echo "release-smoke: unknown argument '$1'" >&2
      exit 2
      ;;
  esac
done

if [ -z "$archive" ] || [ -z "$version" ]; then
  echo "usage: $0 --archive <path/to/kit-X.Y.Z-<triple>.tar.gz> --version X.Y.Z [--skip-cosign] [--skip-sha256sums]" >&2
  exit 2
fi
if [ ! -f "$archive" ]; then
  echo "release-smoke: archive not found: $archive" >&2
  exit 1
fi
case "$archive" in
  *.tar.gz) ;;
  *)
    echo "release-smoke: only .tar.gz archives are supported here" >&2
    exit 2
    ;;
esac

archive_dir="$(cd "$(dirname "$archive")" && pwd)"
archive_name="$(basename "$archive")"
if [[ ! "$version" =~ ^[0-9]+[.][0-9]+[.][0-9]+(-[a-zA-Z0-9.]+)?$ ]]; then
  echo "release-smoke: invalid release version" >&2
  exit 2
fi
fail=0

note()  { echo "release-smoke: $*"; }
error() { echo "release-smoke: ERROR: $*" >&2; fail=1; }

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1"
  else
    shasum -a 256 "$1"
  fi
}

# ── cosign signature ────────────────────────────────────────────────────
if [ "$skip_cosign" -eq 1 ]; then
  note "skipping cosign verification (--skip-cosign)"
elif [ ! -f "${archive}.cosign.bundle" ]; then
  error "missing signature bundle for ${archive_name}"
elif ! command -v cosign >/dev/null 2>&1; then
  error "cosign is required to verify the archive"
else
  note "verifying cosign signature for ${archive_name}"
  if cosign verify-blob \
    --certificate-identity "https://github.com/officialunofficial/kit/.github/workflows/release.yml@refs/tags/v${version}" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    --bundle "${archive}.cosign.bundle" \
    "$archive"; then
    note "cosign: Verified OK"
  else
    error "cosign signature verification failed for ${archive_name}"
  fi
fi

# ── SHA256SUMS entry ─────────────────────────────────────────────────────
if [ "$skip_sha256sums" -eq 1 ]; then
  note "skipping SHA256SUMS check (--skip-sha256sums)"
elif [ ! -f "${archive_dir}/SHA256SUMS" ]; then
  error "missing SHA256SUMS"
else
  actual="$(sha256 "$archive" | awk '{print $1}')"
  if awk -v name="$archive_name" -v hash="$actual" '
    $2 == name { count++; if ($0 != hash "  " name) bad = 1 }
    END { exit (count != 1 || bad) }
  ' "${archive_dir}/SHA256SUMS"; then
    note "SHA256SUMS matches ${archive_name}"
  else
    error "expected one matching SHA256SUMS entry for ${archive_name}"
  fi
fi

if [ "$fail" -ne 0 ]; then
  echo "release-smoke: aborting before extraction — signature/hash checks failed" >&2
  exit 1
fi

# ── extract and locate the binary ───────────────────────────────────────
work_dir="$(mktemp -d)"
trap 'rm -rf "$work_dir"' EXIT

note "extracting ${archive_name}"
tar -xzf "$archive" -C "$work_dir"

bin="$(find "$work_dir" -maxdepth 2 -type f -name kit -perm -u+x | head -n1)"
if [ -z "$bin" ]; then
  error "no 'kit' executable found in the extracted archive"
  exit 1
fi
archive_root="$(dirname "$bin")"

# ── man page / completions present ──────────────────────────────────────
for f in \
  "share/man/man1/kit.1" \
  "share/completions/kit.bash" \
  "share/completions/_kit" \
  "share/completions/kit.fish"
do
  if [ ! -f "${archive_root}/${f}" ]; then
    error "missing ${f} in extracted archive"
  fi
done
[ "$fail" -eq 0 ] && note "man page and completions present"

bash "$(dirname "$0")/basic-flow-smoke.sh" "$bin" "$version"

if [ "$fail" -ne 0 ]; then
  echo "release-smoke: FAILED — see errors above" >&2
  exit 1
fi
echo "release-smoke: all checks passed for ${archive_name} (${version})"
