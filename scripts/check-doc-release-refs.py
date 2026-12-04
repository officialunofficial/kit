#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Fail when the docs name a commit of this repository where they should name a
# release version, or when they lag the latest release.
#
# Three checks:
#
# 1. Every pinned version in the install and library docs equals
#    [workspace.package].version in rust/Cargo.toml. PINS lists the sites that
#    docs/RELEASE.md says to bump. Each site must still match at least once,
#    so a reworded snippet cannot drop out of the check.
# 2. The workspace version is not older than the newest stable release tag
#    (vX.Y.Z with no suffix).
# 3. No tracked Markdown file and no install.sh names a commit of this
#    repository by a hash or a hash prefix of 7 or more digits. A reader
#    cannot map a hash to a release. Name the release tag, or say where a
#    build sits relative to one, such as "six commits after v0.8.1". Example
#    ids in the docs are not commits of this repository, so they pass.
#
# The checks need the full history and the tags: in CI, check out with
# fetch-depth: 0.
#
# Usage:
#   python3 -I -B scripts/check-doc-release-refs.py [ROOT]
#
# ROOT defaults to the repository that holds this script. Exit 0 when every
# check passes; exit 1 otherwise, with one GitHub annotation per finding.

import os
import re
import subprocess
import sys

SEMVER = r"(\d+\.\d+\.\d+)"

# (path, pattern): every match of the pattern names the workspace version.
PINS = (
    ("README.md", r"--version v" + SEMVER),
    ("docs/INSTALL.md", r'libkit = "' + SEMVER + '"'),
    ("docs/INSTALL.md", r"^VERSION=" + SEMVER + "$"),
    ("docs/INSTALL.md", r"^kit " + SEMVER + "$"),
    ("docs/INSTALL.md", r"--version v" + SEMVER),
    ("docs/LIBKIT.md", r'libkit = "' + SEMVER + '"'),
    ("docs/LIBKIT.md", r'libkit = \{ version = "' + SEMVER + '"'),
    ("CONTRIBUTING.md", r'`"=' + SEMVER + '"`'),
    ("install.sh", r"--version v" + SEMVER),
    ("install.sh", r"e\.g\. v" + SEMVER),
    ("install.sh", r"gh release download v" + SEMVER),
)

STABLE_TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
WORKSPACE_VERSION = re.compile(r'^\[workspace\.package\]$.*?^version = "' + SEMVER + '"$', re.M | re.S)
# A run of 7 to 40 lowercase hex digits outside a longer word or digest.
HASH = re.compile(r"(?<![0-9A-Za-z_])[0-9a-f]{7,40}(?![0-9A-Za-z_])")


def git(root, *args, data=None):
    return subprocess.run(
        ["git", "-C", root, *args], input=data, capture_output=True, text=True, check=True
    ).stdout


def parts(version):
    return tuple(int(n) for n in version.split("."))


def check_pins(root, version):
    findings = []
    for path, pattern in PINS:
        regex = re.compile(pattern, re.M)
        with open(os.path.join(root, path), encoding="utf-8") as f:
            text = f.read()
        found = 0
        for match in regex.finditer(text):
            found += 1
            if match.group(1) != version:
                line = text.count("\n", 0, match.start()) + 1
                findings.append((path, line, f"names {match.group(1)}, but the workspace version is {version}"))
        if found == 0:
            findings.append((path, 1, f"has no pinned version that matches {pattern!r}; update PINS"))
    return findings


def check_release(root, version):
    tags = [t for t in git(root, "tag", "--list", "v*").split() if STABLE_TAG.match(t)]
    if not tags:
        return [("rust/Cargo.toml", 1, "no stable release tag found; fetch the tags")]
    latest = max(tags, key=lambda t: parts(t[1:]))
    if parts(version) < parts(latest[1:]):
        return [("rust/Cargo.toml", 1, f"the workspace version {version} is older than the release {latest}")]
    return []


def check_hashes(root):
    files = [f for f in git(root, "ls-files", "-z", "--", "*.md", "install.sh").split("\0") if f]
    sites = []
    for path in files:
        with open(os.path.join(root, path), encoding="utf-8") as f:
            for number, line in enumerate(f, start=1):
                for match in HASH.finditer(line):
                    token = match.group(0)
                    if re.search(r"[a-f]", token) and re.search(r"[0-9]", token):
                        sites.append((path, number, token))
    if not sites:
        return []
    tokens = sorted({token for _, _, token in sites})
    out = git(root, "cat-file", "--batch-check", data="".join(f"{t}^{{commit}}\n" for t in tokens))
    commits = set()
    for token, answer in zip(tokens, out.splitlines()):
        fields = answer.split()
        if fields[-1] == "ambiguous" or (len(fields) == 3 and fields[1] == "commit"):
            commits.add(token)
    return [
        (path, number, f"names the commit {token} of this repository; name the release tag instead")
        for path, number, token in sites
        if token in commits
    ]


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if git(root, "rev-parse", "--is-shallow-repository").strip() == "true":
        print("::error::the checkout is shallow; fetch the full history and the tags")
        return 1
    with open(os.path.join(root, "rust", "Cargo.toml"), encoding="utf-8") as f:
        match = WORKSPACE_VERSION.search(f.read())
    if not match:
        print("::error file=rust/Cargo.toml::no [workspace.package] version")
        return 1
    version = match.group(1)
    findings = check_pins(root, version) + check_release(root, version) + check_hashes(root)
    for path, line, message in findings:
        print(f"::error file={path},line={line}::{path}:{line}: {message}")
    if findings:
        return 1
    print(f"ok: the docs name kit {version} and no commit of this repository")
    return 0


if __name__ == "__main__":
    sys.exit(main())
