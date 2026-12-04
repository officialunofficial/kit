#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Fail when a spec in docs/specs names a third-party library outside an
# implementation note (SPEC-CONVENTIONS section 6).
#
# A spec defines its bytes and algorithms itself. When it names a library
# instead, a change of that library's version can change kit's format with no
# change to the spec. An implementation note is the one place a spec may name
# a library:
#
#   > **Implementation note.** kit builds the tree with ...
#
# The note is the blockquote that starts with that marker. It ends at the
# first line that does not start with ">". A note carries no requirement, so
# the check also fails when a note uses a keyword of SPEC-CONVENTIONS
# section 1.
#
# Usage:
#   python3 -I -B scripts/check-spec-vendor-refs.py [SPEC_DIR]
#
# SPEC_DIR defaults to docs/specs. Exit 0 when every spec passes; exit 1
# otherwise, with one GitHub annotation per finding.

import os
import re
import sys

# Libraries whose names must stay out of normative spec text. Add a library
# here when kit starts to build a format on it.
VENDOR_NAMES = ("commonware",)

VENDOR_RE = re.compile("|".join(re.escape(n) for n in VENDOR_NAMES), re.IGNORECASE)
NOTE_MARKER = "> **Implementation note.**"
KEYWORD_RE = re.compile(r"\b(MUST|SHALL|SHOULD|REQUIRED|RECOMMENDED|MAY|OPTIONAL)\b")
FENCE_RE = re.compile(r"^\s*(```|~~~)")


def check_file(path):
    findings = []
    in_fence = False
    in_note = False
    with open(path, encoding="utf-8") as f:
        for number, line in enumerate(f, start=1):
            text = line.rstrip("\n")
            if FENCE_RE.match(text):
                in_fence = not in_fence
                in_note = False
                continue
            if in_note and not text.startswith(">"):
                in_note = False
            if not in_fence and text.startswith(NOTE_MARKER):
                in_note = True
            if in_note:
                word = KEYWORD_RE.search(text)
                if word:
                    findings.append(
                        (number, f"implementation note uses the keyword {word.group(1)}; "
                         "a note carries no requirement")
                    )
                continue
            name = VENDOR_RE.search(text)
            if name:
                findings.append(
                    (number, f"names the library '{name.group(0)}' outside an implementation "
                     "note; state the bytes or the algorithm instead (SPEC-CONVENTIONS section 6)")
                )
    return findings


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(root, "docs", "specs")
    names = sorted(n for n in os.listdir(spec_dir) if n.endswith(".md"))
    if not names:
        print(f"::error::no spec found in {spec_dir}")
        return 1
    failed = 0
    for name in names:
        path = os.path.join(spec_dir, name)
        for number, message in check_file(path):
            print(f"::error file={path},line={number}::{name}:{number}: {message}")
            failed = 1
    if not failed:
        print(f"ok: {len(names)} specs name no library outside an implementation note")
    return failed


if __name__ == "__main__":
    sys.exit(main())
