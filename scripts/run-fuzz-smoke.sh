#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Run from rust/fuzz with the directory of compiled targets and a time limit.
set -euo pipefail

failed=0
for path in fuzz_targets/*.rs; do
    target=$(basename "$path" .rs)
    echo "fuzz target: $target"
    mkdir -p "corpus/$target" "artifacts/$target"
    "$1/$target" "-artifact_prefix=artifacts/$target/" -runs=100 \
        "-max_total_time=$2" "corpus/$target" || failed=1
done
exit "$failed"
