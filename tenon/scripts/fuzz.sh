#!/bin/sh
# One shared binary, independent coverage and working corpus per input format.
set -eu
cd "$(dirname "$0")/../tests"

: "${FUZZ_SECONDS:=20}"

if [ "$#" -eq 0 ]; then set -- seeds/*; fi
for seed in "$@"; do
    target=${seed##*/}
    echo "Fuzzing $target"
    corpus="corpus/$target"
    mkdir -p "$corpus"
    cp -R "seeds/$target/." "$corpus/"
    TENON_FUZZ_TARGET="$target" cargo +nightly fuzz run --fuzz-dir . corpus "$corpus" -- \
        -artifact_prefix="artifacts/corpus/$target-" -max_total_time="$FUZZ_SECONDS" -rss_limit_mb=2048
done
