#!/usr/bin/env bash
# Micro-benchmark regression check.
#
# Builds bench/bench_micro.cpp (always taken from the current tree) against the
# request-path sources of two source trees (Release flags), runs both binaries
# interleaved several times and compares the best time per benchmark.
# Fails if any benchmark is slower than the base by more than the threshold.
#
# Usage: scripts/perf_check.sh <base_source_dir> [head_source_dir]
# Env:   PERF_THRESHOLD_PCT (default 15), PERF_ROUNDS (default 3), CXX (default clang++-23)

set -euo pipefail
export LC_ALL=C

base_dir="${1:?usage: perf_check.sh <base_source_dir> [head_source_dir]}"
head_dir="${2:-$(cd "$(dirname "$0")/.." && pwd)}"
threshold="${PERF_THRESHOLD_PCT:-15}"
rounds="${PERF_ROUNDS:-3}"
cxx="${CXX:-clang++-23}"
bench_src="${head_dir}/bench/bench_micro.cpp"

if ! [[ "$threshold" =~ ^[0-9]+$ && "$rounds" =~ ^[0-9]+$ ]] || (( rounds < 1 || rounds > 20 )); then
    echo "PERF_THRESHOLD_PCT must be an integer and PERF_ROUNDS 1..20" >&2
    exit 2
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

build() {
    local src="$1" out="$2"
    "$cxx" -std=c++23 -O2 -DNDEBUG -march=x86-64-v2 \
        -I"${src}/include" \
        "$bench_src" \
        "${src}/src/http/http_parser.cpp" \
        "${src}/src/http/grpc_handler.cpp" \
        "${src}/src/http/compression.cpp" \
        "${src}/src/http/websocket.cpp" \
        "${src}/src/core/logger.cpp" \
        -lssl -lcrypto -lz -lbrotlienc -lbrotlidec -lzstd -pthread \
        -o "$out"
}

echo "Building base benchmark from ${base_dir}"
build "$base_dir" "$work/bench_base"
echo "Building head benchmark from ${head_dir}"
build "$head_dir" "$work/bench_head"

# Interleave runs so that machine noise affects both sides equally.
for ((i = 0; i < rounds; i++)); do
    "$work/bench_base" >> "$work/base.txt"
    "$work/bench_head" >> "$work/head.txt"
done

awk -v thr="$threshold" '
    FNR == NR { if (!($1 in base) || $2 < base[$1]) base[$1] = $2; next }
    { if (!($1 in head) || $2 < head[$1]) head[$1] = $2 }
    END {
        fail = 0
        printf "%-24s %12s %12s %9s\n", "benchmark", "base ns/op", "head ns/op", "change"
        for (name in head) {
            if (!(name in base)) { printf "%-24s %12s %12.2f %9s\n", name, "-", head[name], "new"; continue }
            change = (head[name] - base[name]) * 100.0 / base[name]
            mark = (change > thr) ? "  REGRESSION" : ""
            printf "%-24s %12.2f %12.2f %+8.1f%%%s\n", name, base[name], head[name], change, mark
            if (change > thr) fail = 1
        }
        if (fail) { printf "\nPerformance regression above %d%% detected\n", thr; exit 1 }
        printf "\nNo regression above %d%%\n", thr
    }' "$work/base.txt" "$work/head.txt"
