#!/bin/bash
# Source-based coverage report for the unit tests.
#
# Mirrors the "Coverage report" job in .github/workflows/test.yml so the same
# numbers can be reproduced locally. llvm-profdata and llvm-cov are taken from
# the directory next to the pinned clang++-23 (Debian/Ubuntu ship them as
# llvm-*-23 only, which is why they are resolved instead of called by name).
#
# Usage: ./scripts/coverage.sh [build-dir]
#
# The line-coverage gate uses the same threshold as CI (MIN_LINE_COVERAGE,
# default 55). Locally it only warns, so an exploratory run never fails; set
# COVERAGE_ENFORCE=1 to reproduce the blocking CI behaviour.
#
# Prerequisites: clang++-23 with the matching llvm-profdata / llvm-cov.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${1:-${ROOT_DIR}/build-cov}"
CXX_COMPILER="${CXX_COMPILER:-clang++-23}"
MIN_LINE_COVERAGE="${MIN_LINE_COVERAGE:-55}"
COVERAGE_ENFORCE="${COVERAGE_ENFORCE:-0}"

if ! command -v "${CXX_COMPILER}" > /dev/null; then
    echo "error: ${CXX_COMPILER} not found in PATH" >&2
    exit 1
fi

LLVM_BIN="$(dirname "$(readlink -f "$(command -v "${CXX_COMPILER}")")")"
PROFDATA_BIN="${LLVM_BIN}/llvm-profdata"
COV_BIN="${LLVM_BIN}/llvm-cov"
for tool in "${PROFDATA_BIN}" "${COV_BIN}"; do
    if [[ ! -x "${tool}" ]]; then
        echo "error: ${tool} not found (install the llvm-23 package)" >&2
        exit 1
    fi
done

cmake -S "${ROOT_DIR}" -B "${BUILD_DIR}" \
    -DCMAKE_CXX_COMPILER="${CXX_COMPILER}" \
    -DCMAKE_BUILD_TYPE=Debug \
    -DBUILD_TESTS=ON \
    -DBUILD_FUZZ=OFF \
    -DCOVERAGE=ON
cmake --build "${BUILD_DIR}" --target justserver_tests --parallel "$(nproc)"

cd "${BUILD_DIR}"
LLVM_PROFILE_FILE="${PWD}/justserver.profraw" ./justserver_tests
"${PROFDATA_BIN}" merge -sparse justserver.profraw -o justserver.profdata
"${COV_BIN}" report ./justserver_tests \
    -instr-profile=justserver.profdata \
    -ignore-filename-regex='(tests|fuzz)/' | tee coverage-summary.txt
"${COV_BIN}" show ./justserver_tests \
    -instr-profile=justserver.profdata \
    -ignore-filename-regex='(tests|fuzz)/' \
    -format=html -output-dir=coverage-html

echo
echo "Summary: ${BUILD_DIR}/coverage-summary.txt"
echo "HTML:    ${BUILD_DIR}/coverage-html/index.html"

# The TOTAL row of `llvm-cov report` carries four percentages, in order:
# regions, functions, lines, branches. Take the third one.
total_line=$(grep -E '^TOTAL' coverage-summary.txt | tail -n 1 || true)
lines_pct=$(echo "${total_line}" | grep -oE '[0-9]+\.[0-9]+%' | sed -n '3p' | tr -d '%')
if [[ -z "${lines_pct}" ]]; then
    echo "warning: could not parse line coverage from the TOTAL row" >&2
    exit 0
fi

echo "Line coverage: ${lines_pct}% (minimum ${MIN_LINE_COVERAGE}%)"
if ! awk -v got="${lines_pct}" -v min="${MIN_LINE_COVERAGE}" 'BEGIN { exit !(got >= min) }'; then
    if [[ "${COVERAGE_ENFORCE}" == "1" ]]; then
        echo "error: line coverage ${lines_pct}% is below the ${MIN_LINE_COVERAGE}% threshold" >&2
        exit 1
    fi
    echo "warning: line coverage ${lines_pct}% is below the ${MIN_LINE_COVERAGE}% threshold" \
         "(CI would fail; set COVERAGE_ENFORCE=1 to fail locally too)" >&2
fi
