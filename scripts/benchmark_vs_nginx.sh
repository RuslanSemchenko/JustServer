#!/bin/bash
# Reproducible head-to-head benchmark: JustServer vs nginx.
#
# Both servers get the same document root, the same number of workers and the
# same wrk load, run one after another on separate ports so the numbers can be
# compared directly. Plain HTTP only (--no-tls): TLS would compare OpenSSL
# against itself and hide the request pipeline.
#
# Usage: ./scripts/benchmark_vs_nginx.sh [duration] [connections] [threads]
#
# Prerequisites: wrk, nginx, a built ./build/justserver binary.

set -euo pipefail

DURATION="${1:-30s}"
CONNECTIONS="${2:-100}"
THREADS="${3:-4}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVER_BIN="${SERVER_BIN:-${ROOT_DIR}/build/justserver}"
DOC_ROOT="${DOC_ROOT:-${ROOT_DIR}/www}"
WORKERS="${WORKERS:-4}"
JS_PORT="${JS_PORT:-8080}"
NGINX_PORT="${NGINX_PORT:-8081}"
PATHS=("/index.html" "/404-does-not-exist")

WORK_DIR="$(mktemp -d)"
JS_PID=""
NGINX_PID=""

cleanup() {
    [ -n "${JS_PID}" ] && kill "${JS_PID}" 2>/dev/null || true
    [ -n "${NGINX_PID}" ] && kill "${NGINX_PID}" 2>/dev/null || true
    wait 2>/dev/null || true
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

require() {
    command -v "$1" >/dev/null 2>&1 || { echo "ERROR: $1 is not installed" >&2; exit 1; }
}

require wrk
require nginx

if [ ! -x "${SERVER_BIN}" ]; then
    echo "ERROR: ${SERVER_BIN} not found. Build it first:" >&2
    echo "  cmake -S . -B build -DCMAKE_CXX_COMPILER=clang++-23 -DCMAKE_BUILD_TYPE=Release" >&2
    echo "  cmake --build build --parallel \"\$(nproc)\"" >&2
    exit 1
fi

wait_for_port() {
    local port="$1"
    for _ in $(seq 1 50); do
        if (exec 3<>"/dev/tcp/127.0.0.1/${port}") 2>/dev/null; then
            exec 3>&- 3<&- 2>/dev/null || true
            return 0
        fi
        sleep 0.1
    done
    echo "ERROR: nothing is listening on port ${port}" >&2
    return 1
}

run_wrk() {
    local name="$1" port="$2" path="$3"
    echo "--- ${name}  ${path} ---"
    wrk -t"${THREADS}" -c"${CONNECTIONS}" -d"${DURATION}" --latency \
        "http://127.0.0.1:${port}${path}" | tee -a "${WORK_DIR}/${name}.txt"
    echo ""
}

mkdir -p "${WORK_DIR}/nginx/logs" "${WORK_DIR}/nginx/tmp"
cat > "${WORK_DIR}/nginx/nginx.conf" <<EOF
worker_processes ${WORKERS};
daemon off;
pid ${WORK_DIR}/nginx/nginx.pid;
error_log ${WORK_DIR}/nginx/logs/error.log crit;
events { worker_connections 4096; }
http {
    access_log off;
    sendfile on;
    tcp_nopush on;
    keepalive_timeout 65;
    client_body_temp_path ${WORK_DIR}/nginx/tmp;
    proxy_temp_path ${WORK_DIR}/nginx/tmp/proxy;
    fastcgi_temp_path ${WORK_DIR}/nginx/tmp/fastcgi;
    uwsgi_temp_path ${WORK_DIR}/nginx/tmp/uwsgi;
    scgi_temp_path ${WORK_DIR}/nginx/tmp/scgi;
    server {
        listen ${NGINX_PORT};
        root ${DOC_ROOT};
        index index.html;
    }
}
EOF

echo "========================================"
echo "  JustServer vs nginx"
echo "  Document root: ${DOC_ROOT}"
echo "  Workers: ${WORKERS}, threads: ${THREADS}, connections: ${CONNECTIONS}"
echo "  Duration per request path: ${DURATION}"
echo "========================================"
echo ""

echo "Starting JustServer on port ${JS_PORT}..."
"${SERVER_BIN}" -p "${JS_PORT}" -d "${DOC_ROOT}" -w "${WORKERS}" --no-tls --no-fcgi \
    > "${WORK_DIR}/justserver.log" 2>&1 &
JS_PID=$!
wait_for_port "${JS_PORT}"

for path in "${PATHS[@]}"; do
    run_wrk justserver "${JS_PORT}" "${path}"
done

kill "${JS_PID}" 2>/dev/null || true
wait "${JS_PID}" 2>/dev/null || true
JS_PID=""

echo "Starting nginx on port ${NGINX_PORT}..."
nginx -c "${WORK_DIR}/nginx/nginx.conf" -p "${WORK_DIR}/nginx" \
    > "${WORK_DIR}/nginx.log" 2>&1 &
NGINX_PID=$!
wait_for_port "${NGINX_PORT}"

for path in "${PATHS[@]}"; do
    run_wrk nginx "${NGINX_PORT}" "${path}"
done

echo "========================================"
echo "  Summary (requests/sec)"
echo "========================================"
for name in justserver nginx; do
    printf '%-12s' "${name}"
    grep "Requests/sec" "${WORK_DIR}/${name}.txt" | awk '{printf "%12s", $2}'
    echo ""
done
echo ""
echo "Request paths, in order: ${PATHS[*]}"
