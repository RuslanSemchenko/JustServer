#!/usr/bin/env bash
# HTTP/2 conformance test: runs h2spec against a local JustServer over TLS.
#
# Usage: scripts/h2spec.sh JUSTSERVER H2SPEC [PORT]
# h2spec: https://github.com/summerwind/h2spec/releases (tested with 2.6.0)
set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "usage: $0 JUSTSERVER H2SPEC [PORT]" >&2
    exit 2
fi
server=$1
h2spec=$2
port=${3:-18443}

work=$(mktemp -d)
server_pid=
cleanup() {
    if [[ -n $server_pid ]]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj /CN=localhost -addext subjectAltName=IP:127.0.0.1 \
    -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
mkdir "$work/www"
# Several tests need a response body to exercise flow control
echo "hello from JustServer" >"$work/www/index.html"

# h2spec opens many connections quickly: keep the abuse limits out of its way
cat >"$work/server.conf" <<CONF
bind_address = 127.0.0.1
port = $port
document_root = $work/www
tls_enabled = true
tls_cert = $work/cert.pem
tls_key = $work/key.pem
rate_limit_rps = 100000
rate_limit_burst = 100000
max_connections_per_ip = 10000
CONF

"$server" -c "$work/server.conf" >"$work/server.log" 2>&1 &
server_pid=$!
for _ in $(seq 100); do
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
    if ! kill -0 "$server_pid" 2>/dev/null; then
        cat "$work/server.log" >&2
        exit 1
    fi
    sleep 0.1
done

# h2spec 2.6.0 is built with a Go release that needs TLS 1.3 switched on
status=0
GODEBUG=tls13=1 timeout 600 "$h2spec" --tls --insecure --host 127.0.0.1 --port "$port" \
    --timeout 3 | tee "$work/h2spec.log" || status=$?
grep -Eq '^[0-9]+ tests, [0-9]+ passed, [0-9]+ skipped, 0 failed$' "$work/h2spec.log" || status=1
if ! kill -0 "$server_pid" 2>/dev/null; then
    echo "error: the server died during the test" >&2
    status=1
fi
if [[ $status -ne 0 ]]; then
    tail -n 50 "$work/server.log" >&2
fi
exit "$status"
