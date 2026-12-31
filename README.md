# JustServer (JS)

A high-performance C++23 web server for Linux with built-in security: DDoS protection, Web Application Firewall (WAF), TLS 1.3, and Path Traversal prevention.

## Architecture

```
                    +------------------+
                    |   epoll reactor  |  (Edge Triggered, main thread)
                    |   accept loop   |
                    +--------+---------+
                             |
              +--------------+--------------+
              |              |              |
         +----v----+   +----v----+   +----v----+
         | Worker  |   | Worker  |   | Worker  |  (Thread pool)
         +----+----+   +----+----+   +----+----+
              |              |              |
         +----v--------------v--------------v----+
         |           Request Pipeline            |
         |  DDoS Guard -> TLS -> HTTP Parser     |
         |  -> WAF -> Router -> Handler          |
         +---+---------------------------+-------+
             |                           |
        +----v----+               +------v------+
        |  Static |               |   FastCGI   |
        |  Files  |               |  (php-fpm)  |
        +---------+               +-------------+
```

## Features

### Network Layer
- **epoll** with Edge Triggered mode for high-performance I/O
- Single reactor thread distributing to worker thread pool
- Non-blocking accepts with `accept4()` and `SOCK_CLOEXEC`
- HTTP/1.1 connections are non-blocking state machines: on `EAGAIN` a connection goes back to epoll and the worker thread is freed; header/body/write timeouts and `limit_rate` pacing are timers in the reactor
- HTTP/1.1 keep-alive and pipelining (responses strictly in order): `keepalive_timeout` (seconds, default `15`, range 0-3600, `0` disables keep-alive) and `keepalive_requests` (default `1000`, range 1-1000000). `Connection: close` and HTTP/1.0 without `Connection: keep-alive` close after the response; a parse error always closes

### io_uring Event Loop
- Full io_uring async engine replacing epoll for zero-copy, batched syscalls
- Multishot accept, provided buffer pools, zero-copy send
- Async splice for file-to-socket transfers

### Universal Stream Interface
- IStream abstraction decoupling request logic from transport
- TCP, TLS, HTTP/2, and QUIC streams share one interface

### Arena & Slab Allocators
- Per-request arena allocator with O(1) reset (no malloc/free contention)
- Slab allocator for fixed-size object pools (connection contexts)

### DDoS Protection
- Per-IP connection limit (configurable, default 50)
- Header read timeout (default 5s) - drops slow clients
- Maximum request size enforcement (default 8MB)
- Automatic stale connection cleanup

### TLS 1.3 (OpenSSL)
- TLS 1.3 only - no legacy protocol fallback
- Strong ciphersuites: AES-256-GCM, ChaCha20-Poly1305, AES-128-GCM
- Certificate/key verification at startup
- **mTLS** - `mtls_enabled` (default `false`), `mtls_ca_cert` (PEM CA bundle) and `mtls_verify_depth` (default 3, 1-10): TCP TLS clients (including SNI hosts) must present a certificate chaining to the CA (`SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT`). Enabled without a loadable CA is a configuration error and the TLS context is not built (fail closed). Not applied to the HTTP/3 listener
- **0-RTT disabled** - TLS early data is explicitly refused (`max_early_data = 0`), because 0-RTT requests can be replayed
- **OCSP stapling** - `ocsp_staple_file` (default empty = off) points to a DER OCSP response (max 64 KiB, validated) that is stapled for clients requesting certificate status; the file is re-read on `SIGHUP`, and an invalid file keeps the previous TLS context
- **Session resumption** - `tls_session_tickets` (default `true`) and `tls_session_timeout` (seconds, default `300`, range 0-86400, `0` disables resumption). Ticket keys are generated in memory by OpenSSL and rotated whenever the TLS context is rebuilt (startup, `SIGHUP`, ACME renewal)
- **SNI certificates** - a `host` block may set `ssl_certificate` and `ssl_certificate_key`; the certificate is selected by the ClientHello SNI against the host's `server_name` entries (including `*.` wildcards), otherwise the global `tls_cert` is served

### Automatic Let's Encrypt
- Optional built-in ACME v2 client with ES256 account signing and HTTP-01 validation
- The server listens on TCP port 80 for `/.well-known/acme-challenge/*` while ACME is enabled
- One certificate is issued for all configured DNS names and renewed before expiry; TLS contexts reload after renewal
- Configure `acme_enabled`, `acme_email`, `acme_domains`, and optionally `acme_storage`, `acme_use_staging`, `acme_directory_url`, `acme_ca_file` (private CA) and `acme_http_port`
- Set `JUSTSERVER_ACME_KEY_SECRET` (or `acme_account_key_secret`) to encrypt the account key at rest; domain private keys are not encrypted
- Public DNS for every configured name must point to the server, inbound TCP port 80 must be reachable, and the process must be able to bind it and write the ACME storage directory
- ACME is disabled by default; enabling it without a reachable port 80 listener prevents server startup

### HTTP/2 options
- `http2_cleartext = false` (default): when `true` and TLS is off, a connection that starts with the HTTP/2 client preface (`PRI * HTTP/2.0`) is served as HTTP/2 (h2c prior knowledge). An HTTP/1.1 request with `Upgrade: h2c`, `Connection: Upgrade, HTTP2-Settings`, exactly one valid `HTTP2-Settings` header and no body is answered with `101` and continues as HTTP/2 (the request becomes stream 1); an invalid `HTTP2-Settings` answers 400, requests with a body are served over HTTP/1.1
- `http2_websockets = false` (default): when `true`, the server advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL` and accepts RFC 8441 extended CONNECT with `:protocol = websocket` (requires non-empty `:scheme`, `:path`, `:authority`, `sec-websocket-version: 13`). The stream is handled by the local WebSocket handler; on `proxy_pass` locations the stream is tunnelled to the upstream as an HTTP/1.1 WebSocket upgrade (same checks and limits as WebSocket proxying, success answers `200`). Plain CONNECT is always rejected with 405

### HTTP/3
- Optional HTTP/3 over QUIC (UDP), disabled by default
- Set `http3_enabled = true`; `http3_port = 0` uses the main listener port
- `http3_alt_svc = true` (default): TCP responses carry `Alt-Svc: h3=":<port>"; ma=<http3_alt_svc_max_age>` so browsers discover HTTP/3; sent only when TLS and HTTP/3 are both enabled. `http3_alt_svc_max_age` is 1-2592000 seconds (default 86400)
- `http3_require_retry = true` (default): a new client first receives a stateless QUIC Retry; only an Initial with a valid token (bound to the client address, keyed by a random per-process secret, valid for 10 s) creates a connection. Forged or expired tokens are dropped. Per-address handshake rate limits still apply
- 0-RTT (TLS early data) is disabled: the QUIC TLS session never enables early data and issues no session tickets, so 0-RTT packets are never accepted
- HTTP/3 requires TLS certificate/key files and allows the server to bind the configured UDP port
- Requests use the same WAF, GeoIP, rate limiting, plugin, routing, and security-header pipeline as HTTP/2
- Open the configured UDP port in the host firewall; TCP access to the same port remains unchanged

### GitHub Actions
- Build and unit-test workflows run automatically for pushes and pull requests to `main`, and can also be started manually from the Actions tab
- Every workflow pins `clang++-23` and fails early if the toolchain reports another major version
- The **Tests** workflow runs three jobs: unit tests under ASan+UBSan, the same tests under ThreadSanitizer, and a `llvm-cov` coverage run whose HTML report is uploaded as an artifact
- The **Fuzz smoke** workflow runs the libFuzzer targets automatically: 60s per target on every push/PR and 600s per target nightly, with the corpus cached between runs and crashes uploaded as artifacts
- The separate **Fuzz** workflow is manual: select a fuzzer (or all targets) and the time budget per target

### Brotli & Zstd Compression
- On-the-fly and streaming compression
- Accept-Encoding negotiation (prefers zstd > br > gzip)
- MIME-type aware (only compresses text-based content)

### Web Application Firewall
- **User-Agent blocking**: sqlmap, nikto, nmap, masscan, dirbuster, gobuster, wfuzz, hydra, metasploit, burpsuite, acunetix, and more
- **URI pattern blocking**: path traversal (`../`), SQL injection (`UNION SELECT`, `OR 1=1`), XSS (`<script>`, `javascript:`), RCE (`system()`, `exec()`)
- **Header injection detection**: CRLF injection, null byte injection, oversized headers
- **Body inspection**: XSS and code injection patterns in POST data; the body is scanned in full and a request larger than `waf_body_inspection_limit` is rejected with 413 instead of being forwarded with an unscanned tail
- **File uploads**: in a well formed `multipart/form-data` body the part headers (file names included) and form fields are inspected, but not the content of uploaded files, so the WAF does not protect against a malicious file. Anything ambiguous is inspected whole. Raw binary bodies (not multipart) are still rejected
- **Recursive normalization**: double/triple URL encoding, HTML entities, null byte stripping

### Configuration keys not covered above
Top-level keys parsed from the config file (see `config/justserver.conf`): `bind_address`, `port`, `backlog`, `worker_threads`, `tls_enabled`, `tls_cert`, `tls_key`, `max_connections_per_ip`, `header_read_timeout_ms`, `request_body_timeout_ms`, `max_request_size`, `rate_limit_rps`, `rate_limit_burst`, `max_total_connections`, `max_memory_bytes`, `max_open_files`, `drop_uid`, `drop_gid`, `metrics_localhost_only` (default `true`), `server_header`, `document_root`, `index_file`, `chroot_enabled`, `fastcgi_enabled`, `fastcgi_socket`, `waf_enabled`, `log_level`, `access_log_enabled`, `access_log_path`, `access_log_format`, `access_log_max_size_mb`, `access_log_keep`, and the security-header keys `security_headers_enabled`, `csp_enabled`, `csp_value`, `hsts_enabled`, `hsts_value`, `xcto_enabled`, `xxss_enabled`, `xfo_enabled`, `xfo_value`, `referrer_policy_enabled`, `referrer_policy_value`.

The JWT, compression, upstream pool, microcache, tracing and anti-bot options are also read from the config file; see [Configuration](#configuration).

### JWT Edge Validation
- Validates JWT tokens at the edge (HS256, RS256, ES256)
- Rejects expired/invalid tokens before they reach backends
- Configurable issuer and audience requirements

### Reverse Proxy & Load Balancer
- Multi-backend HTTP proxy with timeouts and one retry of a stale pooled connection. When a member of an upstream group cannot be connected to, the request goes to the next one and that member is skipped for 10 seconds. There are no active health checks
- **Round-Robin**, **Least-Connections**, **EWMA** (fastest-right-now), **Consistent Hashing** (session affinity)
- Hop-by-hop header stripping, X-Forwarded-For injection

### LRU Microcache
- In-memory response cache with `stale-while-revalidate`
- Cache-Control header parsing (max-age, s-maxage, no-store)
- Configurable max entries and memory limits

### OpenTelemetry Tracing
- W3C `traceparent` header generation and propagation
- Compatible with Jaeger, Zipkin, and any W3C-compliant system

### Anti-Bot System
- **JA3/JA4 TLS fingerprinting** - passive detection of bots masquerading as browsers
- **Token Bucket rate limiter** - adaptive per-IP/session/fingerprint
- **JS Challenge** - browser verification page blocking scrapers
- **Proof-of-Work** - compute challenge for L7 DDoS mitigation
- **Tarpit** - 1 byte/sec response drip to exhaust scanner connection pools
- **GeoIP country filtering** - country blocking with MaxMind GeoLite2/GeoIP2 `.mmdb` databases

### WASM Plugin System
- **Experimental and disabled by default.** The interpreter is written in-tree and executes untrusted guest code, so treat it as the least mature subsystem here.
- Built-in sandboxed interpreter for a documented WebAssembly MVP subset; no Wasmtime/Wasmer runtime dependency
- Multi-value support: functions with several results (up to 1024 per type) and `block`/`loop`/`if` with type-index block types and parameters; stack shapes are checked at every block boundary. Exported hooks must still return at most one value
- Function bodies are type-checked at load time; module bytes are validated strictly: LEB128 width and unused bits checked, bounded section/vector counts, and a rejected module never reaches execution
- Exported hooks, in order: `on_request`, `on_auth`, `on_route` (before routing; non-zero ends the request with the plugin's response, and an `on_auth` denial defaults to 403), then `on_response`, and `on_log` after the request (return value ignored)
- Limits per hook call: 1,000,000 instructions, `wasm_timeout_ms` (default 100), call depth 128, 65536 operand stack values per frame; linear memory up to `wasm_max_memory_mb` (default 64), bounds-checked
- Every hook call starts from the module's initial memory and globals; use `kv_set` to keep state
- Each plugin is loaded once per CPU (at most 8) so workers do not queue on it; a plugin that fails to load stops the server
- `env`/`justserver` host imports for request/response data, logging, and the shared key-value store
- Supports integer and floating-point arithmetic with all number conversions, locals, function calls, structured control flow, and integer/float linear-memory loads and stores
- Host string reads use `(output_ptr, capacity) -> byte_length`; string writes use `(ptr, byte_length)`. Header operations take `(name_ptr, name_length, value_ptr, value_length)`.
- NaN results of floating-point arithmetic are always the canonical NaN
- Module-defined globals, one funcref table with `call_indirect`, sign extension, `memory.copy` and `memory.fill` are supported
- WASI, imported globals/tables/memory, start functions, passive segments and SIMD are not supported

Plugins are disabled by default. Configure `wasm_enabled = true`,
`wasm_plugin_dir`, `wasm_max_memory_mb`, and `wasm_timeout_ms` in
`config/justserver.conf` to load `.wasm` modules and run their exported hooks.

### Path Traversal Protection
- URI percent-decoding before validation
- Null byte rejection
- `..` sequence rejection
- `std::filesystem::canonical()` resolution (follows symlinks)
- Strict document root boundary validation
- Optional `chroot()` filesystem isolation
- Optional Landlock sandbox - `landlock = true` (default `false`, Linux 5.13+): after startup only the document roots, the config file and certificate paths stay readable and only the access log and ACME directories writable (raw syscalls, applied before seccomp). On a kernel without Landlock a warning is logged and the server continues; any other failure aborts startup

### Virtual Hosts & Routing
- **Virtual hosts** - `host example.com, www.example.com { ... }` blocks with their own `document_root` and `index_file`; matching is case-insensitive, ignores the port and supports `*.example.com` wildcards, with a declared default host for everything else
- **Location blocks** - exact (`=`), prefix and RE2 regex (`~`) matching, resolved in that order
- **Directives** - `root`, `redirect`, `deny`, `allow`/`deny` by IP and CIDR (IPv4 and IPv6), `error_page`, `basic_auth` (SHA-256 hashes only, constant-time compare), `rate_limit` (per IP, per location) and `try_files`
- **CORS** (host or location, off by default) - `cors_allow_origins` (exact `scheme://host[:port]` list or `*`), `cors_allow_methods`, `cors_allow_headers`, `cors_allow_credentials` (rejected together with `*`), `cors_max_age` (0-86400). A preflight (`OPTIONS` with `Origin` and `Access-Control-Request-Method`) is answered with `204` before `basic_auth`; other responses get `Access-Control-Allow-Origin` and `Vary: Origin` for an allowed origin. A location policy replaces the host policy. Only works with `host` blocks
- **Redirects and rewrites** - `return <301|302|303|307|308> <url>` and `rewrite <re2> <replacement> [last|redirect|permanent]` with `$1`..`$9`. Rewrites run on the canonical path and every result goes through the same path normalization again (`..` -> 400); `last` restarts location matching (at most 10 times, then 500), a replacement starting with `http(s)://` or the `redirect`/`permanent` flag answers 302/301. Captures are percent-encoded; for an internal rewrite a `?` in the replacement replaces the query, otherwise the original query is kept (redirects likewise). A rewrite result ending in `.php` is handed to FastCGI with the usual script containment check
- **`proxy_pass http[s]://<ipv4|localhost>:<port>[/prefix]`** - forward the location to one upstream (validated at load time; invalid -> config error, location denied). The upstream URI is `prefix` + canonical path (re-encoded) + query. Hop-by-hop headers are stripped; `X-Forwarded-For`/`X-Real-IP` (client IP), `X-Forwarded-Proto` and `X-Forwarded-Host` are set. `proxy_connect_timeout <ms>` (default 5000) and `proxy_read_timeout <ms>` (default 30000), both 1-600000. Responses above 64 MiB or malformed ones answer 502, an unreachable upstream 502, a timeout 504. With `https://` the upstream is reached over TLS 1.2+: `proxy_ssl_verify on|off` (default `on`; `off` accepts any certificate and is INSECURE), `proxy_ssl_ca <file>` (PEM CA bundle, default system paths), `proxy_ssl_server_name <name>` (SNI and verified name, default the `proxy_pass` host). A failed handshake or verification answers 502
- **Upstream keep-alive pool** - `proxy_pass` reuses idle upstream connections: `proxy_keepalive` (default 32 per upstream, 0-1024, `0` = `Connection: close` per request) and `proxy_keepalive_timeout` (seconds, default 60, 1-3600). Connections are probed for liveness before reuse, only idempotent methods use pooled connections, a stale connection is retried once on a fresh one, and a response is kept-alive only when its framing (`Content-Length`/chunked, no `Connection: close`, HTTP/1.1) is unambiguous. Global cap: 4096 idle connections
- **WebSocket proxying** - an `Upgrade: websocket` request on a `proxy_pass` location is checked by the router first (allow/deny, `basic_auth`, rate limits), then forwarded with `Upgrade`/`Connection: Upgrade`; only a valid `101` with `Upgrade: websocket` and `Sec-WebSocket-Accept` opens a bidirectional tunnel (other upstream 4xx/5xx statuses are passed through, invalid answers give 502, timeouts 504). Tunnels run outside the worker pool, limited by `proxy_websocket_max_tunnels` (default 1024, 0-100000, excess answers 503) and closed after `proxy_websocket_idle_timeout` seconds without traffic (default 3600, 1-86400) or on shutdown
- **`limit_req zone=<name>`** - per-key request rate limit using a global `limit_req_zone <name> key=<ip|header:Name|jwt_sub> rate=<N>r/s [burst=<M>]` (rate > 0 up to 1e6, burst 0-1000000, at most 64 zones). Up to `burst + 1` requests at once, then `rate` per second; excess -> 429. A missing header / Bearer token falls back to the client IP; `jwt_sub` reads the unverified `sub` claim (it only partitions the limit). Each zone tracks at most `limit_req_max_keys` keys (default 100000, 1-10000000, LRU eviction). A location naming an unknown zone is a config error and fails closed
- **`strict_sni_host`** (default `true`) - on TLS connections with SNI, a request whose Host (port dropped, case-insensitive) differs from the SNI and maps to another virtual host answers `421 Misdirected Request`
- **`limit_rate <bytes/sec>`** (0 = unlimited, up to 10 GiB/s) and **`limit_rate_after <bytes>`** - token-bucket pacing of the response body. Pacing waits only in the connection's own worker thread (never in the accept reactor) with writes of at most 16 KiB; the zero-copy `sendfile` path is not used once `host` blocks exist, so all location responses are paced
- **`limit_conn <N>`** (0 = off, max 100000) - at most N requests of one client IP are processed at the same time in this location; excess answers 503. A slot is held while the handler (static/FastCGI/proxy) produces the response; paced body sending and WebSocket tunnels after the upgrade are not counted
- **`proxy_cache on|off`** (default `off`) - shared in-memory LRU cache for FastCGI and proxy responses, bounded by the global `proxy_cache_max_bytes` (default 64 MiB, 0-1 TiB) and `proxy_cache_max_entries` (default 10000, 0-10000000); limits are fixed at startup. Key: method (`GET`/`HEAD`) + host + uri. Requests with `Authorization` or `Cookie` bypass the cache; responses are stored only with explicit freshness (`s-maxage` > `max-age` > `Expires`), never with `no-store`/`no-cache`/`private`, `Set-Cookie` or `Vary`
- **PROXY protocol** (global) - `proxy_protocol = false` by default; `proxy_protocol_trusted` is a comma-separated CIDR list. v1 (max 107 bytes, `TCP4`/`TCP6`/`UNKNOWN`) and v2 (max 536 bytes of addresses + TLVs, `TCP4`/`TCP6`/`UNSPEC`, `LOCAL`) are parsed strictly; connections from untrusted peers or with a missing/invalid header are closed. The real client address is used for DDoS limits, logs, `X-Forwarded-For` and rate limiting
- Invalid values for these directives (CRLF/control characters or spaces in a `return`/`redirect`/`rewrite` target, bad regex, unknown `$N`, out-of-range numbers, `*` with credentials) are configuration errors: they are logged, collected in `Config::config_errors`, and the affected location fails closed (403)
- **`include <glob>`** - split the configuration across files; the flat key/value syntax keeps working unchanged

### Operations
- **Access log** - `combined` (NCSA) or one-line `json`, written to a file or stdout, with size-based rotation and `reopen()` on `SIGHUP` for external logrotate; every field is escaped, so a hostile `User-Agent` cannot forge a log line. Query-parameter values in the URI and `Referer` are logged as `[REDACTED]` (names are kept)
- **systemd integration** - without libsystemd: `READY=1` after startup, `RELOADING=1`/`READY=1` around `SIGHUP`, `STOPPING=1` on shutdown and `WATCHDOG=1` every `WATCHDOG_USEC/2` to `$NOTIFY_SOCKET` (path or abstract `@name`); the shipped unit uses `Type=notify` and `WatchdogSec=30s`
- **Zero-downtime restart** - systemd socket activation (`LISTEN_FDS`/`LISTEN_PID`): with `deploy/justserver.socket` enabled (`systemctl enable --now justserver.socket`, `ListenStream` must match `bind_address:port`) systemd owns the listening socket, so `systemctl restart justserver` (e.g. after installing a new binary) only drains and replaces the process while new connections wait in the socket backlog. One IPv4 TCP listener is supported
- **Graceful shutdown** - `SIGTERM`/`SIGINT` closes the listener, drains in-flight requests for up to `shutdown_grace_period_ms`, then exits; a second signal exits immediately
- **Health endpoints** - `/healthz` (liveness) and `/readyz` (503 while draining), controlled by `health_endpoints_enabled`
- **Precompressed static files** - with `precompressed_static = true` (default `false`) a sibling `file.br` / `file.gz` is served with `Content-Encoding` and `Vary: Accept-Encoding` when the client accepts it
- **Config check** - `justserver -t -c <path>` validates the configuration and exits without binding anything
- **Deployment** - hardened `systemd` unit, logrotate snippet and a multi-stage `Dockerfile` live in `deploy/`

### Admin API & per-vhost metrics

- `admin_listen` (default empty = disabled): separate listener, loopback (`127.0.0.1:9091`, `[::1]:9091`) or `unix:/path` only.
- `admin_token` (required when enabled, 16..256 bytes, compared in constant time): `Authorization: Bearer <token>`.
- `GET /status` (version, uptime, active connections), `POST /cache/purge`, `POST /reload` (same flag as SIGHUP).
- `/metrics` exposes `justserver_vhost_responses_total` and `justserver_vhost_request_duration_ms` with `vhost`/`location` labels taken only from the configuration (unknown hosts go to `vhost="_other"`, at most 1024 series). Grafana dashboard: `deploy/grafana/justserver.json`.
- systemd socket activation accepts several fds (IPv4/IPv6 TCP and a UDP socket for HTTP/3), see `deploy/justserver.socket`.

### FastCGI (PHP Support)
- Unix socket communication with php-fpm
- Full CGI environment variable forwarding
- Request body streaming
- CGI header parsing (Status, Content-Type, etc.)
- Zero use of `system()` or `exec()` - only socket communication

## Building

### Requirements
- Linux (kernel 5.10+ for io_uring)
- [Clang 23](https://github.com/llvm/llvm-project/releases/tag/llvmorg-23.1.0) (zero warnings policy: `-Wall -Wextra -Wpedantic -Werror`)
- libstdc++ from GCC 12 or newer (`<expected>`)
- CMake 3.20+
- OpenSSL 3.x, zlib, RE2, liburing, Brotli, Zstd, libmaxminddb, GnuTLS, ngtcp2 (with `ngtcp2_crypto_gnutls`), nghttp3; CI builds ngtcp2 1.9.1 and nghttp3 1.9.0 from source

### Build Steps

```bash
# Install dependencies (Debian/Ubuntu)
sudo apt install cmake libssl-dev libre2-dev liburing-dev \
  libbrotli-dev libzstd-dev libmaxminddb-dev pkg-config zlib1g-dev \
  libgnutls28-dev libnghttp3-dev libngtcp2-dev libngtcp2-crypto-gnutls-dev
# Older releases ship an ngtcp2 that is too old to compile HTTP/3: build it
# from source as in .github/actions/setup-dependencies/action.yml

# Install Clang 23 (https://github.com/llvm/llvm-project/releases/tag/llvmorg-23.1.0)
wget -q "https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.0/LLVM-23.1.0-Linux-X64.tar.xz"
tar xf LLVM-23.1.0-Linux-X64.tar.xz
export PATH="$PWD/LLVM-23.1.0-Linux-X64/bin:$PATH"

# Build
cmake -S . -B build -DCMAKE_CXX_COMPILER=clang++-23 -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_TESTS=OFF -DBUILD_FUZZ=OFF
cmake --build build --parallel "$(nproc)"
```

The build refuses any compiler other than Clang 23+; the CI workflows pin
`clang++-23` and verify the version before configuring.

Optimized configurations (`Release`, `RelWithDebInfo`, `MinSizeRel`) additionally
enable `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, PIE and
`-Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack`; every flag is feature-tested, and
the whole block is skipped for sanitizer, coverage and fuzzing builds.

### Testing

```bash
# Unit tests with AddressSanitizer + UBSan
cmake -S . -B build-test -DCMAKE_CXX_COMPILER=clang++-23 -DCMAKE_BUILD_TYPE=Debug \
  -DBUILD_TESTS=ON -DBUILD_FUZZ=OFF -DSANITIZE=ON
cmake --build build-test --target justserver_tests --parallel "$(nproc)"
ctest --test-dir build-test --output-on-failure

# ThreadSanitizer (data races in reload, logging and the plugin manager)
cmake -S . -B build-tsan -DCMAKE_CXX_COMPILER=clang++-23 -DCMAKE_BUILD_TYPE=Debug \
  -DBUILD_TESTS=ON -DBUILD_FUZZ=OFF -DSANITIZE_THREAD=ON
cmake --build build-tsan --target justserver_tests --parallel "$(nproc)"
TSAN_OPTIONS=halt_on_error=1 ctest --test-dir build-tsan --output-on-failure

# Coverage report (configure, build, run, text summary + HTML in build-cov/)
./scripts/coverage.sh
```

`SANITIZE` and `SANITIZE_THREAD` are mutually exclusive. All three
configurations run on every push and pull request, and the coverage job fails
the build when line coverage drops below `MIN_LINE_COVERAGE` (55%).

`scripts/coverage.sh` mirrors the CI coverage job: it configures with
`-DCOVERAGE=ON`, runs the tests under `LLVM_PROFILE_FILE` and writes
`build-cov/coverage-summary.txt` plus a browsable `build-cov/coverage-html/`.
`llvm-profdata` and `llvm-cov` are taken from the directory next to the pinned
`clang++-23` (on Debian/Ubuntu they are installed as `llvm-*-23`, so calling
them by their plain name usually fails). Current totals: 61% of regions and
64% of lines; the uncovered part is mostly `proxy` and `acme_client`, which
need a live backend or a CA.

The ACME client has an end-to-end test against [Pebble](https://github.com/letsencrypt/pebble),
Let's Encrypt's test CA. It needs no privileges or network access:

```bash
# in a Pebble checkout
go build -o bin/ ./cmd/pebble ./cmd/pebble-challtestsrv
# in JustServer
python3 tests/acme/run_pebble_test.py build/justserver <pebble>/bin/pebble <pebble>/bin/pebble-challtestsrv
```

### Benchmarks

```bash
# Load test against a running instance
./scripts/benchmark.sh 127.0.0.1 8080

# Head-to-head comparison with nginx (same document root, workers and load)
./scripts/benchmark_vs_nginx.sh 30s 100 4
```

The comparison script needs `wrk` and `nginx` installed and a Release build in
`./build`; it starts each server in turn on its own port and prints a
requests/sec summary.

```bash
# Soak test: sustained load with RSS and file-descriptor sampling
./scripts/soak.sh 24h http://127.0.0.1:8080/ 100
```

`scripts/soak.sh` records RSS and open file descriptors into a CSV and exits
non-zero when memory growth crosses the configured threshold.

### WebAssembly specification tests

```bash
git clone --depth 1 --branch wg-2.0 https://github.com/WebAssembly/spec.git /tmp/wasm-spec
cmake --build build --target wasm_spec_runner
python3 tests/spec/run_spec_tests.py /tmp/wasm-spec/test/core build/wasm_spec_runner  # needs wabt
```

Floating-point arithmetic, most conversions, imported globals/tables/memory and
reference types are outside the supported subset; tests that need them are
reported as skipped. Call depth (128) and table size are deliberately limited.

### Fuzzing

```bash
# Build every libFuzzer target (ASan + UBSan are always on for fuzzing)
cmake -S . -B build-fuzz -DCMAKE_CXX_COMPILER=clang++-23 \
  -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTS=OFF -DBUILD_FUZZ=ON
cmake --build build-fuzz --parallel "$(nproc)"

# Regenerate the WebAssembly seed corpus (hand-written modules, no toolchain needed)
python3 fuzz/corpus/generate_wasm_corpus.py

# Run the WASM fuzzer with the seed corpus and the opcode dictionary
./build-fuzz/fuzz_wasm -max_total_time=120 -max_len=16384 \
  -dict=fuzz/wasm.dict fuzz/corpus/wasm
```

Targets: `fuzz_wasm`, `fuzz_http_parser`, `fuzz_http_parser_diff`, `fuzz_http2`, `fuzz_http3`, `fuzz_waf`, `fuzz_jwt`, `fuzz_fastcgi`, `fuzz_websocket`, `fuzz_grpc`, `fuzz_proxy_protocol`, `fuzz_upstream_response`, `fuzz_config`, `fuzz_mmdb`, `fuzz_acme`, `fuzz_compression`, `fuzz_access_log`, `fuzz_multipart`.
`fuzz_http_parser_diff` compares `HttpParser` against a strict in-harness RFC 9112 reference parser and aborts on any request one accepts and the other rejects. `fuzz_http3` also feeds decrypted HTTP/3 streams straight into nghttp3 with the production callbacks.
Seed corpora live in `fuzz/corpus/<target>/` and dictionaries in `fuzz/<target>.dict`; both are picked up automatically by the CI workflows.

`fuzz_wasm_diff` compares the WebAssembly interpreter with Wasmtime on
generated programs. It is built only when the Wasmtime C API is supplied:
`-DWASMTIME_DIR=/path/to/wasmtime-<version>-x86_64-linux-c-api`. The
`WASM differential fuzz` workflow runs it on changes to the interpreter and
weekly.

### Performance regression check

```bash
# Compare the current tree against another checkout (e.g. the base branch)
scripts/perf_check.sh /path/to/base-checkout .
```

The script builds `bench/bench_micro.cpp` (HTTP/1 parsing, gRPC framing, WebSocket frames) against both trees with Release flags, runs them alternately and exits with 1 if any case is more than `PERF_THRESHOLD_PCT` (default 15) percent slower. CI runs it on every pull request (`.github/workflows/perf.yml`).

### Build with mold linker (faster linking)

```bash
sudo apt install mold
cmake -S . -B build -DCMAKE_CXX_COMPILER=clang++-23 -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel "$(nproc)"
```

## Usage

### Five-minute local quick start

After the Release build below, generate a local-only self-signed certificate
and start JustServer on `127.0.0.1:8443`:

```bash
./scripts/quickstart.sh
# In another terminal:
curl --http1.1 --insecure --resolve localhost:8443:127.0.0.1 https://localhost:8443/
```

The script uses `config/quickstart.conf`, serves `www/`, and keeps its private
key under the git-ignored `build/quickstart-certs/` directory. This certificate
is only for local testing. See [`docs/QUICKSTART.md`](docs/QUICKSTART.md) for
build prerequisites, config validation, cleartext testing and deployment
notes.

```bash
# Basic usage (serves from /var/www/html on port 8443)
./justserver

# Custom document root and port, no TLS
./justserver -d ./www -p 8080 --no-tls

# With config file
./justserver -c /etc/justserver/justserver.conf

# All options
./justserver -h
```

### Command Line Options

| Option | Description | Default |
|--------|-------------|---------|
| `-c <path>` | Config file path | `/etc/justserver/justserver.conf` |
| `-p <port>` | Listen port | `8443` |
| `-d <path>` | Document root | `/var/www/html` |
| `-w <count>` | Worker threads | CPU core count |
| `--no-tls` | Disable TLS | TLS enabled |
| `--no-waf` | Disable WAF | WAF enabled |
| `--no-fcgi` | Disable FastCGI | FastCGI enabled |
| `-t`, `--test-config` | Validate the configuration and exit | - |

### Generate Self-Signed TLS Certificate

```bash
openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem \
  -days 365 -nodes -subj '/CN=localhost'
```

## Test Pages

The `www/` directory contains test pages:

| File | Description |
|------|-------------|
| `index.html` | Welcome page with server feature overview |
| `test_html_js.html` | HTML + JS tests (DOM, Canvas, Fetch, Workers, Storage) |
| `test_interactive.html` | Interactive JS app (Todo, JSON validator, benchmarks, crypto) |
| `test_css_js.html` | CSS + JS animation tests (particles, waves, matrix, starfield) |
| `test_php.php` | PHP + JS integration test (requires php-fpm) |
| `test_api.php` | REST API endpoint test (requires php-fpm) |

## Configuration

See `config/justserver.conf` for all configuration options.

JWT validation (`jwt_secret`/`jwt_public_key` and `auth_jwt on`), compression,
named upstream pools (`upstream` plus `proxy_pass http://<name>/prefix`),
tracing, anti-bot controls and per-location microcache are configurable. These
optional edge features remain disabled by default; microcache bypasses requests
with `Authorization` or `Cookie` and does not store responses with `Set-Cookie`,
`Vary`, `private`, `no-cache`, `no-store` or `max-age=0`. Compression can expose
BREACH-style risks for responses mixing secrets and attacker-controlled data.
Anti-bot challenge modes may break API clients and should be enabled selectively.

WASM plugins are experimental and disabled by default. Do not treat the current
interpreter, host ABI or sandbox as a stable production-isolation or plugin
compatibility boundary; enable only trusted, reviewed plugins.

GeoIP filtering is opt-in. Set `antibot_geoip_enabled = true`, provide
`antibot_geoip_database` with a MaxMind Country or City `.mmdb` file, and list
ISO 3166-1 alpha-2 codes in `antibot_blocked_countries` separated by commas.

## Documentation

| Document | Contents |
|----------|----------|
| [`docs/QUICKSTART.md`](docs/QUICKSTART.md) | Build prerequisites and a five-minute local start |
| [`deploy/README.md`](deploy/README.md) | systemd, logrotate and Docker deployment |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Vulnerability reporting policy |
| [`docs/CHANGELOG.md`](docs/CHANGELOG.md) | Release history (Keep a Changelog / SemVer) |
| [`docs/AGENTS.md`](docs/AGENTS.md) | Contribution rules for AI coding agents and humans |
| `docs/justserver.8` | Man page (`man ./docs/justserver.8`) |
| [`config/justserver.conf`](config/justserver.conf) | Documented sample configuration |

## Project Structure

Every module is a `include/<area>/<name>.hpp` + `src/<area>/<name>.cpp` pair
in `namespace js`, and headers are included with the area prefix
(`#include "http/http_parser.hpp"`). `src/main.cpp` holds only the CLI and
signal handling; everything else is linked into the `justserver_core` static
library.

```
.
├── CMakeLists.txt          # Build system (Clang 23+, -Werror, sanitizer/coverage options)
├── config/justserver.conf  # Documented sample configuration
├── include/ + src/         # Mirrored trees, one .hpp/.cpp pair per module
│   ├── core/         server, worker, config, router, logger, access_log,
│   │                 metrics, tracing, unicode, arena_allocator (header-only)
│   ├── net/          stream, io_uring_loop, tls_context, http_client,
│   │                 proxy, load_balancer, fastcgi_client
│   ├── http/         http_parser, http2, http3, websocket, grpc_handler,
│   │                 compression, cache, file_handler
│   ├── security/     waf, ddos_guard, anti_bot, jwt_validator,
│   │                 acme_client, mmdb_reader
│   └── plugins/      wasm_interpreter, wasm_plugin (experimental)
├── src/main.cpp            # CLI parsing and signal handling only
├── deploy/                 # systemd service + socket units, logrotate, Dockerfile
├── docs/                   # Quick start, security policy, changelog, agent rules, man page
├── bench/                  # micro benchmarks used by scripts/perf_check.sh
├── tests/                  # Unit and end-to-end tests (tiny in-repo framework)
├── fuzz/                   # libFuzzer targets, seed corpora and dictionaries
├── scripts/                # Load, chaos, soak and nginx comparison benchmarks
└── www/                    # Sample static content and test pages
```

## Security Design

- **No `system()` / `exec()` calls** - the server never spawns shell processes
- **Memory-safe C++23** - `std::string_view`, `std::span`, `std::filesystem`, RAII
- **Compiled with `-Werror`** - all warnings are errors
- **SIGPIPE ignored** - no crashes from client disconnects
- **`SOCK_CLOEXEC`** - file descriptors don't leak to child processes
- **`chroot()` support** - filesystem isolation when running as root
- **Bounded protocol state** - HPACK dynamic table capped at the advertised 4 KiB, HTTP/2 input buffering capped at one incomplete frame, HTTP/3 request bodies bounded per connection and process-wide
- **Bounded defensive state** - anti-bot rate-limit buckets and PoW challenges expire and are evicted; the global connection limit is admitted atomically
- **No escape from the document root** - the directory index is re-canonicalised and re-checked after it is appended, for both the regular and the `sendfile` path
- **Bounded backends** - FastCGI uses connect and whole-response deadlines, and parses the CGI `Status` without throwing
- **HTTPS-only ACME** - the directory URL and every URL returned by the CA must be `https://` (a loopback exception exists for tests only)

## License

Copyright (c) 2026 Ruslan Semchenko. All rights reserved.

Project in active development so don't use this please DON`T USE.
