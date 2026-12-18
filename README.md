# JustServer (JS)

A high-performance C++20 web server for Linux with built-in security: DDoS protection, Web Application Firewall (WAF), TLS 1.3, and Path Traversal prevention.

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
- **mTLS support** (New) - mutual TLS for service mesh communication

### Automatic Let's Encrypt
- Optional built-in ACME v2 client with ES256 account signing and HTTP-01 validation
- The server listens on TCP port 80 for `/.well-known/acme-challenge/*` while ACME is enabled
- One certificate is issued for all configured DNS names and renewed before expiry; TLS contexts reload after renewal
- Configure `acme_enabled`, `acme_email`, `acme_domains`, and optionally `acme_storage`, `acme_use_staging`, and `acme_directory_url`
- Public DNS for every configured name must point to the server, inbound TCP port 80 must be reachable, and the process must be able to bind it and write the ACME storage directory
- ACME is disabled by default; enabling it without a reachable port 80 listener prevents server startup

### HTTP/3
- Optional HTTP/3 over QUIC (UDP), disabled by default
- Set `http3_enabled = true`; `http3_port = 0` uses the main listener port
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
- **Recursive normalization**: double/triple URL encoding, HTML entities, null byte stripping

### JWT Edge Validation
- Validates JWT tokens at the edge (HS256, RS256, ES256)
- Rejects expired/invalid tokens before they reach backends
- Configurable issuer and audience requirements

### Reverse Proxy & Load Balancer
- Multi-backend HTTP proxy with retry, timeout, health checks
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
- Module bytes are validated strictly: canonical LEB128 only, bounded section/vector counts, and a rejected module never reaches execution
- Exported hooks: `on_request`, `on_response`, `on_route`, `on_auth`, `on_log`
- Linear-memory limits, bounds-checked memory access, call-depth limit, and per-hook instruction/time budgets
- `env`/`justserver` host imports for request/response data, logging, and the shared key-value store
- Supports integer arithmetic, locals, function calls, structured control flow, and integer/float linear-memory loads and stores
- Host string reads use `(output_ptr, capacity) -> byte_length`; string writes use `(ptr, byte_length)`. Header operations take `(name_ptr, name_length, value_ptr, value_length)`.
- WASI, tables/references, globals, start functions, floating-point arithmetic, SIMD, and multi-value are not supported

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

### Virtual Hosts & Routing
- **Virtual hosts** - `host example.com, www.example.com { ... }` blocks with their own `document_root` and `index_file`; matching is case-insensitive, ignores the port and supports `*.example.com` wildcards, with a declared default host for everything else
- **Location blocks** - exact (`=`), prefix and RE2 regex (`~`) matching, resolved in that order
- **Directives** - `root`, `redirect`, `deny`, `allow`/`deny` by IP and CIDR (IPv4 and IPv6), `error_page`, `basic_auth` (SHA-256 hashes only, constant-time compare), `rate_limit` (per IP, per location) and `try_files`
- **`include <glob>`** - split the configuration across files; the flat key/value syntax keeps working unchanged

### Operations
- **Access log** - `combined` (NCSA) or one-line `json`, written to a file or stdout, with size-based rotation and `reopen()` on `SIGHUP` for external logrotate; every field is escaped, so a hostile `User-Agent` cannot forge a log line
- **Graceful shutdown** - `SIGTERM`/`SIGINT` closes the listener, drains in-flight requests for up to `shutdown_grace_period_ms`, then exits; a second signal exits immediately
- **Health endpoints** - `/healthz` (liveness) and `/readyz` (503 while draining), controlled by `health_endpoints_enabled`
- **Config check** - `justserver -t -c <path>` validates the configuration and exits without binding anything
- **Deployment** - hardened `systemd` unit, logrotate snippet and a multi-stage `Dockerfile` live in `deploy/`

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
- CMake 3.20+
- OpenSSL 3.x, RE2, liburing, Brotli, Zstd, libmaxminddb

### Build Steps

```bash
# Install dependencies (Debian/Ubuntu)
sudo apt install cmake libssl-dev libre2-dev liburing-dev \
  libbrotli-dev libzstd-dev libmaxminddb-dev pkg-config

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

Targets: `fuzz_wasm`, `fuzz_http_parser`, `fuzz_http2`, `fuzz_http3`, `fuzz_waf`, `fuzz_jwt`, `fuzz_fastcgi`.
Seed corpora live in `fuzz/corpus/<target>/` and dictionaries in `fuzz/<target>.dict`; both are picked up automatically by the CI workflows.

### Build with mold linker (faster linking)

```bash
sudo apt install mold
cmake -S . -B build -DCMAKE_CXX_COMPILER=clang++-23 -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel "$(nproc)"
```

## Usage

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

GeoIP filtering is opt-in. Set `antibot_geoip_enabled = true`, provide
`antibot_geoip_database` with a MaxMind Country or City `.mmdb` file, and list
ISO 3166-1 alpha-2 codes in `antibot_blocked_countries` separated by commas.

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
├── deploy/                 # systemd unit, logrotate snippet, Dockerfile
├── SECURITY.md             # Vulnerability reporting policy
├── CHANGELOG.md            # Keep a Changelog / SemVer history
├── tests/                  # Unit and end-to-end tests (tiny in-repo framework)
├── fuzz/                   # libFuzzer targets, seed corpora and dictionaries
├── scripts/                # Load, chaos, soak and nginx comparison benchmarks
└── www/                    # Sample static content and test pages
```

## Security Design

- **No `system()` / `exec()` calls** - the server never spawns shell processes
- **Memory-safe C++20** - `std::string_view`, `std::span`, `std::filesystem`, RAII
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

Project in active development so dont use this please DONT USE.
