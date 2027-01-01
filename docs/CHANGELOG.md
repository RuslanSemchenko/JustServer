# Changelog

All notable changes to JustServer are recorded here. This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The first tagged release is 0.0.1.

## [Unreleased]

### Added

- WebAssembly floating-point instructions, number conversions and saturating truncation, so plugins using `float` or `double` load and run.
- `acme_ca_file` to trust a private ACME CA and `acme_http_port` for an HTTP-01 listener behind a port forward.
- ACME integration test against Pebble (`tests/acme/run_pebble_test.py`, `ACME` workflow).
- HTTP/2 conformance run with h2spec (`scripts/h2spec.sh`, `h2spec` workflow).
- Reverse proxy end-to-end test with live backends (`tests/proxy/run_proxy_test.py`, `Proxy` workflow).
- The differential WebAssembly fuzzer runs in CI (`WASM differential fuzz` workflow).
- WebAssembly function bodies are type-checked when a module is loaded; spec testsuite runner and a differential fuzzer against Wasmtime.

### Changed

- Building the server needs libstdc++ from GCC 12 or newer. The ACME client reports request errors with `std::expected`, so a signing or nonce failure is logged with its own cause.

### Fixed

- WebSocket over HTTP/2 to an `https://` backend was sent without TLS, including the request headers (cookies and `Authorization`). The location's TLS settings are now applied, as they are for HTTP/1.1.
- An unreachable member of an `upstream` group kept receiving its share of requests and answered 502. The request now goes to the next member, and the unreachable one is skipped for 10 seconds.
- `multipart/form-data` uploads of binary files were rejected by the WAF. The content of uploaded files is no longer inspected; form fields, part headers and file names still are.
- The WAF answered 403 to any request body with a line break, which included multi-line form fields, formatted JSON and every `multipart/form-data` upload. The CRLF injection rule now applies to the path and query only.
- HTTP/2 was unusable with common clients: HPACK Huffman decoding rejected codes crossing an octet boundary, had a wrong code for `{` and dropped part of the long codes.
- HTTP/2 requests whose `content-length` disagrees with the DATA received, and streams that depend on themselves, are reset.
- ACME requests rejected with `badNonce` are signed again with a fresh nonce instead of failing the order.

## [0.0.1] - 2026-12-23

### Added

- Optional encryption of the ACME account key at rest (`acme_account_key_secret` or `JUSTSERVER_ACME_KEY_SECRET`); existing plaintext keys are converted on start.
- WebAssembly multi-value support in the built-in interpreter: multiple function results, type-index block types and block parameters, with strict load-time and run-time validation of block types, result counts and stack shapes.
- Upstream keep-alive connection pool for `proxy_pass` (`proxy_keepalive`, `proxy_keepalive_timeout`) with liveness checks and a single retry on stale connections.
- WebSocket proxying on `proxy_pass` locations through bounded tunnel threads (`proxy_websocket_max_tunnels`, `proxy_websocket_idle_timeout`), after router access control.
- `Alt-Svc` header advertising HTTP/3 (`http3_alt_svc`, `http3_alt_svc_max_age`).
- `fuzz_upstream_response` libFuzzer target for upstream response framing and parsing.
- Virtual hosts and location blocks: `host` / `location` configuration blocks with exact, prefix and regex matching, `root`, `redirect`, `deny`, IP and CIDR rules, `error_page`, `basic_auth`, per-location rate limiting and `try_files`, plus `include <glob>`; the flat key/value configuration keeps working unchanged.
- End-to-end tests over real loopback sockets for plaintext HTTP/1.1, TLS 1.3, HTTP/2 over ALPN, graceful shutdown and the health endpoints.
- Access log with `combined` and `json` formats, size-based rotation, `SIGHUP` reopen and full escaping of untrusted fields.
- Graceful shutdown: the listener closes first and in-flight requests drain for up to `shutdown_grace_period_ms`; a second signal exits immediately.
- Built-in `/healthz` and `/readyz` endpoints and a `-t` / `--test-config` configuration check.
- Deployment assets: hardened `systemd` unit, logrotate snippet, multi-stage `Dockerfile`, `SECURITY.md` and `scripts/soak.sh`.
- QUIC fuzz harness that drives a real in-process handshake through `QuicDispatcher` (coverage 412 -> 2093 edges), plus an HTTP/3 seed corpus and dictionary.
- Release hardening flags (stack protector, `_FORTIFY_SOURCE`, PIE, full RELRO, non-executable stack), a blocking coverage gate and a `clang-tidy` job.

### Security

- Fix four HTTP/3 defects that made the server unable to accept any QUIC connection and allowed a remote assertion failure: missing mandatory ngtcp2 callbacks, packets written after a failed `ngtcp2_conn_read_pkt`, a wrong wire long-form bit check and a wrong peer connection ID.
- Parse every numeric configuration key with range-checked `std::from_chars`: out-of-range values no longer wrap silently and malformed values no longer throw.
- Pin GitHub Actions by commit SHA, verify the LLVM archive checksum and clone ngtcp2/nghttp3 at fixed tags.
- Bound the HPACK dynamic table and HTTP/2 input buffering, added an aggregate HTTP/3 request-body budget, and limited HTTP/1.1 header sections; reject request bodies that cannot be fully inspected by the WAF.
- Re-check directory index paths against the document root, add FastCGI deadlines and non-throwing status parsing, and evict stale anti-bot state.
- Make global connection-limit admission atomic, create listeners before applying the sandbox, clear supplementary groups during privilege changes, and load the complete TLS certificate chain.
- Require HTTPS for ACME and bound WASM frame allocations.
- Sanitize log messages to prevent log forging and terminal control-sequence injection.

### Fixed

- Latency histogram buckets were incremented for every matching bound and then accumulated again while rendering, so `/metrics` counted each request several times.

### Changed

- Reorganized sources into `core`, `net`, `http`, `security`, and `plugins`, and decomposed large modules into smaller implementation files.
- Pin Clang 23 in CI; add ThreadSanitizer and coverage jobs, plus automated libFuzzer smoke runs.
- Increase the configured manual fuzzing time budget.

### Fixed

- Fix issues identified by Clang-Tidy and PVS-Studio static analysis.
- Expose `clang++-23` consistently in CI after the LLVM toolchain installation.
