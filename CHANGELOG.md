# Changelog

All notable changes to JustServer are recorded here. This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The repository has no tagged release yet; the entries below summarize recent development history from Git.

## [Unreleased]

### Added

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
