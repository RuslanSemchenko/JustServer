# JustServer quick start

This guide builds and runs a local HTTPS server from a source checkout. The
quickstart binds only to `127.0.0.1`; its self-signed certificate is for local
testing and must not be used as a public production certificate.

## Build

Install the system dependencies listed in the repository README and use
Clang 23. From the project root:

```bash
cmake -S . -B build -DCMAKE_CXX_COMPILER=clang++-23 \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=OFF -DBUILD_FUZZ=OFF
cmake --build build --parallel "$(nproc)"
```

## Start locally

```bash
./scripts/quickstart.sh
```

The script creates a one-year self-signed certificate under
`build/quickstart-certs/` (the build directory is git-ignored), then runs the
server with `config/quickstart.conf` and serves `www/` on
`https://127.0.0.1:8443`. Stop it with `Ctrl-C`. In another terminal, verify
the response:

```bash
# In another terminal, confirm the generated certificate and config:
./build/justserver -c config/quickstart.conf --test-config
curl --http1.1 --insecure --resolve localhost:8443:127.0.0.1 https://localhost:8443/
```

For a quick cleartext test without generating a certificate, use the built-in
CLI switch and a non-privileged port:

```bash
./build/justserver -d ./www -p 8080 --no-tls
curl http://127.0.0.1:8080/
```

`--no-tls` is for local testing only. The sample config listens on loopback;
change `bind_address`, certificate paths and `document_root` deliberately when
preparing a deployment. See `config/justserver.conf` for all supported options
and [`README.md`](../README.md) for build and test instructions.

## Optional edge features

JWT, response compression, tracing, anti-bot controls and microcache are off
by default. Configure their global settings in `config/justserver.conf`, then
enable location-specific behavior where applicable:

```conf
jwt_secret = <secret-from-a-secret-manager>
compression_enabled = true
compression_algorithms = zstd, br, gzip
tracing_enabled = true

upstream api algorithm=round_robin server=127.0.0.1:9000 server=127.0.0.1:9001
host localhost {
    location /api {
        auth_jwt on
        proxy_pass http://api/v1
        microcache on
    }
}
```

Use a high-entropy JWT secret of at least 16 bytes or a PEM public key; never
commit secret material. `auth_jwt on` without a valid configured key or a
`proxy_pass` naming an unknown upstream makes the affected configuration fail
closed. Microcache is limited to proxy/FastCGI locations, bypasses requests
with `Authorization` or `Cookie`, and does not store responses with
`Set-Cookie`, `Vary`, `private`, `no-cache`, `no-store` or `max-age=0`.

Compression can create BREACH-style risks when secret and attacker-controlled
data share a response. Avoid enabling it for those response types or disable
compression there. Anti-bot JS/PoW challenges can break API clients and should
only be enabled for locations where browser challenge behavior is appropriate.
Anti-bot settings are initialized at server startup and require a restart to
change; they are not updated by SIGHUP. The microcache's capacity and TTL cap
are also fixed when the server starts, so restart after changing those limits.

WASM plugins are experimental. Keep `wasm_enabled = false` unless you control
and have reviewed every plugin; the interpreter, host ABI and sandbox must not
be treated as a stable production-isolation or compatibility boundary.