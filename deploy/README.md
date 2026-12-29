# JustServer deployment

These examples assume Linux, systemd, and a build from the repository root. Replace the sample TLS paths with certificates provisioned for your deployment; never put private keys in the repository or container image.

## Build and install

Build the Release binary using the repository's required Clang 23 toolchain:

```bash
cmake -S . -B build -DCMAKE_CXX_COMPILER=clang++-23 -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=OFF -DBUILD_FUZZ=OFF
cmake --build build --parallel "$(nproc)"
```

Create the service identity and directories, then install the binary and sample configuration:

```bash
sudo groupadd --system justserver
sudo useradd --system --gid justserver --home-dir /var/lib/justserver --create-home --shell /usr/sbin/nologin justserver
sudo install -D -o root -g root -m 0755 build/justserver /usr/local/bin/justserver
sudo install -D -o root -g root -m 0640 config/justserver.conf /etc/justserver/justserver.conf
sudo install -d -o justserver -g justserver -m 0750 /etc/justserver/acme /var/log/justserver
```

The sample configuration enables TLS and expects `/etc/justserver/cert.pem` and `/etc/justserver/key.pem`. Provision them securely and make them readable by `justserver` (for example, `root:justserver` with mode `0640`). ACME is disabled by default; if enabled, its configured storage directory must be writable by the service account. The unit grants `CAP_NET_BIND_SERVICE` for listeners such as ACME's port 80; the default application port is 8443.

## Install and start the systemd unit

```bash
sudo install -o root -g root -m 0644 deploy/justserver.service /etc/systemd/system/justserver.service
sudo install -o root -g root -m 0644 deploy/justserver.logrotate /etc/logrotate.d/justserver
sudo systemctl daemon-reload
sudo systemctl enable --now justserver
sudo systemctl status justserver
sudo journalctl -u justserver -f
```

`SIGTERM` is handled as a graceful stop; the unit allows up to 60 seconds for worker threads to finish. `systemctl reload justserver` sends SIGHUP and requests a configuration reload.

## Logs and health checks

The main JustServer logger writes to standard error, which systemd captures in the journal. The optional access log is disabled by default; enable it in `/etc/justserver/justserver.conf` and set a writable path to have logrotate rotate it:

```ini
access_log_enabled = true
access_log_path = /var/log/justserver/access.log
```

After installing the logrotate rule, SIGHUP (`systemctl reload justserver`) reopens the configured access log. Error messages continue to go to stderr/journal; there is no separate built-in error-log file, though the rule can also rotate error logs written there by an external logging setup.

The server provides `/healthz` and `/readyz` endpoints by default. For a host liveness check, query the TLS endpoint (the sample config listens on 8443):

```bash
curl --fail --insecure https://127.0.0.1:8443/healthz
```

The Docker image `HEALTHCHECK` probes `/healthz` over HTTPS first, then HTTP for a configuration with TLS disabled. `/healthz` is a liveness check; use `/readyz` when a readiness check is needed.

## Docker

Build the image from the repository root:

```bash
docker build -f deploy/Dockerfile -t justserver:local .
```

The image includes a sample configuration, but its default TLS certificate and key are not included. Mount a deployment configuration and certificates readably by UID/GID 10001, or use a reviewed configuration with TLS intentionally disabled. For example, with a prepared config and cert/key files:

```bash
docker run --name justserver --restart unless-stopped \
  -p 8443:8443/tcp -p 8443:8443/udp \
  -v /etc/justserver/justserver.conf:/etc/justserver/justserver.conf:ro \
  -v /etc/justserver/cert.pem:/etc/justserver/cert.pem:ro \
  -v /etc/justserver/key.pem:/etc/justserver/key.pem:ro \
  justserver:local
```

Verify container state with `docker inspect --format='{{.State.Health.Status}}' justserver` and the endpoint with `curl --fail --insecure https://127.0.0.1:8443/healthz`. The container runs as the non-root `justserver` account; only the runtime libraries and curl for the health check are included in the final stage. When Debian's development packages for ngtcp2/nghttp3 are unavailable, the Docker builder fetches and builds those libraries from upstream source, so rebuild from a reviewed source revision when reproducibility is required.