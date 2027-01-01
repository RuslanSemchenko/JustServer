#!/usr/bin/env python3
"""End-to-end reverse proxy test: JustServer in front of live backends.

Usage:
    run_proxy_test.py JUSTSERVER

Everything runs on 127.0.0.1 with ports chosen by the kernel.
"""

import contextlib
import http.client
import http.server
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time


class Failure(Exception):
    pass


def check(condition, message):
    if not condition:
        raise Failure(message)
    print(f"  ok: {message}")


class Backend(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, name):
        self.name = name
        self.connections = 0
        self.released = threading.Event()
        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def handle_error(self, request, client_address):
        # The proxy hangs up on a backend that was too slow; that is expected.
        if not isinstance(sys.exc_info()[1], ConnectionError):
            super().handle_error(request, client_address)

    @property
    def port(self):
        return self.server_address[1]

    def get_request(self):
        self.connections += 1
        return super().get_request()

    def stop(self):
        self.released.set()
        self.shutdown()
        self.server_close()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send(self, status, body, headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_request(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.headers.get("Upgrade", "").lower() == "websocket":
            return self.echo_tunnel()
        if self.path.endswith("/slow"):
            self.server.released.wait(30)
            return self.send(200, b"late")
        if self.path.endswith("/chunked"):
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in (b"first,", b"second,", b"third"):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
            self.wfile.write(b"0\r\n\r\n")
            return None
        if self.path.endswith("/teapot"):
            return self.send(418, b"short and stout", [
                ("X-Backend", "yes"), ("Connection", "X-Internal"),
                ("X-Internal", "secret"), ("Keep-Alive", "timeout=5")])
        report = {
            "backend": self.server.name,
            "method": self.command,
            "path": self.path,
            "headers": {name.lower(): value for name, value in self.headers.items()},
            "body": body.decode("latin-1"),
        }
        return self.send(200, json.dumps(report).encode())

    def echo_tunnel(self):
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        self.end_headers()
        while data := self.connection.recv(4096):
            self.connection.sendall(data)
        self.close_connection = True

    do_GET = do_POST = do_PUT = do_DELETE = handle_request


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@contextlib.contextmanager
def server(binary, work, locations, top="", tls=False):
    port = free_port()
    www = os.path.join(work, "www")
    os.makedirs(www, exist_ok=True)
    config_path = os.path.join(work, "server.conf")
    with open(config_path, "w") as out:
        out.write(f"""bind_address = 127.0.0.1
port = {port}
document_root = {www}
worker_threads = 2
rate_limit_rps = 100000
rate_limit_burst = 100000
tls_enabled = {"true" if tls else "false"}
waf_enabled = false
{top}
host localhost {{
{locations}
}}
""")
    log_path = os.path.join(work, "server.log")
    with open(log_path, "wb") as log:
        process = subprocess.Popen([binary, "-c", config_path], stdout=log,
                                   stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 30
        while True:
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            if process.poll() is not None or time.monotonic() > deadline:
                raise Failure("the server did not start")
            time.sleep(0.05)
        yield port
        check(process.poll() is None, "the server is still running")
    except Exception:
        with open(log_path, errors="replace") as log:
            print(log.read()[-4000:])
        raise
    finally:
        process.terminate()
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise Failure("the server did not stop on SIGTERM")
    # Leak reports are printed, and change the exit status, only at shutdown.
    if process.returncode != 0:
        with open(log_path, errors="replace") as log:
            print(log.read()[-8000:])
    check(process.returncode == 0, "the server exits cleanly")


def request(port, method, path, body=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        lowered = {name.lower(): value for name, value in response.getheaders()}
        return response.status, lowered, response.read()
    finally:
        connection.close()


def forwarding(binary, work, backend):
    print("forwarding")
    locations = f"""location /api {{
    proxy_pass http://127.0.0.1:{backend.port}/v1
}}"""
    with server(binary, work, locations) as port:
        status, _, body = request(port, "GET", "/api/items?page=2&q=a%20b")
        seen = json.loads(body)
        check(status == 200 and seen["path"] == "/v1/api/items?page=2&q=a%20b",
              f"prefix is prepended to the path and the query kept (got {seen['path']})")

        payload = bytes(range(256)) * 200
        status, _, body = request(port, "POST", "/api/upload", payload)
        seen = json.loads(body)
        check(seen["method"] == "POST" and seen["body"].encode("latin-1") == payload,
              "a 51 KB binary body arrives unchanged")

        _, _, body = request(port, "GET", "/api/h", headers={
            "X-Forwarded-For": "6.6.6.6", "x-forwarded-proto": "https",
            "Connection": "close, X-Hop", "X-Hop": "private", "TE": "gzip",
            "X-Keep": "kept"})
        seen = json.loads(body)["headers"]
        check(seen.get("x-forwarded-for") == "127.0.0.1", "a spoofed client address is replaced")
        check(seen.get("x-forwarded-proto") == "http", "a spoofed scheme is replaced")
        check("x-hop" not in seen and "te" not in seen, "hop-by-hop request headers are dropped")
        check(seen.get("x-keep") == "kept", "end-to-end request headers are kept")

        status, headers, body = request(port, "GET", "/api/teapot")
        check(status == 418 and body == b"short and stout" and headers.get("x-backend") == "yes",
              "status, headers and body come back")
        check("x-internal" not in headers and "keep-alive" not in headers,
              "hop-by-hop response headers are dropped")

        status, _, body = request(port, "GET", "/api/chunked")
        check(status == 200 and body == b"first,second,third", "a chunked response is decoded")

        before = backend.connections
        for _ in range(10):
            request(port, "GET", "/api/again")
        check(backend.connections - before <= 2, "upstream connections are reused")


def failures(binary, work, backend):
    print("upstream failures")
    dead = free_port()
    locations = f"""location /dead {{
    proxy_pass http://127.0.0.1:{dead}
}}
location /slow {{
    proxy_pass http://127.0.0.1:{backend.port}
    proxy_read_timeout 500
}}"""
    with server(binary, work, locations) as port:
        check(request(port, "GET", "/dead/x")[0] == 502, "an unreachable upstream gives 502")
        started = time.monotonic()
        status = request(port, "GET", "/slow/slow")[0]
        check(status == 504 and time.monotonic() - started < 10, "a silent upstream gives 504")


def balancing(binary, work, first, second):
    print("upstream groups")
    dead = free_port()
    top = (f"upstream pair algorithm=round_robin server=127.0.0.1:{first.port} "
           f"server=127.0.0.1:{second.port}\n"
           f"upstream degraded algorithm=round_robin server=127.0.0.1:{dead} "
           f"server=127.0.0.1:{second.port}")
    locations = """location /pair {
    proxy_pass http://pair
}
location /degraded {
    proxy_pass http://degraded
}"""
    with server(binary, work, locations, top) as port:
        names = [json.loads(request(port, "GET", "/pair/x")[2])["backend"] for _ in range(10)]
        check(names.count("first") == 5 and names.count("second") == 5,
              f"round robin alternates (got {names})")
        # The dead member is left out after one failed connect, and that request
        # is served by the other one. Nothing was sent, so a POST is safe too.
        statuses = [request(port, "POST", "/degraded/x", body=b"data")[0] for _ in range(10)]
        check(statuses == [200] * 10, f"a dead member costs no requests (got {statuses})")


def websocket(binary, work, backend):
    print("websocket tunnel")
    top = (f"upstream ws algorithm=round_robin server=127.0.0.1:{free_port()} "
           f"server=127.0.0.1:{backend.port}")
    locations = """location /ws {
    proxy_pass http://ws
}"""
    with server(binary, work, locations, top) as port:
        with socket.create_connection(("127.0.0.1", port), timeout=20) as client:
            client.sendall(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                           b"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                           b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = client.recv(1)
                if not chunk:
                    break
                head += chunk
            check(head.startswith(b"HTTP/1.1 101"), "the upgrade is accepted")
            for message in (b"ping", os.urandom(20000)):
                client.sendall(message)
                received = b""
                while len(received) < len(message):
                    chunk = client.recv(65536)
                    if not chunk:
                        break
                    received += chunk
                check(received == message, f"{len(message)} bytes go there and back")


def h2_frame(kind, flags, stream, payload):
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload


def hpack_literal(name, value):
    # Literal without indexing, new name, no Huffman; both shorter than 127
    return b"\x00" + bytes([len(name)]) + name + bytes([len(value)]) + value


def websocket_over_http2(binary, work):
    print("websocket over HTTP/2 to an https backend")
    cert, key = os.path.join(work, "cert.pem"), os.path.join(work, "key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-keyout", key, "-out", cert],
                   check=True, capture_output=True)
    # The backend only has to see how the proxy opens the connection
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(20)
        locations = f"""location /ws {{
    proxy_pass https://127.0.0.1:{listener.getsockname()[1]}
    proxy_ssl_verify off
}}"""
        top = f"tls_cert = {cert}\ntls_key = {key}\nhttp2_websockets = true"
        with server(binary, work, locations, top, tls=True) as port:
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.set_alpn_protocols(["h2"])
            headers = b"".join(hpack_literal(name, value) for name, value in (
                (b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"),
                (b":path", b"/ws"), (b":authority", b"localhost"),
                (b"sec-websocket-version", b"13")))
            with socket.create_connection(("127.0.0.1", port), timeout=20) as raw, \
                    context.wrap_socket(raw, server_hostname="localhost") as client:
                client.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + h2_frame(4, 0, 0, b"")
                               + h2_frame(1, 4, 1, headers))
                upstream, _ = listener.accept()
                with upstream:
                    upstream.settimeout(20)
                    first = upstream.recv(1)
                    check(first == b"\x16", f"the upstream connection starts TLS (got {first!r})")


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    binary = os.path.abspath(sys.argv[1])
    first, second = Backend("first"), Backend("second")
    try:
        with tempfile.TemporaryDirectory(prefix="justserver-proxy-") as work:
            forwarding(binary, work, first)
            failures(binary, work, first)
            balancing(binary, work, first, second)
            websocket_over_http2(binary, work)
            websocket(binary, work, first)
    except Failure as failure:
        sys.exit(f"FAIL: {failure}")
    finally:
        first.stop()
        second.stop()
    print("proxy test passed")


if __name__ == "__main__":
    main()
