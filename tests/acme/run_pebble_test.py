#!/usr/bin/env python3
"""End-to-end ACME test: JustServer against Pebble, Let's Encrypt's test CA.

Usage:
    run_pebble_test.py JUSTSERVER PEBBLE CHALLTESTSRV

Build the two test servers from https://github.com/letsencrypt/pebble:
    go build ./cmd/pebble ./cmd/pebble-challtestsrv

Needs the openssl command and free local ports (see PORTS below). Everything
runs on 127.0.0.1; no privileges and no network access are required.
"""

import contextlib
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request

PORTS = {
    "server": 18444,
    "http01": 15002,
    "acme": 14000,
    "management": 15000,
    "dns": 18053,
    "dns_management": 18055,
}
DOMAINS = ["justserver.test", "www.justserver.test"]


class Failure(Exception):
    pass


def check(condition, message):
    if not condition:
        raise Failure(message)
    print(f"  ok: {message}")


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def make_api_certificate(work):
    """A private CA and the certificate Pebble serves its own HTTPS API with."""
    path = lambda name: os.path.join(work, name)
    new_key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    openssl("req", "-x509", *new_key, "-keyout", path("ca.key"), "-out", path("ca.pem"),
            "-days", "2", "-subj", "/CN=ACME test API CA",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    openssl("req", *new_key, "-keyout", path("api.key"), "-out", path("api.csr"),
            "-subj", "/CN=localhost")
    with open(path("api.ext"), "w") as ext:
        ext.write("subjectAltName=IP:127.0.0.1,DNS:localhost\n"
                  "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n"
                  "keyUsage=critical,digitalSignature\nauthorityKeyIdentifier=keyid\n")
    openssl("x509", "-req", "-in", path("api.csr"), "-CA", path("ca.pem"),
            "-CAkey", path("ca.key"), "-CAcreateserial", "-out", path("api.pem"),
            "-days", "2", "-extfile", path("api.ext"))


def wait_for_port(port, process, log_path, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            break
        with contextlib.suppress(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        time.sleep(0.1)
    with open(log_path, errors="replace") as log:
        raise Failure(f"nothing listens on port {port}:\n{log.read()[-4000:]}")


@contextlib.contextmanager
def running(command, log_path, env=None):
    with open(log_path, "wb") as log:
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT,
                                   env={**os.environ, **(env or {})})
    try:
        yield process
    finally:
        process.terminate()
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


@contextlib.contextmanager
def pebble(binary, work, validity_seconds):
    config = {
        "pebble": {
            "listenAddress": f"127.0.0.1:{PORTS['acme']}",
            "managementListenAddress": f"127.0.0.1:{PORTS['management']}",
            "certificate": os.path.join(work, "api.pem"),
            "privateKey": os.path.join(work, "api.key"),
            "httpPort": PORTS["http01"],
            "tlsPort": 15001,
            "ocspResponderURL": "",
            "externalAccountBindingRequired": False,
            "profiles": {"default": {"description": "test",
                                     "validityPeriod": validity_seconds}},
        }
    }
    config_path = os.path.join(work, "pebble.json")
    with open(config_path, "w") as out:
        json.dump(config, out)
    log_path = os.path.join(work, "pebble.log")
    env = {
        "PEBBLE_VA_NOSLEEP": "1",
        "PEBBLE_AUTHZREUSE": "0",
        # Reject a quarter of all nonces: the client has to retry them.
        "PEBBLE_WFE_NONCEREJECT": "25",
    }
    command = [binary, "-config", config_path,
               "-dnsserver", f"127.0.0.1:{PORTS['dns']}"]
    with running(command, log_path, env) as process:
        wait_for_port(PORTS["acme"], process, log_path)
        wait_for_port(PORTS["management"], process, log_path)
        yield


def server_config(work, storage, http01_port):
    config_path = os.path.join(work, "server.conf")
    www = os.path.join(work, "www")
    os.makedirs(www, exist_ok=True)
    with open(os.path.join(www, "index.html"), "w") as page:
        page.write("hello over ACME\n")
    with open(config_path, "w") as out:
        out.write(f"""bind_address = 127.0.0.1
port = {PORTS['server']}
document_root = {www}
worker_threads = 1
tls_enabled = true
acme_enabled = true
acme_email = admin@justserver.test
acme_domains = {','.join(DOMAINS)}
acme_storage = {storage}
acme_directory_url = https://127.0.0.1:{PORTS['acme']}/dir
acme_ca_file = {os.path.join(work, 'ca.pem')}
acme_http_port = {http01_port}
acme_account_key_secret = test-only-secret
""")
    return config_path


def issuing_roots(work):
    """Pebble generates a new issuing root on every start."""
    api = ssl.create_default_context(cafile=os.path.join(work, "ca.pem"))
    api.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPSHandler(context=api))
    url = f"https://127.0.0.1:{PORTS['management']}/roots/0"
    with opener.open(url, timeout=10) as response:
        return response.read().decode()


def fetch(root_pem, domain):
    """GET / over TLS, verifying the whole chain and the name."""
    context = ssl.create_default_context(cadata=root_pem)
    context.minimum_version = ssl.TLSVersion.TLSv1_3  # all the server offers
    with socket.create_connection(("127.0.0.1", PORTS["server"]), timeout=10) as raw:
        with context.wrap_socket(raw, server_hostname=domain) as tls:
            certificate = tls.getpeercert()
            tls.sendall(f"GET / HTTP/1.1\r\nHost: {domain}\r\n"
                        "Connection: close\r\n\r\n".encode())
            response = b""
            while chunk := tls.recv(4096):
                response += chunk
    return certificate, response


@contextlib.contextmanager
def server(binary, work, config_path):
    log_path = os.path.join(work, "server.log")
    with running([binary, "-c", config_path], log_path) as process:
        wait_for_port(PORTS["server"], process, log_path)
        yield log_path


def read(path):
    with open(path, errors="replace") as handle:
        return handle.read()


def issue_and_reuse(server_bin, pebble_bin, work):
    print("issue a certificate, then reuse it after a restart")
    storage = os.path.join(work, "storage-long")
    config_path = server_config(work, storage, PORTS["http01"])
    with pebble(pebble_bin, work, validity_seconds=365 * 86400):
        with server(server_bin, work, config_path):
            root = issuing_roots(work)
            for domain in DOMAINS:
                certificate, response = fetch(root, domain)
                check(b"hello over ACME" in response, f"{domain}: trusted chain, page served")
            names = sorted(value for _, value in certificate["subjectAltName"])
            check(names == sorted(DOMAINS), "certificate covers exactly the configured names")
            serial = certificate["serialNumber"]

        with open(os.path.join(storage, "account_key.pem"), "rb") as key:
            check(not key.read().startswith(b"-----BEGIN"), "account key is encrypted at rest")
        key_mode = os.stat(os.path.join(storage, DOMAINS[0], "key.pem")).st_mode & 0o777
        check(key_mode == 0o600, "certificate key is readable by the owner only")

        with server(server_bin, work, config_path) as log_path:
            certificate, _ = fetch(root, DOMAINS[0])
            check(certificate["serialNumber"] == serial, "restart serves the cached certificate")
            check("creating order" not in read(log_path), "restart places no new order")


def renew_expiring(server_bin, pebble_bin, work):
    print("renew a certificate that is inside the 30-day window")
    storage = os.path.join(work, "storage-short")
    config_path = server_config(work, storage, PORTS["http01"])
    with pebble(pebble_bin, work, validity_seconds=10 * 86400):
        with server(server_bin, work, config_path):
            root = issuing_roots(work)
            first = fetch(root, DOMAINS[0])[0]["serialNumber"]
        with server(server_bin, work, config_path):
            second = fetch(root, DOMAINS[0])[0]["serialNumber"]
        check(first != second, "a new certificate replaced the expiring one")


def failed_validation(server_bin, pebble_bin, work):
    print("refuse to start when the CA cannot validate the domain")
    storage = os.path.join(work, "storage-fail")
    # Pebble keeps connecting to PORTS["http01"]; nothing will answer there.
    config_path = server_config(work, storage, PORTS["http01"] + 1)
    with pebble(pebble_bin, work, validity_seconds=86400):
        result = subprocess.run([server_bin, "-c", config_path], capture_output=True,
                                text=True, timeout=120)
    check(result.returncode != 0, "server exits with an error")
    check("authorization became invalid" in result.stdout + result.stderr,
          "the log says that validation failed")


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    server_bin, pebble_bin, dns_bin = (os.path.abspath(arg) for arg in sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="justserver-acme-") as work:
        make_api_certificate(work)
        dns_log = os.path.join(work, "dns.log")
        dns = [dns_bin, "-defaultIPv4", "127.0.0.1", "-defaultIPv6", "",
               "-dns01", f"127.0.0.1:{PORTS['dns']}",
               "-management", f"127.0.0.1:{PORTS['dns_management']}",
               "-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", ""]
        try:
            with running(dns, dns_log) as process:
                wait_for_port(PORTS["dns_management"], process, dns_log)
                issue_and_reuse(server_bin, pebble_bin, work)
                renew_expiring(server_bin, pebble_bin, work)
                failed_validation(server_bin, pebble_bin, work)
        except Failure as failure:
            server_log = os.path.join(work, "server.log")
            if os.path.exists(server_log):
                print(read(server_log)[-4000:])
            sys.exit(f"FAIL: {failure}")
    print("ACME test passed")


if __name__ == "__main__":
    main()
