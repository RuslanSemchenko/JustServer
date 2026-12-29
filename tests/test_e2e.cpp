// End-to-end tests over real loopback sockets. Every test starts a live
// js::Server on 127.0.0.1 with a temporary document root and talks to it with
// an ordinary client socket: plaintext HTTP/1.1, TLS 1.3, HTTP/2 over ALPN and
// the graceful shutdown path.
#include "core/server.hpp"
#include "core/worker.hpp"
#include "http/http2.hpp"
#include "net/proxy.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <atomic>
#include <cassert>
#include <cctype>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

// RAII temporary directory: everything a test writes (document root, test
// certificates) lives here and is removed again when the test finishes.
class TempDir {
public:
    TempDir() {
        char name_template[] = "/tmp/justserver-e2e-XXXXXX";
        char* created = mkdtemp(name_template);
        assert(created);
        path_ = created;
    }

    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }

    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;

    const std::filesystem::path& path() const { return path_; }

private:
    std::filesystem::path path_;
};

void write_file(const std::filesystem::path& path, std::string_view content) {
    std::ofstream out(path, std::ios::binary);
    assert(out.good());
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
}

// Ask the kernel for a free port by binding to port 0 and reading it back.
// The socket is closed again before the server binds it, so a parallel run
// still gets a different port instead of a fixed one.
uint16_t pick_free_port() {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = 0;
    assert(inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) == 1);
    assert(bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
    socklen_t length = sizeof(address);
    assert(getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) == 0);
    uint16_t port = ntohs(address.sin_port);
    close(fd);
    return port;
}

int connect_to(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    if (inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1 ||
        connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

bool send_all(int fd, std::string_view data) {
    size_t sent = 0;
    while (sent < data.size()) {
        auto count = send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
        if (count <= 0) return false;
        sent += static_cast<size_t>(count);
    }
    return true;
}

// Read until the peer closes the connection or the deadline expires. The
// server closes after every response, so this never blocks for the full
// timeout on a healthy exchange.
std::string recv_until_close(int fd, std::chrono::milliseconds timeout) {
    std::string data;
    auto deadline = Clock::now() + timeout;
    char buffer[4096];
    while (true) {
        auto now = Clock::now();
        if (now >= deadline) break;
        auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        pollfd event{fd, POLLIN, 0};
        int ready = poll(&event, 1, static_cast<int>(remaining.count()));
        if (ready <= 0) break;
        auto count = recv(fd, buffer, sizeof(buffer), 0);
        if (count <= 0) break;
        data.append(buffer, static_cast<size_t>(count));
    }
    return data;
}

struct HttpReply {
    int status_code = 0;
    std::string headers;
    std::string body;
};

HttpReply parse_reply(const std::string& raw) {
    HttpReply reply;
    auto header_end = raw.find("\r\n\r\n");
    if (header_end == std::string::npos) return reply;
    reply.headers = raw.substr(0, header_end + 2);
    reply.body = raw.substr(header_end + 4);
    if (raw.compare(0, 5, "HTTP/") != 0) return reply;
    auto first_space = raw.find(' ');
    if (first_space == std::string::npos || first_space + 4 > raw.size()) return reply;
    auto code = raw.substr(first_space + 1, 3);
    if (code.find_first_not_of("0123456789") != std::string::npos) return reply;
    reply.status_code = std::stoi(code);
    return reply;
}

bool headers_contain(const HttpReply& reply, std::string_view needle) {
    return reply.headers.find(needle) != std::string::npos;
}

// Self-signed P-256 certificate written into a temporary directory. Nothing
// generated here ever leaves /tmp.
bool create_test_certificate(const std::filesystem::path& cert_path,
                             const std::filesystem::path& key_path) {
    EVP_PKEY_CTX* key_context = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    EVP_PKEY* key = nullptr;
    bool ok = key_context && EVP_PKEY_keygen_init(key_context) > 0 &&
              EVP_PKEY_CTX_set_ec_paramgen_curve_nid(key_context, NID_X9_62_prime256v1) > 0 &&
              EVP_PKEY_keygen(key_context, &key) > 0;
    X509* certificate = ok ? X509_new() : nullptr;
    ok = ok && certificate && X509_set_version(certificate, 2) == 1 &&
         ASN1_INTEGER_set(X509_get_serialNumber(certificate), 1) == 1 &&
         X509_gmtime_adj(X509_getm_notBefore(certificate), 0) != nullptr &&
         X509_gmtime_adj(X509_getm_notAfter(certificate), 3600) != nullptr &&
         X509_set_pubkey(certificate, key) == 1;
    X509_NAME* subject = certificate ? X509_get_subject_name(certificate) : nullptr;
    const unsigned char common_name[] = "localhost";
    ok = ok && subject &&
         X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC, common_name, -1, -1, 0) == 1 &&
         X509_set_issuer_name(certificate, subject) == 1 &&
         X509_sign(certificate, key, EVP_sha256()) > 0;
    BIO* cert_file = ok ? BIO_new_file(cert_path.c_str(), "w") : nullptr;
    BIO* key_file = ok ? BIO_new_file(key_path.c_str(), "w") : nullptr;
    ok = ok && cert_file && key_file &&
         PEM_write_bio_X509(cert_file, certificate) == 1 &&
         PEM_write_bio_PrivateKey(key_file, key, nullptr, nullptr, 0, nullptr, nullptr) == 1;
    BIO_free(cert_file);
    BIO_free(key_file);
    X509_free(certificate);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(key_context);
    return ok;
}

js::Config base_config(const std::filesystem::path& document_root) {
    js::Config config;
    config.bind_address = "127.0.0.1";
    config.worker_threads = 2;
    config.tls_enabled = false;
    config.http3_enabled = false;
    config.fastcgi_enabled = false;
    config.waf_enabled = false;
    config.access_log_enabled = false;
    config.document_root = document_root;
    config.log_level = "error";
    // The tests hammer a single IP, so the per-IP guards must not interfere.
    config.max_connections_per_ip = 1000;
    config.rate_limit_rps = 10000.0;
    config.rate_limit_burst = 10000.0;
    // Server::apply_security() would apply RLIMIT_AS/RLIMIT_NOFILE to the test
    // process itself, which immediately starves the sanitizer runtime; 0 means
    // "leave the limit alone".
    config.max_memory_bytes = 0;
    config.max_open_files = 0;
    config.header_read_timeout_ms = 500;
    config.shutdown_grace_period_ms = 3000;
    // Small enough that an oversized header block is rejected quickly.
    config.max_request_size = 32 * 1024;
    return config;
}

// Runs a js::Server on its own thread and waits until it answers /healthz.
class ServerFixture {
public:
    explicit ServerFixture(js::Config config, std::string config_path = "")
        : port_(config.port)
        , server_(std::move(config), std::move(config_path)) {
        thread_ = std::thread([this] { server_.start(); });
    }

    ~ServerFixture() { shutdown(); }

    ServerFixture(const ServerFixture&) = delete;
    ServerFixture& operator=(const ServerFixture&) = delete;

    uint16_t port() const { return port_; }

    js::Server& server() { return server_; }

    // Retry until the listener answers or the deadline expires.
    bool wait_until_ready(std::chrono::milliseconds timeout) {
        auto deadline = Clock::now() + timeout;
        while (Clock::now() < deadline) {
            int fd = connect_to(port_);
            if (fd >= 0) {
                bool sent = send_all(fd, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                                         "Connection: close\r\n\r\n");
                auto reply = sent ? parse_reply(recv_until_close(fd, std::chrono::milliseconds(1000)))
                                  : HttpReply{};
                close(fd);
                if (reply.status_code == 200) return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        return false;
    }

    void shutdown() {
        if (!thread_.joinable()) return;
        server_.stop();
        thread_.join();
    }

private:
    uint16_t port_;
    js::Server server_;
    std::thread thread_;
};

// --- Plain HTTP/1.1 ---------------------------------------------------------

HttpReply http_request(uint16_t port, std::string_view request,
                       std::chrono::milliseconds timeout = std::chrono::milliseconds(2000)) {
    int fd = connect_to(port);
    if (fd < 0) return {};
    if (!send_all(fd, request)) {
        close(fd);
        return {};
    }
    auto raw = recv_until_close(fd, timeout);
    close(fd);
    return parse_reply(raw);
}

std::string simple_request(std::string_view method, std::string_view target) {
    return std::string(method) + " " + std::string(target) +
           " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
}

void test_http_plaintext() {
    TempDir root;
    write_file(root.path() / "index.html", "<h1>hello e2e</h1>");

    auto config = base_config(root.path());
    config.port = pick_free_port();
    ServerFixture fixture(std::move(config));
    assert(fixture.wait_until_ready(std::chrono::milliseconds(5000)));

    // 1. GET of an existing file.
    auto ok = http_request(fixture.port(), simple_request("GET", "/index.html"));
    assert(ok.status_code == 200);
    assert(ok.body == "<h1>hello e2e</h1>");
    assert(headers_contain(ok, "text/html"));

    // 2. Security headers are present on the static file path.
    assert(headers_contain(ok, "X-Content-Type-Options: nosniff"));
    assert(headers_contain(ok, "Content-Security-Policy:"));
    assert(headers_contain(ok, "X-Frame-Options:"));
    assert(headers_contain(ok, "Referrer-Policy:"));

    // 3. Missing file.
    auto missing = http_request(fixture.port(), simple_request("GET", "/nope.html"));
    assert(missing.status_code == 404);

    // 4. Path traversal must never escape the document root.
    auto traversal = http_request(fixture.port(), simple_request("GET", "/../../etc/passwd"));
    assert(traversal.status_code != 200);
    assert(traversal.body.find("root:") == std::string::npos);

    auto encoded = http_request(fixture.port(),
                                simple_request("GET", "/%2e%2e%2f%2e%2e%2fetc%2fpasswd"));
    assert(encoded.status_code != 200);
    assert(encoded.body.find("root:") == std::string::npos);

    // 5. HEAD returns the headers of the GET but no body.
    auto head = http_request(fixture.port(), simple_request("HEAD", "/index.html"));
    assert(head.status_code == 200);
    assert(head.body.empty());
    assert(headers_contain(head, "Content-Length: 18"));

    // 6. /healthz and /readyz answer 200 while the server is serving.
    auto healthz = http_request(fixture.port(), simple_request("GET", "/healthz"));
    assert(healthz.status_code == 200);
    assert(healthz.body == "ok\n");
    auto readyz = http_request(fixture.port(), simple_request("GET", "/readyz"));
    assert(readyz.status_code == 200);
    assert(readyz.body == "ready\n");

    std::cout << "  PASS e2e_http_plaintext\n";
}

void test_http_oversized_headers() {
    TempDir root;
    write_file(root.path() / "index.html", "ok");

    auto config = base_config(root.path());
    config.port = pick_free_port();
    const int limit = config.max_request_size;
    ServerFixture fixture(std::move(config));
    assert(fixture.wait_until_ready(std::chrono::milliseconds(5000)));

    std::string request = "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Big: ";
    request.append(static_cast<size_t>(limit) * 2, 'A');
    request += "\r\nConnection: close\r\n\r\n";

    int fd = connect_to(fixture.port());
    assert(fd >= 0);
    // The server may close while we are still writing, which is a correct
    // reaction to an oversized header block.
    send_all(fd, request);
    auto reply = parse_reply(recv_until_close(fd, std::chrono::milliseconds(2000)));
    close(fd);
    assert(reply.status_code != 200);

    // The server must still be healthy afterwards.
    auto healthz = http_request(fixture.port(), simple_request("GET", "/healthz"));
    assert(healthz.status_code == 200);

    std::cout << "  PASS e2e_http_oversized_headers\n";
}

void test_http_slow_client_timeout() {
    TempDir root;
    write_file(root.path() / "index.html", "ok");

    auto config = base_config(root.path());
    config.port = pick_free_port();
    config.header_read_timeout_ms = 300;
    ServerFixture fixture(std::move(config));
    assert(fixture.wait_until_ready(std::chrono::milliseconds(5000)));

    int fd = connect_to(fixture.port());
    assert(fd >= 0);
    // Headers are never terminated: the anti-Slowloris deadline must fire.
    assert(send_all(fd, "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\n"));
    auto started = Clock::now();
    auto raw = recv_until_close(fd, std::chrono::milliseconds(3000));
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started);
    close(fd);

    // Either a 408 or a close, but it must happen well before our own timeout.
    assert(elapsed < std::chrono::milliseconds(2500));
    auto reply = parse_reply(raw);
    assert(reply.status_code == 0 || reply.status_code == 408);

    std::cout << "  PASS e2e_http_slow_client_timeout\n";
}

// --- TLS --------------------------------------------------------------------

// Owning wrapper so that a failed assertion inside a test cannot leak the
// OpenSSL client objects (the suite runs under ASan with detect_leaks=1).
class TlsClient {
public:
    ~TlsClient() { reset(); }

    void reset() {
        if (ssl_) {
            SSL_shutdown(ssl_);
            SSL_free(ssl_);
            ssl_ = nullptr;
        }
        if (ctx_) {
            SSL_CTX_free(ctx_);
            ctx_ = nullptr;
        }
        if (fd_ >= 0) {
            close(fd_);
            fd_ = -1;
        }
    }

    TlsClient(const TlsClient&) = delete;
    TlsClient& operator=(const TlsClient&) = delete;
    TlsClient() = default;

    // max_version selects the highest protocol the client offers; alpn is the
    // wire-format ALPN list ("\x02h2") or empty for no ALPN.
    bool connect_tls(uint16_t port, int max_version, std::string_view alpn) {
        // Reconnecting on the same object must not orphan the previous
        // context, socket or session.
        reset();
        ctx_ = SSL_CTX_new(TLS_client_method());
        if (!ctx_) return false;
        if (SSL_CTX_set_max_proto_version(ctx_, max_version) != 1) return false;
        if (!alpn.empty() &&
            SSL_CTX_set_alpn_protos(ctx_, reinterpret_cast<const unsigned char*>(alpn.data()),
                                    static_cast<unsigned int>(alpn.size())) != 0) {
            return false;
        }
        fd_ = connect_to(port);
        if (fd_ < 0) return false;
        ssl_ = SSL_new(ctx_);
        if (!ssl_) return false;
        SSL_set_fd(ssl_, fd_);
        return SSL_connect(ssl_) == 1;
    }

    bool write(std::string_view data) {
        size_t sent = 0;
        while (sent < data.size()) {
            int count = SSL_write(ssl_, data.data() + static_cast<long>(sent),
                                  static_cast<int>(data.size() - sent));
            if (count <= 0) return false;
            sent += static_cast<size_t>(count);
        }
        return true;
    }

    // Reads until the peer closes or the deadline expires.
    std::string read_all(std::chrono::milliseconds timeout) {
        std::string data;
        auto deadline = Clock::now() + timeout;
        char buffer[4096];
        while (Clock::now() < deadline) {
            int count = SSL_read(ssl_, buffer, sizeof(buffer));
            if (count > 0) {
                data.append(buffer, static_cast<size_t>(count));
                continue;
            }
            int error = SSL_get_error(ssl_, count);
            if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) break;
        }
        return data;
    }

    // Reads at least once, appending to `data`; false once the peer is gone.
    bool read_some(std::string& data) {
        char buffer[4096];
        int count = SSL_read(ssl_, buffer, sizeof(buffer));
        if (count > 0) {
            data.append(buffer, static_cast<size_t>(count));
            return true;
        }
        int error = SSL_get_error(ssl_, count);
        return error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE;
    }

    std::string alpn_selected() const {
        const unsigned char* protocol = nullptr;
        unsigned int length = 0;
        SSL_get0_alpn_selected(ssl_, &protocol, &length);
        if (!protocol) return {};
        return std::string(reinterpret_cast<const char*>(protocol), length);
    }

    std::string version() const { return SSL_get_version(ssl_); }

private:
    SSL_CTX* ctx_ = nullptr;
    SSL* ssl_ = nullptr;
    int fd_ = -1;
};

void test_tls_handshake_and_request() {
    TempDir root;
    write_file(root.path() / "index.html", "tls body");
    auto cert_path = root.path() / "cert.pem";
    auto key_path = root.path() / "key.pem";
    assert(create_test_certificate(cert_path, key_path));

    auto config = base_config(root.path());
    config.port = pick_free_port();
    config.tls_enabled = true;
    config.tls_cert_path = cert_path.string();
    config.tls_key_path = key_path.string();
    ServerFixture fixture(std::move(config));

    // The TLS listener cannot be probed with a plaintext /healthz request, so
    // wait for a successful handshake instead.
    bool ready = false;
    auto deadline = Clock::now() + std::chrono::milliseconds(5000);
    while (!ready && Clock::now() < deadline) {
        TlsClient probe;
        ready = probe.connect_tls(fixture.port(), TLS1_3_VERSION, "\x08http/1.1");
        if (!ready) std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    assert(ready);

    {
        TlsClient client;
        assert(client.connect_tls(fixture.port(), TLS1_3_VERSION, "\x08http/1.1"));
        assert(client.version() == std::string("TLSv1.3"));
        assert(client.alpn_selected() == "http/1.1");
        assert(client.write(simple_request("GET", "/index.html")));
        auto reply = parse_reply(client.read_all(std::chrono::milliseconds(2000)));
        assert(reply.status_code == 200);
        assert(reply.body == "tls body");
        // HSTS is only emitted when TLS is on.
        assert(headers_contain(reply, "Strict-Transport-Security:"));
    }

    // A client that cannot go above TLS 1.2 must be rejected.
    {
        TlsClient legacy;
        assert(!legacy.connect_tls(fixture.port(), TLS1_2_VERSION, ""));
    }

    std::cout << "  PASS e2e_tls_handshake_and_request\n";
}

// --- HTTP/2 -----------------------------------------------------------------

std::string h2_frame(js::H2FrameType type, uint8_t flags, uint32_t stream_id,
                     std::string_view payload) {
    std::string frame;
    auto length = static_cast<uint32_t>(payload.size());
    frame += static_cast<char>((length >> 16) & 0xff);
    frame += static_cast<char>((length >> 8) & 0xff);
    frame += static_cast<char>(length & 0xff);
    frame += static_cast<char>(static_cast<uint8_t>(type));
    frame += static_cast<char>(flags);
    frame += static_cast<char>((stream_id >> 24) & 0x7f);
    frame += static_cast<char>((stream_id >> 16) & 0xff);
    frame += static_cast<char>((stream_id >> 8) & 0xff);
    frame += static_cast<char>(stream_id & 0xff);
    frame += payload;
    return frame;
}

// Pulls one complete frame off the front of `buffer`.
bool take_frame(std::string& buffer, js::H2Frame& frame) {
    if (buffer.size() < 9) return false;
    auto byte = [&](size_t index) { return static_cast<uint8_t>(buffer[index]); };
    uint32_t length = (static_cast<uint32_t>(byte(0)) << 16) |
                      (static_cast<uint32_t>(byte(1)) << 8) | byte(2);
    if (buffer.size() < 9 + static_cast<size_t>(length)) return false;
    frame.length = length;
    frame.type = static_cast<js::H2FrameType>(byte(3));
    frame.flags = byte(4);
    frame.stream_id = ((static_cast<uint32_t>(byte(5)) & 0x7f) << 24) |
                      (static_cast<uint32_t>(byte(6)) << 16) |
                      (static_cast<uint32_t>(byte(7)) << 8) | byte(8);
    frame.payload = buffer.substr(9, length);
    buffer.erase(0, 9 + static_cast<size_t>(length));
    return true;
}

// Reads frames from a plain socket until `done` returns true or the deadline passes.
template <typename Done>
void read_h2_frames(int fd, std::string& buffer, std::vector<js::H2Frame>& frames, Done done) {
    auto deadline = Clock::now() + std::chrono::milliseconds(3000);
    char chunk[4096];
    while (Clock::now() < deadline && !done()) {
        js::H2Frame frame;
        if (take_frame(buffer, frame)) {
            frames.push_back(std::move(frame));
            continue;
        }
        pollfd event{fd, POLLIN, 0};
        if (poll(&event, 1, 100) <= 0) continue;
        auto count = recv(fd, chunk, sizeof(chunk), 0);
        if (count <= 0) break;
        buffer.append(chunk, static_cast<size_t>(count));
    }
}

void test_http2_cleartext_and_websocket() {
    TempDir root;
    write_file(root.path() / "index.html", "h2c body");

    // Off by default: the preface is just a malformed HTTP/1 request
    {
        auto config = base_config(root.path());
        config.port = pick_free_port();
        ServerFixture fixture(std::move(config));
        assert(fixture.wait_until_ready(std::chrono::milliseconds(5000)));
        int fd = connect_to(fixture.port());
        assert(fd >= 0);
        assert(send_all(fd, js::Http2Connection::CLIENT_PREFACE));
        auto raw = recv_until_close(fd, std::chrono::milliseconds(2000));
        close(fd);
        assert(raw.compare(0, 5, "HTTP/") == 0);
    }

    auto config = base_config(root.path());
    config.port = pick_free_port();
    config.http2_cleartext = true;
    config.http2_websockets = true;
    ServerFixture fixture(std::move(config));
    assert(fixture.wait_until_ready(std::chrono::milliseconds(5000)));

    // HTTP/1.1 keeps working on the same listener
    {
        int fd = connect_to(fixture.port());
        assert(fd >= 0);
        assert(send_all(fd, "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"));
        auto reply = parse_reply(recv_until_close(fd, std::chrono::milliseconds(2000)));
        close(fd);
        assert(reply.status_code == 200);
        assert(reply.body == "h2c body");
    }

    int fd = connect_to(fixture.port());
    assert(fd >= 0);
    js::HPACKEncoder encoder;
    std::string request(js::Http2Connection::CLIENT_PREFACE);
    request += h2_frame(js::H2FrameType::SETTINGS, 0, 0, "");
    request += h2_frame(js::H2FrameType::HEADERS,
                        js::H2Flags::END_HEADERS | js::H2Flags::END_STREAM, 1,
                        encoder.encode({{":method", "GET"}, {":scheme", "http"},
                                        {":authority", "127.0.0.1"}, {":path", "/index.html"}}));
    request += h2_frame(js::H2FrameType::HEADERS, js::H2Flags::END_HEADERS, 3,
                        encoder.encode({{":method", "CONNECT"}, {":protocol", "websocket"},
                                        {":scheme", "http"}, {":authority", "127.0.0.1"},
                                        {":path", "/chat"}, {"sec-websocket-version", "13"}}));
    // Masked text frame "hi"
    const unsigned char mask[4] = {0x11, 0x22, 0x33, 0x44};
    std::string ws_frame = {static_cast<char>(0x81), static_cast<char>(0x82)};
    ws_frame.append(reinterpret_cast<const char*>(mask), 4);
    ws_frame += static_cast<char>('h' ^ mask[0]);
    ws_frame += static_cast<char>('i' ^ mask[1]);
    request += h2_frame(js::H2FrameType::DATA, 0, 3, ws_frame);
    assert(send_all(fd, request));

    std::string buffer;
    std::vector<js::H2Frame> frames;
    bool saw_connect_setting = false;
    std::string body;
    std::string ws_reply;
    bool status1 = false;
    bool status3 = false;
    auto done = [&] { return status1 && status3 && body == "h2c body" && ws_reply.size() >= 4; };
    js::HPACKDecoder decoder;
    while (!done()) {
        const size_t before = frames.size();
        read_h2_frames(fd, buffer, frames, [&] { return frames.size() > before; });
        if (frames.size() == before) break;
        const auto& frame = frames.back();
        if (frame.type == js::H2FrameType::SETTINGS && !frame.has_flag(0x1)) {
            for (size_t i = 0; i + 6 <= frame.payload.size(); i += 6) {
                if (frame.payload[i] == 0 && frame.payload[i + 1] == 0x8 &&
                    frame.payload[i + 5] == 1) {
                    saw_connect_setting = true;
                }
            }
        } else if (frame.type == js::H2FrameType::HEADERS) {
            auto headers = decoder.decode(std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(frame.payload.data()), frame.payload.size()));
            assert(headers.has_value());
            for (const auto& [name, value] : *headers) {
                if (name != ":status") continue;
                if (frame.stream_id == 1 && value == "200") status1 = true;
                if (frame.stream_id == 3 && value == "200") {
                    status3 = true;
                    assert(!frame.has_flag(js::H2Flags::END_STREAM));
                }
            }
        } else if (frame.type == js::H2FrameType::DATA && frame.stream_id == 1) {
            body += frame.payload;
        } else if (frame.type == js::H2FrameType::DATA && frame.stream_id == 3) {
            ws_reply += frame.payload;
        } else if (frame.type == js::H2FrameType::RST_STREAM && frame.stream_id == 3) {
            break;
        }
    }
    close(fd);
    assert(saw_connect_setting);
    assert(status1);
    assert(body == "h2c body");
    assert(status3);
    // Unmasked echo of the text frame
    assert(ws_reply == std::string("\x81\x02hi", 4));
    std::cout << "  PASS e2e_http2_cleartext_and_websocket\n";
}

void test_http2_over_tls() {
    TempDir root;
    write_file(root.path() / "index.html", "h2 body");
    auto cert_path = root.path() / "cert.pem";
    auto key_path = root.path() / "key.pem";
    assert(create_test_certificate(cert_path, key_path));

    auto config = base_config(root.path());
    config.port = pick_free_port();
    config.tls_enabled = true;
    config.tls_cert_path = cert_path.string();
    config.tls_key_path = key_path.string();
    ServerFixture fixture(std::move(config));

    TlsClient client;
    bool connected = false;
    auto deadline = Clock::now() + std::chrono::milliseconds(5000);
    while (!connected && Clock::now() < deadline) {
        connected = client.connect_tls(fixture.port(), TLS1_3_VERSION, "\x02h2");
        if (!connected) std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    assert(connected);
    assert(client.alpn_selected() == "h2");

    js::HPACKEncoder encoder;
    auto header_block = encoder.encode({
        {":method", "GET"},
        {":scheme", "https"},
        {":authority", "127.0.0.1"},
        {":path", "/index.html"},
    });

    std::string request(js::Http2Connection::CLIENT_PREFACE);
    request += h2_frame(js::H2FrameType::SETTINGS, 0, 0, "");
    request += h2_frame(js::H2FrameType::HEADERS,
                        js::H2Flags::END_HEADERS | js::H2Flags::END_STREAM, 1, header_block);
    assert(client.write(request));

    std::string buffer;
    bool saw_settings_ack = false;
    bool saw_status_200 = false;
    bool saw_data = false;
    std::string body;
    auto read_deadline = Clock::now() + std::chrono::milliseconds(3000);
    while (Clock::now() < read_deadline && !(saw_settings_ack && saw_status_200 && saw_data)) {
        js::H2Frame frame;
        if (!take_frame(buffer, frame)) {
            if (!client.read_some(buffer)) break;
            continue;
        }
        if (frame.type == js::H2FrameType::SETTINGS && frame.has_flag(0x1)) {
            saw_settings_ack = true;
        } else if (frame.type == js::H2FrameType::HEADERS && frame.stream_id == 1) {
            js::HPACKDecoder decoder;
            auto headers = decoder.decode(std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(frame.payload.data()), frame.payload.size()));
            assert(headers.has_value());
            for (const auto& [name, value] : *headers) {
                if (name == ":status" && value == "200") saw_status_200 = true;
            }
        } else if (frame.type == js::H2FrameType::DATA && frame.stream_id == 1) {
            body += frame.payload;
            saw_data = true;
        }
    }

    assert(saw_settings_ack);
    assert(saw_status_200);
    assert(body == "h2 body");

    std::cout << "  PASS e2e_http2_over_tls\n";
}

// --- Graceful shutdown ------------------------------------------------------

void test_graceful_shutdown() {
    TempDir root;
    write_file(root.path() / "index.html", "draining body");

    auto config = base_config(root.path());
    config.port = pick_free_port();
    // The in-flight connection is opened before stop() and only sends its
    // request afterwards, so it needs a header read budget that survives the
    // start of the drain.
    config.header_read_timeout_ms = 3000;
    config.shutdown_grace_period_ms = 5000;
    const uint16_t port = config.port;
    ServerFixture fixture(std::move(config));
    assert(fixture.wait_until_ready(std::chrono::milliseconds(5000)));

    // Connection established (and accepted) while the server is still running.
    int in_flight = connect_to(port);
    assert(in_flight >= 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    auto stop_started = Clock::now();
    fixture.server().stop();

    // The request that was already on the wire still gets a full response, and
    // /readyz reports 503 because the server is draining.
    assert(send_all(in_flight, simple_request("GET", "/readyz")));
    auto reply = parse_reply(recv_until_close(in_flight, std::chrono::milliseconds(3000)));
    close(in_flight);
    assert(reply.status_code == 503);
    assert(reply.body == "draining\n");

    // New connections are refused once the listener is closed.
    bool refused = false;
    auto deadline = Clock::now() + std::chrono::milliseconds(2000);
    while (!refused && Clock::now() < deadline) {
        int fd = connect_to(port);
        if (fd < 0) {
            refused = true;
        } else {
            close(fd);
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    }
    assert(refused);

    // The reactor and the workers must be gone within the grace period.
    fixture.shutdown();
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - stop_started);
    assert(elapsed < std::chrono::milliseconds(8000));

    std::cout << "  PASS e2e_graceful_shutdown\n";
}

// --- HTTP/1.1 keep-alive, pipelining, non-blocking workers -----------------

// Read exactly one response (headers + Content-Length body) from a persistent
// connection. Bytes past it stay in `buffer` for the next call.
HttpReply read_one_response(int fd, std::string& buffer, std::chrono::milliseconds timeout) {
    auto deadline = Clock::now() + timeout;
    char chunk[4096];
    while (true) {
        auto header_end = buffer.find("\r\n\r\n");
        if (header_end != std::string::npos) {
            size_t length = 0;
            auto lower = buffer.substr(0, header_end);
            for (auto& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            auto pos = lower.find("\r\ncontent-length:");
            if (pos != std::string::npos) {
                length = std::stoul(lower.substr(pos + 17, lower.find("\r\n", pos + 2) - pos - 17));
            }
            if (buffer.size() >= header_end + 4 + length) {
                auto raw = buffer.substr(0, header_end + 4 + length);
                buffer.erase(0, raw.size());
                return parse_reply(raw);
            }
        }
        auto now = Clock::now();
        if (now >= deadline) return {};
        auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        pollfd event{fd, POLLIN, 0};
        if (poll(&event, 1, static_cast<int>(remaining.count())) <= 0) return {};
        auto count = recv(fd, chunk, sizeof(chunk), 0);
        if (count <= 0) return {};
        buffer.append(chunk, static_cast<size_t>(count));
    }
}

// True when the server closes the connection (recv() == 0) within `timeout`.
bool peer_closes(int fd, std::chrono::milliseconds timeout) {
    pollfd event{fd, POLLIN, 0};
    if (poll(&event, 1, static_cast<int>(timeout.count())) <= 0) return false;
    char byte;
    return recv(fd, &byte, 1, 0) == 0;
}

void test_http_keep_alive() {
    TempDir root;
    write_file(root.path() / "index.html", "first");
    write_file(root.path() / "b.txt", "second");

    auto config = base_config(root.path());
    config.port = pick_free_port();
    ServerFixture fixture(std::move(config));
    assert(fixture.wait_until_ready(std::chrono::milliseconds(5000)));

    // Two requests, one connection.
    int fd = connect_to(fixture.port());
    assert(fd >= 0);
    std::string buffer;
    assert(send_all(fd, "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
    auto first = read_one_response(fd, buffer, std::chrono::milliseconds(2000));
    assert(first.status_code == 200 && first.body == "first");
    assert(headers_contain(first, "Connection: keep-alive"));
    assert(send_all(fd, "GET /b.txt HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
    auto second = read_one_response(fd, buffer, std::chrono::milliseconds(2000));
    assert(second.status_code == 200 && second.body == "second");

    // Connection: close ends the connection after the response.
    assert(send_all(fd, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"));
    auto third = read_one_response(fd, buffer, std::chrono::milliseconds(2000));
    assert(third.status_code == 200);
    assert(headers_contain(third, "Connection: close"));
    assert(buffer.empty() && peer_closes(fd, std::chrono::milliseconds(2000)));
    close(fd);

    // HTTP/1.0 without keep-alive closes; with keep-alive it stays open.
    fd = connect_to(fixture.port());
    assert(fd >= 0);
    buffer.clear();
    assert(send_all(fd, "GET /index.html HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"));
    auto kept = read_one_response(fd, buffer, std::chrono::milliseconds(2000));
    assert(kept.status_code == 200 && headers_contain(kept, "Connection: keep-alive"));
    assert(send_all(fd, "GET /index.html HTTP/1.0\r\n\r\n"));
    auto closed = read_one_response(fd, buffer, std::chrono::milliseconds(2000));
    assert(closed.status_code == 200 && headers_contain(closed, "Connection: close"));
    assert(peer_closes(fd, std::chrono::milliseconds(2000)));
    close(fd);

    std::cout << "  PASS e2e_http_keep_alive\n";
}

void test_http_pipelining() {
    TempDir root;
    write_file(root.path() / "a.txt", "AAA");
    write_file(root.path() / "b.txt", "BB");

    auto config = base_config(root.path());
    config.port = pick_free_port();
    ServerFixture fixture(std::move(config));
    assert(fixture.wait_until_ready(std::chrono::milliseconds(5000)));

    // Two requests in one write: answered strictly in order.
    int fd = connect_to(fixture.port());
    assert(fd >= 0);
    std::string buffer;
    assert(send_all(fd, "GET /a.txt HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                        "GET /b.txt HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
    auto first = read_one_response(fd, buffer, std::chrono::milliseconds(2000));
    auto second = read_one_response(fd, buffer, std::chrono::milliseconds(2000));
    assert(first.status_code == 200 && first.body == "AAA");
    assert(second.status_code == 200 && second.body == "BB");
    close(fd);

    // A parse error in the pipeline answers 400 and closes the connection.
    fd = connect_to(fixture.port());
    assert(fd >= 0);
    buffer.clear();
    assert(send_all(fd, "GET /a.txt HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                        "BROKEN\r\n\r\nGET /b.txt HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
    auto ok = read_one_response(fd, buffer, std::chrono::milliseconds(2000));
    auto bad = read_one_response(fd, buffer, std::chrono::milliseconds(2000));
    assert(ok.status_code == 200 && ok.body == "AAA");
    assert(bad.status_code == 400);
    assert(buffer.empty() && peer_closes(fd, std::chrono::milliseconds(2000)));
    close(fd);

    std::cout << "  PASS e2e_http_pipelining\n";
}

void test_slow_client_does_not_block_worker() {
    TempDir root;
    write_file(root.path() / "index.html", "fast");

    auto config = base_config(root.path());
    config.port = pick_free_port();
    config.worker_threads = 1;
    config.header_read_timeout_ms = 5000;
    ServerFixture fixture(std::move(config));
    assert(fixture.wait_until_ready(std::chrono::milliseconds(5000)));

    // The slow client sends half a request and then hangs.
    int slow = connect_to(fixture.port());
    assert(slow >= 0);
    assert(send_all(slow, "GET /index.html HTTP/1.1\r\nHost: 12"));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    // The single worker thread still serves another client right away.
    auto started = Clock::now();
    auto reply = http_request(fixture.port(), simple_request("GET", "/index.html"));
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started);
    assert(reply.status_code == 200 && reply.body == "fast");
    assert(elapsed < std::chrono::milliseconds(1500));

    // The slow client can still finish its request afterwards.
    std::string buffer;
    assert(send_all(slow, "7.0.0.1\r\nConnection: close\r\n\r\n"));
    auto late = read_one_response(slow, buffer, std::chrono::milliseconds(2000));
    assert(late.status_code == 200 && late.body == "fast");
    close(slow);

    std::cout << "  PASS e2e_slow_client_does_not_block_worker\n";
}

js::IpRule loopback_rule() {
    js::IpRule rule;
    rule.allow = true;
    rule.address[0] = 127;
    rule.prefix_bits = 8;
    return rule;
}

// Plain HTTP request behind a PROXY header; empty reply when the server
// closed the connection without answering.
HttpReply proxied_request(uint16_t port, const std::string& header, const std::string& path) {
    int fd = connect_to(port);
    if (fd < 0) return {};
    const bool sent = send_all(fd, header + "GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                                   "Connection: close\r\n\r\n");
    auto reply = sent ? parse_reply(recv_until_close(fd, std::chrono::milliseconds(2000)))
                      : HttpReply{};
    close(fd);
    return reply;
}

void test_proxy_protocol_non_blocking() {
    TempDir root;
    write_file(root.path() / "index.html", "fast");
    const std::string v1 = "PROXY TCP4 198.51.100.7 127.0.0.1 40000 80\r\n";

    auto config = base_config(root.path());
    config.port = pick_free_port();
    config.worker_threads = 1;
    config.header_read_timeout_ms = 5000;
    config.proxy_protocol = true;
    config.proxy_protocol_trusted = {loopback_rule()};
    ServerFixture fixture(std::move(config));
    bool ready = false;
    for (int i = 0; i < 500 && !ready; ++i) {
        ready = proxied_request(fixture.port(), v1, "/healthz").status_code == 200;
        if (!ready) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    assert(ready);

    // A slow balancer sends half a PROXY header and hangs.
    int slow = connect_to(fixture.port());
    assert(slow >= 0);
    assert(send_all(slow, "PROXY TCP4 198.51.1"));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    // The single worker thread still serves a v1 and a v2 client right away.
    auto started = Clock::now();
    auto reply = proxied_request(fixture.port(), v1, "/index.html");
    const std::array<uint8_t, 28> v2 = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51,
                                        0x55, 0x49, 0x54, 0x0A, 0x21, 0x11, 0x00, 0x0C,
                                        198, 51, 100, 9, 127, 0, 0, 1, 0x9C, 0x40, 0, 80};
    auto reply2 = proxied_request(fixture.port(), std::string(v2.begin(), v2.end()),
                                  "/index.html");
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started);
    assert(reply.status_code == 200 && reply.body == "fast");
    assert(reply2.status_code == 200 && reply2.body == "fast");
    assert(elapsed < std::chrono::milliseconds(1500));

    // Missing header: closed without an HTTP answer.
    assert(proxied_request(fixture.port(), "", "/index.html").status_code == 0);

    // The slow client finishes its header and the request is served.
    std::string buffer;
    assert(send_all(slow, "00.7 127.0.0.1 40000 80\r\nGET /index.html HTTP/1.1\r\n"
                          "Host: 127.0.0.1\r\nConnection: close\r\n\r\n"));
    auto late = read_one_response(slow, buffer, std::chrono::milliseconds(2000));
    assert(late.status_code == 200 && late.body == "fast");
    close(slow);
    fixture.shutdown();

    // A peer outside proxy_protocol_trusted is rejected even with a valid header.
    auto untrusted = base_config(root.path());
    untrusted.port = pick_free_port();
    untrusted.worker_threads = 1;
    untrusted.proxy_protocol = true;
    js::IpRule other = loopback_rule();
    other.address[0] = 10;
    untrusted.proxy_protocol_trusted = {other};
    ServerFixture rejecting(std::move(untrusted));
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    assert(proxied_request(rejecting.port(), v1, "/index.html").status_code == 0);

    std::cout << "  PASS e2e_proxy_protocol_non_blocking\n";
}

void test_reload_rebuilds_virtual_hosts() {
    TempDir root;
    std::filesystem::create_directories(root.path() / "a");
    std::filesystem::create_directories(root.path() / "b");
    write_file(root.path() / "a" / "index.html", "site-a");
    write_file(root.path() / "b" / "index.html", "site-b");
    const auto conf_path = root.path() / "vhosts.conf";
    auto write_conf = [&](const std::string& dir) {
        write_file(conf_path, "max_connections_per_ip = 1000\n"
                              "host 127.0.0.1 {\n  document_root " +
                                  (root.path() / dir).string() +
                                  "\n  location / {\n  }\n}\n");
    };
    write_conf("a");
    auto loaded = js::Config::load_from_file(conf_path.string());
    assert(loaded.config_errors.empty() && loaded.virtual_hosts.size() == 1);

    auto config = base_config(root.path());
    config.port = pick_free_port();
    config.virtual_hosts = loaded.virtual_hosts;
    ServerFixture fixture(std::move(config), conf_path.string());
    assert(fixture.wait_until_ready(std::chrono::milliseconds(5000)));
    assert(http_request(fixture.port(), simple_request("GET", "/index.html")).body == "site-a");

    // SIGHUP path: the reactor rebuilds the router from the new file.
    write_conf("b");
    fixture.server().reload_config();
    std::string body;
    for (int i = 0; i < 200 && body != "site-b"; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        body = http_request(fixture.port(), simple_request("GET", "/index.html")).body;
    }
    assert(body == "site-b");

    // An invalid file is rejected and the previous routing stays active.
    write_file(conf_path, "host 127.0.0.1 {\n  location / {\n    limit_rate -5\n  }\n}\n");
    fixture.server().reload_config();
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    assert(http_request(fixture.port(), simple_request("GET", "/index.html")).body == "site-b");

    std::cout << "  PASS e2e_reload_rebuilds_virtual_hosts\n";
}

void test_limit_rate_non_blocking() {
    TempDir root;
    const std::string big(12 * 1024, 'x');
    write_file(root.path() / "big.bin", big);
    write_file(root.path() / "index.html", "quick");

    // limit_rate is a location directive: load a host block from a file.
    const auto conf_path = root.path() / "rate.conf";
    write_file(conf_path, "host 127.0.0.1 {\n  document_root " + root.path().string() +
                              "\n  location / {\n    limit_rate 4096\n  }\n}\n");
    auto loaded = js::Config::load_from_file(conf_path.string());
    assert(loaded.config_errors.empty() && loaded.virtual_hosts.size() == 1);

    auto config = base_config(root.path());
    config.port = pick_free_port();
    config.worker_threads = 1;
    config.virtual_hosts = loaded.virtual_hosts;
    ServerFixture fixture(std::move(config));
    assert(fixture.wait_until_ready(std::chrono::milliseconds(5000)));

    // 12 KiB at 4 KiB/s takes well over a second.
    HttpReply paced;
    auto paced_started = Clock::now();
    std::chrono::milliseconds paced_elapsed{0};
    std::thread slow_download([&] {
        paced = http_request(fixture.port(), simple_request("GET", "/big.bin"),
                             std::chrono::milliseconds(10000));
        paced_elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            Clock::now() - paced_started);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(300));

    // Meanwhile the only worker thread is free for other requests.
    auto started = Clock::now();
    auto quick = http_request(fixture.port(), simple_request("GET", "/healthz"));
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started);
    slow_download.join();

    assert(quick.status_code == 200);
    assert(elapsed < std::chrono::milliseconds(1000));
    assert(paced.status_code == 200 && paced.body == big);
    assert(paced_elapsed >= std::chrono::milliseconds(1500));

    std::cout << "  PASS e2e_limit_rate_non_blocking\n";
}

// Appends whatever arrives on `fd` until `done(buffer)` or the timeout.
template <typename Pred>
bool recv_until(int fd, std::string& buffer, std::chrono::milliseconds timeout, Pred done) {
    auto deadline = Clock::now() + timeout;
    while (!done(buffer)) {
        auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - Clock::now()).count();
        if (left <= 0) return false;
        pollfd pfd{fd, POLLIN, 0};
        if (poll(&pfd, 1, static_cast<int>(left)) <= 0) continue;
        char chunk[4096];
        auto n = recv(fd, chunk, sizeof(chunk), 0);
        if (n <= 0) return false;
        buffer.append(chunk, static_cast<size_t>(n));
    }
    return true;
}

void test_websocket_does_not_block_worker() {
    TempDir root;
    write_file(root.path() / "index.html", "fast");

    auto config = base_config(root.path());
    config.port = pick_free_port();
    config.worker_threads = 1;
    ServerFixture fixture(std::move(config));
    assert(fixture.wait_until_ready(std::chrono::milliseconds(5000)));

    int ws = connect_to(fixture.port());
    assert(ws >= 0);
    assert(send_all(ws, "GET /chat HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
                        "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                        "Sec-WebSocket-Version: 13\r\n\r\n"));
    std::string buffer;
    assert(recv_until(ws, buffer, std::chrono::milliseconds(2000), [](const std::string& b) {
        return b.find("\r\n\r\n") != std::string::npos;
    }));
    assert(buffer.starts_with("HTTP/1.1 101"));
    buffer.erase(0, buffer.find("\r\n\r\n") + 4);

    // The open WebSocket sits idle; the single worker still serves others.
    auto started = Clock::now();
    auto reply = http_request(fixture.port(), simple_request("GET", "/index.html"));
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started);
    assert(reply.status_code == 200 && reply.body == "fast");
    assert(elapsed < std::chrono::milliseconds(1500));

    // The WebSocket still works afterwards (masked "hi" with a zero mask).
    assert(send_all(ws, std::string("\x81\x82\x00\x00\x00\x00hi", 8)));
    assert(recv_until(ws, buffer, std::chrono::milliseconds(2000),
                      [](const std::string& b) { return b.size() >= 4; }));
    assert(buffer.substr(0, 4) == std::string("\x81\x02hi", 4));
    close(ws);

    std::cout << "  PASS e2e_websocket_does_not_block_worker\n";
}

void test_http2_does_not_block_worker() {
    TempDir root;
    write_file(root.path() / "index.html", "fast");
    auto cert_path = root.path() / "cert.pem";
    auto key_path = root.path() / "key.pem";
    assert(create_test_certificate(cert_path, key_path));

    auto config = base_config(root.path());
    config.port = pick_free_port();
    config.worker_threads = 1;
    config.tls_enabled = true;
    config.tls_cert_path = cert_path.string();
    config.tls_key_path = key_path.string();
    ServerFixture fixture(std::move(config));

    // An h2 connection that sends the preface and then hangs.
    TlsClient h2;
    bool connected = false;
    auto deadline = Clock::now() + std::chrono::milliseconds(5000);
    while (!connected && Clock::now() < deadline) {
        connected = h2.connect_tls(fixture.port(), TLS1_3_VERSION, "\x02h2");
        if (!connected) std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    assert(connected);
    assert(h2.alpn_selected() == "h2");
    std::string preface(js::Http2Connection::CLIENT_PREFACE);
    preface += h2_frame(js::H2FrameType::SETTINGS, 0, 0, "");
    assert(h2.write(preface));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    auto started = Clock::now();
    TlsClient other;
    assert(other.connect_tls(fixture.port(), TLS1_3_VERSION, ""));
    assert(other.write("GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"));
    auto reply = parse_reply(other.read_all(std::chrono::milliseconds(3000)));
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started);
    assert(reply.status_code == 200 && reply.body == "fast");
    assert(elapsed < std::chrono::milliseconds(1500));

    std::cout << "  PASS e2e_http2_does_not_block_worker\n";
}

// WebSocket upstream: answers the upgrade with 101, then echoes "echo:" +
// every chunk it receives until the peer closes.
struct WsEchoUpstream {
    int listen_fd = -1;
    uint16_t port = 0;
    std::string handshake;
    std::atomic<int> accepted{0};
    std::thread thread;

    WsEchoUpstream() {
        listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        socklen_t len = sizeof(addr);
        getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &len);
        port = ntohs(addr.sin_port);
        listen(listen_fd, 4);
        thread = std::thread([this] {
            pollfd lp{listen_fd, POLLIN, 0};
            if (poll(&lp, 1, 5000) <= 0) return;
            const int fd = accept(listen_fd, nullptr, nullptr);
            if (fd < 0) return;
            ++accepted;
            char buf[4096];
            std::string in;
            while (in.find("\r\n\r\n") == std::string::npos) {
                const auto n = recv(fd, buf, sizeof(buf), 0);
                if (n <= 0) { close(fd); return; }
                in.append(buf, static_cast<size_t>(n));
            }
            handshake = in.substr(0, in.find("\r\n\r\n") + 4);
            const std::string reply = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                                      "Connection: Upgrade\r\n"
                                      "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
            (void)send(fd, reply.data(), reply.size(), MSG_NOSIGNAL);
            while (true) {
                pollfd pfd{fd, POLLIN, 0};
                if (poll(&pfd, 1, 5000) <= 0) break;
                const auto n = recv(fd, buf, sizeof(buf), 0);
                if (n <= 0) break;
                const std::string out = "echo:" + std::string(buf, static_cast<size_t>(n));
                (void)send(fd, out.data(), out.size(), MSG_NOSIGNAL);
            }
            close(fd);
        });
    }
    ~WsEchoUpstream() {
        if (thread.joinable()) thread.join();
        close(listen_fd);
    }
};

std::string recv_until(int fd, std::string_view needle, std::chrono::milliseconds timeout) {
    std::string data;
    const auto deadline = Clock::now() + timeout;
    char buf[4096];
    while (data.find(needle) == std::string::npos && Clock::now() < deadline) {
        pollfd pfd{fd, POLLIN, 0};
        if (poll(&pfd, 1, 50) <= 0) continue;
        const auto n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        data.append(buf, static_cast<size_t>(n));
    }
    return data;
}

void test_websocket_proxy_tunnel() {
    TempDir root;
    WsEchoUpstream up;
    const auto conf_path = root.path() / "ws.conf";
    write_file(conf_path, "host 127.0.0.1 {\n"
                          "  location /ws {\n"
                          "    proxy_pass http://127.0.0.1:" + std::to_string(up.port) + "/up\n"
                          "  }\n"
                          "  location /ws-denied {\n"
                          "    proxy_pass http://127.0.0.1:" + std::to_string(up.port) + "\n"
                          "    deny all\n"
                          "  }\n"
                          "}\n");
    auto loaded = js::Config::load_from_file(conf_path.string());
    assert(loaded.config_errors.empty() && loaded.virtual_hosts.size() == 1);
    auto config = base_config(root.path());
    config.port = pick_free_port();
    config.worker_threads = 1;
    config.virtual_hosts = loaded.virtual_hosts;
    ServerFixture fixture(std::move(config));
    assert(fixture.wait_until_ready(std::chrono::milliseconds(5000)));

    const std::string upgrade_tail =
        " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

    // Access control is enforced before anything reaches the upstream.
    auto denied = http_request(fixture.port(), "GET /ws-denied/x" + upgrade_tail);
    assert(denied.status_code == 403);

    int fd = connect_to(fixture.port());
    assert(fd >= 0);
    assert(send_all(fd, "GET /ws/chat?room=1" + upgrade_tail));
    auto head = recv_until(fd, "\r\n\r\n", std::chrono::milliseconds(3000));
    assert(head.starts_with("HTTP/1.1 101 "));
    assert(head.find("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") != std::string::npos);

    // The worker thread is free while the tunnel runs.
    auto other = http_request(fixture.port(), simple_request("GET", "/healthz"));
    assert(other.status_code == 200);

    assert(send_all(fd, "hello"));
    auto echoed = recv_until(fd, "echo:hello", std::chrono::milliseconds(3000));
    assert(echoed.find("echo:hello") != std::string::npos);
    assert(js::Worker::active_ws_tunnels() == 1);
    close(fd);
    up.thread.join();
    assert(up.accepted == 1);
    assert(up.handshake.starts_with("GET /up/ws/chat?room=1 HTTP/1.1\r\n"));
    assert(up.handshake.find("Upgrade: websocket\r\n") != std::string::npos);
    assert(up.handshake.find("X-Forwarded-For: 127.0.0.1\r\n") != std::string::npos);
    for (int i = 0; i < 200 && js::Worker::active_ws_tunnels() != 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    assert(js::Worker::active_ws_tunnels() == 0);
    std::cout << "  PASS e2e_websocket_proxy_tunnel\n";
}

void test_websocket_proxy_shutdown_and_limit() {
    TempDir root;
    WsEchoUpstream up;
    const auto conf_path = root.path() / "ws.conf";
    write_file(conf_path, "host 127.0.0.1 {\n  location /ws {\n"
                          "    proxy_pass http://127.0.0.1:" + std::to_string(up.port) +
                          "\n  }\n}\n");
    auto loaded = js::Config::load_from_file(conf_path.string());
    auto config = base_config(root.path());
    config.port = pick_free_port();
    config.virtual_hosts = loaded.virtual_hosts;
    config.proxy_websocket_max_tunnels = 1;
    const std::string upgrade =
        "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    int fd = -1;
    {
        ServerFixture fixture(std::move(config));
        assert(fixture.wait_until_ready(std::chrono::milliseconds(5000)));
        fd = connect_to(fixture.port());
        assert(send_all(fd, upgrade));
        assert(recv_until(fd, "\r\n\r\n", std::chrono::milliseconds(3000))
                   .starts_with("HTTP/1.1 101 "));
        // Second tunnel exceeds proxy_websocket_max_tunnels = 1.
        assert(http_request(fixture.port(), upgrade).status_code == 503);
        // Leaving the scope stops the server, which must end the tunnel.
    }
    assert(js::Worker::active_ws_tunnels() == 0);
    auto rest = recv_until(fd, "never", std::chrono::milliseconds(500));
    assert(rest.empty());
    close(fd);
    std::cout << "  PASS e2e_websocket_proxy_shutdown_and_limit\n";
}

// TLS upstream for "proxy_pass https://": serves connections one by one,
// answering a WebSocket upgrade with 101 + echo and anything else with 200.
struct TlsEchoUpstream {
    int listen_fd = -1;
    uint16_t port = 0;
    SSL_CTX* ctx = nullptr;
    std::atomic<int> handshakes{0};
    std::atomic<bool> stop{false};
    std::thread thread;

    TlsEchoUpstream(const std::filesystem::path& cert, const std::filesystem::path& key) {
        ctx = SSL_CTX_new(TLS_server_method());
        SSL_CTX_use_certificate_file(ctx, cert.c_str(), SSL_FILETYPE_PEM);
        SSL_CTX_use_PrivateKey_file(ctx, key.c_str(), SSL_FILETYPE_PEM);
        listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        socklen_t len = sizeof(addr);
        getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &len);
        port = ntohs(addr.sin_port);
        listen(listen_fd, 4);
        thread = std::thread([this] {
            while (!stop) {
                pollfd lp{listen_fd, POLLIN, 0};
                if (poll(&lp, 1, 50) <= 0) continue;
                const int fd = accept(listen_fd, nullptr, nullptr);
                if (fd < 0) continue;
                timeval tv{3, 0};
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                SSL* ssl = SSL_new(ctx);
                SSL_set_fd(ssl, fd);
                if (SSL_accept(ssl) == 1) {
                    ++handshakes;
                    serve(ssl);
                }
                SSL_free(ssl);
                close(fd);
            }
        });
    }

    static void serve(SSL* ssl) {
        char buf[4096];
        std::string in;
        while (in.find("\r\n\r\n") == std::string::npos) {
            const int n = SSL_read(ssl, buf, sizeof(buf));
            if (n <= 0 || in.size() > 65536) return;
            in.append(buf, static_cast<size_t>(n));
        }
        if (in.find("Upgrade: websocket\r\n") == std::string::npos) {
            const std::string reply =
                "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ntls-ok";
            SSL_write(ssl, reply.data(), static_cast<int>(reply.size()));
            SSL_shutdown(ssl);
            return;
        }
        const std::string reply = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                                  "Connection: Upgrade\r\n"
                                  "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        SSL_write(ssl, reply.data(), static_cast<int>(reply.size()));
        while (true) {
            const int n = SSL_read(ssl, buf, sizeof(buf));
            if (n <= 0) break;
            const std::string out = "echo:" + std::string(buf, static_cast<size_t>(n));
            SSL_write(ssl, out.data(), static_cast<int>(out.size()));
        }
    }

    ~TlsEchoUpstream() {
        stop = true;
        thread.join();
        close(listen_fd);
        SSL_CTX_free(ctx);
    }
};

void test_proxy_pass_https_upstream() {
    TempDir root;
    const auto cert_path = root.path() / "up-cert.pem";
    const auto key_path = root.path() / "up-key.pem";
    assert(create_test_certificate(cert_path, key_path));
    TlsEchoUpstream up(cert_path, key_path);
    const std::string upstream = "https://127.0.0.1:" + std::to_string(up.port);
    const auto conf_path = root.path() / "tls-up.conf";
    write_file(conf_path, "host 127.0.0.1 {\n"
                          "  location /good {\n"
                          "    proxy_pass " + upstream + "\n"
                          "    proxy_ssl_ca " + cert_path.string() + "\n"
                          "    proxy_ssl_server_name localhost\n"
                          "  }\n"
                          "  location /wrong-name {\n"
                          "    proxy_pass " + upstream + "\n"
                          "    proxy_ssl_ca " + cert_path.string() + "\n"
                          "    proxy_ssl_server_name other.example\n"
                          "  }\n"
                          "  location /system-ca {\n"
                          "    proxy_pass " + upstream + "\n"
                          "  }\n"
                          "}\n");
    auto loaded = js::Config::load_from_file(conf_path.string());
    assert(loaded.config_errors.empty() && loaded.virtual_hosts.size() == 1);
    auto config = base_config(root.path());
    config.port = pick_free_port();
    config.worker_threads = 1;
    config.virtual_hosts = loaded.virtual_hosts;
    ServerFixture fixture(std::move(config));
    assert(fixture.wait_until_ready(std::chrono::milliseconds(5000)));

    auto ok = http_request(fixture.port(), simple_request("GET", "/good/x"));
    assert(ok.status_code == 200 && ok.body == "tls-ok");
    // Verification failures fail closed.
    assert(http_request(fixture.port(), simple_request("GET", "/wrong-name/x")).status_code ==
           502);
    assert(http_request(fixture.port(), simple_request("GET", "/system-ca/x")).status_code ==
           502);
    assert(up.handshakes == 1);

    // WebSocket tunnel through the TLS relay.
    int fd = connect_to(fixture.port());
    assert(fd >= 0);
    assert(send_all(fd, "GET /good/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\n"
                        "Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                        "Sec-WebSocket-Version: 13\r\n\r\n"));
    auto head = recv_until(fd, "\r\n\r\n", std::chrono::milliseconds(3000));
    assert(head.starts_with("HTTP/1.1 101 "));
    assert(send_all(fd, "hello"));
    auto echoed = recv_until(fd, "echo:hello", std::chrono::milliseconds(3000));
    assert(echoed.find("echo:hello") != std::string::npos);
    assert(js::ReverseProxy::active_tls_relays() == 1);
    close(fd);
    for (int i = 0; i < 300 && (js::Worker::active_ws_tunnels() != 0 ||
                                js::ReverseProxy::active_tls_relays() != 0); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    assert(js::Worker::active_ws_tunnels() == 0);
    assert(js::ReverseProxy::active_tls_relays() == 0);
    std::cout << "  PASS e2e_proxy_pass_https_upstream\n";
}

} // namespace

void run_e2e_tests() {
    // A client that disappears mid-response must not kill the test process.
    signal(SIGPIPE, SIG_IGN);

    std::cout << "--- End-to-end socket tests ---\n";
    test_http_plaintext();
    test_http_oversized_headers();
    test_http_slow_client_timeout();
    test_tls_handshake_and_request();
    test_http2_over_tls();
    test_http2_cleartext_and_websocket();
    test_graceful_shutdown();
    test_http_keep_alive();
    test_http_pipelining();
    test_slow_client_does_not_block_worker();
    test_proxy_protocol_non_blocking();
    test_reload_rebuilds_virtual_hosts();
    test_limit_rate_non_blocking();
    test_websocket_does_not_block_worker();
    test_http2_does_not_block_worker();
    test_websocket_proxy_tunnel();
    test_websocket_proxy_shutdown_and_limit();
    test_proxy_pass_https_upstream();
}
