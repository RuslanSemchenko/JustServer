// End-to-end tests over real loopback sockets. Every test starts a live
// js::Server on 127.0.0.1 with a temporary document root and talks to it with
// an ordinary client socket: plaintext HTTP/1.1, TLS 1.3, HTTP/2 over ALPN and
// the graceful shutdown path.
#include "core/server.hpp"
#include "http/http2.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <cassert>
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
    explicit ServerFixture(js::Config config)
        : port_(config.port)
        , server_(std::move(config)) {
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
    test_graceful_shutdown();
}
