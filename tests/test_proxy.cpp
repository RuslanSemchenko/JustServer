// Reverse proxy tests: request rewriting and hop-by-hop header filtering
#include "net/proxy.hpp"

#include <atomic>
#include <csignal>
#include <filesystem>
#include <cctype>
#include <functional>
#include <iostream>
#include <string>
#include <thread>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

bool register_test(const char* name, std::function<bool()> func);

#define PROXY_CHECK(expr) \
    do { if (!(expr)) { std::cerr << "  FAIL: " << #expr << " at " << __FILE__ << ":" << __LINE__ << "\n"; return false; } } while(0)

namespace {

bool has_ci(const std::unordered_map<std::string, std::string>& headers, std::string_view name) {
    for (const auto& [k, v] : headers) {
        if (k.size() != name.size()) continue;
        bool eq = true;
        for (size_t i = 0; i < k.size(); ++i) {
            if (std::tolower(static_cast<unsigned char>(k[i])) !=
                std::tolower(static_cast<unsigned char>(name[i]))) { eq = false; break; }
        }
        if (eq) return true;
    }
    return false;
}

size_t count_ci(const std::unordered_map<std::string, std::string>& headers, std::string_view name) {
    size_t n = 0;
    for (const auto& [k, v] : headers) {
        std::unordered_map<std::string, std::string> one{{k, v}};
        if (has_ci(one, name)) ++n;
    }
    return n;
}

bool test_build_request_strips_hop_by_hop() {
    js::HttpRequest req;
    req.method_str = "GET";
    req.uri = "/api/x";
    req.path = "/api/x";
    req.headers["host"] = "client.example";
    req.headers["connection"] = "keep-alive, X-Secret-Hop ,  x-other";
    req.headers["X-SECRET-HOP"] = "1";
    req.headers["X-Other"] = "2";
    req.headers["keep-alive"] = "timeout=5";
    req.headers["Proxy-Connection"] = "keep-alive";
    req.headers["te"] = "trailers";
    req.headers["TRAILER"] = "X-Foo";
    req.headers["transfer-encoding"] = "chunked";
    req.headers["upgrade"] = "websocket";
    req.headers["proxy-authorization"] = "Basic abc";
    req.headers["Proxy-Authenticate"] = "Basic";
    req.headers["x-forwarded-for"] = "6.6.6.6";
    req.headers["Accept"] = "*/*";
    req.headers["x-remove-me"] = "1";

    js::ProxyRoute route;
    route.prefix = "/api";
    route.remove_headers.push_back("X-Remove-Me");
    route.add_headers["X-Added"] = "yes";

    js::Backend backend;
    backend.host = "127.0.0.1";
    backend.port = 8080;

    auto out = js::ReverseProxy::build_proxy_request(req, route, backend, "203.0.113.9");
    for (const char* h : {"Connection", "Keep-Alive", "Proxy-Connection", "TE", "Trailer",
                          "Transfer-Encoding", "Upgrade", "Proxy-Authorization",
                          "Proxy-Authenticate", "X-Secret-Hop", "X-Other", "X-Remove-Me"}) {
        if (has_ci(out.headers, h)) {
            std::cerr << "  header not stripped: " << h << "\n";
            return false;
        }
    }
    PROXY_CHECK(has_ci(out.headers, "Accept"));
    PROXY_CHECK(count_ci(out.headers, "Host") == 1);
    PROXY_CHECK(out.headers["Host"] == "127.0.0.1:8080");
    PROXY_CHECK(count_ci(out.headers, "X-Forwarded-For") == 1);
    PROXY_CHECK(out.headers["X-Forwarded-For"] == "203.0.113.9");
    PROXY_CHECK(out.headers["X-Added"] == "yes");
    return true;
}

bool test_filter_response_strips_hop_by_hop() {
    js::HttpResponse resp;
    resp.headers["CONNECTION"] = "close, X-Backend-Internal";
    resp.headers["x-backend-internal"] = "secret";
    resp.headers["Transfer-Encoding"] = "chunked";
    resp.headers["keep-alive"] = "timeout=5";
    resp.headers["proxy-authenticate"] = "Basic";
    resp.headers["Upgrade"] = "h2c";
    resp.headers["Content-Type"] = "text/plain";
    js::ReverseProxy::filter_response(resp);
    PROXY_CHECK(resp.headers.size() == 1);
    PROXY_CHECK(resp.headers.count("Content-Type") == 1);
    return true;
}

bool test_filter_response_without_connection() {
    js::HttpResponse resp;
    resp.headers["Content-Length"] = "3";
    resp.headers["X-Custom"] = "ok";
    js::ReverseProxy::filter_response(resp);
    PROXY_CHECK(resp.headers.size() == 2);
    return true;
}

// One-shot upstream on 127.0.0.1: captures the request and sends `reply`
// (nothing when `reply` is empty, to provoke a read timeout).
struct FakeUpstream {
    int listen_fd = -1;
    uint16_t port = 0;
    std::string received;
    std::thread thread;

    explicit FakeUpstream(std::string reply) {
        listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        socklen_t len = sizeof(addr);
        getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &len);
        port = ntohs(addr.sin_port);
        listen(listen_fd, 4);
        thread = std::thread([this, reply = std::move(reply)] {
            const int fd = accept(listen_fd, nullptr, nullptr);
            if (fd < 0) return;
            char buf[4096];
            while (received.find("\r\n\r\n") == std::string::npos) {
                const auto n = recv(fd, buf, sizeof(buf), 0);
                if (n <= 0) break;
                received.append(buf, static_cast<size_t>(n));
            }
            if (reply.empty()) {
                pollfd pfd{fd, POLLIN, 0};
                poll(&pfd, 1, 2000);  // Hold the connection until the client gives up
            } else {
                (void)send(fd, reply.data(), reply.size(), MSG_NOSIGNAL);
            }
            close(fd);
        });
    }
    ~FakeUpstream() {
        if (thread.joinable()) thread.join();
        close(listen_fd);
    }
};

js::HttpRequest proxied_request() {
    js::HttpRequest req;
    req.method = js::HttpMethod::GET;
    req.method_str = "GET";
    req.path = "/a b";
    req.query_string = "x=1";
    req.uri = "/a%20b?x=1";
    req.version = "HTTP/1.1";
    req.headers["Host"] = "Site.Example:8443";
    req.headers["Connection"] = "keep-alive, X-Secret";
    req.headers["X-Secret"] = "drop";
    req.headers["X-Forwarded-For"] = "6.6.6.6";
    return req;
}

bool test_proxy_pass_forwards() {
    FakeUpstream up("HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n"
                    "Connection: close\r\nX-Up: 1\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n");
    js::ProxyPassTarget target;
    target.host = "127.0.0.1";
    target.port = up.port;
    target.prefix = "/base";
    auto resp = js::ReverseProxy::proxy_pass(proxied_request(), target, "1.2.3.4", true);
    up.thread.join();
    PROXY_CHECK(resp.status_code == 201);
    PROXY_CHECK(resp.body == "abcde");
    PROXY_CHECK(!has_ci(resp.headers, "transfer-encoding"));
    PROXY_CHECK(!has_ci(resp.headers, "connection"));
    PROXY_CHECK(has_ci(resp.headers, "x-up"));
    const auto& r = up.received;
    PROXY_CHECK(r.starts_with("GET /base/a%20b?x=1 HTTP/1.1\r\n"));
    PROXY_CHECK(r.find("X-Forwarded-For: 1.2.3.4\r\n") != std::string::npos);
    PROXY_CHECK(r.find("6.6.6.6") == std::string::npos);
    PROXY_CHECK(r.find("X-Forwarded-Proto: https\r\n") != std::string::npos);
    PROXY_CHECK(r.find("X-Forwarded-Host: Site.Example:8443\r\n") != std::string::npos);
    PROXY_CHECK(r.find("X-Secret") == std::string::npos);
    PROXY_CHECK(r.find("keep-alive") == std::string::npos);
    return true;
}

bool test_proxy_pass_unreachable_502() {
    // Grab a free port and close it again: connecting is refused.
    uint16_t port = 0;
    {
        FakeUpstream probe("x");
        port = probe.port;
        const int fd = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        (void)connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        close(fd);
    }
    js::ProxyPassTarget target;
    target.host = "127.0.0.1";
    target.port = port;
    auto resp = js::ReverseProxy::proxy_pass(proxied_request(), target, "1.2.3.4", false);
    PROXY_CHECK(resp.status_code == 502);
    return true;
}

bool test_proxy_pass_timeout_504() {
    FakeUpstream up("");
    js::ProxyPassTarget target;
    target.host = "127.0.0.1";
    target.port = up.port;
    target.read_timeout = std::chrono::milliseconds(200);
    auto resp = js::ReverseProxy::proxy_pass(proxied_request(), target, "1.2.3.4", false);
    PROXY_CHECK(resp.status_code == 504);
    return true;
}

bool test_proxy_pass_response_limit() {
    FakeUpstream up("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + std::string(100, 'a'));
    js::ProxyPassTarget target;
    target.host = "127.0.0.1";
    target.port = up.port;
    target.max_response_bytes = 64;
    auto resp = js::ReverseProxy::proxy_pass(proxied_request(), target, "1.2.3.4", false);
    PROXY_CHECK(resp.status_code == 502);
    return true;
}

bool test_parse_upstream_response_rejects_garbage() {
    using js::ReverseProxy;
    PROXY_CHECK(!ReverseProxy::parse_upstream_response("garbage\r\n\r\n", 1024));
    PROXY_CHECK(!ReverseProxy::parse_upstream_response("HTTP/1.1 2x0 OK\r\n\r\n", 1024));
    PROXY_CHECK(!ReverseProxy::parse_upstream_response(
        "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", 1024));
    PROXY_CHECK(!ReverseProxy::parse_upstream_response(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n", 1024));
    PROXY_CHECK(!ReverseProxy::parse_upstream_response(
        "HTTP/1.1 200 OK\r\nBad Name: x\r\n\r\n", 1024));
    auto ok = ReverseProxy::parse_upstream_response(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhiEXTRA", 1024);
    PROXY_CHECK(ok && ok->body == "hi" && !has_ci(ok->headers, "content-length"));
    return true;
}

bool test_response_framing() {
    using js::ReverseProxy;
    using F = ReverseProxy::Framing;
    size_t len = 0;
    bool reuse = false;
    PROXY_CHECK(ReverseProxy::response_framing("HTTP/1.1 200 OK\r\n", false, len, reuse) ==
                F::NEED_MORE);
    PROXY_CHECK(ReverseProxy::response_framing("garbage\r\n\r\n", false, len, reuse) == F::BAD);
    std::string cl = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab";
    PROXY_CHECK(ReverseProxy::response_framing(cl, false, len, reuse) == F::NEED_MORE);
    cl += "cX";
    PROXY_CHECK(ReverseProxy::response_framing(cl, false, len, reuse) == F::COMPLETE);
    PROXY_CHECK(len == cl.size() - 1 && reuse);
    PROXY_CHECK(ReverseProxy::response_framing(
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", false, len,
        reuse) == F::COMPLETE && !reuse);
    PROXY_CHECK(ReverseProxy::response_framing("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n",
                                               false, len, reuse) == F::COMPLETE && !reuse);
    std::string ch = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n";
    PROXY_CHECK(ReverseProxy::response_framing(ch, false, len, reuse) == F::NEED_MORE);
    ch += "0\r\nX-T: 1\r\n\r\n";
    PROXY_CHECK(ReverseProxy::response_framing(ch, false, len, reuse) == F::COMPLETE);
    PROXY_CHECK(len == ch.size() && reuse);
    PROXY_CHECK(ReverseProxy::response_framing(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", false, len, reuse) ==
        F::BAD);
    PROXY_CHECK(ReverseProxy::response_framing(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n", false,
        len, reuse) == F::NEED_MORE);
    PROXY_CHECK(ReverseProxy::response_framing(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1ffffffffffffffff\r\n", false,
        len, reuse) == F::BAD);
    PROXY_CHECK(ReverseProxy::response_framing("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n",
                                               true, len, reuse) == F::COMPLETE && reuse);
    PROXY_CHECK(ReverseProxy::response_framing("HTTP/1.1 304 Not Modified\r\n\r\n", false, len,
                                               reuse) == F::COMPLETE);
    PROXY_CHECK(ReverseProxy::response_framing("HTTP/1.1 200 OK\r\n\r\nbody", false, len,
                                               reuse) == F::UNTIL_EOF);
    PROXY_CHECK(ReverseProxy::response_framing(
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n", false, len,
        reuse) == F::BAD);
    return true;
}

// Upstream that answers every request on each accepted connection with
// `reply`, closing after `per_conn` requests. Counts accepted connections.
struct KeepAliveUpstream {
    int listen_fd = -1;
    uint16_t port = 0;
    std::atomic<int> accepted{0};
    std::atomic<bool> stop{false};
    std::thread thread;

    KeepAliveUpstream(std::string reply, int per_conn) {
        listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        socklen_t len = sizeof(addr);
        getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &len);
        port = ntohs(addr.sin_port);
        listen(listen_fd, 8);
        thread = std::thread([this, reply = std::move(reply), per_conn] {
            while (!stop) {
                pollfd lp{listen_fd, POLLIN, 0};
                if (poll(&lp, 1, 50) <= 0) continue;
                const int fd = accept(listen_fd, nullptr, nullptr);
                if (fd < 0) continue;
                ++accepted;
                std::string in;
                char buf[4096];
                int served = 0;
                while (!stop && served < per_conn) {
                    pollfd pfd{fd, POLLIN, 0};
                    if (poll(&pfd, 1, 50) <= 0) {
                        // Serve the next connection once this one idles out.
                        if (in.empty() && accepted > 0 && served > 0) {
                            pollfd lp2{listen_fd, POLLIN, 0};
                            if (poll(&lp2, 1, 0) > 0) break;
                        }
                        continue;
                    }
                    const auto n = recv(fd, buf, sizeof(buf), 0);
                    if (n <= 0) break;
                    in.append(buf, static_cast<size_t>(n));
                    size_t end;
                    while ((end = in.find("\r\n\r\n")) != std::string::npos && served < per_conn) {
                        in.erase(0, end + 4);
                        (void)send(fd, reply.data(), reply.size(), MSG_NOSIGNAL);
                        ++served;
                    }
                }
                close(fd);
            }
        });
    }
    ~KeepAliveUpstream() {
        stop = true;
        if (thread.joinable()) thread.join();
        close(listen_fd);
    }
};

bool test_proxy_pass_reuses_connections() {
    KeepAliveUpstream up("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 1000);
    js::ProxyPassTarget target;
    target.host = "127.0.0.1";
    target.port = up.port;
    target.keepalive = 4;
    const std::string key = "127.0.0.1:" + std::to_string(up.port);
    for (int i = 0; i < 5; ++i) {
        auto resp = js::ReverseProxy::proxy_pass(proxied_request(), target, "1.2.3.4", false);
        PROXY_CHECK(resp.status_code == 200 && resp.body == "ok");
    }
    PROXY_CHECK(up.accepted == 1);
    PROXY_CHECK(js::UpstreamPool::instance().idle_count(key) == 1);
    js::UpstreamPool::instance().clear();
    PROXY_CHECK(js::UpstreamPool::instance().idle_count(key) == 0);
    return true;
}

bool test_proxy_pass_recovers_from_stale_connection() {
    // The upstream closes every connection after one answer although it
    // announced keep-alive: the next request must transparently reconnect.
    KeepAliveUpstream up("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 1);
    js::ProxyPassTarget target;
    target.host = "127.0.0.1";
    target.port = up.port;
    target.keepalive = 4;
    for (int i = 0; i < 3; ++i) {
        auto resp = js::ReverseProxy::proxy_pass(proxied_request(), target, "1.2.3.4", false);
        PROXY_CHECK(resp.status_code == 200 && resp.body == "ok");
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    PROXY_CHECK(up.accepted == 3);
    js::UpstreamPool::instance().clear();
    return true;
}

bool test_proxy_pass_connection_close_not_pooled() {
    KeepAliveUpstream up("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                         1);
    js::ProxyPassTarget target;
    target.host = "127.0.0.1";
    target.port = up.port;
    target.keepalive = 4;
    auto resp = js::ReverseProxy::proxy_pass(proxied_request(), target, "1.2.3.4", false);
    PROXY_CHECK(resp.status_code == 200);
    PROXY_CHECK(js::UpstreamPool::instance().idle_count(
                    "127.0.0.1:" + std::to_string(up.port)) == 0);
    return true;
}

js::HttpRequest ws_request() {
    js::HttpRequest req;
    req.method = js::HttpMethod::GET;
    req.method_str = "GET";
    req.path = "/chat";
    req.uri = "/chat";
    req.version = "HTTP/1.1";
    req.headers["Host"] = "site.example";
    req.headers["Connection"] = "Upgrade";
    req.headers["Upgrade"] = "websocket";
    req.headers["Sec-WebSocket-Key"] = "dGhlIHNhbXBsZSBub25jZQ==";
    req.headers["Sec-WebSocket-Version"] = "13";
    return req;
}

bool test_open_websocket_success() {
    FakeUpstream up("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\nFRAME");
    js::ProxyPassTarget target;
    target.host = "127.0.0.1";
    target.port = up.port;
    target.prefix = "/ws";
    js::HttpResponse err;
    auto ws = js::ReverseProxy::open_websocket(ws_request(), target, "1.2.3.4", true, err);
    up.thread.join();
    PROXY_CHECK(ws.has_value());
    PROXY_CHECK(ws->head.starts_with("HTTP/1.1 101 "));
    PROXY_CHECK(ws->head.ends_with("\r\n\r\n"));
    PROXY_CHECK(ws->extra == "FRAME");
    close(ws->fd);
    const auto& r = up.received;
    PROXY_CHECK(r.starts_with("GET /ws/chat HTTP/1.1\r\n"));
    PROXY_CHECK(r.find("Upgrade: websocket\r\n") != std::string::npos);
    PROXY_CHECK(r.find("Connection: Upgrade\r\n") != std::string::npos);
    PROXY_CHECK(r.find("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n") != std::string::npos);
    PROXY_CHECK(r.find("X-Forwarded-For: 1.2.3.4\r\n") != std::string::npos);
    return true;
}

bool test_open_websocket_refused() {
    {
        FakeUpstream up("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        js::ProxyPassTarget target;
        target.host = "127.0.0.1";
        target.port = up.port;
        js::HttpResponse err;
        auto ws = js::ReverseProxy::open_websocket(ws_request(), target, "1.2.3.4", false, err);
        PROXY_CHECK(!ws && err.status_code == 403);
    }
    {
        // 101 without Sec-WebSocket-Accept is not a valid upgrade.
        FakeUpstream up("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                        "Connection: Upgrade\r\n\r\n");
        js::ProxyPassTarget target;
        target.host = "127.0.0.1";
        target.port = up.port;
        js::HttpResponse err;
        auto ws = js::ReverseProxy::open_websocket(ws_request(), target, "1.2.3.4", false, err);
        PROXY_CHECK(!ws && err.status_code == 502);
    }
    {
        FakeUpstream up("HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nBad Header: x\r\n\r\n");
        js::ProxyPassTarget target;
        target.host = "127.0.0.1";
        target.port = up.port;
        js::HttpResponse err;
        auto ws = js::ReverseProxy::open_websocket(ws_request(), target, "1.2.3.4", false, err);
        PROXY_CHECK(!ws && err.status_code == 502);
    }
    {
        FakeUpstream up("");
        js::ProxyPassTarget target;
        target.host = "127.0.0.1";
        target.port = up.port;
        target.read_timeout = std::chrono::milliseconds(200);
        js::HttpResponse err;
        auto ws = js::ReverseProxy::open_websocket(ws_request(), target, "1.2.3.4", false, err);
        PROXY_CHECK(!ws && err.status_code == 504);
    }
    return true;
}

[[maybe_unused]] bool reg9 = register_test("proxy_response_framing", test_response_framing);
[[maybe_unused]] bool reg10 = register_test("proxy_pass_reuses_connections",
                                            test_proxy_pass_reuses_connections);
[[maybe_unused]] bool reg11 = register_test("proxy_pass_recovers_from_stale_connection",
                                            test_proxy_pass_recovers_from_stale_connection);
[[maybe_unused]] bool reg12 = register_test("proxy_pass_connection_close_not_pooled",
                                            test_proxy_pass_connection_close_not_pooled);
[[maybe_unused]] bool reg13 = register_test("proxy_open_websocket_success",
                                            test_open_websocket_success);
[[maybe_unused]] bool reg14 = register_test("proxy_open_websocket_refused",
                                            test_open_websocket_refused);

[[maybe_unused]] bool reg4 = register_test("proxy_pass_forwards_and_dechunks",
                                           test_proxy_pass_forwards);
[[maybe_unused]] bool reg5 = register_test("proxy_pass_unreachable_502",
                                           test_proxy_pass_unreachable_502);
[[maybe_unused]] bool reg6 = register_test("proxy_pass_timeout_504", test_proxy_pass_timeout_504);
[[maybe_unused]] bool reg7 = register_test("proxy_pass_response_limit",
                                           test_proxy_pass_response_limit);
[[maybe_unused]] bool reg8 = register_test("proxy_parse_upstream_rejects_garbage",
                                           test_parse_upstream_response_rejects_garbage);

[[maybe_unused]] bool reg1 = register_test("proxy_build_request_strips_hop_by_hop",
                                           test_build_request_strips_hop_by_hop);
[[maybe_unused]] bool reg2 = register_test("proxy_filter_response_strips_hop_by_hop",
                                           test_filter_response_strips_hop_by_hop);
[[maybe_unused]] bool reg3 = register_test("proxy_filter_response_without_connection",
                                           test_filter_response_without_connection);

// ---- TLS upstreams ("proxy_pass https://") ----

struct TlsFiles {
    std::filesystem::path dir;
    std::string cert;
    std::string key;
};

// Self-signed P-256 certificate valid for localhost and 127.0.0.1.
bool make_tls_files(TlsFiles& files, const char* tag) {
    char tmpl[] = "/tmp/justserver-proxy-tls-XXXXXX";
    const char* dir = mkdtemp(tmpl);
    if (!dir) return false;
    files.dir = dir;
    files.cert = (files.dir / (std::string(tag) + "-cert.pem")).string();
    files.key = (files.dir / (std::string(tag) + "-key.pem")).string();
    EVP_PKEY* key = EVP_EC_gen("P-256");
    X509* cert = key ? X509_new() : nullptr;
    bool ok = cert && X509_set_version(cert, 2) == 1 &&
              ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) == 1 &&
              X509_gmtime_adj(X509_getm_notBefore(cert), -60) != nullptr &&
              X509_gmtime_adj(X509_getm_notAfter(cert), 3600) != nullptr &&
              X509_set_pubkey(cert, key) == 1;
    X509_NAME* name = cert ? X509_get_subject_name(cert) : nullptr;
    ok = ok && name &&
         X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                    reinterpret_cast<const unsigned char*>("localhost"), -1, -1,
                                    0) == 1 &&
         X509_set_issuer_name(cert, name) == 1;
    for (const auto& [nid, value] : {std::pair{NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1"},
                                     std::pair{NID_basic_constraints, "critical,CA:TRUE"}}) {
        if (!ok) break;
        X509V3_CTX ctx;
        X509V3_set_ctx(&ctx, cert, cert, nullptr, nullptr, 0);
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
        ok = ext && X509_add_ext(cert, ext, -1) == 1;
        X509_EXTENSION_free(ext);
    }
    ok = ok && X509_sign(cert, key, EVP_sha256()) > 0;
    BIO* cert_bio = ok ? BIO_new_file(files.cert.c_str(), "w") : nullptr;
    BIO* key_bio = ok ? BIO_new_file(files.key.c_str(), "w") : nullptr;
    ok = ok && cert_bio && key_bio && PEM_write_bio_X509(cert_bio, cert) == 1 &&
         PEM_write_bio_PrivateKey(key_bio, key, nullptr, nullptr, 0, nullptr, nullptr) == 1;
    BIO_free(cert_bio);
    BIO_free(key_bio);
    X509_free(cert);
    EVP_PKEY_free(key);
    return ok;
}

// Local TLS 1.3 backend. HTTP mode answers `reply` to up to `per_conn`
// requests per connection (then optionally sends close_notify). WebSocket
// mode answers a 101 and echoes every byte.
struct TlsUpstream {
    uint16_t port = 0;
    int listen_fd = -1;
    SSL_CTX* ctx = nullptr;
    std::string reply;
    int per_conn = 1;
    bool websocket = false;
    bool close_notify = false;
    std::atomic<int> accepted{0};
    std::atomic<int> handshakes{0};
    std::atomic<bool> stop{false};
    std::thread thread;

    TlsUpstream(const TlsFiles& files, std::string answer, int max_per_conn, bool ws = false,
                bool notify = false)
        : reply(std::move(answer)), per_conn(max_per_conn), websocket(ws), close_notify(notify) {
        signal(SIGPIPE, SIG_IGN);
        ctx = SSL_CTX_new(TLS_server_method());
        SSL_CTX_use_certificate_file(ctx, files.cert.c_str(), SSL_FILETYPE_PEM);
        SSL_CTX_use_PrivateKey_file(ctx, files.key.c_str(), SSL_FILETYPE_PEM);
        listen_fd = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        listen(listen_fd, 8);
        socklen_t len = sizeof(addr);
        getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &len);
        port = ntohs(addr.sin_port);
        thread = std::thread([this] { run(); });
    }

    void run() {
        while (!stop) {
            pollfd pfd{listen_fd, POLLIN, 0};
            if (poll(&pfd, 1, 50) <= 0) continue;
            const int fd = accept(listen_fd, nullptr, nullptr);
            if (fd < 0) continue;
            ++accepted;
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
    }

    bool read_head(SSL* ssl, std::string& data) {
        char buf[4096];
        while (data.find("\r\n\r\n") == std::string::npos) {
            const int n = SSL_read(ssl, buf, sizeof(buf));
            if (n <= 0 || data.size() > 65536) return false;
            data.append(buf, static_cast<size_t>(n));
        }
        data.erase(0, data.find("\r\n\r\n") + 4);
        return true;
    }

    void serve(SSL* ssl) {
        std::string data;
        if (websocket) {
            if (!read_head(ssl, data)) return;
            const std::string head = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                                     "Connection: Upgrade\r\nSec-WebSocket-Accept: x=\r\n\r\n";
            SSL_write(ssl, head.data(), static_cast<int>(head.size()));
            if (!data.empty()) SSL_write(ssl, data.data(), static_cast<int>(data.size()));
            char buf[4096];
            while (true) {
                const int n = SSL_read(ssl, buf, sizeof(buf));
                if (n <= 0) break;
                SSL_write(ssl, buf, n);
            }
            return;
        }
        for (int i = 0; i < per_conn; ++i) {
            if (!read_head(ssl, data)) return;
            SSL_write(ssl, reply.data(), static_cast<int>(reply.size()));
        }
        if (close_notify) {
            SSL_shutdown(ssl);
            // Keep TCP open: the proxy must notice the close_notify alone.
            char byte = 0;
            SSL_read(ssl, &byte, 1);
        }
    }

    ~TlsUpstream() {
        js::UpstreamPool::instance().clear();
        stop = true;
        thread.join();
        close(listen_fd);
        SSL_CTX_free(ctx);
    }
};

js::ProxyPassTarget tls_target(uint16_t port, const std::string& ca) {
    js::ProxyPassTarget target;
    target.host = "127.0.0.1";
    target.port = port;
    target.connect_timeout = std::chrono::milliseconds(2000);
    target.read_timeout = std::chrono::milliseconds(2000);
    js::UpstreamTls tls;
    tls.ca_file = ca;
    target.tls = tls;
    return target;
}

const char* const kOk = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

bool test_tls_upstream_verified() {
    TlsFiles files;
    PROXY_CHECK(make_tls_files(files, "good"));
    {
        TlsUpstream up(files, kOk, 1);
        // Default verified name = the IPv4 host (SAN IP:127.0.0.1)
        auto target = tls_target(up.port, files.cert);
        auto resp = js::ReverseProxy::proxy_pass(proxied_request(), target, "1.2.3.4", true);
        PROXY_CHECK(resp.status_code == 200 && resp.body == "ok");
        // SNI + DNS name verification
        target.tls->server_name = "localhost";
        resp = js::ReverseProxy::proxy_pass(proxied_request(), target, "1.2.3.4", true);
        PROXY_CHECK(resp.status_code == 200 && resp.body == "ok");
        PROXY_CHECK(up.handshakes == 2);
    }
    std::filesystem::remove_all(files.dir);
    return true;
}

bool test_tls_upstream_rejects_bad_certificate() {
    TlsFiles files;
    TlsFiles other;
    PROXY_CHECK(make_tls_files(files, "good"));
    PROXY_CHECK(make_tls_files(other, "other"));
    {
        TlsUpstream up(files, kOk, 1);
        // Wrong CA
        auto target = tls_target(up.port, other.cert);
        auto resp = js::ReverseProxy::proxy_pass(proxied_request(), target, "1.2.3.4", true);
        PROXY_CHECK(resp.status_code == 502);
        // Default system CAs do not trust the self-signed certificate
        target = tls_target(up.port, "");
        resp = js::ReverseProxy::proxy_pass(proxied_request(), target, "1.2.3.4", true);
        PROXY_CHECK(resp.status_code == 502);
        // Right CA, wrong host name
        target = tls_target(up.port, files.cert);
        target.tls->server_name = "wrong.example";
        resp = js::ReverseProxy::proxy_pass(proxied_request(), target, "1.2.3.4", true);
        PROXY_CHECK(resp.status_code == 502);
        // Right CA, wrong IP
        target.tls->server_name = "127.0.0.2";
        resp = js::ReverseProxy::proxy_pass(proxied_request(), target, "1.2.3.4", true);
        PROXY_CHECK(resp.status_code == 502);
        PROXY_CHECK(up.handshakes == 0);
        // Unreadable CA file
        target = tls_target(up.port, (files.dir / "missing.pem").string());
        resp = js::ReverseProxy::proxy_pass(proxied_request(), target, "1.2.3.4", true);
        PROXY_CHECK(resp.status_code == 502);
        // proxy_ssl_verify off (insecure) accepts any certificate
        target = tls_target(up.port, other.cert);
        target.tls->verify = false;
        resp = js::ReverseProxy::proxy_pass(proxied_request(), target, "1.2.3.4", true);
        PROXY_CHECK(resp.status_code == 200 && resp.body == "ok");
    }
    std::filesystem::remove_all(files.dir);
    std::filesystem::remove_all(other.dir);
    return true;
}

bool test_tls_upstream_pooled() {
    TlsFiles files;
    PROXY_CHECK(make_tls_files(files, "good"));
    {
        TlsUpstream up(files, kOk, 1000);
        auto target = tls_target(up.port, files.cert);
        target.keepalive = 4;
        for (int i = 0; i < 5; ++i) {
            auto resp = js::ReverseProxy::proxy_pass(proxied_request(), target, "1.2.3.4", true);
            PROXY_CHECK(resp.status_code == 200 && resp.body == "ok");
            // Idle long enough for TLS 1.3 session tickets to arrive
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
        }
        PROXY_CHECK(up.accepted == 1);
        // Plain pool entries for the same address are separate
        PROXY_CHECK(js::UpstreamPool::instance().idle_count(
                        "127.0.0.1:" + std::to_string(up.port)) == 0);
    }
    std::filesystem::remove_all(files.dir);
    return true;
}

bool test_tls_upstream_close_notify_not_reused() {
    TlsFiles files;
    PROXY_CHECK(make_tls_files(files, "good"));
    {
        TlsUpstream up(files, kOk, 1, false, true);
        auto target = tls_target(up.port, files.cert);
        target.keepalive = 4;
        for (int i = 0; i < 3; ++i) {
            auto resp = js::ReverseProxy::proxy_pass(proxied_request(), target, "1.2.3.4", true);
            PROXY_CHECK(resp.status_code == 200 && resp.body == "ok");
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        PROXY_CHECK(up.accepted == 3);
    }
    std::filesystem::remove_all(files.dir);
    return true;
}

bool test_tls_upstream_handshake_timeout() {
    // Accepts TCP (backlog) but never speaks TLS.
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    listen(fd, 8);
    socklen_t len = sizeof(addr);
    getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len);
    auto target = tls_target(ntohs(addr.sin_port), "");
    target.connect_timeout = std::chrono::milliseconds(200);
    const auto start = std::chrono::steady_clock::now();
    auto resp = js::ReverseProxy::proxy_pass(proxied_request(), target, "1.2.3.4", true);
    const auto took = std::chrono::steady_clock::now() - start;
    close(fd);
    PROXY_CHECK(resp.status_code == 504);
    PROXY_CHECK(took < std::chrono::seconds(2));
    return true;
}

bool test_tls_upstream_websocket() {
    TlsFiles files;
    PROXY_CHECK(make_tls_files(files, "good"));
    {
        TlsUpstream up(files, "", 1, true);
        auto target = tls_target(up.port, files.cert);
        js::HttpResponse err;
        auto ws = js::ReverseProxy::open_websocket(ws_request(), target, "1.2.3.4", true, err);
        PROXY_CHECK(ws.has_value());
        PROXY_CHECK(ws->head.starts_with("HTTP/1.1 101 "));
        PROXY_CHECK(js::ReverseProxy::active_tls_relays() == 1);
        const std::string msg = "hello over tls";
        PROXY_CHECK(send(ws->fd, msg.data(), msg.size(), MSG_NOSIGNAL) ==
                    static_cast<ssize_t>(msg.size()));
        std::string echoed = ws->extra;
        char buf[256];
        while (echoed.size() < msg.size()) {
            pollfd pfd{ws->fd, POLLIN, 0};
            if (poll(&pfd, 1, 2000) <= 0) break;
            const auto n = recv(ws->fd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            echoed.append(buf, static_cast<size_t>(n));
        }
        PROXY_CHECK(echoed == msg);
        close(ws->fd);
        for (int i = 0; i < 200 && js::ReverseProxy::active_tls_relays() > 0; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        PROXY_CHECK(js::ReverseProxy::active_tls_relays() == 0);

        // A certificate that does not verify fails the upgrade closed.
        target.tls->server_name = "wrong.example";
        ws = js::ReverseProxy::open_websocket(ws_request(), target, "1.2.3.4", true, err);
        PROXY_CHECK(!ws && err.status_code == 502);
    }
    std::filesystem::remove_all(files.dir);
    return true;
}

[[maybe_unused]] bool reg15 = register_test("proxy_tls_upstream_verified",
                                            test_tls_upstream_verified);
[[maybe_unused]] bool reg16 = register_test("proxy_tls_upstream_rejects_bad_certificate",
                                            test_tls_upstream_rejects_bad_certificate);
[[maybe_unused]] bool reg17 = register_test("proxy_tls_upstream_pooled",
                                            test_tls_upstream_pooled);
[[maybe_unused]] bool reg18 = register_test("proxy_tls_upstream_close_notify_not_reused",
                                            test_tls_upstream_close_notify_not_reused);
[[maybe_unused]] bool reg19 = register_test("proxy_tls_upstream_handshake_timeout",
                                            test_tls_upstream_handshake_timeout);
[[maybe_unused]] bool reg20 = register_test("proxy_tls_upstream_websocket",
                                            test_tls_upstream_websocket);

} // namespace
