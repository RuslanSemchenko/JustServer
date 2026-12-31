#include "net/proxy.hpp"
#include "core/logger.hpp"
#include "core/metrics.hpp"
#include "core/config.hpp"

#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <cstring>
#include <algorithm>
#include <charconv>
#include <cerrno>
#include <climits>
#include <atomic>
#include <map>
#include <thread>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>

namespace js {

namespace {

void free_upstream(int fd, SSL* ssl) {
    if (ssl) SSL_free(ssl);
    if (fd >= 0) close(fd);
}

// An idle pooled connection is alive when nothing is readable. For TLS,
// readable bytes may be post-handshake records (session tickets): they are
// consumed without blocking; application data, close_notify or an error
// make the connection unusable.
bool idle_alive(int fd, SSL* ssl) {
    char probe = 0;
    const auto n = recv(fd, &probe, 1, MSG_PEEK | MSG_DONTWAIT);
    const bool nothing = n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
    if (!ssl) return nothing;
    if (SSL_pending(ssl) > 0) return false;
    if (nothing) return true;
    if (n <= 0) return false;
    const int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    ERR_clear_error();
    char byte = 0;
    const int r = SSL_read(ssl, &byte, 1);
    const int err = SSL_get_error(ssl, r);
    fcntl(fd, F_SETFL, flags);
    ERR_clear_error();
    return r <= 0 && err == SSL_ERROR_WANT_READ && SSL_pending(ssl) == 0;
}

std::string ascii_lower(std::string_view s) {
    std::string out(s);
    for (auto& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

std::string_view trim_ows(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
    return s;
}

// Erase every header whose name matches `name` case-insensitively
void erase_header_ci(std::unordered_map<std::string, std::string>& headers,
                     std::string_view name) {
    const auto lname = ascii_lower(name);
    std::erase_if(headers, [&](const auto& kv) { return ascii_lower(kv.first) == lname; });
}

void set_header_ci(std::unordered_map<std::string, std::string>& headers,
                   const std::string& name, std::string value) {
    erase_header_ci(headers, name);
    headers[name] = std::move(value);
}

} // namespace

void ReverseProxy::strip_hop_by_hop(std::unordered_map<std::string, std::string>& headers) {
    std::vector<std::string> remove = {
        "connection", "keep-alive", "proxy-connection", "te", "trailer",
        "transfer-encoding", "upgrade", "proxy-authorization", "proxy-authenticate",
    };
    // Collect every token listed in Connection header(s)
    for (const auto& [key, value] : headers) {
        if (ascii_lower(key) != "connection") continue;
        std::string_view rest(value);
        while (!rest.empty()) {
            auto comma = rest.find(',');
            auto token = trim_ows(rest.substr(0, comma));
            if (!token.empty()) remove.push_back(ascii_lower(token));
            if (comma == std::string_view::npos) break;
            rest.remove_prefix(comma + 1);
        }
    }
    std::erase_if(headers, [&](const auto& kv) {
        const auto lname = ascii_lower(kv.first);
        return std::find(remove.begin(), remove.end(), lname) != remove.end();
    });
}

void ReverseProxy::filter_response(HttpResponse& resp) {
    strip_hop_by_hop(resp.headers);
}

ReverseProxy::ReverseProxy() = default;
ReverseProxy::~ReverseProxy() = default;

void ReverseProxy::add_route(ProxyRoute route) {
    std::string prefix = route.prefix;

    // Store the route first (move backends into stable storage)
    routes_.push_back(std::move(route));

    // Sort routes by prefix length (longest first) for matching
    std::ranges::sort(routes_, [](const ProxyRoute& a, const ProxyRoute& b) {
        return a.prefix.size() > b.prefix.size();
    });

    // Find the stored route (may have moved during sort) and create LB from it
    for (auto& r : routes_) {
        if (r.prefix == prefix) {
            auto lb = LoadBalancer::create(r.lb_algorithm, r.backends);
            load_balancers_[prefix] = std::move(lb);
            break;
        }
    }

    LOG_INFO("Proxy route added: " + prefix + " -> backends configured");
}

bool ReverseProxy::matches(const HttpRequest& req) const {
    return find_route(req) != nullptr;
}

const ProxyRoute* ReverseProxy::find_route(const HttpRequest& req) const {
    for (const auto& route : routes_) {
        if (req.path.starts_with(route.prefix)) {
            return &route;
        }
    }
    return nullptr;
}

std::optional<HttpResponse> ReverseProxy::proxy_request(const HttpRequest& req,
                                                          const std::string& client_ip) {
    const auto* route = find_route(req);
    if (!route) return std::nullopt;

    // Check cache first
    if (route->cache_enabled) {
        auto cache_key = HttpCache::build_key(req);
        auto cached = cache_.get(cache_key);
        if (cached) {
            LOG_DEBUG("Cache hit for " + req.uri);
            return cached;
        }
    }

    // Select a backend
    auto lb_it = load_balancers_.find(route->prefix);
    if (lb_it == load_balancers_.end()) return std::nullopt;

    // Try with retries
    for (int attempt = 0; attempt <= route->max_retries; ++attempt) {
        // Use client IP as key for consistent hashing
        Backend* backend = lb_it->second->select(client_ip);
        if (!backend) {
            LOG_ERROR("No healthy backends for route: " + route->prefix);
            return HttpResponse::make_error(502, "No healthy backends available");
        }

        auto start = std::chrono::steady_clock::now();
        auto result = forward_to_backend(req, backend, *route, client_ip);
        auto elapsed = std::chrono::steady_clock::now() - start;
        auto latency = std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed);

        if (result) {
            lb_it->second->report_result(backend, latency, true);

            // Cache the response if cacheable
            if (route->cache_enabled && HttpCache::is_cacheable(req, *result)) {
                cache_.put(HttpCache::build_key(req), *result, route->cache_ttl);
            }

            return result;
        }

        lb_it->second->report_result(backend, latency, false);
        LOG_WARN("Backend " + backend->address + " failed, attempt " +
                 std::to_string(attempt + 1) + "/" + std::to_string(route->max_retries + 1));
    }

    return HttpResponse::make_error(502, "All backend attempts failed");
}

std::optional<HttpResponse> ReverseProxy::forward_to_backend(const HttpRequest& req,
                                                               Backend* backend,
                                                               const ProxyRoute& route,
                                                               const std::string& client_ip) {
    auto proxy_req = build_proxy_request(req, route, *backend, client_ip);
    return do_http_request(proxy_req, *backend, route);
}

HttpRequest ReverseProxy::build_proxy_request(const HttpRequest& req, const ProxyRoute& route,
                                                const Backend& backend,
                                                const std::string& client_ip) {
    HttpRequest proxy_req = req;

    // Strip hop-by-hop headers (RFC 9110 Section 7.6.1), including those
    // named in Connection. These must not be forwarded to the backend.
    strip_hop_by_hop(proxy_req.headers);

    // Set Host header to backend
    set_header_ci(proxy_req.headers, "Host", backend.host + ":" + std::to_string(backend.port));

    // Add X-Forwarded-* headers
    set_header_ci(proxy_req.headers, "X-Forwarded-For", client_ip);
    set_header_ci(proxy_req.headers, "X-Forwarded-Proto", "https");
    set_header_ci(proxy_req.headers, "X-Real-IP", client_ip);

    // Add custom headers from route config
    for (const auto& [key, value] : route.add_headers) {
        set_header_ci(proxy_req.headers, key, value);
    }

    // Remove headers as configured
    for (const auto& key : route.remove_headers) {
        erase_header_ci(proxy_req.headers, key);
    }

    return proxy_req;
}

std::optional<HttpResponse> ReverseProxy::do_http_request(const HttpRequest& req,
                                                            const Backend& backend,
                                                            const ProxyRoute& route) {
    static constexpr size_t MAX_PROXY_RESPONSE = 64 * 1024 * 1024;
    ProxyError error = ProxyError::NONE;
    return exchange(req, backend, route.connect_timeout, route.read_timeout,
                    MAX_PROXY_RESPONSE, error);
}

namespace {

bool has_ctl(std::string_view s) {
    return std::ranges::any_of(s, [](char c) {
        const auto u = static_cast<unsigned char>(c);
        return u == '\r' || u == '\n' || u == 0;
    });
}

// Percent-encode a canonical (decoded) path or a raw query for the upstream
// request line. `keep` lists the bytes that may stay literal.
std::string encode_for_upstream(std::string_view s, std::string_view keep) {
    static constexpr char hex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size());
    for (const char c : s) {
        const auto u = static_cast<unsigned char>(c);
        const bool plain = (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') ||
                           (u >= '0' && u <= '9') || keep.contains(c);
        if (plain) {
            out.push_back(c);
        } else {
            out.push_back('%');
            out.push_back(hex[u >> 4]);
            out.push_back(hex[u & 0x0f]);
        }
    }
    return out;
}

// Decode a chunked body; nullopt on malformed framing or when it exceeds max.
std::optional<std::string> decode_chunked(std::string_view data, size_t max_body) {
    std::string out;
    while (true) {
        const auto line_end = data.find("\r\n");
        if (line_end == std::string_view::npos || line_end > 64) return std::nullopt;
        auto size_text = data.substr(0, line_end);
        const auto semi = size_text.find(';');
        if (semi != std::string_view::npos) size_text = size_text.substr(0, semi);
        size_text = trim_ows(size_text);
        size_t size = 0;
        const auto res = std::from_chars(size_text.data(), size_text.data() + size_text.size(),
                                         size, 16);
        if (size_text.empty() || res.ec != std::errc{} ||
            res.ptr != size_text.data() + size_text.size()) {
            return std::nullopt;
        }
        data.remove_prefix(line_end + 2);
        if (size == 0) return out;  // Trailers are ignored
        if (size > max_body - out.size() || data.size() < 2 || size > data.size() - 2) {
            return std::nullopt;
        }
        if (data.substr(size, 2) != "\r\n") return std::nullopt;
        out.append(data.substr(0, size));
        data.remove_prefix(size + 2);
    }
}

} // namespace

std::optional<HttpResponse> ReverseProxy::parse_upstream_response(std::string_view data,
                                                                  size_t max_body) {
    const auto header_end = data.find("\r\n\r\n");
    if (header_end == std::string_view::npos) return std::nullopt;
    const auto head = data.substr(0, header_end + 2);
    auto body = data.substr(header_end + 4);

    const auto first_line_end = head.find("\r\n");
    const auto status_line = head.substr(0, first_line_end);
    if (!status_line.starts_with("HTTP/1.") || status_line.size() < 12 ||
        status_line[8] != ' ') {
        return std::nullopt;
    }
    HttpResponse resp;
    resp.status_code = 0;
    for (size_t i = 9; i < 12; ++i) {
        const char c = status_line[i];
        if (c < '0' || c > '9') return std::nullopt;
        resp.status_code = resp.status_code * 10 + (c - '0');
    }
    if (resp.status_code < 100 || resp.status_code > 599) return std::nullopt;
    if (status_line.size() > 12) {
        if (status_line[12] != ' ') return std::nullopt;
        resp.status_text = std::string(status_line.substr(13));
    } else {
        resp.status_text.clear();
    }
    if (has_ctl(resp.status_text)) return std::nullopt;

    resp.headers.clear();
    bool chunked = false;
    std::optional<size_t> content_length;
    size_t pos = first_line_end + 2;
    while (pos < head.size()) {
        const auto line_end = head.find("\r\n", pos);
        const auto line = head.substr(pos, line_end - pos);
        pos = line_end + 2;
        const auto colon = line.find(':');
        if (colon == std::string_view::npos || colon == 0) return std::nullopt;
        const auto name = line.substr(0, colon);
        const auto value = trim_ows(line.substr(colon + 1));
        if (name.find_first_of(" \t") != std::string_view::npos || has_ctl(name) ||
            has_ctl(value)) {
            return std::nullopt;
        }
        const auto lname = ascii_lower(name);
        if (lname == "transfer-encoding") {
            if (ascii_lower(value).contains("chunked")) chunked = true;
        } else if (lname == "content-length") {
            size_t parsed = 0;
            const auto res = std::from_chars(value.data(), value.data() + value.size(), parsed);
            if (value.empty() || res.ec != std::errc{} || res.ptr != value.data() + value.size() ||
                (content_length && *content_length != parsed)) {
                return std::nullopt;
            }
            content_length = parsed;
        }
        auto& slot = resp.headers[std::string(name)];
        if (!slot.empty()) slot += ", ";
        slot += value;
    }

    if (chunked) {
        auto decoded = decode_chunked(body, max_body);
        if (!decoded) return std::nullopt;
        resp.body = std::move(*decoded);
    } else if (content_length) {
        if (*content_length > max_body || body.size() < *content_length) return std::nullopt;
        resp.body = std::string(body.substr(0, *content_length));
    } else {
        if (body.size() > max_body) return std::nullopt;
        resp.body = std::string(body);
    }

    filter_response(resp);
    // The body is re-framed by HttpResponse::serialize.
    erase_header_ci(resp.headers, "content-length");
    return resp;
}

UpstreamPool& UpstreamPool::instance() {
    static UpstreamPool pool;
    return pool;
}

UpstreamPool::~UpstreamPool() {
    clear();
}

int UpstreamPool::acquire(const std::string& key, std::chrono::seconds idle_timeout) {
    auto conn = acquire_conn(key, idle_timeout);
    if (conn.ssl) {
        // Plain callers cannot use a TLS session.
        free_upstream(conn.fd, conn.ssl);
        return -1;
    }
    return conn.fd;
}

UpstreamPool::Conn UpstreamPool::acquire_conn(const std::string& key,
                                              std::chrono::seconds idle_timeout) {
    const auto now = std::chrono::steady_clock::now();
    while (true) {
        Idle entry;
        {
            // The liveness probe below runs outside the lock.
            std::lock_guard lock(mutex_);
            auto it = idle_.find(key);
            if (it == idle_.end() || it->second.empty()) return {};
            entry = it->second.back();
            it->second.pop_back();
            --total_;
        }
        if (now - entry.since >= idle_timeout) {
            free_upstream(entry.fd, entry.ssl);
            continue;
        }
        // A live idle connection has nothing to read: EOF, stray bytes or an
        // error mean the upstream closed it or broke the protocol.
        if (idle_alive(entry.fd, entry.ssl)) return Conn{entry.fd, entry.ssl};
        free_upstream(entry.fd, entry.ssl);
    }
    return {};
}

void UpstreamPool::release(const std::string& key, int fd, size_t max_idle, ssl_st* ssl) {
    if (fd < 0) {
        if (ssl) SSL_free(ssl);
        return;
    }
    std::lock_guard lock(mutex_);
    auto& list = idle_[key];
    if (max_idle == 0 || total_ >= MAX_TOTAL_IDLE) {
        free_upstream(fd, ssl);
        return;
    }
    while (list.size() >= max_idle) {
        free_upstream(list.front().fd, list.front().ssl);  // Evict the oldest
        list.pop_front();
        --total_;
    }
    list.push_back(Idle{fd, ssl, std::chrono::steady_clock::now()});
    ++total_;
}

size_t UpstreamPool::idle_count(const std::string& key) {
    std::lock_guard lock(mutex_);
    auto it = idle_.find(key);
    return it == idle_.end() ? 0 : it->second.size();
}

void UpstreamPool::clear() {
    std::lock_guard lock(mutex_);
    for (auto& [key, list] : idle_) {
        for (const auto& entry : list) free_upstream(entry.fd, entry.ssl);
    }
    idle_.clear();
    total_ = 0;
}

ReverseProxy::Framing ReverseProxy::response_framing(std::string_view data, bool head_request,
                                                     size_t& length, bool& reusable) {
    length = 0;
    reusable = false;
    const auto header_end = data.find("\r\n\r\n");
    if (header_end == std::string_view::npos) return Framing::NEED_MORE;
    const auto head = data.substr(0, header_end + 2);
    const size_t body_start = header_end + 4;
    const auto first_line_end = head.find("\r\n");
    const auto status_line = head.substr(0, first_line_end);
    if (!status_line.starts_with("HTTP/1.") || status_line.size() < 12 ||
        status_line[8] != ' ') {
        return Framing::BAD;
    }
    int status = 0;
    for (size_t i = 9; i < 12; ++i) {
        const char c = status_line[i];
        if (c < '0' || c > '9') return Framing::BAD;
        status = status * 10 + (c - '0');
    }
    bool keep = status_line[7] == '1';  // HTTP/1.1 defaults to keep-alive
    bool chunked = false;
    std::optional<size_t> content_length;
    size_t pos = first_line_end + 2;
    while (pos < head.size()) {
        const auto line_end = head.find("\r\n", pos);
        const auto line = head.substr(pos, line_end - pos);
        pos = line_end + 2;
        const auto colon = line.find(':');
        if (colon == std::string_view::npos || colon == 0) return Framing::BAD;
        const auto lname = ascii_lower(line.substr(0, colon));
        const auto value = ascii_lower(trim_ows(line.substr(colon + 1)));
        if (lname == "connection") {
            if (value.contains("close")) keep = false;
            if (value.contains("keep-alive")) keep = true;
        } else if (lname == "transfer-encoding") {
            if (value.contains("chunked")) chunked = true;
        } else if (lname == "content-length") {
            size_t parsed = 0;
            const auto res = std::from_chars(value.data(), value.data() + value.size(), parsed);
            if (value.empty() || res.ec != std::errc{} ||
                res.ptr != value.data() + value.size() ||
                (content_length && *content_length != parsed)) {
                return Framing::BAD;
            }
            content_length = parsed;
        }
    }
    if (chunked && content_length) keep = false;  // Ambiguous framing: never reuse
    // Interim 1xx answers are not supported on pooled connections.
    if (status < 200) return Framing::UNTIL_EOF;

    if (head_request || status == 204 || status == 304) {
        length = body_start;
        reusable = keep;
        return Framing::COMPLETE;
    }
    if (chunked) {
        size_t p = body_start;
        while (true) {
            const auto line_end = data.find("\r\n", p);
            if (line_end == std::string_view::npos) {
                return data.size() - p > 64 ? Framing::BAD : Framing::NEED_MORE;
            }
            if (line_end - p > 64) return Framing::BAD;
            auto size_text = data.substr(p, line_end - p);
            const auto semi = size_text.find(';');
            if (semi != std::string_view::npos) size_text = size_text.substr(0, semi);
            size_text = trim_ows(size_text);
            size_t size = 0;
            const auto res = std::from_chars(size_text.data(),
                                             size_text.data() + size_text.size(), size, 16);
            if (size_text.empty() || res.ec != std::errc{} ||
                res.ptr != size_text.data() + size_text.size()) {
                return Framing::BAD;
            }
            p = line_end + 2;
            if (size == 0) {
                // Optional trailers, then the terminating empty line.
                if (data.size() - p >= 2 && data.substr(p, 2) == "\r\n") {
                    length = p + 2;
                } else {
                    const auto end = data.find("\r\n\r\n", p);
                    if (end == std::string_view::npos) return Framing::NEED_MORE;
                    length = end + 4;
                }
                reusable = keep;
                return Framing::COMPLETE;
            }
            if (size > data.size() - p || data.size() - p - size < 2) return Framing::NEED_MORE;
            p += size + 2;
        }
    }
    if (content_length) {
        if (data.size() - body_start < *content_length) return Framing::NEED_MORE;
        length = body_start + *content_length;
        reusable = keep;
        return Framing::COMPLETE;
    }
    return Framing::UNTIL_EOF;
}

namespace {

// Blocking TCP connection to an IPv4 upstream, connect bounded by `timeout`.
int connect_upstream(const Backend& backend, std::chrono::milliseconds timeout,
                     ProxyError& error) {
    error = ProxyError::CONNECT;
    int sockfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sockfd < 0) return -1;

    int opt = 1;
    setsockopt(sockfd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(backend.port);
    if (inet_pton(AF_INET, backend.host.c_str(), &addr.sin_addr) <= 0) {
        close(sockfd);
        return -1;
    }

    int flags = fcntl(sockfd, F_GETFL, 0);
    fcntl(sockfd, F_SETFL, flags | O_NONBLOCK);
    int ret = connect(sockfd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
    if (ret < 0 && errno != EINPROGRESS) {
        close(sockfd);
        return -1;
    }
    if (ret < 0) {
        struct pollfd pfd{};
        pfd.fd = sockfd;
        pfd.events = POLLOUT;
        const auto timeout_ms = std::clamp<long long>(timeout.count(), 1, INT32_MAX);
        const int polled = poll(&pfd, 1, static_cast<int>(timeout_ms));
        if (polled <= 0) {
            if (polled == 0) error = ProxyError::TIMEOUT;
            close(sockfd);
            return -1;
        }
        int so_error = 0;
        socklen_t errlen = sizeof(so_error);
        getsockopt(sockfd, SOL_SOCKET, SO_ERROR, &so_error, &errlen);
        if (so_error != 0) {
            if (so_error == ETIMEDOUT) error = ProxyError::TIMEOUT;
            close(sockfd);
            return -1;
        }
    }
    fcntl(sockfd, F_SETFL, flags);
    error = ProxyError::NONE;
    return sockfd;
}

void set_io_timeouts(int fd, std::chrono::milliseconds timeout) {
    struct timeval tv{};
    tv.tv_sec = static_cast<time_t>(timeout.count() / 1000);
    tv.tv_usec = static_cast<suseconds_t>((timeout.count() % 1000) * 1000);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

// Upstream connection: plain socket or TLS session over it.
struct UpConn {
    int fd = -1;
    SSL* ssl = nullptr;
};

void close_conn(UpConn& c) {
    free_upstream(c.fd, c.ssl);
    c = UpConn{};
}

// Map an SSL I/O failure to errno: EAGAIN for a timeout (blocking socket with
// SO_RCVTIMEO/SO_SNDTIMEO) or a non-blocking retry, ECONNRESET otherwise.
void ssl_failure_errno(SSL* ssl, int r, int saved_errno) {
    const int err = SSL_get_error(ssl, r);
    ERR_clear_error();
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE ||
        (err == SSL_ERROR_SYSCALL && (saved_errno == EAGAIN || saved_errno == EWOULDBLOCK))) {
        errno = EAGAIN;
    } else {
        errno = ECONNRESET;
    }
}

ssize_t conn_send(const UpConn& c, const char* data, size_t len) {
    if (!c.ssl) return send(c.fd, data, len, MSG_NOSIGNAL);
    ERR_clear_error();
    const int r = SSL_write(c.ssl, data, static_cast<int>(std::min<size_t>(len, INT_MAX)));
    if (r > 0) return r;
    ssl_failure_errno(c.ssl, r, errno);
    return -1;
}

// 0 = orderly close (FIN or close_notify). A TLS EOF without close_notify is
// an error so a truncated answer is never accepted as complete.
ssize_t conn_recv(const UpConn& c, char* buf, size_t len) {
    if (!c.ssl) return recv(c.fd, buf, len, 0);
    ERR_clear_error();
    const int r = SSL_read(c.ssl, buf, static_cast<int>(std::min<size_t>(len, INT_MAX)));
    if (r > 0) return r;
    if (SSL_get_error(c.ssl, r) == SSL_ERROR_ZERO_RETURN) {
        ERR_clear_error();
        return 0;
    }
    ssl_failure_errno(c.ssl, r, errno);
    return -1;
}

// One client SSL_CTX per (verify, CA file); bounded cache.
SSL_CTX* client_ctx(const UpstreamTls& tls) {
    static constexpr size_t MAX_CTX = 64;
    struct CtxFree {
        void operator()(SSL_CTX* ctx) const { SSL_CTX_free(ctx); }
    };
    static std::mutex mutex;
    static std::map<std::string, std::unique_ptr<SSL_CTX, CtxFree>> cache;
    const std::string key = (tls.verify ? "1|" : "0|") + tls.ca_file;
    std::lock_guard lock(mutex);
    if (auto it = cache.find(key); it != cache.end()) return it->second.get();
    if (cache.size() >= MAX_CTX) return nullptr;
    std::unique_ptr<SSL_CTX, CtxFree> ctx(SSL_CTX_new(TLS_client_method()));
    if (!ctx) return nullptr;
    SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION);
    SSL_CTX_set_options(ctx.get(), SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
    if (tls.verify) {
        const int loaded = tls.ca_file.empty()
            ? SSL_CTX_set_default_verify_paths(ctx.get())
            : SSL_CTX_load_verify_locations(ctx.get(), tls.ca_file.c_str(), nullptr);
        if (loaded != 1) {
            ERR_clear_error();
            LOG_ERROR("proxy_pass: cannot load upstream CA '" + tls.ca_file + "'");
            return nullptr;  // Not cached: a fixed file is picked up later
        }
        SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
    } else {
        SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_NONE, nullptr);
    }
    auto* raw = ctx.get();
    cache.emplace(key, std::move(ctx));
    return raw;
}

// TLS handshake over a connected blocking socket, bounded by `timeout`.
// Verification failures fail closed (CONNECT -> 502).
SSL* tls_handshake(int fd, const UpstreamTls& tls, const std::string& host,
                   std::chrono::milliseconds timeout, ProxyError& error) {
    error = ProxyError::CONNECT;
    SSL_CTX* ctx = client_ctx(tls);
    if (!ctx) return nullptr;
    SSL* ssl = SSL_new(ctx);
    if (!ssl) {
        ERR_clear_error();
        return nullptr;
    }
    const std::string& name = tls.server_name.empty() ? host : tls.server_name;
    in_addr ip{};
    const bool is_ip = inet_pton(AF_INET, name.c_str(), &ip) == 1;
    bool ok = SSL_set_fd(ssl, fd) == 1;
    if (ok && !is_ip) ok = SSL_set_tlsext_host_name(ssl, name.c_str()) == 1;  // No SNI for IPs
    if (ok && tls.verify) {
        if (is_ip) {
            ok = X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), name.c_str()) == 1;
        } else {
            SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
            ok = SSL_set1_host(ssl, name.c_str()) == 1;
        }
    }
    if (!ok) {
        ERR_clear_error();
        SSL_free(ssl);
        return nullptr;
    }

    const int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    bool done = false;
    while (true) {
        ERR_clear_error();
        const int r = SSL_connect(ssl);
        if (r == 1) {
            done = true;
            break;
        }
        const int err = SSL_get_error(ssl, r);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            const long verify = SSL_get_verify_result(ssl);
            LOG_WARN("proxy_pass: TLS handshake with " + host + " failed" +
                     (verify != X509_V_OK
                          ? std::string(": ") + X509_verify_cert_error_string(verify)
                          : std::string()));
            break;
        }
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (left <= 0) {
            error = ProxyError::TIMEOUT;
            break;
        }
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = err == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT;
        const int polled = poll(&pfd, 1, static_cast<int>(std::min<long long>(left, INT32_MAX)));
        if (polled < 0 && errno == EINTR) continue;
        if (polled == 0) {
            error = ProxyError::TIMEOUT;
            break;
        }
        if (polled < 0) break;
    }
    ERR_clear_error();
    fcntl(fd, F_SETFL, flags);
    if (!done) {
        SSL_free(ssl);
        return nullptr;
    }
    error = ProxyError::NONE;
    return ssl;
}

// TCP connect plus, for TLS upstreams, the handshake.
UpConn connect_conn(const Backend& backend, std::chrono::milliseconds timeout,
                    const UpstreamTls* tls, ProxyError& error) {
    UpConn c;
    c.fd = connect_upstream(backend, timeout, error);
    if (c.fd < 0 || !tls) return c;
    c.ssl = tls_handshake(c.fd, *tls, backend.host, timeout, error);
    if (!c.ssl) {
        close(c.fd);
        c.fd = -1;
    }
    return c;
}

bool send_all(const UpConn& c, std::string_view data, ProxyError& error) {
    size_t sent = 0;
    while (sent < data.size()) {
        auto n = conn_send(c, data.data() + sent, data.size() - sent);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            error = (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) ? ProxyError::TIMEOUT
                                                                          : ProxyError::CONNECT;
            return false;
        }
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool idempotent(std::string_view method) {
    return method == "GET" || method == "HEAD" || method == "PUT" || method == "DELETE" ||
           method == "OPTIONS" || method == "TRACE";
}

std::atomic<int> g_tls_relays{0};

// Pump bytes between the local socketpair end (plain, used by the WebSocket
// tunnel) and the TLS upstream until either side closes or nothing moves for
// `idle`. Each direction buffers at most RELAY_BUFFER bytes.
void run_tls_relay(UpConn up, int local, std::chrono::milliseconds idle) {
    static constexpr size_t RELAY_BUFFER = 256 * 1024;
    const int up_flags = fcntl(up.fd, F_GETFL, 0);
    fcntl(up.fd, F_SETFL, up_flags | O_NONBLOCK);
    const int local_flags = fcntl(local, F_GETFL, 0);
    fcntl(local, F_SETFL, local_flags | O_NONBLOCK);

    std::string to_up;
    std::string to_local;
    bool up_eof = false;
    bool local_eof = false;
    bool failed = false;
    auto last_activity = std::chrono::steady_clock::now();
    char buf[16384];

    while (!failed) {
        bool moved = false;
        // TLS upstream -> local (drains records already buffered by OpenSSL)
        while (!up_eof && to_local.size() < RELAY_BUFFER) {
            ERR_clear_error();
            const size_t room = std::min(sizeof(buf), RELAY_BUFFER - to_local.size());
            const int r = SSL_read(up.ssl, buf, static_cast<int>(room));
            if (r > 0) {
                to_local.append(buf, static_cast<size_t>(r));
                moved = true;
                continue;
            }
            const int err = SSL_get_error(up.ssl, r);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) break;
            up_eof = true;  // close_notify, EOF or error
        }
        while (!to_local.empty()) {
            const auto n = send(local, to_local.data(), to_local.size(), MSG_NOSIGNAL);
            if (n > 0) {
                to_local.erase(0, static_cast<size_t>(n));
                moved = true;
                continue;
            }
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) break;
            failed = true;
            break;
        }
        // local -> TLS upstream
        while (!local_eof && to_up.size() < RELAY_BUFFER) {
            const size_t room = std::min(sizeof(buf), RELAY_BUFFER - to_up.size());
            const auto n = recv(local, buf, room, 0);
            if (n > 0) {
                to_up.append(buf, static_cast<size_t>(n));
                moved = true;
                continue;
            }
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) break;
            local_eof = true;
        }
        while (!to_up.empty() && !up_eof) {
            ERR_clear_error();
            const int r = SSL_write(up.ssl, to_up.data(),
                                    static_cast<int>(std::min<size_t>(to_up.size(), INT_MAX)));
            if (r > 0) {
                to_up.erase(0, static_cast<size_t>(r));
                moved = true;
                continue;
            }
            const int err = SSL_get_error(up.ssl, r);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) break;
            failed = true;
            break;
        }
        if (failed) break;
        if (up_eof && to_local.empty()) break;
        if (local_eof && (to_up.empty() || up_eof)) break;

        const auto now = std::chrono::steady_clock::now();
        if (moved) last_activity = now;
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            last_activity + idle - now).count();
        if (left <= 0) break;
        if (moved) continue;

        struct pollfd pfds[2]{};
        pfds[0].fd = up.fd;
        pfds[0].events = static_cast<short>(
            (!up_eof && to_local.size() < RELAY_BUFFER ? POLLIN : 0) |
            (!to_up.empty() ? POLLOUT : 0));
        pfds[1].fd = local;
        pfds[1].events = static_cast<short>(
            (!local_eof && to_up.size() < RELAY_BUFFER ? POLLIN : 0) |
            (!to_local.empty() ? POLLOUT : 0));
        const int polled = poll(pfds, 2, static_cast<int>(std::min<long long>(left, 1000)));
        if (polled < 0 && errno != EINTR) break;
    }

    if (!up_eof && !failed) {
        ERR_clear_error();
        SSL_shutdown(up.ssl);  // Best-effort close_notify (non-blocking)
    }
    ERR_clear_error();
    close(local);
    close_conn(up);
    g_tls_relays.fetch_sub(1, std::memory_order_acq_rel);
}

} // namespace

void ReverseProxy::apply_location_tls(ProxyPassTarget& target, const LocationConfig& location) {
    if (!location.proxy_pass_tls) {
        target.tls.reset();
        return;
    }
    UpstreamTls tls;
    tls.verify = location.proxy_ssl_verify;
    tls.ca_file = location.proxy_ssl_ca;
    tls.server_name = location.proxy_ssl_server_name;
    target.tls = std::move(tls);
}

int ReverseProxy::active_tls_relays() {
    return g_tls_relays.load(std::memory_order_acquire);
}

std::optional<HttpResponse> ReverseProxy::exchange(const HttpRequest& req, const Backend& backend,
                                                   std::chrono::milliseconds connect_timeout,
                                                   std::chrono::milliseconds read_timeout,
                                                   size_t max_response, ProxyError& error,
                                                   size_t keepalive,
                                                   std::chrono::seconds keepalive_timeout,
                                                   const UpstreamTls* tls,
                                                   bool* unreachable) {
    // Non-idempotent requests never go over a reused connection: if the
    // upstream closed it concurrently they could not be retried safely.
    const bool use_pool = keepalive > 0;
    const bool may_reuse = use_pool && idempotent(req.method_str);
    const bool head_request = req.method_str == "HEAD";
    // TLS connections are pooled apart from plain ones and per TLS settings.
    std::string key = backend.host + ":" + std::to_string(backend.port);
    if (tls) {
        key = "tls|" + std::string(tls->verify ? "1|" : "0|") + tls->server_name + "|" +
              tls->ca_file + "|" + key;
    }

    // Header names/values with CR, LF or NUL are never forwarded.
    std::string raw_req = req.method_str + " " + req.uri + " HTTP/1.1\r\n";
    for (const auto& [name, value] : req.headers) {
        if (name.empty() || name.front() == ':' || has_ctl(name) || has_ctl(value)) continue;
        if (ascii_lower(name) == "connection") continue;
        raw_req.append(name).append(": ").append(value).append("\r\n");
    }
    raw_req += use_pool ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n";
    raw_req += req.body;

    for (int attempt = 0; attempt < 2; ++attempt) {
        UpConn conn;
        if (may_reuse && attempt == 0) {
            const auto pooled = UpstreamPool::instance().acquire_conn(key, keepalive_timeout);
            conn.fd = pooled.fd;
            conn.ssl = pooled.ssl;
        }
        const bool reused = conn.fd >= 0;
        if (!reused) {
            conn = connect_conn(backend, connect_timeout, tls, error);
            if (conn.fd < 0) {
                if (unreachable) *unreachable = true;
                return std::nullopt;
            }
        }
        const int sockfd = conn.fd;
        set_io_timeouts(sockfd, read_timeout);

        if (!send_all(conn, raw_req, error)) {
            close_conn(conn);
            if (reused) continue;  // Stale pooled connection: retry fresh
            return std::nullopt;
        }

        // An answer larger than max_response is rejected, never truncated (a
        // truncated body would be served as complete).
        std::string response_data;
        char buf[8192];
        bool reusable = false;
        bool complete = false;
        bool retry = false;
        while (true) {
            auto n = conn_recv(conn, buf, sizeof(buf));
            if (n == 0) break;
            if (n < 0) {
                if (errno == EINTR && !conn.ssl) continue;
                if (reused && response_data.empty() && errno != EAGAIN &&
                    errno != EWOULDBLOCK) {
                    retry = true;
                    break;
                }
                error = (errno == EAGAIN || errno == EWOULDBLOCK) ? ProxyError::TIMEOUT
                                                                 : ProxyError::CONNECT;
                close_conn(conn);
                return std::nullopt;
            }
            if (static_cast<size_t>(n) > max_response - response_data.size()) {
                LOG_WARN("Proxy: upstream response exceeds " + std::to_string(max_response) +
                         " bytes");
                error = ProxyError::BAD_RESPONSE;
                close_conn(conn);
                return std::nullopt;
            }
            response_data.append(buf, static_cast<size_t>(n));
            size_t length = 0;
            const auto framing = response_framing(response_data, head_request, length, reusable);
            if (framing == Framing::BAD) break;  // parse_upstream_response rejects it
            if (framing == Framing::COMPLETE) {
                // Extra bytes after a complete answer: never reuse.
                if (length != response_data.size()) reusable = false;
                response_data.resize(length);
                complete = true;
                break;
            }
        }
        if (retry || (reused && response_data.empty())) {
            close_conn(conn);
            continue;
        }
        if (complete && reusable && use_pool) {
            UpstreamPool::instance().release(key, conn.fd, keepalive, conn.ssl);
        } else {
            close_conn(conn);
        }

        error = ProxyError::BAD_RESPONSE;
        if (response_data.empty()) return std::nullopt;
        if (head_request && complete) {
            // A HEAD answer has no body: drop the framing headers that would
            // make parse_upstream_response wait for one.
            std::string cleaned;
            std::string_view rest(response_data);
            while (!rest.empty()) {
                const auto eol = rest.find("\r\n");
                if (eol == std::string_view::npos) break;
                const auto line = rest.substr(0, eol + 2);
                const auto lname = ascii_lower(line.substr(0, line.find(':')));
                if (lname != "content-length" && lname != "transfer-encoding") cleaned += line;
                rest.remove_prefix(line.size());
            }
            auto resp = parse_upstream_response(cleaned, 0);
            if (resp) error = ProxyError::NONE;
            return resp;
        }
        auto resp = parse_upstream_response(response_data, max_response);
        if (resp) error = ProxyError::NONE;
        return resp;
    }
    error = ProxyError::CONNECT;
    return std::nullopt;
}

std::optional<WsUpstream> ReverseProxy::open_websocket(const HttpRequest& req,
                                                       const ProxyPassTarget& target,
                                                       const std::string& client_ip, bool tls,
                                                       HttpResponse& error_response,
                                                       bool* unreachable) {
    static constexpr size_t MAX_WS_HEAD = 16 * 1024;
    HttpRequest up = req;
    strip_hop_by_hop(up.headers);
    std::erase_if(up.headers, [](const auto& kv) {
        return !kv.first.empty() && kv.first.front() == ':';
    });
    erase_header_ci(up.headers, "expect");
    erase_header_ci(up.headers, "content-length");

    std::string original_host(req.get_header("host"));
    set_header_ci(up.headers, "Host", target.host + ":" + std::to_string(target.port));
    set_header_ci(up.headers, "X-Forwarded-For", client_ip);
    set_header_ci(up.headers, "X-Real-IP", client_ip);
    set_header_ci(up.headers, "X-Forwarded-Proto", tls ? "https" : "http");
    if (!original_host.empty() && !has_ctl(original_host)) {
        set_header_ci(up.headers, "X-Forwarded-Host", original_host);
    } else {
        erase_header_ci(up.headers, "X-Forwarded-Host");
    }
    set_header_ci(up.headers, "Upgrade", "websocket");

    std::string uri = encode_for_upstream(target.prefix + req.path, "/-._~!$&'()*+,;=:@");
    if (!req.query_string.empty()) {
        uri += "?" + encode_for_upstream(req.query_string, "/-._~!$&'()*+,;=:@?%");
    }
    std::string raw_req = "GET " + uri + " HTTP/1.1\r\n";
    for (const auto& [name, value] : up.headers) {
        if (name.empty() || has_ctl(name) || has_ctl(value)) continue;
        if (ascii_lower(name) == "connection") continue;
        raw_req.append(name).append(": ").append(value).append("\r\n");
    }
    raw_req += "Connection: Upgrade\r\n\r\n";

    Backend backend;
    backend.host = target.host;
    backend.port = target.port;
    const std::string address = target.host + ":" + std::to_string(target.port);

    auto fail = [&](ProxyError error) -> std::optional<WsUpstream> {
        if (error == ProxyError::TIMEOUT) {
            LOG_WARN("proxy_pass: WebSocket upstream " + address + " timed out");
            error_response = HttpResponse::make_error(504, "Gateway Timeout");
        } else {
            LOG_WARN("proxy_pass: WebSocket upstream " + address + " failed");
            error_response = HttpResponse::make_error(502, "Bad Gateway");
        }
        return std::nullopt;
    };

    ProxyError error = ProxyError::NONE;
    const UpstreamTls* tls_opts = target.tls ? &*target.tls : nullptr;
    UpConn conn = connect_conn(backend, target.connect_timeout, tls_opts, error);
    if (conn.fd < 0) {
        if (unreachable) *unreachable = true;
        return fail(error);
    }
    set_io_timeouts(conn.fd, target.read_timeout);
    if (!send_all(conn, raw_req, error)) {
        close_conn(conn);
        return fail(error);
    }

    std::string data;
    char buf[4096];
    size_t header_end = std::string::npos;
    while (header_end == std::string::npos) {
        auto n = conn_recv(conn, buf, sizeof(buf));
        if (n < 0 && errno == EINTR && !conn.ssl) continue;
        if (n <= 0) {
            close_conn(conn);
            return fail(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)
                            ? ProxyError::TIMEOUT : ProxyError::BAD_RESPONSE);
        }
        data.append(buf, static_cast<size_t>(n));
        header_end = data.find("\r\n\r\n");
        if (header_end == std::string::npos && data.size() > MAX_WS_HEAD) {
            close_conn(conn);
            return fail(ProxyError::BAD_RESPONSE);
        }
    }
    if (header_end + 4 > MAX_WS_HEAD) {
        close_conn(conn);
        return fail(ProxyError::BAD_RESPONSE);
    }

    // Validate the head strictly: it is forwarded to the client verbatim.
    const std::string_view head(data.data(), header_end + 2);
    const auto first_line_end = head.find("\r\n");
    const auto status_line = head.substr(0, first_line_end);
    if (!status_line.starts_with("HTTP/1.1 ") || status_line.size() < 12 ||
        has_ctl(status_line)) {
        close_conn(conn);
        return fail(ProxyError::BAD_RESPONSE);
    }
    int status = 0;
    for (size_t i = 9; i < 12; ++i) {
        const char c = status_line[i];
        if (c < '0' || c > '9') {
            close_conn(conn);
            return fail(ProxyError::BAD_RESPONSE);
        }
        status = status * 10 + (c - '0');
    }
    bool upgrade_ok = false;
    bool connection_ok = false;
    bool accept_ok = false;
    size_t pos = first_line_end + 2;
    while (pos < head.size()) {
        const auto line_end = head.find("\r\n", pos);
        const auto line = head.substr(pos, line_end - pos);
        pos = line_end + 2;
        const auto colon = line.find(':');
        if (colon == std::string_view::npos || colon == 0 ||
            line.substr(0, colon).find_first_of(" \t") != std::string_view::npos ||
            has_ctl(line)) {
            close_conn(conn);
            return fail(ProxyError::BAD_RESPONSE);
        }
        const auto lname = ascii_lower(line.substr(0, colon));
        const auto value = ascii_lower(trim_ows(line.substr(colon + 1)));
        if (lname == "upgrade" && value == "websocket") upgrade_ok = true;
        if (lname == "connection" && value.contains("upgrade")) {
            connection_ok = true;
        }
        if (lname == "sec-websocket-accept" && !value.empty()) accept_ok = true;
    }

    if (status != 101) {
        close_conn(conn);
        if (status >= 400 && status <= 599) {
            error_response = HttpResponse::make_error(status, "WebSocket upgrade refused");
            return std::nullopt;
        }
        return fail(ProxyError::BAD_RESPONSE);
    }
    if (!upgrade_ok || !connection_ok || !accept_ok) {
        close_conn(conn);
        return fail(ProxyError::BAD_RESPONSE);
    }

    WsUpstream result;
    if (conn.ssl) {
        // The tunnel speaks plain bytes: bridge it to TLS through a relay.
        static constexpr std::chrono::seconds RELAY_IDLE{86400};
        int pair[2] = {-1, -1};
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) != 0) {
            close_conn(conn);
            return fail(ProxyError::CONNECT);
        }
        g_tls_relays.fetch_add(1, std::memory_order_acq_rel);
        std::thread(run_tls_relay, conn, pair[1],
                    std::chrono::milliseconds(RELAY_IDLE)).detach();
        result.fd = pair[0];
    } else {
        result.fd = conn.fd;
    }
    result.head = data.substr(0, header_end + 4);
    result.extra = data.substr(header_end + 4);
    return result;
}

HttpResponse ReverseProxy::proxy_pass(const HttpRequest& req, const ProxyPassTarget& target,
                                      const std::string& client_ip, bool tls,
                                      bool* unreachable) {
    HttpRequest up = req;
    strip_hop_by_hop(up.headers);
    std::erase_if(up.headers, [](const auto& kv) {
        return !kv.first.empty() && kv.first.front() == ':';
    });
    erase_header_ci(up.headers, "expect");

    std::string original_host(req.get_header("host"));
    if (original_host.empty()) original_host = std::string(req.get_header(":authority"));

    set_header_ci(up.headers, "Host", target.host + ":" + std::to_string(target.port));
    set_header_ci(up.headers, "X-Forwarded-For", client_ip);
    set_header_ci(up.headers, "X-Real-IP", client_ip);
    set_header_ci(up.headers, "X-Forwarded-Proto", tls ? "https" : "http");
    if (!original_host.empty() && !has_ctl(original_host)) {
        set_header_ci(up.headers, "X-Forwarded-Host", original_host);
    } else {
        erase_header_ci(up.headers, "X-Forwarded-Host");
    }
    if (!req.body.empty()) {
        set_header_ci(up.headers, "Content-Length", std::to_string(req.body.size()));
    }

    up.uri = encode_for_upstream(target.prefix + req.path, "/-._~!$&'()*+,;=:@");
    if (!req.query_string.empty()) {
        up.uri += "?" + encode_for_upstream(req.query_string, "/-._~!$&'()*+,;=:@?%");
    }

    Backend backend;
    backend.host = target.host;
    backend.port = target.port;
    backend.address = target.host + ":" + std::to_string(target.port);

    ProxyError error = ProxyError::NONE;
    auto resp = exchange(up, backend, target.connect_timeout, target.read_timeout,
                         target.max_response_bytes, error, target.keepalive,
                         target.keepalive_timeout, target.tls ? &*target.tls : nullptr,
                         unreachable);
    if (resp) return std::move(*resp);
    if (error == ProxyError::TIMEOUT) {
        LOG_WARN("proxy_pass: upstream " + backend.address + " timed out");
        return HttpResponse::make_error(504, "Gateway Timeout");
    }
    LOG_WARN("proxy_pass: upstream " + backend.address + " failed");
    return HttpResponse::make_error(502, "Bad Gateway");
}

} // namespace js
