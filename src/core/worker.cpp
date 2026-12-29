#include "core/worker.hpp"
#include "core/logger.hpp"
#include "core/metrics.hpp"
#include "http/websocket.hpp"
#include "http/grpc_handler.hpp"
#include "http/response_cache.hpp"
#include "net/load_balancer.hpp"
#include "net/proxy_protocol.hpp"
#include "net/proxy.hpp"

#include <sys/socket.h>
#include <sys/sendfile.h>
#include <sys/time.h>
#include <fcntl.h>
#include <unistd.h>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <algorithm>
#include <array>
#include <chrono>
#include <climits>
#include <cstdint>
#include <optional>
#include <poll.h>
#include <thread>
#include <openssl/evp.h>
#include <openssl/rand.h>

namespace js {

namespace {

// Router snapshot of the request the current thread is handling. Pinned at
// the outermost request entry point so that a SIGHUP reload never swaps the
// router (and the Config its RouteResult pointers refer to) mid-request.
thread_local std::shared_ptr<const Router> t_router_pin;
thread_local int t_router_pin_depth = 0;

class RouterPinScope {
public:
    explicit RouterPinScope(const SharedRouter* shared) : active_(shared != nullptr) {
        if (active_ && t_router_pin_depth++ == 0) t_router_pin = shared->load();
    }
    ~RouterPinScope() {
        if (active_ && --t_router_pin_depth == 0) t_router_pin.reset();
    }
    RouterPinScope(const RouterPinScope&) = delete;
    RouterPinScope& operator=(const RouterPinScope&) = delete;

private:
    bool active_;
};

HttpCache::Config make_microcache_config(const Config& config) {
    HttpCache::Config cache_config;
    cache_config.max_entries = config.microcache_max_entries;
    cache_config.max_memory_bytes = config.microcache_max_bytes;
    cache_config.default_ttl = std::chrono::seconds(config.microcache_ttl_seconds);
    cache_config.max_ttl = std::chrono::seconds(config.microcache_ttl_seconds);
    cache_config.stale_while_revalidate = std::chrono::seconds(0);
    cache_config.enabled = config.microcache_ttl_seconds > 0 &&
                           config.microcache_max_entries > 0 && config.microcache_max_bytes > 0;
    return cache_config;
}

Tracer& worker_tracer() {
    static thread_local Tracer tracer;
    return tracer;
}

uint8_t compression_mask(const Config& config) {
    uint8_t mask = 0;
    for (const auto& algorithm : config.compression_algorithms) {
        if (algorithm == "zstd") mask |= Compressor::ALLOW_ZSTD;
        else if (algorithm == "br") mask |= Compressor::ALLOW_BROTLI;
        else if (algorithm == "gzip") mask |= Compressor::ALLOW_GZIP;
    }
    return mask;
}

bool microcache_response_allowed(const HttpResponse& response) {
    std::string_view cache_control;
    for (const auto& [name, value] : response.headers) {
        std::string lower(name);
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (lower == "set-cookie" || lower == "vary") return false;
        if (lower == "cache-control") cache_control = value;
    }
    if (cache_control.empty()) return true;
    const auto directives = HttpCache::parse_cache_control(cache_control);
    return !directives.no_cache && !directives.no_store && !directives.private_ &&
           directives.max_age != 0 && directives.s_maxage != 0;
}

bool header_has_token(std::string_view value, std::string_view token);

} // namespace

Worker::Worker(const Config& config, TLSContext* tls, WAF* waf,
               DDoSGuard* ddos, FileHandler* file_handler, FastCGIClient* fcgi,
               GeoIPFilter* geoip_filter, PluginManager* plugin_manager,
               const RuntimeConfig* runtime, AccessLog* access_log,
               const std::atomic<bool>* draining, const Router* router,
               const SharedRouter* shared_router, AntiBotEngine* anti_bot,
               HttpCache* microcache)
    : config_(config), tls_(tls), waf_(waf), ddos_(ddos),
      file_handler_(file_handler), fcgi_(fcgi), geoip_filter_(geoip_filter),
      plugin_manager_(plugin_manager), runtime_(runtime), access_log_(access_log),
      draining_(draining), router_(router), shared_router_(shared_router), anti_bot_(anti_bot),
      owned_microcache_(make_microcache_config(config)),
      microcache_(microcache ? microcache : &owned_microcache_) {}

const Router& Worker::router() const {
    if (shared_router_) {
        // Outside a pinned request the latest snapshot is kept until the
        // next request on this thread.
        if (!t_router_pin) t_router_pin = shared_router_->load();
        if (t_router_pin) return *t_router_pin;
    }
    if (router_) return *router_;

    // The server creates one Worker per thread (and one per HTTP/3 request),
    // so the fallback router -- which owns the compiled location patterns --
    // is built once for the whole process from the startup configuration.
    // A reloaded virtual host set requires an explicitly injected router.
    static const Router fallback(config_);
    return fallback;
}

HttpResponse Worker::apply_error_page(HttpResponse resp, const LocationConfig* location,
                                      const FileRequestContext& ctx) const {
    if (resp.status_code < 400 || !file_handler_) return resp;

    const auto* page = Router::find_error_page(location, resp.status_code);
    if (!page) return resp;

    // The error page is a plain path inside the same document root; the
    // path_override of the original request must not leak into it.
    FileRequestContext page_ctx = ctx;
    page_ctx.path_override.clear();

    auto custom = file_handler_->serve_uri_path(page->path, page_ctx);
    if (!custom) return resp;

    custom->status_code = resp.status_code;
    custom->status_text = resp.status_text;
    for (const auto& [name, value] : resp.headers) {
        if (name == "Content-Type" || name == "Content-Length") continue;
        custom->headers.emplace(name, value);
    }
    return std::move(*custom);
}

void Worker::log_access(const HttpRequest* req, const std::string& client_ip,
                        int status_code, size_t bytes_sent, double duration_ms) const {
    // ON_LOG observes the finished request: it works on copies, so it cannot
    // change what is sent, and its return value is ignored.
    if (req && plugin_manager_ && plugin_manager_->has_plugins_for(PluginHook::ON_LOG)) {
        HttpRequest observed = *req;
        HttpResponse outcome;
        outcome.status_code = status_code;
        // Failures are logged by the plugin manager itself.
        (void)plugin_manager_->execute_hook(PluginHook::ON_LOG, observed, outcome, client_ip);
    }
    if (!access_log_ || !access_log_->is_open()) return;

    AccessLogRecord record;
    record.client_ip = client_ip;
    if (req) {
        record.method = req->method_str;
        record.uri = req->uri;
        record.protocol = req->version;
        record.referer = req->get_header("Referer");
        record.user_agent = req->get_header("User-Agent");
        record.request_id = req->get_header("X-Request-ID");
        if (record.request_id.empty()) {
            record.request_id = req->get_header("traceparent");
        }
    }
    record.status_code = status_code;
    record.bytes_sent = bytes_sent;
    record.duration_ms = duration_ms;

    access_log_->write(record);
}

void Worker::apply_security_headers(HttpResponse& resp) const {
    if (auto alt_svc = build_alt_svc_value(config_); !alt_svc.empty()) {
        resp.headers["Alt-Svc"] = std::move(alt_svc);
    }
    const auto& sh = config_.security_headers;
    if (!sh.enabled) return;

    if (sh.csp_enabled) {
        resp.headers["Content-Security-Policy"] = sh.csp_value;
    }
    if (sh.hsts_enabled && config_.tls_enabled) {
        resp.headers["Strict-Transport-Security"] = sh.hsts_value;
    }
    if (sh.xcto_enabled) {
        resp.headers["X-Content-Type-Options"] = "nosniff";
    }
    if (sh.xxss_enabled) {
        resp.headers["X-XSS-Protection"] = sh.xxss_value;
    }
    if (sh.xfo_enabled) {
        resp.headers["X-Frame-Options"] = sh.xfo_value;
    }
    if (sh.referrer_policy_enabled) {
        resp.headers["Referrer-Policy"] = sh.referrer_policy_value;
    }

    // Server header: configurable or omitted entirely to prevent fingerprinting
    if (!config_.server_header.empty()) {
        resp.headers["Server"] = config_.server_header;
    } else {
        // Remove any Server header that may have been set by sub-handlers
        resp.headers.erase("Server");
    }
}

void Worker::apply_compression(const HttpRequest& req, HttpResponse& response) const {
    if (!config_.compression_enabled || req.method == HttpMethod::HEAD ||
        response.status_code == 204 || response.status_code == 206 ||
        response.status_code == 304 || response.body.size() < config_.compression_min_size) {
        return;
    }

    auto find_header = [&](std::string_view wanted) -> std::string* {
        for (auto& [name, value] : response.headers) {
            if (name.size() != wanted.size()) continue;
            bool equal = true;
            for (size_t i = 0; i < name.size(); ++i) {
                if (std::tolower(static_cast<unsigned char>(name[i])) !=
                    std::tolower(static_cast<unsigned char>(wanted[i]))) {
                    equal = false;
                    break;
                }
            }
            if (equal) return &value;
        }
        return nullptr;
    };

    if (find_header("content-encoding")) return;
    auto* content_type = find_header("content-type");
    if (!content_type || !Compressor::should_compress(*content_type)) return;

    auto* vary = find_header("vary");
    if (!vary) response.headers["Vary"] = "Accept-Encoding";
    else if (!header_has_token(*vary, "Accept-Encoding") && *vary != "*") {
        *vary += ", Accept-Encoding";
    }

    const CompressionAlgo algorithm = Compressor::negotiate(
        req.get_header("Accept-Encoding"), compression_mask(config_));
    if (algorithm == CompressionAlgo::NONE) return;

    auto compressed = Compressor::compress(response.body, algorithm);
    if (compressed.empty() || compressed.size() >= response.body.size()) return;
    response.body = std::move(compressed);
    response.headers["Content-Encoding"] = std::string(Compressor::encoding_name(algorithm));
    response.headers.erase("Content-Length");
    if (auto* etag = find_header("etag"); etag && !etag->starts_with("W/")) {
        etag->insert(0, "W/");
    }
}

HttpResponse Worker::microcache_fetch(const HttpRequest& req, const LocationConfig* location,
                                     const std::function<HttpResponse()>& fetch) {
    if (!location || !location->microcache || config_.microcache_ttl_seconds <= 0) {
        return fetch();
    }
    auto key = ResponseCache::make_key(req);
    if (!key) return fetch();
    if (auto cached = microcache_->get(*key)) return std::move(*cached);

    auto response = fetch();
    if (HttpCache::is_cacheable(req, response) && microcache_response_allowed(response)) {
        microcache_->put(*key, response, std::chrono::seconds(config_.microcache_ttl_seconds));
    }
    return response;
}

HttpResponse Worker::handle_http3_request(const HttpRequest& req,
                                          const std::string& client_ip) {
    GrpcHandler grpc;
    return process_request(req, client_ip, grpc);
}

HttpResponse Worker::process_request(const HttpRequest& input_req,
                                     const std::string& client_ip,
                                     GrpcHandler& grpc, SSL* client_ssl) {
    const RouterPinScope router_pin(shared_router_);
    const auto start_time = std::chrono::steady_clock::now();
    HttpRequest req = input_req;

    std::optional<TraceContext> trace_context;

    // Every return path below goes through finish() so that HTTP/2 and HTTP/3
    // requests end up in the access log as well.
    auto finish = [&](HttpResponse response) {
        if (trace_context) worker_tracer().inject(*trace_context, response);
        apply_compression(req, response);
        apply_security_headers(response);
        const auto elapsed = std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - start_time).count();
        log_access(&req, client_ip, response.status_code, response.body.size(), elapsed);
        return response;
    };

    // Single strict path canonicalization; req.path is never decoded again.
    if (auto canonical = Router::normalize_path(req.path)) {
        req.path = std::move(*canonical);
    } else {
        auto resp = HttpResponse::make_error(400, "Invalid request path");
        apply_security_headers(resp);
        return finish(std::move(resp));
    }

    if (config_.geoip_enabled && geoip_filter_ &&
        geoip_filter_->is_blocked(client_ip)) {
        Metrics::instance().record_blocked_ip();
        return finish(HttpResponse::make_error(403, "Access denied"));
    }

    const bool bypass_antibot = req.path == "/healthz" || req.path == "/readyz" ||
                                req.path == "/metrics";
    if (!bypass_antibot && anti_bot_) {
        auto verdict = anti_bot_->inspect(req, client_ip, client_ssl);
        if (!verdict.allowed) return finish(std::move(verdict.response));
    }

    if (waf_enabled() && waf_) {
        auto verdict = waf_->inspect(req, config_.waf_body_inspection_limit);
        if (verdict.blocked) {
            Metrics::instance().record_waf_block();
            return finish(HttpResponse::make_error(verdict.status_code, verdict.reason));
        }
    }

    if (ddos_ && !ddos_->allow_request(client_ip)) {
        return finish(HttpResponse::make_error(429, "Too Many Requests"));
    }

    if (config_.tracing_enabled) {
        const auto parent = worker_tracer().extract_or_create(req);
        trace_context = parent.create_child();
        worker_tracer().inject(*trace_context, req);
    }

    HttpResponse resp;
    if (plugin_manager_) {
        auto plugin_result = plugin_manager_->execute_request_hooks(req, resp, client_ip);
        if (!plugin_result.continue_processing) {
            if (!plugin_result.error.empty()) {
                resp = HttpResponse::make_error(500, "Plugin execution failed");
            }
            auto response_hook = plugin_manager_->execute_hook(
                PluginHook::ON_RESPONSE, req, resp, client_ip);
            if (!response_hook.error.empty()) {
                LOG_ERROR("WASM response hook failed: " + response_hook.error);
            }
            apply_security_headers(resp);
            return finish(std::move(resp));
        }
    }

    if (GrpcHandler::is_grpc_request(req)) {
        resp = grpc.handle(req);
    } else {
        resp = route_request(req, client_ip);
    }

    if (plugin_manager_) {
        auto plugin_result = plugin_manager_->execute_hook(
            PluginHook::ON_RESPONSE, req, resp, client_ip);
        if (!plugin_result.error.empty()) {
            LOG_ERROR("WASM response hook failed: " + plugin_result.error);
        }
    }
    return finish(std::move(resp));
}

namespace {

using ConnClock = std::chrono::steady_clock;

// Writes are split into chunks of at most this size while limit_rate is
// active, so a single write never exceeds the bucket by much.
constexpr size_t RATE_LIMITED_CHUNK = 16 * 1024;
constexpr size_t READ_CHUNK = 16 * 1024;
constexpr int TLS_HANDSHAKE_TIMEOUT_MS = 5000;
// A response must make progress at least this often (slow-reading client).
constexpr int WRITE_IDLE_TIMEOUT_MS = 30000;

bool set_blocking(int fd, bool blocking) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return false;
    flags = blocking ? (flags & ~O_NONBLOCK) : (flags | O_NONBLOCK);
    return fcntl(fd, F_SETFL, flags) >= 0;
}

// Case-insensitive search for `token` in a comma-separated header value.
bool header_has_token(std::string_view value, std::string_view token) {
    size_t pos = 0;
    while (pos <= value.size()) {
        const size_t comma = value.find(',', pos);
        auto part = value.substr(pos, comma == std::string_view::npos ? std::string_view::npos
                                                                       : comma - pos);
        while (!part.empty() && (part.front() == ' ' || part.front() == '\t')) part.remove_prefix(1);
        while (!part.empty() && (part.back() == ' ' || part.back() == '\t')) part.remove_suffix(1);
        if (part.size() == token.size() &&
            std::equal(part.begin(), part.end(), token.begin(), [](char a, char b) {
                return std::tolower(static_cast<unsigned char>(a)) ==
                       std::tolower(static_cast<unsigned char>(b));
            })) {
            return true;
        }
        if (comma == std::string_view::npos) break;
        pos = comma + 1;
    }
    return false;
}

} // namespace

void Worker::handle_connection(int client_fd, const std::string& client_ip) {
    Http1Connection conn;
    conn.fd = client_fd;
    conn.client_ip = client_ip;
    conn.peer_ip = client_ip;
    if (!set_blocking(client_fd, false)) {
        close_connection(conn);
        return;
    }

    bool expired = false;
    while (true) {
        const auto step = drive(conn, expired);
        if (step.wait == ConnWait::DETACHED) return;
        if (step.wait == ConnWait::CLOSE) {
            close_connection(conn);
            return;
        }
        const auto now = ConnClock::now();
        const auto wait_ms = step.deadline > now
            ? std::chrono::ceil<std::chrono::milliseconds>(step.deadline - now).count() : 0;
        pollfd pfd{};
        pfd.fd = client_fd;
        pfd.events = step.wait == ConnWait::READ ? POLLIN : POLLOUT;
        const int ready = poll(&pfd, step.wait == ConnWait::TIMER ? 0 : 1,
                               static_cast<int>(std::min<long long>(wait_ms, INT_MAX)));
        if (ready < 0 && errno != EINTR) {
            close_connection(conn);
            return;
        }
        expired = ready == 0;
    }
}

ConnStep Worker::drive(Http1Connection& conn, bool expired) {
    Metrics::instance().record_worker_busy();
    if (!conn.started) {
        conn.started = true;
        Metrics::instance().record_connection();
        if (conn.peer_ip.empty()) conn.peer_ip = conn.client_ip;
        if (config_.proxy_protocol) {
            // First phase: collect the PROXY header without blocking; the
            // reactor enforces the header timeout through the deadline.
            if (!ip_matches_any(conn.peer_ip, config_.proxy_protocol_trusted)) {
                LOG_WARN("Rejected PROXY connection from untrusted peer " + conn.peer_ip);
                Metrics::instance().record_worker_idle();
                return {ConnWait::CLOSE, {}};
            }
            conn.phase = Http1Connection::Phase::PROXY_HEADER;
            conn.deadline = ConnClock::now() +
                std::chrono::milliseconds(header_read_timeout_ms());
        } else if (auto failed = start_transport(conn)) {
            Metrics::instance().record_worker_idle();
            return *failed;
        }
    }

    std::optional<ConnStep> step;
    while (!step) {
        switch (conn.phase) {
            case Http1Connection::Phase::HANDSHAKE:
                step = drive_handshake(conn, expired);
                break;
            case Http1Connection::Phase::READING:
                step = drive_read(conn, expired);
                break;
            case Http1Connection::Phase::WRITING:
                step = drive_write(conn, expired);
                break;
            case Http1Connection::Phase::H2:
            case Http1Connection::Phase::WS:
                step = drive_stream(conn, expired);
                break;
            case Http1Connection::Phase::PROXY_HEADER:
                step = drive_proxy_header(conn, expired);
                break;
        }
        // The deadline that expired belonged to the phase we just left.
        expired = false;
    }
    if (step->wait != ConnWait::DETACHED) Metrics::instance().record_worker_idle();
    return *step;
}

std::optional<ConnStep> Worker::start_transport(Http1Connection& conn) {
    if (config_.tls_enabled && tls_ && tls_->native()) {
        conn.ssl = tls_->create_ssl(conn.fd);
        if (!conn.ssl) {
            LOG_WARN("TLS setup failed for " + conn.client_ip);
            return ConnStep{ConnWait::CLOSE, {}};
        }
        SSL_set_mode(conn.ssl, SSL_MODE_ENABLE_PARTIAL_WRITE |
                               SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
        conn.phase = Http1Connection::Phase::HANDSHAKE;
        conn.deadline = ConnClock::now() +
            std::chrono::milliseconds(TLS_HANDSHAKE_TIMEOUT_MS);
    } else {
        begin_request(conn, false);
        conn.h2c_candidate = config_.http2_cleartext;
    }
    return std::nullopt;
}

std::optional<ConnStep> Worker::drive_proxy_header(Http1Connection& conn, bool expired) {
    const auto status = conn.proxy_reader.step(conn.fd, conn.peer_ip,
                                               config_.proxy_protocol_trusted);
    if (status == ProxyReadStatus::DONE) {
        // Bytes after the header were never consumed: TLS/HTTP read them
        // from the socket as if the connection had just been accepted.
        conn.client_ip = conn.proxy_reader.client_ip();
        return start_transport(conn);
    }
    if (status == ProxyReadStatus::NEED_MORE && !expired &&
        ConnClock::now() < conn.deadline) {
        return ConnStep{ConnWait::READ, conn.deadline};
    }
    LOG_WARN("Rejected connection without a valid PROXY header from " + conn.peer_ip);
    return ConnStep{ConnWait::CLOSE, {}};
}

void Worker::close_connection(Http1Connection& conn) {
    conn.stream.reset();
    if (conn.file_fd >= 0) {
        close(conn.file_fd);
        conn.file_fd = -1;
    }
    if (conn.ssl) {
        if (SSL_is_init_finished(conn.ssl)) SSL_shutdown(conn.ssl);
        SSL_free(conn.ssl);
        conn.ssl = nullptr;
    }
    if (conn.fd >= 0) {
        close(conn.fd);
        conn.fd = -1;
        if (ddos_) ddos_->release_connection(conn.peer_ip.empty() ? conn.client_ip
                                                                  : conn.peer_ip);
        if (conn.started) Metrics::instance().record_disconnection();
    }
}

void Worker::begin_request(Http1Connection& conn, bool after_response) {
    conn.parser.reset();
    conn.request_bytes = 0;
    conn.request_started = false;
    conn.headers_done = false;
    conn.out.clear();
    conn.out_offset = 0;
    conn.ssl_retry_len = 0;
    conn.limiter.reset();
    conn.pacing_wait = false;
    if (conn.file_fd >= 0) {
        close(conn.file_fd);
        conn.file_fd = -1;
    }
    conn.file_offset = 0;
    conn.file_remaining = 0;
    conn.close_after_write = false;
    conn.phase = Http1Connection::Phase::READING;

    const auto now = ConnClock::now();
    conn.request_start = now;
    // The first request is bounded by the header timeout from accept/handshake;
    // later ones first get the keep-alive idle time.
    conn.deadline = now + (after_response
        ? std::chrono::milliseconds(static_cast<int64_t>(config_.keepalive_timeout) * 1000)
        : std::chrono::milliseconds(header_read_timeout_ms()));
}

std::optional<ConnStep> Worker::drive_handshake(Http1Connection& conn, bool expired) {
    if (expired || ConnClock::now() >= conn.deadline) {
        LOG_WARN("TLS handshake timeout for " + conn.client_ip);
        return ConnStep{ConnWait::CLOSE, {}};
    }
    const int ret = SSL_accept(conn.ssl);
    if (ret == 1) {
        if (TLSContext::get_negotiated_protocol(conn.ssl) == NegotiatedProtocol::HTTP_2) {
            start_h2(conn);
            return std::nullopt;
        }
        begin_request(conn, false);
        return std::nullopt;
    }
    const int err = SSL_get_error(conn.ssl, ret);
    if (err == SSL_ERROR_WANT_READ) return ConnStep{ConnWait::READ, conn.deadline};
    if (err == SSL_ERROR_WANT_WRITE) return ConnStep{ConnWait::WRITE, conn.deadline};
    LOG_WARN("TLS handshake failed for " + conn.client_ip);
    return ConnStep{ConnWait::CLOSE, {}};
}

std::optional<ConnStep> Worker::drive_read(Http1Connection& conn, bool expired) {
    // Pipelined bytes that followed the previous request come first.
    if (!conn.pending_input.empty()) {
        std::string data = std::move(conn.pending_input);
        conn.pending_input.clear();
        switch (feed_request(conn, data)) {
            case FeedResult::QUEUED: return std::nullopt;
            case FeedResult::DETACHED: return ConnStep{ConnWait::DETACHED, {}};
            case FeedResult::MORE: break;
        }
    }

    if (expired || ConnClock::now() >= conn.deadline) {
        // An idle keep-alive connection is simply closed; a started (or the
        // very first) request gets a 408 like before.
        if (!conn.request_started && conn.requests_served > 0) {
            return ConnStep{ConnWait::CLOSE, {}};
        }
        queue_error(conn, 408, "Request timeout or parse error");
        return std::nullopt;
    }

    std::array<char, READ_CHUNK> buf{};
    while (true) {
        size_t got = 0;
        if (conn.ssl) {
            const int n = SSL_read(conn.ssl, buf.data(), static_cast<int>(buf.size()));
            if (n <= 0) {
                const int err = SSL_get_error(conn.ssl, n);
                if (err == SSL_ERROR_WANT_READ) return ConnStep{ConnWait::READ, conn.deadline};
                if (err == SSL_ERROR_WANT_WRITE) return ConnStep{ConnWait::WRITE, conn.deadline};
                return ConnStep{ConnWait::CLOSE, {}};
            }
            got = static_cast<size_t>(n);
        } else {
            const auto n = recv(conn.fd, buf.data(), buf.size(), 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    return ConnStep{ConnWait::READ, conn.deadline};
                }
                return ConnStep{ConnWait::CLOSE, {}};
            }
            if (n == 0) return ConnStep{ConnWait::CLOSE, {}};
            got = static_cast<size_t>(n);
        }

        Metrics::instance().record_bytes_received(got);
        switch (feed_request(conn, std::string_view(buf.data(), got))) {
            case FeedResult::QUEUED: return std::nullopt;
            case FeedResult::DETACHED: return ConnStep{ConnWait::DETACHED, {}};
            case FeedResult::MORE: break;
        }
    }
}

Worker::FeedResult Worker::feed_request(Http1Connection& conn, std::string_view data) {
    if (conn.h2c_candidate) {
        // h2c prior knowledge: hold back bytes until they match or diverge
        // from the client preface (never more than the preface itself).
        constexpr std::string_view preface = Http2Connection::CLIENT_PREFACE;
        const size_t take = std::min(preface.size() - conn.h2c_probe.size(), data.size());
        conn.h2c_probe.append(data.substr(0, take));
        const std::string_view rest = data.substr(take);
        const bool matches = preface.substr(0, conn.h2c_probe.size()) == conn.h2c_probe;
        if (matches && conn.h2c_probe.size() < preface.size()) return FeedResult::MORE;

        std::string replay = std::move(conn.h2c_probe);
        replay.append(rest);
        conn.h2c_probe.clear();
        conn.h2c_candidate = false;
        if (matches) {
            start_h2(conn);
            conn.out += conn.stream->h2->process_input(
                std::span<const char>(replay.data(), replay.size()));
            return FeedResult::QUEUED;
        }
        return feed_request(conn, replay);
    }
    const auto now = ConnClock::now();
    if (!conn.request_started) {
        conn.request_started = true;
        if (conn.requests_served > 0) {
            // Keep-alive: the header timeout starts with the first byte.
            conn.request_start = now;
            conn.deadline = now + std::chrono::milliseconds(header_read_timeout_ms());
        }
    }

    conn.request_bytes += data.size();
    if (conn.request_bytes > static_cast<size_t>(max_request_size())) {
        queue_error(conn, 408, "Request timeout or parse error");
        return FeedResult::QUEUED;
    }

    const auto state = conn.parser.feed(std::span<const char>(data.data(), data.size()));
    if (state == HttpParser::State::ERROR) {
        const int status = conn.parser.error().empty() ? 408 : conn.parser.error_status();
        queue_error(conn, status, status == 408 ? "Request timeout or parse error"
                                                : "Malformed request");
        return FeedResult::QUEUED;
    }
    if (state == HttpParser::State::COMPLETE) {
        conn.pending_input.assign(conn.parser.leftover());
        const HttpRequest req = conn.parser.request();
        if (auto upgraded = try_h2c_upgrade(conn, req)) return *upgraded;
        return respond(conn, req) ? FeedResult::QUEUED : FeedResult::DETACHED;
    }

    // Headers parsed, body still incomplete: switch to the body timeout.
    if (!conn.headers_done && !conn.parser.request().version.empty()) {
        conn.headers_done = true;
        conn.deadline = now + std::chrono::milliseconds(request_body_timeout_ms());
    }
    return FeedResult::MORE;
}

bool Worker::keep_alive_allowed(const Http1Connection& conn, const HttpRequest& req) const {
    if (config_.keepalive_timeout <= 0 || !is_ready()) return false;
    if (conn.requests_served + 1 >= static_cast<unsigned>(config_.keepalive_requests)) {
        return false;
    }
    const auto connection = req.get_header("Connection");
    if (header_has_token(connection, "close")) return false;
    if (req.version == "HTTP/1.1") return true;
    if (req.version == "HTTP/1.0") return header_has_token(connection, "keep-alive");
    return false;
}

void Worker::queue_error(Http1Connection& conn, int status, std::string_view message) {
    auto resp = HttpResponse::make_error(status, message);
    apply_security_headers(resp);
    const auto elapsed = std::chrono::duration<double, std::milli>(
        ConnClock::now() - conn.request_start).count();
    Metrics::instance().record_request(status, elapsed);
    log_access(nullptr, conn.client_ip, status, resp.body.size(), elapsed);
    // After a framing error the byte stream cannot be trusted any more.
    queue_response(conn, nullptr, std::move(resp), nullptr, true);
}

void Worker::queue_response(Http1Connection& conn, const HttpRequest* req, HttpResponse resp,
                            const SendLimits* limits, bool force_close) {
    const bool keep = !force_close && req && keep_alive_allowed(conn, *req);
    resp.headers["Connection"] = keep ? "keep-alive" : "close";
    conn.close_after_write = !keep;
    conn.requests_served++;
    if (!keep) conn.pending_input.clear();

    const size_t body_size = resp.body.size();
    conn.out = resp.serialize();
    conn.out_offset = 0;
    const size_t header_size = conn.out.size() - std::min(body_size, conn.out.size());
    // A HEAD response announces the length but never carries the body;
    // sending it would desynchronise a pipelined connection.
    if (req && req->method_str == "HEAD") conn.out.resize(header_size);

    const uint64_t rate = limits ? limits->rate : 0;
    const uint64_t after = limits ? limits->after : 0;
    conn.limiter.reset();
    if (rate > 0) {
        conn.limiter.emplace(rate, after > UINT64_MAX - header_size ? UINT64_MAX
                                                                    : after + header_size,
                             SendRateLimiter::Clock::now());
    }
    conn.pacing_wait = false;
    conn.phase = Http1Connection::Phase::WRITING;
    conn.deadline = ConnClock::now() + std::chrono::milliseconds(WRITE_IDLE_TIMEOUT_MS);
}

bool Worker::respond(Http1Connection& conn, const HttpRequest& input_req) {
    const RouterPinScope router_pin(shared_router_);
    HttpRequest req = input_req;
    const std::string& client_ip = conn.client_ip;
    std::optional<TraceContext> trace_context;

    auto finish = [&](HttpResponse resp, bool force_close, const SendLimits* limits) {
        if (trace_context) worker_tracer().inject(*trace_context, resp);
        apply_compression(req, resp);
        apply_security_headers(resp);
        const auto elapsed = std::chrono::duration<double, std::milli>(
            ConnClock::now() - conn.request_start).count();
        // Labels are the matched configured host/location, never the raw Host
        const VirtualHost* metric_host = nullptr;
        const LocationConfig* metric_location = nullptr;
        if (router().enabled()) {
            std::string_view authority = req.get_header("host");
            if (authority.empty()) authority = req.get_header(":authority");
            metric_host = router().select_host(authority);
            auto metric_path = Router::normalize_path(req.path);
            if (metric_host && metric_path) {
                metric_location = router().match_location(*metric_host, *metric_path);
            }
        }
        Metrics::instance().record_request(resp.status_code, elapsed, metric_host,
                                           metric_location);
        log_access(&req, client_ip, resp.status_code, resp.body.size(), elapsed);
        queue_response(conn, &req, std::move(resp), limits, force_close);
        return true;
    };

    // Single strict path canonicalization before any routing decision; the
    // canonical path is used everywhere afterwards and never decoded again.
    if (auto canonical = Router::normalize_path(req.path)) {
        req.path = std::move(*canonical);
    } else {
        auto resp = HttpResponse::make_error(400, "Invalid request path");
        apply_security_headers(resp);
        return finish(std::move(resp), true, nullptr);
    }

    if (config_.geoip_enabled && geoip_filter_ &&
        geoip_filter_->is_blocked(client_ip)) {
        Metrics::instance().record_blocked_ip();
        auto resp = HttpResponse::make_error(403, "Access denied");
        apply_security_headers(resp);
        return finish(std::move(resp), true, nullptr);
    }

    const bool bypass_antibot = req.path == "/healthz" || req.path == "/readyz" ||
                                req.path == "/metrics";
    if (!bypass_antibot && anti_bot_) {
        auto verdict = anti_bot_->inspect(req, client_ip, conn.ssl);
        if (!verdict.allowed) return finish(std::move(verdict.response), true, nullptr);
    }

    // WAF inspection
    if (waf_enabled() && waf_) {
        auto verdict = waf_->inspect(req, config_.waf_body_inspection_limit);
        if (verdict.blocked) {
            Metrics::instance().record_waf_block();
            auto resp = HttpResponse::make_error(verdict.status_code, verdict.reason);
            apply_security_headers(resp);
            return finish(std::move(resp), true, nullptr);
        }
    }

    // Rate limit check -- must happen before any early-return path
    // (sendfile, WebSocket upgrade, etc.) so every request consumes a token.
    if (ddos_ && !ddos_->allow_request(client_ip)) {
        auto resp = HttpResponse::make_error(429, "Too Many Requests");
        apply_security_headers(resp);
        return finish(std::move(resp), true, nullptr);
    }

    if (config_.tracing_enabled) {
        const auto parent = worker_tracer().extract_or_create(req);
        trace_context = parent.create_child();
        worker_tracer().inject(*trace_context, req);
    }

    if (plugin_manager_) {
        HttpResponse plugin_response;
        auto plugin_result = plugin_manager_->execute_request_hooks(req, plugin_response, client_ip);
        if (!plugin_result.continue_processing) {
            if (!plugin_result.error.empty()) {
                plugin_response = HttpResponse::make_error(500, "Plugin execution failed");
            }
            auto response_hook = plugin_manager_->execute_hook(
                PluginHook::ON_RESPONSE, req, plugin_response, client_ip);
            if (!response_hook.error.empty()) {
                LOG_ERROR("WASM response hook failed: " + response_hook.error);
            }
            apply_security_headers(plugin_response);
            return finish(std::move(plugin_response), false, nullptr);
        }
    }

    // WebSocket upgrade: the connection stays in the reactor in phase WS.
    if (WsHandshake::is_upgrade_request(req)) {
        if (auto proxied = try_proxy_websocket(conn, req, client_ip)) return *proxied;
        start_websocket(conn, req);
        return true;
    }

    // Try zero-copy sendfile for plain (non-TLS) static file requests
    bool run_response_plugins = plugin_manager_ &&
        plugin_manager_->has_plugins_for(PluginHook::ON_RESPONSE);
    const bool health_path = config_.health_endpoints_enabled &&
        (req.path == "/healthz" || req.path == "/readyz");
    const bool compressing = config_.compression_enabled &&
        Compressor::negotiate(req.get_header("Accept-Encoding"), compression_mask(config_)) !=
            CompressionAlgo::NONE;
    if (!conn.ssl && !config_.tracing_enabled && !compressing && !run_response_plugins &&
        !is_php_request(req.path) &&
        req.path != "/metrics" && !health_path) {
        size_t sendfile_bytes = 0;
        if (try_sendfile(conn, req, keep_alive_allowed(conn, req), &sendfile_bytes)) {
            auto elapsed = std::chrono::duration<double, std::milli>(
                ConnClock::now() - conn.request_start).count();
            LOG_INFO(client_ip + " " + req.method_str + " " + req.uri + " -> 200 (sendfile)");
            Metrics::instance().record_request(200, elapsed);
            log_access(&req, client_ip, 200, sendfile_bytes, elapsed);
            return true;
        }
    }

    // Route and handle request
    SendLimits send_limits;
    auto resp = route_request(req, client_ip, &send_limits);
    if (plugin_manager_) {
        auto plugin_result = plugin_manager_->execute_hook(
            PluginHook::ON_RESPONSE, req, resp, client_ip);
        if (!plugin_result.error.empty()) {
            LOG_ERROR("WASM response hook failed: " + plugin_result.error);
        }
    }
    // Log the request
    LOG_INFO(client_ip + " " + req.method_str + " " + req.uri +
             " -> " + std::to_string(resp.status_code));
    return finish(std::move(resp), false, &send_limits);
}

std::optional<ConnStep> Worker::drive_write(Http1Connection& conn, bool expired) {
    if (conn.pacing_wait) {
        // Woken by the limit_rate timer, not by a timeout.
        conn.pacing_wait = false;
        conn.deadline = ConnClock::now() + std::chrono::milliseconds(WRITE_IDLE_TIMEOUT_MS);
    } else if (expired || ConnClock::now() >= conn.deadline) {
        LOG_DEBUG("Write timeout for " + conn.client_ip);
        return ConnStep{ConnWait::CLOSE, {}};
    }

    while (conn.out_offset < conn.out.size()) {
        const size_t remaining = conn.out.size() - conn.out_offset;
        size_t chunk = remaining;
        if (conn.ssl_retry_len > 0) {
            chunk = std::min(conn.ssl_retry_len, remaining);
        } else if (conn.limiter && !conn.limiter->unlimited()) {
            chunk = conn.limiter->allowance(SendRateLimiter::Clock::now(),
                                            std::min(remaining, RATE_LIMITED_CHUNK));
            if (chunk == 0) {
                // Bucket empty: park on a timer instead of sleeping. The
                // floor batches refills instead of waking for a few bytes.
                conn.pacing_wait = true;
                const auto wait = std::max(conn.limiter->wait_time(),
                                           std::chrono::milliseconds(10));
                return ConnStep{ConnWait::TIMER, ConnClock::now() + wait};
            }
        }

        size_t written = 0;
        const char* data = conn.out.data() + conn.out_offset;
        if (conn.ssl) {
            const int len = static_cast<int>(std::min<size_t>(chunk, INT32_MAX));
            const int n = SSL_write(conn.ssl, data, len);
            if (n <= 0) {
                const int err = SSL_get_error(conn.ssl, n);
                conn.ssl_retry_len = static_cast<size_t>(len);
                if (err == SSL_ERROR_WANT_WRITE) return ConnStep{ConnWait::WRITE, conn.deadline};
                if (err == SSL_ERROR_WANT_READ) return ConnStep{ConnWait::READ, conn.deadline};
                return ConnStep{ConnWait::CLOSE, {}};
            }
            conn.ssl_retry_len = 0;
            written = static_cast<size_t>(n);
        } else {
            const auto n = send(conn.fd, data, chunk, MSG_NOSIGNAL);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    return ConnStep{ConnWait::WRITE, conn.deadline};
                }
                return ConnStep{ConnWait::CLOSE, {}};
            }
            if (n == 0) return ConnStep{ConnWait::CLOSE, {}};
            written = static_cast<size_t>(n);
        }

        if (conn.limiter) conn.limiter->consume(written);
        conn.out_offset += written;
        Metrics::instance().record_bytes_sent(written);
        conn.deadline = ConnClock::now() + std::chrono::milliseconds(WRITE_IDLE_TIMEOUT_MS);
    }

    while (conn.file_remaining > 0) {
        const auto n = sendfile(conn.fd, conn.file_fd, &conn.file_offset, conn.file_remaining);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return ConnStep{ConnWait::WRITE, conn.deadline};
            }
            return ConnStep{ConnWait::CLOSE, {}};
        }
        // The file shrank under us: Content-Length can no longer be honoured.
        if (n == 0) return ConnStep{ConnWait::CLOSE, {}};
        conn.file_remaining -= static_cast<size_t>(n);
        Metrics::instance().record_bytes_sent(static_cast<size_t>(n));
        conn.deadline = ConnClock::now() + std::chrono::milliseconds(WRITE_IDLE_TIMEOUT_MS);
    }

    if (conn.close_after_write) return ConnStep{ConnWait::CLOSE, {}};
    begin_request(conn, true);
    return std::nullopt;
}

bool Worker::try_sendfile(Http1Connection& conn, const HttpRequest& req, bool keep_alive,
                          size_t* bytes_sent) {
    // With virtual hosts configured the request must pass through the router
    // (access control, redirects, rate limiting) before a single byte leaves
    // the process, so the zero-copy fast path stays reserved for the plain
    // single-document-root setup.
    if (router().enabled()) return false;

    auto info = file_handler_->resolve_for_sendfile(req);
    if (!info) return false;

    // Inject configurable security headers into the sendfile response.
    // resolve_for_sendfile() returns headers WITHOUT the final \r\n terminator
    // so we can append security headers here before closing the header block.
    const auto& sh = config_.security_headers;
    if (sh.enabled) {
        if (sh.csp_enabled) {
            info->headers += "Content-Security-Policy: " + sh.csp_value + "\r\n";
        }
        if (sh.hsts_enabled && config_.tls_enabled) {
            info->headers += "Strict-Transport-Security: " + sh.hsts_value + "\r\n";
        }
        if (sh.xcto_enabled) {
            info->headers += "X-Content-Type-Options: nosniff\r\n";
        }
        if (sh.xxss_enabled) {
            info->headers += "X-XSS-Protection: " + sh.xxss_value + "\r\n";
        }
        if (sh.xfo_enabled) {
            info->headers += "X-Frame-Options: " + sh.xfo_value + "\r\n";
        }
        if (sh.referrer_policy_enabled) {
            info->headers += "Referrer-Policy: " + sh.referrer_policy_value + "\r\n";
        }
    }
    if (auto alt_svc = build_alt_svc_value(config_); !alt_svc.empty()) {
        info->headers += "Alt-Svc: " + alt_svc + "\r\n";
    }
    // The file handler always announces "close"; the worker decides.
    constexpr std::string_view close_header = "Connection: close\r\n";
    if (auto pos = info->headers.find(close_header); pos != std::string::npos) {
        info->headers.erase(pos, close_header.size());
    }
    info->headers += keep_alive ? "Connection: keep-alive\r\n" : "Connection: close\r\n";
    info->headers += "\r\n"; // Terminate header block

    conn.out = std::move(info->headers);
    conn.out_offset = 0;
    conn.limiter.reset();
    conn.pacing_wait = false;
    if (req.method_str == "HEAD") {
        close(info->fd);
        conn.file_fd = -1;
        conn.file_remaining = 0;
    } else {
        conn.file_fd = info->fd;
        conn.file_remaining = info->file_size;
    }
    conn.file_offset = 0;
    conn.close_after_write = !keep_alive;
    conn.requests_served++;
    if (!keep_alive) conn.pending_input.clear();
    conn.phase = Http1Connection::Phase::WRITING;
    conn.deadline = ConnClock::now() + std::chrono::milliseconds(WRITE_IDLE_TIMEOUT_MS);

    if (bytes_sent) *bytes_sent = conn.file_remaining;
    return true;
}

HttpResponse Worker::route_request(const HttpRequest& req, const std::string& client_ip,
                                   SendLimits* limits) {
    // Built-in liveness/readiness probes. Checked before every other route so
    // that they keep answering regardless of the document root or FastCGI.
    if (config_.health_endpoints_enabled) {
        if (req.path == "/healthz") {
            HttpResponse resp;
            resp.headers["Content-Type"] = "text/plain; charset=utf-8";
            resp.headers["Cache-Control"] = "no-store";
            resp.body = "ok\n";
            return resp;
        }
        if (req.path == "/readyz") {
            const bool ready = is_ready();
            HttpResponse resp;
            resp.status_code = ready ? 200 : 503;
            resp.status_text = ready ? "OK" : "Service Unavailable";
            resp.headers["Content-Type"] = "text/plain; charset=utf-8";
            resp.headers["Cache-Control"] = "no-store";
            resp.body = ready ? "ready\n" : "draining\n";
            return resp;
        }
    }

    // Prometheus metrics endpoint -- restricted to localhost if configured
    if (req.path == "/metrics") {
        if (config_.metrics_localhost_only &&
            client_ip != "127.0.0.1" && client_ip != "::1" && !client_ip.empty()) {
            return HttpResponse::make_error(403, "Metrics access denied");
        }
        return Metrics::instance().serve_metrics();
    }

    // Virtual host and location routing. When no host block is configured the
    // context stays empty and every handler keeps its previous behaviour.
    FileRequestContext file_ctx;
    const LocationConfig* location = nullptr;
    if (router().enabled()) {
        auto routed = router().route(req, client_ip);
        location = routed.location;
        file_ctx.document_root = routed.document_root;
        file_ctx.index_file = routed.index_file;
        file_ctx.path_override = routed.path_override;
        if (limits) {
            limits->rate = routed.limit_rate;
            limits->after = routed.limit_rate_after;
        }
        if (routed.handled) {
            auto resp = apply_error_page(std::move(routed.response), location, file_ctx);
            if (routed.cors && !Router::is_cors_preflight(req)) {
                Router::apply_cors_headers(*routed.cors, req, resp);
            }
            return resp;
        }
        // Internal rewrites change the path (and possibly the query); the
        // effective request decides between proxy, FastCGI and static files.
        HttpRequest effective;
        const bool rewritten = !routed.path_override.empty() || routed.query_override;
        if (rewritten) {
            effective = req;
            if (!routed.path_override.empty()) effective.path = routed.path_override;
            if (routed.query_override) effective.query_string = *routed.query_override;
            effective.uri = effective.path;
            if (!effective.query_string.empty()) effective.uri += "?" + effective.query_string;
        }
        const HttpRequest& target_req = rewritten ? effective : req;

        HttpResponse resp;
        if (location && (!location->proxy_pass_host.empty() || !location->proxy_upstream.empty())) {
            resp = microcache_fetch(target_req, location, [&] {
                Backend* backend = nullptr;
                if (!location->proxy_upstream.empty()) {
                    backend = router().select_upstream(location->proxy_upstream, client_ip);
                    if (!backend) return HttpResponse::make_error(502, "No upstream available");
                }

                ProxyPassTarget target;
                target.host = backend ? backend->host : location->proxy_pass_host;
                target.port = backend ? backend->port : location->proxy_pass_port;
                target.prefix = location->proxy_pass_prefix;
                target.connect_timeout = std::chrono::milliseconds(location->proxy_connect_timeout_ms);
                target.read_timeout = std::chrono::milliseconds(location->proxy_read_timeout_ms);
                ReverseProxy::apply_location_tls(target, *location);
                target.keepalive = static_cast<size_t>(config_.proxy_keepalive);
                target.keepalive_timeout = std::chrono::seconds(config_.proxy_keepalive_timeout);
                const auto started = std::chrono::steady_clock::now();
                auto result = ReverseProxy::proxy_pass(target_req, target, client_ip,
                                                       config_.tls_enabled);
                if (backend) {
                    const auto elapsed = std::chrono::steady_clock::now() - started;
                    router().report_upstream_result(
                        location->proxy_upstream, backend,
                        std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed),
                        result.status_code != 502 && result.status_code != 504);
                }
                return result;
            });
        } else {
            resp = serve_routed(target_req, location, file_ctx);
        }
        if (routed.cors) Router::apply_cors_headers(*routed.cors, req, resp);
        return resp;
    }

    return serve_routed(req, location, file_ctx);
}

HttpResponse Worker::serve_routed(const HttpRequest& req, const LocationConfig* location,
                                  const FileRequestContext& file_ctx) {

    // PHP files go through FastCGI
    if (is_php_request(req.path) && config_.fastcgi_enabled && fcgi_) {
        const auto& script_root =
            file_ctx.document_root.empty() ? config_.document_root : file_ctx.document_root;
        auto script_path = FileHandler::resolve_script(script_root, req.path);
        if (!script_path.ok) {
            return apply_error_page(
                HttpResponse::make_error(script_path.status,
                                         script_path.status == 400 ? "Invalid script path"
                                                                   : "File not found"),
                location, file_ctx);
        }

        auto send = [&]() {
            return fcgi_->send_request(req, script_path.path, script_root.string());
        };
        return microcache_fetch(req, location, [&] {
            auto result = location && location->proxy_cache
                ? ResponseCache::shared(config_.proxy_cache_max_bytes,
                                        config_.proxy_cache_max_entries).fetch(req, send)
                : send();
            if (result) return apply_error_page(std::move(*result), location, file_ctx);
            return HttpResponse::make_error(502, "FastCGI backend unavailable");
        });
    }

    // Static files
    return apply_error_page(file_handler_->serve(req, file_ctx), location, file_ctx);
}

void Worker::start_h2(Http1Connection& conn) {
    LOG_INFO("HTTP/2 connection from " + conn.client_ip);
    auto st = std::make_unique<UpgradedStream>();
    st->worker = this;
    st->ssl = conn.ssl;
    st->grpc = std::make_unique<GrpcHandler>();
    UpgradedStream* raw = st.get();
    st->h2 = std::make_unique<Http2Connection>(
        [raw, ip = conn.client_ip](const HttpRequest& req) {
            return raw->worker->handle_h2_request(req, ip, *raw->grpc, raw->ssl);
        });
    if (config_.http2_websockets) {
        st->h2->enable_extended_connect(
            [raw, ip = conn.client_ip](const HttpRequest& req, std::string_view protocol) {
                return raw->worker->open_h2_tunnel(req, protocol, ip, raw->ssl);
            });
    }
    conn.stream = std::move(st);
    conn.out.clear();
    conn.out_offset = 0;
    conn.ssl_retry_len = 0;
    conn.phase = Http1Connection::Phase::H2;
    conn.deadline = ConnClock::now() + std::chrono::milliseconds(H2_IDLE_TIMEOUT_MS);
}

namespace {

std::atomic<int> g_ws_tunnels{0};
std::atomic<bool> g_ws_stop{false};
// Proxied HTTP/2 WebSocket streams (relayed by the reactor, not by threads)
std::atomic<int> g_h2_tunnels{0};
// Bumped by shutdown_ws_tunnels(): HTTP/2 tunnels opened before end on their next poll
std::atomic<unsigned> g_ws_stop_gen{0};

// Strict base64url (RFC 4648 Section 5) as used by HTTP2-Settings; trailing
// padding is tolerated, non-zero leftover bits are not.
std::optional<std::string> decode_base64url(std::string_view in) {
    size_t pad = 0;
    while (!in.empty() && in.back() == '=' && pad < 2) {
        in.remove_suffix(1);
        ++pad;
    }
    if (in.size() % 4 == 1) return std::nullopt;
    if (pad > 0 && (in.size() + pad) % 4 != 0) return std::nullopt;
    std::string out;
    out.reserve(in.size() / 4 * 3 + 2);
    uint32_t acc = 0;
    int bits = 0;
    for (const char c : in) {
        uint32_t v = 0;
        if (c >= 'A' && c <= 'Z') v = static_cast<uint32_t>(c - 'A');
        else if (c >= 'a' && c <= 'z') v = static_cast<uint32_t>(c - 'a') + 26;
        else if (c >= '0' && c <= '9') v = static_cast<uint32_t>(c - '0') + 52;
        else if (c == '-') v = 62;
        else if (c == '_') v = 63;
        else return std::nullopt;
        acc = ((acc << 6) | v) & 0xFFFFFFu;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<char>((acc >> bits) & 0xFFu));
        }
    }
    if (bits > 0 && (acc & ((1u << bits) - 1)) != 0) return std::nullopt;
    return out;
}

// Backend side of one proxied HTTP/2 WebSocket stream. Owned by the stream's
// tunnel callbacks; destroying it (stream end, reset or connection close)
// closes the backend socket and releases the tunnel slot.
struct H2ProxyTunnel {
    int fd = -1;
    std::string to_backend;   // bounded by the stream receive window
    std::string to_client;    // backend bytes that followed the 101 head
    size_t consumed = 0;      // client bytes written since the last poll
    bool shut_wr = false;
    bool backend_eof = false;
    bool failed = false;
    unsigned gen = 0;
    std::chrono::seconds idle{3600};
    std::chrono::steady_clock::time_point last_activity = std::chrono::steady_clock::now();

    H2ProxyTunnel() = default;
    H2ProxyTunnel(const H2ProxyTunnel&) = delete;
    H2ProxyTunnel& operator=(const H2ProxyTunnel&) = delete;
    ~H2ProxyTunnel() {
        if (fd >= 0) close(fd);
        g_h2_tunnels.fetch_sub(1, std::memory_order_acq_rel);
    }

    bool flush() {
        while (!to_backend.empty()) {
            const auto n = send(fd, to_backend.data(), to_backend.size(), MSG_NOSIGNAL);
            if (n > 0) {
                to_backend.erase(0, static_cast<size_t>(n));
                consumed += static_cast<size_t>(n);
                last_activity = std::chrono::steady_clock::now();
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            return n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
        }
        return true;
    }

    H2TunnelPollResult poll(size_t room, bool client_eof) {
        H2TunnelPollResult result;
        if (g_ws_stop_gen.load(std::memory_order_relaxed) != gen) {
            result.close = true;  // server shutdown
            return result;
        }
        if (failed || !flush()) {
            result.reset = true;
            return result;
        }
        if (client_eof && to_backend.empty() && !shut_wr) {
            shutdown(fd, SHUT_WR);
            shut_wr = true;
        }
        const size_t first = std::min(room, to_client.size());
        result.data.assign(to_client, 0, first);
        to_client.erase(0, first);
        room -= first;
        std::array<char, 16 * 1024> buf{};
        while (room > 0 && !backend_eof) {
            const auto n = recv(fd, buf.data(), std::min(room, buf.size()), 0);
            if (n > 0) {
                result.data.append(buf.data(), static_cast<size_t>(n));
                room -= static_cast<size_t>(n);
                last_activity = std::chrono::steady_clock::now();
                continue;
            }
            if (n == 0) {
                backend_eof = true;
                break;
            }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            result.reset = true;
            return result;
        }
        if (backend_eof && to_client.empty()) result.close = true;
        if (!result.close && std::chrono::steady_clock::now() - last_activity >= idle) {
            result.close = true;  // proxy_websocket_idle_timeout
        }
        result.consumed = consumed;
        consumed = 0;
        return result;
    }
};

struct WsTunnel {
    int client_fd = -1;
    SSL* ssl = nullptr;
    int up_fd = -1;
    std::string to_client;
    std::string to_upstream;
    std::chrono::seconds idle{3600};
    DDoSGuard* ddos = nullptr;
    std::string peer;
    bool started = false;
};

// Copies bytes in both directions until either side closes, the idle timeout
// passes or the server shuts down. Buffers are bounded per direction.
void run_ws_tunnel(std::unique_ptr<WsTunnel> t) {
    constexpr size_t MAX_BUFFER = 1024 * 1024;
    constexpr size_t CHUNK = 16 * 1024;
    const int up_flags = fcntl(t->up_fd, F_GETFL, 0);
    fcntl(t->up_fd, F_SETFL, up_flags | O_NONBLOCK);

    std::array<char, CHUNK> buf{};
    size_t ssl_retry = 0;
    bool client_eof = false;
    bool up_eof = false;
    auto last_activity = std::chrono::steady_clock::now();

    while (!g_ws_stop.load(std::memory_order_relaxed)) {
        bool progress = false;
        bool failed = false;
        bool client_wants_read = false;
        bool client_wants_write = false;

        // Upstream -> client
        while (!t->to_client.empty() && !failed) {
            if (t->ssl) {
                const size_t len = ssl_retry > 0 ? ssl_retry : std::min(t->to_client.size(), CHUNK);
                const int n = SSL_write(t->ssl, t->to_client.data(), static_cast<int>(len));
                if (n <= 0) {
                    const int err = SSL_get_error(t->ssl, n);
                    ssl_retry = len;
                    if (err == SSL_ERROR_WANT_WRITE) { client_wants_write = true; break; }
                    if (err == SSL_ERROR_WANT_READ) { client_wants_read = true; break; }
                    failed = true;
                    break;
                }
                ssl_retry = 0;
                t->to_client.erase(0, static_cast<size_t>(n));
                Metrics::instance().record_bytes_sent(static_cast<size_t>(n));
            } else {
                const auto n = send(t->client_fd, t->to_client.data(), t->to_client.size(),
                                    MSG_NOSIGNAL);
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    client_wants_write = true;
                    break;
                }
                if (n <= 0) { failed = true; break; }
                t->to_client.erase(0, static_cast<size_t>(n));
                Metrics::instance().record_bytes_sent(static_cast<size_t>(n));
            }
            progress = true;
        }
        // Client -> upstream
        while (!t->to_upstream.empty() && !failed) {
            const auto n = send(t->up_fd, t->to_upstream.data(), t->to_upstream.size(),
                                MSG_NOSIGNAL);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            if (n <= 0) { failed = true; break; }
            t->to_upstream.erase(0, static_cast<size_t>(n));
            progress = true;
        }
        if (failed) break;
        if (up_eof && t->to_client.empty()) break;
        if (client_eof && t->to_upstream.empty()) break;

        // Read the client (only when no SSL_write is pending a retry).
        if (!client_eof && ssl_retry == 0 && t->to_upstream.size() < MAX_BUFFER) {
            if (t->ssl) {
                const int n = SSL_read(t->ssl, buf.data(), static_cast<int>(buf.size()));
                if (n > 0) {
                    t->to_upstream.append(buf.data(), static_cast<size_t>(n));
                    Metrics::instance().record_bytes_received(static_cast<size_t>(n));
                    progress = true;
                } else {
                    const int err = SSL_get_error(t->ssl, n);
                    if (err == SSL_ERROR_WANT_READ) client_wants_read = true;
                    else if (err == SSL_ERROR_WANT_WRITE) client_wants_write = true;
                    else client_eof = true;
                }
            } else {
                const auto n = recv(t->client_fd, buf.data(), buf.size(), 0);
                if (n > 0) {
                    t->to_upstream.append(buf.data(), static_cast<size_t>(n));
                    Metrics::instance().record_bytes_received(static_cast<size_t>(n));
                    progress = true;
                } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                    client_wants_read = true;
                } else {
                    client_eof = true;
                }
            }
        }
        // Read the upstream.
        if (!up_eof && t->to_client.size() < MAX_BUFFER) {
            const auto n = recv(t->up_fd, buf.data(), buf.size(), 0);
            if (n > 0) {
                t->to_client.append(buf.data(), static_cast<size_t>(n));
                progress = true;
            } else if (!(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))) {
                up_eof = true;
            }
        }

        const auto now = std::chrono::steady_clock::now();
        if (progress || client_eof || up_eof) {
            if (progress) last_activity = now;
            continue;
        }
        if (now - last_activity >= t->idle) break;

        pollfd pfds[2]{};
        pfds[0].fd = t->client_fd;
        if (client_wants_read) pfds[0].events |= POLLIN;
        if (client_wants_write) pfds[0].events |= POLLOUT;
        pfds[1].fd = t->up_fd;
        if (t->to_client.size() < MAX_BUFFER) pfds[1].events |= POLLIN;
        if (!t->to_upstream.empty()) pfds[1].events |= POLLOUT;
        const int timeout = (t->ssl && SSL_pending(t->ssl) > 0) ? 0 : 250;
        if (poll(pfds, 2, timeout) < 0 && errno != EINTR) break;
    }

    if (t->ssl) {
        if (SSL_is_init_finished(t->ssl)) SSL_shutdown(t->ssl);
        SSL_free(t->ssl);
    }
    close(t->up_fd);
    close(t->client_fd);
    if (t->ddos) t->ddos->release_connection(t->peer);
    if (t->started) Metrics::instance().record_disconnection();
    g_ws_tunnels.fetch_sub(1, std::memory_order_acq_rel);
}

} // namespace

void Worker::shutdown_ws_tunnels() {
    g_ws_stop.store(true, std::memory_order_relaxed);
    g_ws_stop_gen.fetch_add(1, std::memory_order_relaxed);
    while (g_ws_tunnels.load(std::memory_order_acquire) > 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    g_ws_stop.store(false, std::memory_order_relaxed);
    // HTTP/2 tunnels end on their next poll (or when their connection is
    // closed); give a still-running reactor a bounded time to get there.
    for (int i = 0; i < 200 && g_h2_tunnels.load(std::memory_order_acquire) > 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

int Worker::active_ws_tunnels() {
    return g_ws_tunnels.load(std::memory_order_acquire) +
           g_h2_tunnels.load(std::memory_order_acquire);
}

std::optional<bool> Worker::try_proxy_websocket(Http1Connection& conn, const HttpRequest& req,
                                                const std::string& client_ip) {
    if (!router().enabled()) return std::nullopt;
    auto routed = router().route(req, client_ip);
    const LocationConfig* location = routed.location;
    if (!location || (location->proxy_pass_host.empty() && location->proxy_upstream.empty()))
        return std::nullopt;

    auto answer = [&](HttpResponse resp) {
        apply_security_headers(resp);
        const auto elapsed = std::chrono::duration<double, std::milli>(
            ConnClock::now() - conn.request_start).count();
        Metrics::instance().record_request(resp.status_code, elapsed);
        log_access(&req, client_ip, resp.status_code, resp.body.size(), elapsed);
        queue_response(conn, &req, std::move(resp), nullptr, true);
        return true;
    };
    // Access control, redirects, auth and rate limits apply to upgrades too.
    if (routed.handled) return answer(std::move(routed.response));

    HttpRequest effective = req;
    if (!routed.path_override.empty()) effective.path = routed.path_override;
    if (routed.query_override) effective.query_string = *routed.query_override;

    const int max_tunnels = config_.proxy_websocket_max_tunnels;
    if (g_ws_tunnels.fetch_add(1, std::memory_order_acq_rel) >= max_tunnels) {
        g_ws_tunnels.fetch_sub(1, std::memory_order_acq_rel);
        LOG_WARN("WebSocket tunnel limit reached, refusing " + client_ip);
        return answer(HttpResponse::make_error(503, "Service Unavailable"));
    }

    ProxyPassTarget target;
    Backend* backend = nullptr;
    if (!location->proxy_upstream.empty()) {
        backend = router().select_upstream(location->proxy_upstream, client_ip);
        if (!backend) {
            g_ws_tunnels.fetch_sub(1, std::memory_order_acq_rel);
            return answer(HttpResponse::make_error(502, "No upstream available"));
        }
    }
    target.host = backend ? backend->host : location->proxy_pass_host;
    target.port = backend ? backend->port : location->proxy_pass_port;
    target.prefix = location->proxy_pass_prefix;
    target.connect_timeout = std::chrono::milliseconds(location->proxy_connect_timeout_ms);
    target.read_timeout = std::chrono::milliseconds(location->proxy_read_timeout_ms);
    ReverseProxy::apply_location_tls(target, *location);
    HttpResponse error_response;
    const auto upstream_started = std::chrono::steady_clock::now();
    auto upstream = ReverseProxy::open_websocket(effective, target, client_ip,
                                                 config_.tls_enabled, error_response);
    if (!upstream) {
        if (backend) {
            router().report_upstream_result(
                location->proxy_upstream, backend,
                std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::steady_clock::now() - upstream_started),
                error_response.status_code != 502 && error_response.status_code != 504);
        }
        g_ws_tunnels.fetch_sub(1, std::memory_order_acq_rel);
        return answer(std::move(error_response));
    }
    if (backend) {
        router().report_upstream_result(
            location->proxy_upstream, backend,
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - upstream_started), true);
    }

    LOG_INFO("WebSocket proxied from " + client_ip + " for " + req.uri + " to " +
             target.host + ":" + std::to_string(target.port));
    const auto elapsed = std::chrono::duration<double, std::milli>(
        ConnClock::now() - conn.request_start).count();
    Metrics::instance().record_request(101, elapsed);
    log_access(&req, client_ip, 101, 0, elapsed);

    auto tunnel = std::make_unique<WsTunnel>();
    tunnel->client_fd = conn.fd;
    tunnel->ssl = conn.ssl;
    tunnel->up_fd = upstream->fd;
    tunnel->to_client = std::move(upstream->head) + upstream->extra;
    tunnel->to_upstream = std::move(conn.pending_input);
    tunnel->idle = std::chrono::seconds(config_.proxy_websocket_idle_timeout);
    tunnel->ddos = ddos_;
    tunnel->peer = conn.peer_ip.empty() ? conn.client_ip : conn.peer_ip;
    tunnel->started = conn.started;
    // The tunnel thread owns the sockets and the TLS session from now on.
    conn.fd = -1;
    conn.ssl = nullptr;
    conn.pending_input.clear();
    conn.stream.reset();
    if (conn.file_fd >= 0) {
        close(conn.file_fd);
        conn.file_fd = -1;
    }
    std::thread(run_ws_tunnel, std::move(tunnel)).detach();
    return false;
}

H2TunnelOpen Worker::open_h2_tunnel(const HttpRequest& request, std::string_view protocol,
                                    const std::string& client_ip, SSL* client_ssl) {
    const RouterPinScope router_pin(shared_router_);
    H2TunnelOpen result;
    std::optional<TraceContext> trace_context;
    auto refuse = [&](int status, std::string_view message) {
        result.response = HttpResponse::make_error(status, message);
        if (trace_context) worker_tracer().inject(*trace_context, result.response);
        apply_security_headers(result.response);
        Metrics::instance().record_request(status, 0.0);
        log_access(&request, client_ip, status, result.response.body.size(), 0.0);
        return result;
    };

    // Only WebSockets are tunneled; anything else is not implemented
    if (protocol != "websocket") return refuse(501, "Unsupported :protocol");
    if (request.get_header("sec-websocket-version") != "13") {
        return refuse(400, "Unsupported WebSocket version");
    }

    HttpRequest req = request;
    if (auto canonical = Router::normalize_path(req.path)) {
        req.path = std::move(*canonical);
    } else {
        return refuse(400, "Invalid request path");
    }
    if (config_.geoip_enabled && geoip_filter_ && geoip_filter_->is_blocked(client_ip)) {
        Metrics::instance().record_blocked_ip();
        return refuse(403, "Access denied");
    }
    if (anti_bot_) {
        auto verdict = anti_bot_->inspect(req, client_ip, client_ssl);
        if (!verdict.allowed) {
            result.response = std::move(verdict.response);
            apply_security_headers(result.response);
            log_access(&req, client_ip, result.response.status_code,
                       result.response.body.size(), 0.0);
            return result;
        }
    }
    if (waf_enabled() && waf_) {
        auto verdict = waf_->inspect(req, config_.waf_body_inspection_limit);
        if (verdict.blocked) {
            Metrics::instance().record_waf_block();
            return refuse(verdict.status_code, verdict.reason);
        }
    }
    if (ddos_ && !ddos_->allow_request(client_ip)) return refuse(429, "Too Many Requests");

    if (config_.tracing_enabled) {
        const auto parent = worker_tracer().extract_or_create(req);
        trace_context = parent.create_child();
        worker_tracer().inject(*trace_context, req);
    }

    if (plugin_manager_) {
        HttpResponse plugin_response;
        auto plugin_result = plugin_manager_->execute_request_hooks(req, plugin_response,
                                                                    client_ip);
        if (!plugin_result.continue_processing) {
            if (!plugin_result.error.empty()) {
                return refuse(500, "Plugin execution failed");
            }
            // A success status would read as an accepted tunnel.
            if (plugin_response.status_code < 300) return refuse(403, "Access denied");
            result.response = std::move(plugin_response);
            apply_security_headers(result.response);
            log_access(&req, client_ip, result.response.status_code,
                       result.response.body.size(), 0.0);
            return result;
        }
    }

    if (router().enabled()) {
        auto routed = router().route(req, client_ip);
        // Access control, redirects, auth and rate limits apply to tunnels too
        if (routed.handled) {
            result.response = std::move(routed.response);
            if (trace_context) worker_tracer().inject(*trace_context, result.response);
            apply_security_headers(result.response);
            log_access(&req, client_ip, result.response.status_code,
                       result.response.body.size(), 0.0);
            return result;
        }
        if (routed.location && (!routed.location->proxy_pass_host.empty() ||
                                !routed.location->proxy_upstream.empty())) {
            HttpRequest effective = req;
            if (!routed.path_override.empty()) effective.path = routed.path_override;
            if (routed.query_override) effective.query_string = *routed.query_override;
            auto tunneled = open_h2_proxy_tunnel(effective, *routed.location, client_ip);
            if (trace_context) worker_tracer().inject(*trace_context, tunneled.response);
            return tunneled;
        }
    }

    LOG_INFO("WebSocket over HTTP/2 from " + client_ip + " for " + req.uri);
    struct State {
        WsConnection ws;
        std::string pending;
    };
    auto state = std::make_shared<State>();
    State* raw = state.get();
    state->ws.set_on_message([raw](WsOpcode opcode, std::string_view data) {
        // Echo back, same as the HTTP/1.1 WebSocket handler
        raw->pending += WsConnection::build_frame(opcode, data);
    });
    state->ws.set_on_close([ip = client_ip](uint16_t code, std::string_view reason) {
        LOG_INFO("WebSocket (HTTP/2) close from " + ip + " code=" + std::to_string(code) +
                 " reason=" + std::string(reason));
    });
    result.on_data = [state](std::string_view data, bool& close) {
        auto reply = state->ws.process_input(std::span<const char>(data.data(), data.size()));
        std::string out = std::move(state->pending);
        state->pending.clear();
        out += reply;
        close = !state->ws.is_alive();
        return out;
    };

    result.response.status_code = 200;
    result.response.status_text = "OK";
    if (trace_context) worker_tracer().inject(*trace_context, result.response);
    apply_security_headers(result.response);
    Metrics::instance().record_request(200, 0.0);
    log_access(&req, client_ip, 200, 0, 0.0);
    return result;
}

H2TunnelOpen Worker::open_h2_proxy_tunnel(const HttpRequest& req, const LocationConfig& location,
                                          const std::string& client_ip) {
    H2TunnelOpen result;
    auto answer = [&](HttpResponse resp) {
        result.response = std::move(resp);
        apply_security_headers(result.response);
        Metrics::instance().record_request(result.response.status_code, 0.0);
        log_access(&req, client_ip, result.response.status_code,
                   result.response.body.size(), 0.0);
        return result;
    };

    // HTTP/1.1 and HTTP/2 proxied tunnels share proxy_websocket_max_tunnels
    const int max_tunnels = config_.proxy_websocket_max_tunnels;
    if (g_h2_tunnels.fetch_add(1, std::memory_order_acq_rel) +
            g_ws_tunnels.load(std::memory_order_acquire) >= max_tunnels) {
        g_h2_tunnels.fetch_sub(1, std::memory_order_acq_rel);
        LOG_WARN("WebSocket tunnel limit reached, refusing HTTP/2 stream from " + client_ip);
        return answer(HttpResponse::make_error(503, "Service Unavailable"));
    }
    auto release = [] { g_h2_tunnels.fetch_sub(1, std::memory_order_acq_rel); };

    // RFC 8441 streams carry no Sec-WebSocket-Key: use a fresh one upstream
    std::array<unsigned char, 16> nonce{};
    std::array<unsigned char, 32> encoded{};
    if (RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1) {
        release();
        return answer(HttpResponse::make_error(500, "Internal Server Error"));
    }
    const int encoded_len = EVP_EncodeBlock(encoded.data(), nonce.data(),
                                            static_cast<int>(nonce.size()));
    const std::string key(reinterpret_cast<const char*>(encoded.data()),
                          static_cast<size_t>(std::max(encoded_len, 0)));
    HttpRequest up = req;
    std::erase_if(up.headers, [](const auto& kv) {
        std::string lower(kv.first);
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return lower == "sec-websocket-key" || lower == "sec-websocket-version";
    });
    up.headers["Sec-WebSocket-Key"] = key;
    up.headers["Sec-WebSocket-Version"] = "13";

    ProxyPassTarget target;
    Backend* backend = nullptr;
    if (!location.proxy_upstream.empty()) {
        backend = router().select_upstream(location.proxy_upstream, client_ip);
        if (!backend) {
            release();
            return answer(HttpResponse::make_error(502, "No upstream available"));
        }
    }
    target.host = backend ? backend->host : location.proxy_pass_host;
    target.port = backend ? backend->port : location.proxy_pass_port;
    target.prefix = location.proxy_pass_prefix;
    target.connect_timeout = std::chrono::milliseconds(location.proxy_connect_timeout_ms);
    target.read_timeout = std::chrono::milliseconds(location.proxy_read_timeout_ms);
    HttpResponse error_response;
    const auto upstream_started = std::chrono::steady_clock::now();
    auto upstream = ReverseProxy::open_websocket(up, target, client_ip, config_.tls_enabled,
                                                 error_response);
    if (!upstream) {
        if (backend) {
            router().report_upstream_result(
                location.proxy_upstream, backend,
                std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::steady_clock::now() - upstream_started),
                error_response.status_code != 502 && error_response.status_code != 504);
        }
        // Backend refused (4xx/5xx), failed (502) or timed out (504)
        release();
        return answer(std::move(error_response));
    }

    // The head was validated by open_websocket; check the accept value
    // against our key and pick up what the backend negotiated.
    std::string accept;
    std::string subprotocol;
    std::string extensions;
    std::string_view head(upstream->head);
    while (!head.empty()) {
        const auto eol = head.find("\r\n");
        const auto line = head.substr(0, eol);
        head.remove_prefix(eol == std::string_view::npos ? head.size() : eol + 2);
        const auto colon = line.find(':');
        if (colon == std::string_view::npos) continue;
        std::string name(line.substr(0, colon));
        std::transform(name.begin(), name.end(), name.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        auto value = line.substr(colon + 1);
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.remove_prefix(1);
        while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) value.remove_suffix(1);
        if (name == "sec-websocket-accept") accept = value;
        else if (name == "sec-websocket-protocol") subprotocol = value;
        else if (name == "sec-websocket-extensions") extensions = value;
    }
    if (accept != WsHandshake::compute_accept_key(key)) {
        close(upstream->fd);
        if (backend) {
            router().report_upstream_result(
                location.proxy_upstream, backend,
                std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::steady_clock::now() - upstream_started), false);
        }
        release();
        LOG_WARN("proxy_pass: WebSocket upstream " + target.host + ":" +
                 std::to_string(target.port) + " sent a wrong Sec-WebSocket-Accept");
        return answer(HttpResponse::make_error(502, "Bad Gateway"));
    }
    if (!set_blocking(upstream->fd, false)) {
        close(upstream->fd);
        if (backend) {
            router().report_upstream_result(
                location.proxy_upstream, backend,
                std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::steady_clock::now() - upstream_started), false);
        }
        release();
        return answer(HttpResponse::make_error(502, "Bad Gateway"));
    }
    if (backend) {
        router().report_upstream_result(
            location.proxy_upstream, backend,
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - upstream_started), true);
    }

    auto tunnel = std::make_shared<H2ProxyTunnel>();  // owns the slot from here on
    tunnel->fd = upstream->fd;
    tunnel->to_client = std::move(upstream->extra);
    tunnel->idle = std::chrono::seconds(config_.proxy_websocket_idle_timeout);
    tunnel->gen = g_ws_stop_gen.load(std::memory_order_relaxed);
    result.on_data = [tunnel](std::string_view data, bool&) {
        tunnel->to_backend.append(data);
        if (!tunnel->flush()) tunnel->failed = true;
        return std::string();
    };
    result.on_poll = [tunnel](size_t room, bool client_eof) {
        return tunnel->poll(room, client_eof);
    };

    LOG_INFO("WebSocket over HTTP/2 proxied from " + client_ip + " for " + req.uri + " to " +
             target.host + ":" + std::to_string(target.port));
    HttpResponse ok;
    ok.status_code = 200;
    ok.status_text = "OK";
    if (!subprotocol.empty()) ok.headers["sec-websocket-protocol"] = subprotocol;
    if (!extensions.empty()) ok.headers["sec-websocket-extensions"] = extensions;
    return answer(std::move(ok));
}

std::optional<Worker::FeedResult> Worker::try_h2c_upgrade(Http1Connection& conn,
                                                         const HttpRequest& req) {
    // Cleartext only: on TLS, HTTP/2 is negotiated with ALPN
    if (!config_.http2_cleartext || conn.ssl || req.version != "HTTP/1.1") return std::nullopt;
    if (!header_has_token(req.get_header("upgrade"), "h2c")) return std::nullopt;
    // Without both Connection tokens the Upgrade is ignored (served as HTTP/1.1)
    const auto connection = req.get_header("connection");
    if (!header_has_token(connection, "upgrade") ||
        !header_has_token(connection, "http2-settings")) {
        return std::nullopt;
    }
    // Requests with a body are answered over HTTP/1.1 without upgrading
    const auto content_length = req.get_header("content-length");
    if (!req.body.empty() || !req.get_header("transfer-encoding").empty() ||
        content_length.find_first_not_of('0') != std::string_view::npos) {
        return std::nullopt;
    }

    // Exactly one HTTP2-Settings header with a bounded base64url value
    const auto encoded = req.get_header("http2-settings");
    std::optional<std::string> settings;
    if (conn.parser.http2_settings_count() == 1 && encoded.size() <= MAX_HTTP2_SETTINGS_HEADER) {
        settings = decode_base64url(encoded);
    }
    start_h2(conn);
    if (!settings || !conn.stream->h2->apply_upgrade_settings(*settings)) {
        conn.stream.reset();
        LOG_WARN("Rejected h2c upgrade with invalid HTTP2-Settings from " + conn.client_ip);
        queue_error(conn, 400, "Invalid HTTP2-Settings");
        return FeedResult::QUEUED;
    }

    HttpRequest h2_req = req;
    std::erase_if(h2_req.headers, [](const auto& kv) {
        std::string lower(kv.first);
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return lower == "connection" || lower == "upgrade" || lower == "http2-settings" ||
               lower == "keep-alive" || lower == "proxy-connection" || lower == "te" ||
               lower == "transfer-encoding";
    });

    LOG_INFO("h2c upgrade from " + conn.client_ip);
    std::string out = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                      "Upgrade: h2c\r\n\r\n";
    out += conn.stream->h2->accept_upgrade(h2_req);
    // The client preface may already follow the upgrade request
    if (!conn.pending_input.empty()) {
        std::string data = std::move(conn.pending_input);
        conn.pending_input.clear();
        out += conn.stream->h2->process_input(std::span<const char>(data.data(), data.size()));
    }
    conn.out = std::move(out);
    conn.out_offset = 0;
    return FeedResult::QUEUED;
}

void Worker::start_websocket(Http1Connection& conn, const HttpRequest& req) {
    LOG_INFO("WebSocket upgrade from " + conn.client_ip + " for " + req.uri);
    auto st = std::make_unique<UpgradedStream>();
    st->worker = this;
    st->ws = std::make_unique<WsConnection>();
    UpgradedStream* raw = st.get();
    const std::string ip = conn.client_ip;

    st->ws->set_on_message([raw](WsOpcode opcode, std::string_view data) {
        LOG_DEBUG("WebSocket message (" +
                  std::string(opcode == WsOpcode::TEXT ? "text" : "binary") +
                  "): " + std::to_string(data.size()) + " bytes");
        // Echo back by default (applications can override via custom routing)
        raw->ws_pending += WsConnection::build_frame(opcode, data);
    });
    st->ws->set_on_close([ip](uint16_t code, std::string_view reason) {
        LOG_INFO("WebSocket close from " + ip + " code=" + std::to_string(code) +
                 " reason=" + std::string(reason));
    });
    st->ws->set_on_ping([ip]([[maybe_unused]] std::string_view data) {
        LOG_DEBUG("WebSocket ping from " + ip);
    });

    conn.stream = std::move(st);
    conn.out = WsHandshake::build_accept_response(req).serialize();
    conn.out_offset = 0;
    conn.ssl_retry_len = 0;
    conn.limiter.reset();
    conn.pacing_wait = false;
    conn.phase = Http1Connection::Phase::WS;
    conn.deadline = ConnClock::now() + std::chrono::milliseconds(WRITE_IDLE_TIMEOUT_MS);

    // Frames pipelined right behind the upgrade request belong to the socket.
    if (!conn.pending_input.empty()) {
        std::string data = std::move(conn.pending_input);
        conn.pending_input.clear();
        auto reply = conn.stream->ws->process_input(
            std::span<const char>(data.data(), data.size()));
        conn.out += conn.stream->ws_pending;
        conn.stream->ws_pending.clear();
        conn.out += reply;
    }
}

std::optional<ConnStep> Worker::drive_stream(Http1Connection& conn, bool expired) {
    auto& st = *conn.stream;
    st.worker = this;
    const bool is_h2 = conn.phase == Http1Connection::Phase::H2;
    const auto idle = std::chrono::milliseconds(is_h2 ? H2_IDLE_TIMEOUT_MS
                                                      : WS_IDLE_TIMEOUT_MS);
    const auto write_idle = std::chrono::milliseconds(WRITE_IDLE_TIMEOUT_MS);

    // A wake-up from the tunnel poll timer is not a timeout
    const bool poll_wake = st.tunnel_poll;
    st.tunnel_poll = false;
    if ((expired && !poll_wake) || ConnClock::now() >= conn.deadline) {
        LOG_DEBUG(std::string(is_h2 ? "HTTP/2" : "WebSocket") + " timeout for " +
                  conn.client_ip);
        return ConnStep{ConnWait::CLOSE, {}};
    }

    // Proxied tunnels have no socket of their own in the reactor: while any
    // is open, the connection also wakes up every H2_TUNNEL_POLL_MS.
    auto wait = [&](ConnWait what) {
        if (is_h2 && st.h2->has_polled_tunnels()) {
            st.tunnel_poll = true;
            const auto poll_at = ConnClock::now() + std::chrono::milliseconds(H2_TUNNEL_POLL_MS);
            return ConnStep{what, std::min(conn.deadline, poll_at)};
        }
        return ConnStep{what, conn.deadline};
    };

    std::array<char, READ_CHUNK> buf{};
    while (true) {
        // 0. Relay proxied tunnels (they enforce their own idle timeout).
        if (is_h2 && st.h2->has_polled_tunnels()) {
            conn.out += st.h2->poll_tunnels();
            conn.deadline = std::max(conn.deadline, ConnClock::now() + idle);
        }

        // 1. Flush buffered output.
        bool wrote = false;
        while (conn.out_offset < conn.out.size()) {
            const size_t remaining = conn.out.size() - conn.out_offset;
            const char* data = conn.out.data() + conn.out_offset;
            size_t written = 0;
            if (conn.ssl) {
                const size_t chunk = conn.ssl_retry_len > 0
                    ? std::min(conn.ssl_retry_len, remaining) : remaining;
                const int len = static_cast<int>(std::min<size_t>(chunk, INT32_MAX));
                const int n = SSL_write(conn.ssl, data, len);
                if (n <= 0) {
                    const int err = SSL_get_error(conn.ssl, n);
                    conn.ssl_retry_len = static_cast<size_t>(len);
                    if (err == SSL_ERROR_WANT_WRITE) return wait(ConnWait::WRITE);
                    if (err == SSL_ERROR_WANT_READ) return wait(ConnWait::READ);
                    return ConnStep{ConnWait::CLOSE, {}};
                }
                conn.ssl_retry_len = 0;
                written = static_cast<size_t>(n);
            } else {
                const auto n = send(conn.fd, data, remaining, MSG_NOSIGNAL);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        return wait(ConnWait::WRITE);
                    }
                    return ConnStep{ConnWait::CLOSE, {}};
                }
                if (n == 0) return ConnStep{ConnWait::CLOSE, {}};
                written = static_cast<size_t>(n);
            }
            conn.out_offset += written;
            wrote = true;
            Metrics::instance().record_bytes_sent(written);
            conn.deadline = ConnClock::now() + write_idle;
        }
        conn.out.clear();
        conn.out_offset = 0;
        if (wrote) conn.deadline = ConnClock::now() + idle;

        const bool alive = is_h2 ? st.h2->is_alive() : st.ws->is_alive();
        if (!alive) return ConnStep{ConnWait::CLOSE, {}};

        // 2. Read what is available and feed the protocol.
        size_t got = 0;
        if (conn.ssl) {
            const int n = SSL_read(conn.ssl, buf.data(), static_cast<int>(buf.size()));
            if (n <= 0) {
                const int err = SSL_get_error(conn.ssl, n);
                if (err == SSL_ERROR_WANT_READ) return wait(ConnWait::READ);
                if (err == SSL_ERROR_WANT_WRITE) return wait(ConnWait::WRITE);
                return ConnStep{ConnWait::CLOSE, {}};
            }
            got = static_cast<size_t>(n);
        } else {
            const auto n = recv(conn.fd, buf.data(), buf.size(), 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    return wait(ConnWait::READ);
                }
                return ConnStep{ConnWait::CLOSE, {}};
            }
            if (n == 0) return ConnStep{ConnWait::CLOSE, {}};
            got = static_cast<size_t>(n);
        }
        Metrics::instance().record_bytes_received(got);
        conn.deadline = ConnClock::now() + idle;

        const std::span<const char> input(buf.data(), got);
        if (is_h2) {
            conn.out += st.h2->process_input(input);
        } else {
            auto reply = st.ws->process_input(input);
            conn.out += st.ws_pending;
            st.ws_pending.clear();
            conn.out += reply;
        }
        if (conn.out.size() > MAX_STREAM_OUTPUT) {
            LOG_WARN("Output buffer limit exceeded, closing connection from " +
                     conn.client_ip);
            return ConnStep{ConnWait::CLOSE, {}};
        }
        if (!conn.out.empty()) conn.deadline = ConnClock::now() + write_idle;
    }
}

bool Worker::is_php_request(std::string_view path) const {
    if (path.size() >= 4) {
        auto ext = path.substr(path.size() - 4);
        return ext == ".php";
    }
    return false;
}

} // namespace js
