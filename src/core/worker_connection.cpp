// HTTP/1.1 connection state machine.
#include "worker_internal.hpp"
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

using namespace worker_detail;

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
        if (trace_context) js::Tracer::inject(*trace_context, resp);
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
        const auto parent = js::Tracer::extract_or_create(req);
        trace_context = parent.create_child();
        js::Tracer::inject(*trace_context, req);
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

} // namespace js
