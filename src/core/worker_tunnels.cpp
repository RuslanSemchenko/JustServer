// Proxied WebSocket tunnels (HTTP/1.1 threads and HTTP/2 streams).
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

namespace {

std::atomic<int> g_ws_tunnels{0};
std::atomic<bool> g_ws_stop{false};
// Proxied HTTP/2 WebSocket streams (relayed by the reactor, not by threads)
std::atomic<int> g_h2_tunnels{0};
// Bumped by shutdown_ws_tunnels(): HTTP/2 tunnels opened before end on their next poll
std::atomic<unsigned> g_ws_stop_gen{0};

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
            } else if (n >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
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
    target.host = location->proxy_pass_host;
    target.port = location->proxy_pass_port;
    target.prefix = location->proxy_pass_prefix;
    target.connect_timeout = std::chrono::milliseconds(location->proxy_connect_timeout_ms);
    target.read_timeout = std::chrono::milliseconds(location->proxy_read_timeout_ms);
    ReverseProxy::apply_location_tls(target, *location);
    HttpResponse error_response;
    std::optional<WsUpstream> upstream;
    std::chrono::steady_clock::time_point upstream_started;
    const auto open = [&](bool* unreachable) {
        upstream_started = std::chrono::steady_clock::now();
        upstream = ReverseProxy::open_websocket(effective, target, client_ip, config_.tls_enabled,
                                                error_response, unreachable);
    };
    Backend* backend = nullptr;
    if (location->proxy_upstream.empty()) {
        open(nullptr);
    } else {
        backend = router().connect_upstream(
            location->proxy_upstream, client_ip, [&](const Backend& member) {
                target.host = member.host;
                target.port = member.port;
                bool unreachable = false;
                open(&unreachable);
                return !unreachable;
            });
        if (!backend) {
            g_ws_tunnels.fetch_sub(1, std::memory_order_acq_rel);
            return answer(HttpResponse::make_error(502, "No upstream available"));
        }
    }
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
        if (trace_context) js::Tracer::inject(*trace_context, result.response);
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
        const auto parent = js::Tracer::extract_or_create(req);
        trace_context = parent.create_child();
        js::Tracer::inject(*trace_context, req);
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
            if (trace_context) js::Tracer::inject(*trace_context, result.response);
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
            if (trace_context) js::Tracer::inject(*trace_context, tunneled.response);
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
    if (trace_context) js::Tracer::inject(*trace_context, result.response);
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
    target.host = location.proxy_pass_host;
    target.port = location.proxy_pass_port;
    target.prefix = location.proxy_pass_prefix;
    target.connect_timeout = std::chrono::milliseconds(location.proxy_connect_timeout_ms);
    target.read_timeout = std::chrono::milliseconds(location.proxy_read_timeout_ms);
    ReverseProxy::apply_location_tls(target, location);
    HttpResponse error_response;
    std::optional<WsUpstream> upstream;
    std::chrono::steady_clock::time_point upstream_started;
    const auto open = [&](bool* unreachable) {
        upstream_started = std::chrono::steady_clock::now();
        upstream = ReverseProxy::open_websocket(up, target, client_ip, config_.tls_enabled,
                                                error_response, unreachable);
    };
    Backend* backend = nullptr;
    if (location.proxy_upstream.empty()) {
        open(nullptr);
    } else {
        backend = router().connect_upstream(
            location.proxy_upstream, client_ip, [&](const Backend& member) {
                target.host = member.host;
                target.port = member.port;
                bool unreachable = false;
                open(&unreachable);
                return !unreachable;
            });
        if (!backend) {
            release();
            return answer(HttpResponse::make_error(502, "No upstream available"));
        }
    }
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
        std::ranges::transform(name, name.begin(),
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

} // namespace js
