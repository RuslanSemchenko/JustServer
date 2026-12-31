// HTTP/2 and WebSocket: switching protocols and driving the stream.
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

} // namespace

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

} // namespace js
