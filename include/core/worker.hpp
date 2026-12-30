#pragma once

#include "core/access_log.hpp"
#include "core/config.hpp"
#include "net/tls_context.hpp"
#include "http/http_parser.hpp"
#include "http/http2.hpp"
#include "http/websocket.hpp"
#include "http/grpc_handler.hpp"
#include "security/waf.hpp"
#include "security/ddos_guard.hpp"
#include "http/file_handler.hpp"
#include "net/fastcgi_client.hpp"
#include "core/metrics.hpp"
#include "core/router.hpp"
#include "core/tracing.hpp"
#include "http/cache.hpp"
#include "http/response_cache.hpp"
#include "http/compression.hpp"
#include "net/proxy_protocol.hpp"
#include "security/anti_bot.hpp"
#include "plugins/wasm_plugin.hpp"

#include <cstdint>
#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <sys/types.h>
#include <openssl/ssl.h>

namespace js {

class Worker;

// Protocol state of a connection after ALPN h2 or a WebSocket upgrade. The
// request handler goes through `worker`, which is refreshed on every drive()
// because the connection may be advanced by any worker thread.
struct UpgradedStream {
    Worker* worker = nullptr;
    SSL* ssl = nullptr;
    std::unique_ptr<GrpcHandler> grpc;
    std::unique_ptr<Http2Connection> h2;
    std::unique_ptr<WsConnection> ws;
    std::string ws_pending;         // frames produced by WebSocket callbacks
    bool tunnel_poll = false;       // woken by the proxied-tunnel poll timer
};

// State of one non-blocking HTTP/1.1 connection. It is owned by the reactor
// (or by Worker::handle_connection) and advanced by Worker::drive() on any
// worker thread, never by two threads at once.
struct Http1Connection {
    using Clock = std::chrono::steady_clock;
    enum class Phase : std::uint8_t { HANDSHAKE, READING, WRITING, H2, WS, PROXY_HEADER };

    int fd = -1;
    std::string client_ip;          // effective client (PROXY protocol aware)
    std::string peer_ip;            // socket peer, used for the per-IP guard
    SSL* ssl = nullptr;
    Phase phase = Phase::HANDSHAKE;
    bool started = false;           // metrics/handshake initialisation done
    ProxyHeaderReader proxy_reader; // PROXY_HEADER phase (non-blocking)

    // Reading
    HttpParser parser;
    std::string pending_input;      // pipelined bytes not yet fed to the parser
    size_t request_bytes = 0;
    bool request_started = false;   // at least one byte of the current request
    bool headers_done = false;
    Clock::time_point request_start;
    Clock::time_point deadline;   // handshake/header/body/idle/write deadline

    // Writing
    std::string out;
    size_t out_offset = 0;
    size_t ssl_retry_len = 0;       // SSL_write must be retried with this length
    std::optional<SendRateLimiter> limiter;
    bool pacing_wait = false;       // parked on the limit_rate timer
    int file_fd = -1;               // sendfile(2) body after `out`
    off_t file_offset = 0;
    size_t file_remaining = 0;
    bool close_after_write = false;
    unsigned requests_served = 0;

    // HTTP/2 / WebSocket (phase H2 or WS); output is buffered in `out`.
    std::unique_ptr<UpgradedStream> stream;

    // h2c prior knowledge: first bytes held back until they can be compared
    // with the HTTP/2 client preface (http2_cleartext, non-TLS only).
    bool h2c_candidate = false;
    std::string h2c_probe;
};

// What a connection waits for after Worker::drive() returned.
enum class ConnWait : std::uint8_t {
    READ,       // socket readable, or the deadline
    WRITE,      // socket writable, or the deadline
    TIMER,      // only the deadline (limit_rate pacing)
    CLOSE,      // call Worker::close_connection()
    DETACHED,   // the connection was handed off and is already released
};

struct ConnStep {
    ConnWait wait = ConnWait::CLOSE;
    std::chrono::steady_clock::time_point deadline;
};

class Worker {
public:
    // runtime may be null; in that case the (immutable) values from config are
    // used. When it is set, the reloadable limits are read from it so that a
    // SIGHUP reload never races with request handling.
    // access_log may be null (logging disabled). draining points at the
    // server-owned graceful-shutdown flag and drives /readyz.
    // router may be null; a process-wide router built from `config` is used in
    // that case so that virtual hosts work without extra server wiring.
    Worker(const Config& config, TLSContext* tls, WAF* waf,
           DDoSGuard* ddos, FileHandler* file_handler, FastCGIClient* fcgi,
           GeoIPFilter* geoip_filter = nullptr, PluginManager* plugin_manager = nullptr,
           const RuntimeConfig* runtime = nullptr, AccessLog* access_log = nullptr,
           const std::atomic<bool>* draining = nullptr, const Router* router = nullptr,
           const SharedRouter* shared_router = nullptr, AntiBotEngine* anti_bot = nullptr,
           HttpCache* microcache = nullptr);

    // Handle an accepted connection to completion on the calling thread
    // (drives the non-blocking state machine with poll(2); used outside the
    // server reactor).
    void handle_connection(int client_fd, const std::string& client_ip);
    HttpResponse handle_http3_request(const HttpRequest& req, const std::string& client_ip);

    // Advance a non-blocking connection until it would block. `expired` is
    // true when the reactor woke it because its deadline passed. The socket
    // must already be O_NONBLOCK.
    ConnStep drive(Http1Connection& conn, bool expired);
    // Release everything a connection still owns (after ConnWait::CLOSE).
    void close_connection(Http1Connection& conn);

    // HTTP/2 request entry point (used by upgraded connections).
    HttpResponse handle_h2_request(const HttpRequest& req, const std::string& client_ip,
                                   GrpcHandler& grpc, SSL* client_ssl = nullptr) {
        return process_request(req, client_ip, grpc, client_ssl);
    }

    // Idle keep-alive connection waiting for the next request.
    // Stop every proxied WebSocket tunnel thread and wait for them to exit.
    static void shutdown_ws_tunnels();
    static int active_ws_tunnels();

    static bool is_idle(const Http1Connection& conn) {
        return conn.phase == Http1Connection::Phase::READING && !conn.request_started &&
               conn.pending_input.empty();
    }

private:
    // Each returns nullopt when the connection changed phase and must be
    // driven again right away.
    std::optional<ConnStep> drive_handshake(Http1Connection& conn, bool expired);
    std::optional<ConnStep> drive_read(Http1Connection& conn, bool expired);
    std::optional<ConnStep> drive_write(Http1Connection& conn, bool expired);
    std::optional<ConnStep> drive_proxy_header(Http1Connection& conn, bool expired);
    // TLS or plain HTTP start after the (optional) PROXY header.
    std::optional<ConnStep> start_transport(Http1Connection& conn);

    enum class FeedResult : std::uint8_t { MORE, QUEUED, DETACHED };
    // Feed bytes of the current request.
    FeedResult feed_request(Http1Connection& conn, std::string_view data);
    // Build the response for a complete request and queue it for writing.
    // Returns false when the connection was handed off (WebSocket).
    bool respond(Http1Connection& conn, const HttpRequest& req);
    // Queue a serialized response; `force_close` overrides keep-alive.
    void queue_response(Http1Connection& conn, const HttpRequest* req, HttpResponse resp,
                        const SendLimits* limits, bool force_close);
    void queue_error(Http1Connection& conn, int status, std::string_view message);
    bool keep_alive_allowed(const Http1Connection& conn, const HttpRequest& req) const;
    // Start the next request after a response was fully written.
    void begin_request(Http1Connection& conn, bool after_response);

    // Zero-copy static file response; queues headers + file on the connection.
    bool try_sendfile(Http1Connection& conn, const HttpRequest& req, bool keep_alive,
                      size_t* bytes_sent = nullptr);

    // Non-blocking HTTP/2 / WebSocket phases.
    void start_h2(Http1Connection& conn);
    void start_websocket(Http1Connection& conn, const HttpRequest& req);
    // RFC 8441 extended CONNECT on an HTTP/2 stream (http2_websockets).
    H2TunnelOpen open_h2_tunnel(const HttpRequest& req, std::string_view protocol,
                                const std::string& client_ip, SSL* client_ssl = nullptr);
    // Extended CONNECT on a proxy_pass location: HTTP/1.1 WebSocket upgrade
    // to the backend, then the stream is relayed by the reactor (polled).
    H2TunnelOpen open_h2_proxy_tunnel(const HttpRequest& req, const LocationConfig& location,
                                      const std::string& client_ip);
    // h2c upgrade (RFC 7540 Section 3.2) of a complete cleartext request:
    // nullopt when the request is served as plain HTTP/1.1.
    std::optional<FeedResult> try_h2c_upgrade(Http1Connection& conn, const HttpRequest& req);
    // WebSocket upgrade on a proxy_pass location: nullopt when the request is
    // not proxied; true when a response was queued; false when the
    // connection was handed to a tunnel thread (detached).
    std::optional<bool> try_proxy_websocket(Http1Connection& conn, const HttpRequest& req,
                                            const std::string& client_ip);
    std::optional<ConnStep> drive_stream(Http1Connection& conn, bool expired);

    // Route request to appropriate handler
    // `limits` (optional) receives the limit_rate of the matched location.
    HttpResponse route_request(const HttpRequest& req, const std::string& client_ip = "",
                               SendLimits* limits = nullptr);
    // FastCGI / static handling after routing decided where to look.
    HttpResponse serve_routed(const HttpRequest& req, const LocationConfig* location,
                              const FileRequestContext& file_ctx);
    HttpResponse process_request(const HttpRequest& req, const std::string& client_ip,
                                 GrpcHandler& grpc, SSL* client_ssl = nullptr);
    void apply_compression(const HttpRequest& req, HttpResponse& response) const;
    HttpResponse microcache_fetch(const HttpRequest& req, const LocationConfig* location,
                                  const std::function<HttpResponse()>& fetch);

    // Apply security headers to response
    void apply_security_headers(HttpResponse& resp) const;

public:
    // Limits of the HTTP/2 / WebSocket phases.
    static constexpr size_t MAX_STREAM_OUTPUT = 4 * 1024 * 1024;
    static constexpr int H2_IDLE_TIMEOUT_MS = 30000;
    static constexpr int WS_IDLE_TIMEOUT_MS = 300000;
    // Proxied HTTP/2 WebSocket tunnels are polled at this interval
    static constexpr int H2_TUNNEL_POLL_MS = 5;
    // Longest HTTP2-Settings header value accepted for an h2c upgrade
    static constexpr size_t MAX_HTTP2_SETTINGS_HEADER = 512;

private:

    // Check if request is for a PHP file
    static bool is_php_request(std::string_view path);

    // Virtual host / location routing shared by every worker thread. With a
    // SharedRouter the snapshot pinned for the current request is returned.
    const Router& router() const;

    // Replace an error response body with the location's custom error page
    // when one is configured and readable. The status code is preserved.
    HttpResponse apply_error_page(HttpResponse resp, const LocationConfig* location,
                                  const FileRequestContext& ctx) const;

    // Emit one access log entry. req may be null when the request could not
    // be parsed at all.
    void log_access(const HttpRequest* req, const std::string& client_ip,
                    int status_code, size_t bytes_sent, double duration_ms) const;

    // False while the server is draining for a graceful shutdown.
    bool is_ready() const {
        return !(draining_ && draining_->load(std::memory_order_relaxed));
    }

    // Reloadable limits (read through the atomic RuntimeConfig when available)
    bool waf_enabled() const {
        return runtime_ ? runtime_->waf_enabled() : config_.waf_enabled;
    }
    int header_read_timeout_ms() const {
        return runtime_ ? runtime_->header_read_timeout_ms() : config_.header_read_timeout_ms;
    }
    int max_request_size() const {
        return runtime_ ? runtime_->max_request_size() : config_.max_request_size;
    }
    int request_body_timeout_ms() const { return config_.request_body_timeout_ms; }

    const Config& config_;
    TLSContext* tls_;
    WAF* waf_;
    DDoSGuard* ddos_;
    FileHandler* file_handler_;
    FastCGIClient* fcgi_;
    GeoIPFilter* geoip_filter_;
    PluginManager* plugin_manager_;
    const RuntimeConfig* runtime_;
    AccessLog* access_log_;
    const std::atomic<bool>* draining_;
    const Router* router_;
    const SharedRouter* shared_router_;
    AntiBotEngine* anti_bot_;
    HttpCache owned_microcache_;
    HttpCache* microcache_;
};

} // namespace js
