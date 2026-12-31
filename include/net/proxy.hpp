#pragma once

#include "http/http_parser.hpp"
#include "net/load_balancer.hpp"
#include "http/cache.hpp"
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>
#include <memory>
#include <optional>
#include <unordered_map>
#include <chrono>
#include <deque>
#include <mutex>

struct ssl_st;

namespace js {

struct LocationConfig;

// Reverse proxy configuration for a route
struct ProxyRoute {
    std::string prefix;                // URL prefix to match (e.g., "/api")
    std::vector<Backend> backends;     // Backend servers
    LBAlgorithm lb_algorithm = LBAlgorithm::ROUND_ROBIN;

    // Timeouts
    std::chrono::milliseconds connect_timeout{5000};
    std::chrono::milliseconds read_timeout{30000};
    std::chrono::milliseconds write_timeout{30000};

    // Retry policy
    int max_retries = 2;

    // Header manipulation
    std::unordered_map<std::string, std::string> add_headers;   // Headers to add
    std::vector<std::string> remove_headers;                    // Headers to strip

    // Protocol support
    bool websocket_passthrough = true;
    bool grpc_passthrough = true;

    // Caching
    bool cache_enabled = false;
    std::chrono::seconds cache_ttl{60};
};

// TLS settings of an "https://" upstream.
struct UpstreamTls {
    bool verify = true;                // Certificate + name verification (off = INSECURE)
    std::string ca_file;               // PEM CA bundle, empty = system default paths
    std::string server_name;           // SNI / verified name, empty = upstream host
};

// Single upstream of a location "proxy_pass http[s]://host:port[/prefix]".
struct ProxyPassTarget {
    std::string host;                  // IPv4 literal
    uint16_t port = 0;
    std::string prefix;                // Prepended to the request path
    std::chrono::milliseconds connect_timeout{5000};
    std::chrono::milliseconds read_timeout{30000};
    size_t max_response_bytes = 64 * 1024 * 1024;
    // Idle keep-alive connections kept per upstream (0 = Connection: close)
    size_t keepalive = 0;
    std::chrono::seconds keepalive_timeout{60};
    std::optional<UpstreamTls> tls;    // Set for "https://" upstreams
};

// Process-wide pool of idle keep-alive connections to upstreams, keyed by
// "host:port". Connections are checked for liveness before reuse.
class UpstreamPool {
public:
    static constexpr size_t MAX_TOTAL_IDLE = 4096;

    static UpstreamPool& instance();
    ~UpstreamPool();

    struct Conn {
        int fd = -1;              // blocking socket
        ssl_st* ssl = nullptr;    // TLS session over fd (owned), or null
    };

    // A live idle connection (blocking socket) or -1.
    int acquire(const std::string& key, std::chrono::seconds idle_timeout);
    // A live idle connection (fd -1 when none). TLS connections with
    // buffered data, a close_notify or an error are discarded.
    Conn acquire_conn(const std::string& key, std::chrono::seconds idle_timeout);
    // Keep `fd` (and its TLS session) for reuse; closes it when the per-key
    // or global cap is hit.
    void release(const std::string& key, int fd, size_t max_idle, ssl_st* ssl = nullptr);
    size_t idle_count(const std::string& key);
    void clear();

private:
    struct Idle {
        int fd;
        ssl_st* ssl;
        std::chrono::steady_clock::time_point since;
    };
    std::mutex mutex_;
    std::unordered_map<std::string, std::deque<Idle>> idle_;
    size_t total_ = 0;
};

// Upstream side of a proxied WebSocket after a successful 101 answer.
// For a TLS upstream `fd` is the local end of a socketpair bridged to the
// TLS connection by a relay thread (ends when `fd` is closed).
struct WsUpstream {
    int fd = -1;              // blocking socket, owned by the caller
    std::string head;         // raw 101 response head (forwarded verbatim)
    std::string extra;        // upstream bytes that followed the head
};

// Why an upstream exchange failed.
enum class ProxyError : std::uint8_t {
    NONE,
    CONNECT,       // Unreachable / refused / reset -> 502
    TIMEOUT,       // Connect or read timeout -> 504
    BAD_RESPONSE,  // Malformed or oversized answer -> 502
};

// Multi-backend reverse proxy supporting HTTP, WebSocket, gRPC pass-through.
// Routes requests to appropriate backend pools based on URL prefix.
class ReverseProxy {
public:
    ReverseProxy();
    ~ReverseProxy();

    // Add a proxy route
    void add_route(ProxyRoute route);

    // Try to proxy a request. Returns nullopt if no route matches.
    std::optional<HttpResponse> proxy_request(const HttpRequest& req,
                                               const std::string& client_ip);

    // Check if a request matches any proxy route
    bool matches(const HttpRequest& req) const;

    // Get the matching route for a request
    const ProxyRoute* find_route(const HttpRequest& req) const;

    // Get cache reference (for metrics/management)
    HttpCache& cache() { return cache_; }

    // Build the proxied request (rewrite headers, strip hop-by-hop headers)
    static HttpRequest build_proxy_request(const HttpRequest& req, const ProxyRoute& route,
                                           const Backend& backend, const std::string& client_ip);

    // Remove hop-by-hop headers (standard set plus tokens named in Connection),
    // comparing header names case-insensitively.
    static void strip_hop_by_hop(std::unordered_map<std::string, std::string>& headers);

    // Filter a backend response before returning it to the client
    static void filter_response(HttpResponse& resp);

    // Forward `req` (path/query already final) to a single upstream. Hop-by-hop
    // headers are stripped and X-Forwarded-For/Proto/Host are set. Always
    // returns a response: 502 when the upstream is unreachable or answers
    // garbage / too much, 504 on a timeout. `unreachable`, when given, is set
    // if no connection was made, so the request can safely go elsewhere.
    static HttpResponse proxy_pass(const HttpRequest& req, const ProxyPassTarget& target,
                                   const std::string& client_ip, bool tls,
                                   bool* unreachable = nullptr);

    // Parse a raw HTTP/1.x upstream response (chunked bodies are decoded).
    static std::optional<HttpResponse> parse_upstream_response(std::string_view data,
                                                               size_t max_body);

    // One request/response exchange with `backend`.
    static std::optional<HttpResponse> exchange(const HttpRequest& req, const Backend& backend,
                                                std::chrono::milliseconds connect_timeout,
                                                std::chrono::milliseconds read_timeout,
                                                size_t max_response, ProxyError& error,
                                                size_t keepalive = 0,
                                                std::chrono::seconds keepalive_timeout =
                                                    std::chrono::seconds{60},
                                                const UpstreamTls* tls = nullptr,
        bool* unreachable = nullptr);

    // Copy the TLS settings of `location` ("https://" proxy_pass) to `target`.
    static void apply_location_tls(ProxyPassTarget& target, const LocationConfig& location);

    // Running WebSocket TLS relay threads.
    static int active_tls_relays();

    // Forward a WebSocket upgrade to `target`. On success the upstream
    // answered 101 with "Upgrade: websocket"; otherwise `error_response`
    // holds the answer for the client (502/504 or the upstream status).
    static std::optional<WsUpstream> open_websocket(const HttpRequest& req,
                                                    const ProxyPassTarget& target,
                                                    const std::string& client_ip, bool tls,
                                                    HttpResponse& error_response,
        bool* unreachable = nullptr);

    enum class Framing : std::uint8_t { NEED_MORE, COMPLETE, UNTIL_EOF, BAD };
    // Decide whether `data` holds a complete HTTP/1.x response. On COMPLETE
    // `length` is its size and `reusable` tells whether the connection may be
    // kept alive. UNTIL_EOF: the body is delimited by connection close.
    static Framing response_framing(std::string_view data, bool head_request,
                                    size_t& length, bool& reusable);

private:
    // Forward request to a backend
    static std::optional<HttpResponse> forward_to_backend(const HttpRequest& req,
                                                     Backend* backend,
                                                     const ProxyRoute& route,
                                                     const std::string& client_ip);


    // Perform the actual HTTP connection to the backend
    static std::optional<HttpResponse> do_http_request(const HttpRequest& req,
                                                  const Backend& backend,
                                                  const ProxyRoute& route);

    std::vector<ProxyRoute> routes_;
    std::unordered_map<std::string, std::unique_ptr<LoadBalancer>> load_balancers_;
    HttpCache cache_;
};

} // namespace js
