#pragma once

#include "core/config.hpp"
#include "http/http_parser.hpp"

#include <chrono>
#include <functional>
#include <cstdint>
#include <filesystem>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

// Forward-declare RE2 to avoid header pollution
namespace re2 {
class RE2;
}

namespace js {

struct Backend;
class JwtValidator;
class LoadBalancer;

// Outcome of routing a single request. When `handled` is true the response is
// final and no file must be served; otherwise the document root, index file
// and optional path override describe where the static/FastCGI handler has to
// look. The pointers stay valid as long as the Router (and its Config) lives.
struct RouteResult {
    bool handled = false;
    HttpResponse response;

    const VirtualHost* host = nullptr;
    const LocationConfig* location = nullptr;

    std::filesystem::path document_root;
    std::string index_file;
    std::string path_override;  // Non-empty: serve this URI path instead of req.path
    // Set by an internal rewrite whose replacement contains '?': replaces
    // req.query_string. Unset = the original query is kept.
    std::optional<std::string> query_override;

    // Effective CORS policy (location, else host), or null when disabled.
    const CorsConfig* cors = nullptr;

    // Response body pacing of the matched location (0 = unlimited).
    uint64_t limit_rate = 0;
    uint64_t limit_rate_after = 0;

    // limit_conn slot of the matched location; released when the last copy
    // of this result is destroyed. Null when limit_conn is off.
    std::shared_ptr<void> conn_slot;
};

// limit_rate / limit_rate_after of the location that produced a response.
struct SendLimits {
    uint64_t rate = 0;   // Bytes per second, 0 = unlimited
    uint64_t after = 0;  // Body bytes sent before pacing starts
};

// Token bucket that paces the bytes of one response. The first `after` bytes
// are free; afterwards at most `rate` bytes per second are allowed with a
// burst of a quarter second. Time is passed in so that the bucket is fully
// deterministic in tests.
class SendRateLimiter {
public:
    using Clock = std::chrono::steady_clock;

    SendRateLimiter(uint64_t rate, uint64_t after, Clock::time_point now);

    bool unlimited() const { return rate_ == 0; }

    // Number of bytes (at most max_chunk) that may be written right now.
    size_t allowance(Clock::time_point now, size_t max_chunk);
    void consume(size_t bytes);

    // Time until at least one byte is allowed again.
    std::chrono::milliseconds wait_time() const;

private:
    void refill(Clock::time_point now);

    double rate_ = 0.0;
    double capacity_ = 0.0;
    double tokens_ = 0.0;
    uint64_t free_bytes_ = 0;
    Clock::time_point last_;
};

// Virtual-host and location routing. One instance is shared by all worker
// threads, so every public member is const and the internal rate-limit state
// is protected by its own mutex.
class Router {
public:
    explicit Router(const Config& config);
    // The router keeps `config` alive itself (used for hot reload, where the
    // new Config has no other owner).
    explicit Router(std::shared_ptr<const Config> config);
    ~Router();

    Router(const Router&) = delete;
    Router& operator=(const Router&) = delete;

    // False when no "host" block is configured; the caller then keeps the
    // previous single-document-root behaviour.
    bool enabled() const { return !hosts_.empty(); }

    RouteResult route(const HttpRequest& req, std::string_view client_ip) const;

    Backend* select_upstream(std::string_view name, std::string_view key = {}) const;
    // Select a member of the group and run `connect` on it. While that returns
    // false (no connection, so nothing was sent) the member is left out for
    // UPSTREAM_DOWN_TIME and the next one is tried. Returns the member used
    // last, whose result the caller still has to report.
    Backend* connect_upstream(std::string_view name, std::string_view key,
                              const std::function<bool(const Backend&)>& connect) const;

    static constexpr std::chrono::seconds UPSTREAM_DOWN_TIME{10};

    void report_upstream_result(std::string_view name, Backend* backend,
                                std::chrono::nanoseconds latency, bool success) const;

    // Normalize an untrusted authority (Host or :authority): the port is
    // dropped, the name is lower-cased and validated. Returns nullopt when the
    // value cannot be a host name, which makes the caller fall back to the
    // default host.
    static std::optional<std::string> normalize_request_host(std::string_view raw);

    // Strict, single canonicalization of an untrusted request path, applied
    // once before location matching: %XX is decoded exactly once; encoded
    // '/' or '\', any NUL / control byte, a backslash, malformed escapes and
    // "." / ".." segments are rejected (nullopt -> 400). The result is the
    // canonical path used by every later stage; it is never decoded again.
    static std::optional<std::string> normalize_path(std::string_view raw);

    // Never returns null while enabled(): a non-matching authority resolves to
    // the default host.
    const VirtualHost* select_host(std::string_view raw_authority) const;

    // Highest priority location for `path`, or null when none matches.
    const LocationConfig* match_location(const VirtualHost& host, std::string_view path) const;

    // Error page configured for `status_code`, or null.
    static const ErrorPage* find_error_page(const LocationConfig* location, int status_code);

    // allow/deny evaluation in declaration order; no rule means "allow".
    static bool ip_allowed(const LocationConfig& location, std::string_view client_ip);

    // Verify an "Authorization: Basic ..." header against the location
    // credentials. Comparison is constant time and fails closed.
    static bool verify_basic_auth(const LocationConfig& location, std::string_view header_value);

    // Upper bound on internal "rewrite ... last" restarts; exceeding it
    // answers 500.
    static constexpr int MAX_REWRITE_ITERATIONS = 10;

    // True when the untrusted Origin equals one of the configured origins
    // (or "*" is configured).
    static bool cors_origin_allowed(const CorsConfig& cors, std::string_view origin);

    // OPTIONS with Origin and Access-Control-Request-Method.
    static bool is_cors_preflight(const HttpRequest& req);

    // 204 answer to a preflight. CORS headers are only added for an
    // allowed origin.
    static HttpResponse make_preflight_response(const CorsConfig& cors, const HttpRequest& req);

    // Add Access-Control-Allow-Origin (+ credentials) and Vary: Origin to
    // an ordinary response when the request Origin is allowed.
    static void apply_cors_headers(const CorsConfig& cors, const HttpRequest& req,
                                   HttpResponse& resp);

    // Substitute $1..$9 of `regex` matched against `path` into
    // `replacement`. Captured bytes that are not safe in a URL are
    // percent-encoded. nullopt when the regex does not match.
    static std::optional<std::string> expand_rewrite(const re2::RE2& regex,
                                                     std::string_view path,
                                                     std::string_view replacement);

    // Key of `zone` for a request; falls back to the client IP when the
    // header / Bearer token is missing or unusable. The JWT is NOT verified:
    // the "sub" claim only partitions the limit.
    static std::string limit_req_key(const LimitReqZone& zone, const HttpRequest& req,
                                     std::string_view client_ip);

    // Token bucket check of `key` in the named zone (rate r/s, capacity
    // burst + 1). Unknown zones deny. The per-zone table holds at most
    // limit_req_max_keys entries; the least recently used one is evicted.
    bool limit_req_allow(std::string_view zone_name, const std::string& key) const;

    // True when SNI and Host do not refer to the same virtual host.
    bool sni_host_mismatch(std::string_view sni, std::string_view authority) const;

private:
    struct CompiledLocation {
        const LocationConfig* config = nullptr;
        std::unique_ptr<re2::RE2> regex;  // Only for LocationMatch::REGEX
        std::vector<std::unique_ptr<re2::RE2>> rewrites;  // Parallel to config->rewrites
    };

    struct CompiledHost {
        const VirtualHost* config = nullptr;
        bool wildcard = false;
        std::string suffix;  // For "*.example.com" this is ".example.com"
        std::vector<CompiledLocation> locations;
    };

    struct TokenBucket {
        double tokens = 0.0;
        std::chrono::steady_clock::time_point last_refill;
    };

    struct UpstreamRuntime;

    const CompiledHost* select_compiled_host(std::string_view raw_authority) const;
    static const CompiledLocation* match_compiled_location(const CompiledHost& host,
                                                    std::string_view path,
                                                    size_t* index);

    bool rate_limit_allow(const std::string& key, const LocationConfig& location) const;

    // Concurrent request counters for limit_conn, shared with the slots so
    // that a slot outliving the router (hot reload) stays valid.
    struct ConnLimitState {
        std::mutex mutex;
        std::unordered_map<std::string, int> active;
    };
    std::shared_ptr<void> acquire_conn_slot(std::string key, int limit) const;

    // Resolve a try_files candidate to an existing regular file inside `root`.
    static std::optional<std::string> resolve_try_file(const std::filesystem::path& root,
                                                       std::string_view candidate,
                                                       std::string_view uri_path);

    std::vector<CompiledHost> hosts_;
    const CompiledHost* default_host_ = nullptr;

    mutable std::mutex rate_mutex_;
    mutable std::unordered_map<std::string, TokenBucket> rate_buckets_;

    struct ZoneState {
        const LimitReqZone* zone = nullptr;
        std::list<std::string> lru;  // Front = most recently used
        std::unordered_map<std::string,
                           std::pair<TokenBucket, std::list<std::string>::iterator>> buckets;
    };
    bool strict_sni_host_ = true;
    size_t limit_req_max_keys_ = 100000;
    mutable std::mutex zone_mutex_;
    mutable std::unordered_map<std::string, ZoneState> zones_;
    std::shared_ptr<const Config> owned_config_;
    std::shared_ptr<ConnLimitState> conn_limits_ = std::make_shared<ConnLimitState>();
    std::unordered_map<std::string, std::unique_ptr<UpstreamRuntime>> upstreams_;
    std::unique_ptr<JwtValidator> jwt_validator_;
};

// Atomically published router. A SIGHUP reload stores a new instance; each
// request load()s one snapshot and keeps it until it is done, so in-flight
// requests finish on the router (and Config) they started with.
class SharedRouter {
public:
    explicit SharedRouter(std::shared_ptr<const Router> initial = nullptr)
        : current_(std::move(initial)) {}

    std::shared_ptr<const Router> load() const {
        std::lock_guard lock(mutex_);
        return current_;
    }
    void store(std::shared_ptr<const Router> next) {
        std::lock_guard lock(mutex_);
        current_.swap(next);
        // `next` (the previous router) is released outside the lock below.
    }

private:
    mutable std::mutex mutex_;
    std::shared_ptr<const Router> current_;
};

} // namespace js
