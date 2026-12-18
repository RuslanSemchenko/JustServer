#pragma once

#include "core/config.hpp"
#include "http/http_parser.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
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
};

// Virtual-host and location routing. One instance is shared by all worker
// threads, so every public member is const and the internal rate-limit state
// is protected by its own mutex.
class Router {
public:
    explicit Router(const Config& config);
    ~Router();

    Router(const Router&) = delete;
    Router& operator=(const Router&) = delete;

    // False when no "host" block is configured; the caller then keeps the
    // previous single-document-root behaviour.
    bool enabled() const { return !hosts_.empty(); }

    RouteResult route(const HttpRequest& req, std::string_view client_ip) const;

    // Normalize an untrusted authority (Host or :authority): the port is
    // dropped, the name is lower-cased and validated. Returns nullopt when the
    // value cannot be a host name, which makes the caller fall back to the
    // default host.
    static std::optional<std::string> normalize_request_host(std::string_view raw);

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

private:
    struct CompiledLocation {
        const LocationConfig* config = nullptr;
        std::unique_ptr<re2::RE2> regex;  // Only for LocationMatch::REGEX
    };

    struct CompiledHost {
        const VirtualHost* config = nullptr;
        bool wildcard = false;
        std::string suffix;  // For "*.example.com" this is ".example.com"
        std::vector<CompiledLocation> locations;
    };

    struct TokenBucket {
        double tokens = 0.0;
        std::chrono::steady_clock::time_point last_refill{};
    };

    const CompiledHost* select_compiled_host(std::string_view raw_authority) const;
    const CompiledLocation* match_compiled_location(const CompiledHost& host,
                                                    std::string_view path,
                                                    size_t* index) const;

    bool rate_limit_allow(const std::string& key, const LocationConfig& location) const;

    // Resolve a try_files candidate to an existing regular file inside `root`.
    static std::optional<std::string> resolve_try_file(const std::filesystem::path& root,
                                                       std::string_view candidate,
                                                       std::string_view uri_path);

    std::vector<CompiledHost> hosts_;
    const CompiledHost* default_host_ = nullptr;

    mutable std::mutex rate_mutex_;
    mutable std::unordered_map<std::string, TokenBucket> rate_buckets_;
};

} // namespace js
