#pragma once

#include "http/http_parser.hpp"
#include <chrono>
#include <cstddef>
#include <functional>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

namespace js {

// Shared response cache for FastCGI and reverse-proxy responses
// ("proxy_cache on" in a location). Thread-safe LRU bounded both by the
// number of entries and by the approximate number of bytes held.
//
// Only GET/HEAD requests without Authorization/Cookie are cached, keyed by
// method + host + uri. A response is stored only when it carries explicit
// freshness (s-maxage, max-age or Expires), has no Set-Cookie and no Vary,
// and is not marked no-store/no-cache/private.
class ResponseCache {
public:
    ResponseCache(size_t max_bytes, size_t max_entries);

    // Cache key for a request, or nullopt if the request must bypass the cache.
    static std::optional<std::string> make_key(const HttpRequest& req);

    // Freshness lifetime of a response, or nullopt if it must not be stored.
    static std::optional<std::chrono::seconds> response_ttl(
        const HttpResponse& resp,
        std::chrono::system_clock::time_point now = std::chrono::system_clock::now());

    std::optional<HttpResponse> lookup(const std::string& key);
    void store(const std::string& key, const HttpResponse& resp, std::chrono::seconds ttl);

    // Lookup-or-fetch helper used around the FastCGI/proxy backend call.
    using Fetch = std::function<std::optional<HttpResponse>()>;
    std::optional<HttpResponse> fetch(const HttpRequest& req, const Fetch& backend);

    void clear();
    size_t entries() const;
    size_t bytes() const;

    // Process-wide instance; the limits of the first call are used.
    static ResponseCache& shared(size_t max_bytes, size_t max_entries);

private:
    struct Entry {
        std::string key;
        HttpResponse response;
        std::chrono::steady_clock::time_point expires;
        size_t size = 0;
    };

    static size_t entry_size(const std::string& key, const HttpResponse& resp);
    void erase_locked(std::list<Entry>::iterator it);

    const size_t max_bytes_;
    const size_t max_entries_;

    mutable std::mutex mutex_;
    std::list<Entry> lru_;  // Most recently used first
    std::unordered_map<std::string, std::list<Entry>::iterator> index_;
    size_t bytes_ = 0;
};

} // namespace js
