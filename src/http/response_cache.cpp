#include "http/response_cache.hpp"
#include <algorithm>
#include <cctype>
#include <charconv>
#include <ctime>
#include <memory>

namespace js {

namespace {

constexpr long long MAX_TTL_SECONDS = 365LL * 24 * 3600;
constexpr size_t MAX_KEY_LENGTH = 8192;
constexpr size_t ENTRY_OVERHEAD = 128;

bool iequals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

std::string_view trim(std::string_view sv) {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) sv.remove_prefix(1);
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t')) sv.remove_suffix(1);
    return sv;
}

std::optional<std::string_view> find_header(const HttpResponse& resp, std::string_view name) {
    for (const auto& [key, value] : resp.headers) {
        if (iequals(key, name)) return std::string_view(value);
    }
    return std::nullopt;
}

// Delta-seconds: digits only, saturated at MAX_TTL_SECONDS. -1 = malformed.
long long parse_delta(std::string_view text) {
    if (text.size() >= 2 && text.front() == '"' && text.back() == '"') {
        text = text.substr(1, text.size() - 2);
    }
    if (text.empty()) return -1;
    long long value = 0;
    for (const char c : text) {
        if (c < '0' || c > '9') return -1;
        value = std::min(value * 10 + (c - '0'), MAX_TTL_SECONDS);
    }
    return value;
}

struct Directives {
    long long max_age = -1;
    long long s_maxage = -1;
    bool forbidden = false;  // no-store, no-cache, private or malformed age
};

Directives parse_cache_control(std::string_view header) {
    Directives d;
    size_t pos = 0;
    while (pos <= header.size()) {
        const size_t comma = header.find(',', pos);
        auto item = trim(header.substr(pos, comma == std::string_view::npos ? std::string_view::npos
                                                                             : comma - pos));
        const size_t eq = item.find('=');
        const auto name = trim(item.substr(0, eq));
        const auto value = eq == std::string_view::npos ? std::string_view{} : trim(item.substr(eq + 1));
        if (iequals(name, "no-store") || iequals(name, "no-cache") || iequals(name, "private")) {
            d.forbidden = true;
        } else if (iequals(name, "max-age") || iequals(name, "s-maxage")) {
            const long long v = parse_delta(value);
            if (v < 0) d.forbidden = true;
            else if (iequals(name, "max-age")) d.max_age = v;
            else d.s_maxage = v;
        }
        if (comma == std::string_view::npos) break;
        pos = comma + 1;
    }
    return d;
}

// IMF-fixdate only ("Sun, 06 Nov 1994 08:49:37 GMT"); anything else counts as expired.
std::optional<std::chrono::system_clock::time_point> parse_http_date(std::string_view text) {
    if (text.size() != 29) return std::nullopt;
    const std::string copy(text);
    std::tm tm{};
    const char* end = strptime(copy.c_str(), "%a, %d %b %Y %H:%M:%S GMT", &tm);
    if (!end || *end != '\0') return std::nullopt;
    const time_t t = timegm(&tm);
    if (t == static_cast<time_t>(-1)) return std::nullopt;
    return std::chrono::system_clock::from_time_t(t);
}

bool cacheable_status(int status) {
    return status == 200 || status == 203 || status == 301 || status == 404 || status == 410;
}

} // namespace

ResponseCache::ResponseCache(size_t max_bytes, size_t max_entries)
    : max_bytes_(max_bytes), max_entries_(max_entries) {}

std::optional<std::string> ResponseCache::make_key(const HttpRequest& req) {
    if (req.method != HttpMethod::GET && req.method != HttpMethod::HEAD) return std::nullopt;
    if (req.has_header("Authorization") || req.has_header("Cookie")) return std::nullopt;
    const auto host = req.get_header("Host");
    if (host.empty() || req.uri.empty()) return std::nullopt;
    if (req.method_str.size() + host.size() + req.uri.size() + 2 > MAX_KEY_LENGTH) {
        return std::nullopt;
    }
    std::string key = req.method == HttpMethod::GET ? "GET" : "HEAD";
    key += '\n';
    for (const char c : host) key += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    key += '\n';
    key += req.uri;
    return key;
}

std::optional<std::chrono::seconds> ResponseCache::response_ttl(
    const HttpResponse& resp, std::chrono::system_clock::time_point now) {
    if (!cacheable_status(resp.status_code)) return std::nullopt;
    if (find_header(resp, "Set-Cookie") || find_header(resp, "Vary")) return std::nullopt;
    if (!resp.trailers.empty()) return std::nullopt;

    long long ttl = -1;
    if (auto cc = find_header(resp, "Cache-Control")) {
        const auto d = parse_cache_control(*cc);
        if (d.forbidden) return std::nullopt;
        ttl = d.s_maxage >= 0 ? d.s_maxage : d.max_age;
    }
    if (ttl < 0) {
        if (auto expires = find_header(resp, "Expires")) {
            const auto when = parse_http_date(trim(*expires));
            if (!when || *when <= now) return std::nullopt;
            ttl = std::min<long long>(
                std::chrono::duration_cast<std::chrono::seconds>(*when - now).count(),
                MAX_TTL_SECONDS);
        }
    }
    if (ttl <= 0) return std::nullopt;
    return std::chrono::seconds(ttl);
}

size_t ResponseCache::entry_size(const std::string& key, const HttpResponse& resp) {
    size_t size = ENTRY_OVERHEAD + key.size() + resp.body.size() + resp.status_text.size();
    for (const auto& [name, value] : resp.headers) size += name.size() + value.size() + 32;
    return size;
}

void ResponseCache::erase_locked(std::list<Entry>::iterator it) {
    bytes_ -= it->size;
    index_.erase(it->key);
    lru_.erase(it);
}

std::optional<HttpResponse> ResponseCache::lookup(const std::string& key) {
    std::lock_guard lock(mutex_);
    auto found = index_.find(key);
    if (found == index_.end()) return std::nullopt;
    auto it = found->second;
    if (std::chrono::steady_clock::now() >= it->expires) {
        erase_locked(it);
        return std::nullopt;
    }
    lru_.splice(lru_.begin(), lru_, it);
    return it->response;
}

void ResponseCache::store(const std::string& key, const HttpResponse& resp,
                          std::chrono::seconds ttl) {
    if (ttl.count() <= 0 || max_entries_ == 0) return;
    const size_t size = entry_size(key, resp);
    if (size > max_bytes_) return;

    std::lock_guard lock(mutex_);
    if (auto found = index_.find(key); found != index_.end()) erase_locked(found->second);
    while (!lru_.empty() && (lru_.size() >= max_entries_ || bytes_ + size > max_bytes_)) {
        erase_locked(std::prev(lru_.end()));
    }
    lru_.push_front(Entry{key, resp, std::chrono::steady_clock::now() + ttl, size});
    index_[key] = lru_.begin();
    bytes_ += size;
}

std::optional<HttpResponse> ResponseCache::fetch(const HttpRequest& req, const Fetch& backend) {
    const auto key = make_key(req);
    if (!key) return backend();
    if (auto hit = lookup(*key)) return hit;
    auto resp = backend();
    if (resp) {
        if (auto ttl = response_ttl(*resp)) store(*key, *resp, *ttl);
    }
    return resp;
}

void ResponseCache::clear() {
    std::lock_guard lock(mutex_);
    lru_.clear();
    index_.clear();
    bytes_ = 0;
}

size_t ResponseCache::entries() const {
    std::lock_guard lock(mutex_);
    return lru_.size();
}

size_t ResponseCache::bytes() const {
    std::lock_guard lock(mutex_);
    return bytes_;
}

ResponseCache& ResponseCache::shared(size_t max_bytes, size_t max_entries) {
    static ResponseCache instance(max_bytes, max_entries);
    return instance;
}

} // namespace js
