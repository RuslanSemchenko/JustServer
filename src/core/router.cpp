#include "core/router.hpp"
#include "core/logger.hpp"
#include "net/load_balancer.hpp"
#include "security/jwt_validator.hpp"

#include <re2/re2.h>

#include <openssl/crypto.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cctype>
#include <cstring>
#include <arpa/inet.h>

namespace js {

struct Router::UpstreamRuntime {
    std::vector<Backend> backends;
    std::unique_ptr<LoadBalancer> balancer;
    mutable std::mutex mutex;
};

namespace {

// An authority longer than this cannot be a valid host name and is rejected
// before any further work is done.
constexpr size_t MAX_AUTHORITY_LENGTH = 300;
constexpr size_t MAX_HOST_NAME_LENGTH = 253;

// Upper bound on the number of tracked per-location token buckets. The table
// is cleared when it is reached so that a flood of distinct source addresses
// cannot grow it without limit.
constexpr size_t MAX_RATE_BUCKETS = 65536;

// Decoded "user:password" credentials are bounded as well.
constexpr size_t MAX_CREDENTIAL_LENGTH = 1024;

std::string to_lower_copy(std::string_view value) {
    std::string result(value);
    std::ranges::transform(result, result.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return result;
}

bool iequals(std::string_view lhs, std::string_view rhs) {
    if (lhs.size() != rhs.size()) return false;
    for (size_t i = 0; i < lhs.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(lhs[i])) !=
            std::tolower(static_cast<unsigned char>(rhs[i]))) {
            return false;
        }
    }
    return true;
}

// Strict base64 decoder. Returns nullopt on any invalid character, bad
// padding or an output larger than `max_output`.
std::optional<std::string> base64_decode(std::string_view input, size_t max_output) {
    if (input.empty() || input.size() % 4 != 0) return std::nullopt;
    // Cheap pre-check against oversized input before allocating. Up to two of
    // the three bytes of the last group are padding, so the decoded size can be
    // two bytes smaller than the quantum count suggests; the exact size is
    // verified again after decoding.
    if (input.size() / 4 * 3 > max_output + 2) return std::nullopt;

    auto value_of = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };

    std::string output;
    output.reserve(input.size() / 4 * 3);

    for (size_t i = 0; i < input.size(); i += 4) {
        int quad[4] = {0, 0, 0, 0};
        size_t padding = 0;
        for (size_t j = 0; j < 4; ++j) {
            const char c = input[i + j];
            if (c == '=') {
                // Padding is only allowed in the last group's tail.
                if (i + 4 != input.size() || j < 2) return std::nullopt;
                ++padding;
                quad[j] = 0;
                continue;
            }
            if (padding != 0) return std::nullopt;
            quad[j] = value_of(c);
            if (quad[j] < 0) return std::nullopt;
        }

        const uint32_t triple = (static_cast<uint32_t>(quad[0]) << 18) |
                                (static_cast<uint32_t>(quad[1]) << 12) |
                                (static_cast<uint32_t>(quad[2]) << 6) |
                                static_cast<uint32_t>(quad[3]);
        output.push_back(static_cast<char>((triple >> 16) & 0xff));
        if (padding < 2) output.push_back(static_cast<char>((triple >> 8) & 0xff));
        if (padding < 1) output.push_back(static_cast<char>(triple & 0xff));
    }

    if (output.size() > max_output) return std::nullopt;
    return output;
}

std::optional<std::array<uint8_t, SHA256_DIGEST_LENGTH>> decode_hex_digest(std::string_view hex) {
    if (hex.size() != SHA256_DIGEST_LENGTH * 2) return std::nullopt;
    std::array<uint8_t, SHA256_DIGEST_LENGTH> digest{};
    for (size_t i = 0; i < SHA256_DIGEST_LENGTH; ++i) {
        int bytes[2] = {0, 0};
        for (size_t j = 0; j < 2; ++j) {
            const unsigned char c = static_cast<unsigned char>(hex[i * 2 + j]);
            if (c >= '0' && c <= '9') bytes[j] = c - '0';
            else if (c >= 'a' && c <= 'f') bytes[j] = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') bytes[j] = c - 'A' + 10;
            else return std::nullopt;
        }
        digest[i] = static_cast<uint8_t>((bytes[0] << 4) | bytes[1]);
    }
    return digest;
}

// Expand the configured hash into its raw 32 bytes. Only the SHA-256 formats
// are understood; anything else fails closed.
std::optional<std::array<uint8_t, SHA256_DIGEST_LENGTH>> expected_digest(std::string_view hash) {
    constexpr std::string_view kB64Prefix = "{SHA256}";
    constexpr std::string_view kHexPrefix = "{SHA256-HEX}";

    if (hash.size() > kB64Prefix.size() && hash.starts_with(kB64Prefix)) {
        auto raw = base64_decode(hash.substr(kB64Prefix.size()), SHA256_DIGEST_LENGTH);
        if (!raw || raw->size() != SHA256_DIGEST_LENGTH) return std::nullopt;
        std::array<uint8_t, SHA256_DIGEST_LENGTH> digest{};
        std::memcpy(digest.data(), raw->data(), SHA256_DIGEST_LENGTH);
        return digest;
    }
    if (hash.size() > kHexPrefix.size() && hash.starts_with(kHexPrefix)) {
        return decode_hex_digest(hash.substr(kHexPrefix.size()));
    }
    return std::nullopt;
}

// Parse a client address into its raw bytes. "::ffff:a.b.c.d" is folded back
// to IPv4 so that an IPv4 rule still matches a v4-mapped peer.
bool parse_client_address(std::string_view text, bool& ipv6,
                          std::array<uint8_t, 16>& address) {
    const std::string value(text);
    if (value.empty() || value.size() > 64) return false;

    if (value.contains(':')) {
        in6_addr parsed{};
        if (inet_pton(AF_INET6, value.c_str(), &parsed) != 1) return false;
        std::array<uint8_t, 16> bytes{};
        std::memcpy(bytes.data(), &parsed, sizeof(parsed));

        static constexpr std::array<uint8_t, 12> kV4MappedPrefix = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff,};
        if (std::equal(kV4MappedPrefix.begin(), kV4MappedPrefix.end(), bytes.begin())) {
            address = {};
            std::memcpy(address.data(), bytes.data() + 12, 4);
            ipv6 = false;
            return true;
        }
        address = bytes;
        ipv6 = true;
        return true;
    }

    in_addr parsed{};
    if (inet_pton(AF_INET, value.c_str(), &parsed) != 1) return false;
    address = {};
    std::memcpy(address.data(), &parsed, sizeof(parsed));
    ipv6 = false;
    return true;
}

bool prefix_matches(const std::array<uint8_t, 16>& lhs, const std::array<uint8_t, 16>& rhs,
                    uint8_t prefix_bits) {
    const size_t full_bytes = prefix_bits / 8u;
    const size_t extra_bits = prefix_bits % 8u;
    if (full_bytes > lhs.size()) return false;
    if (full_bytes > 0 && std::memcmp(lhs.data(), rhs.data(), full_bytes) != 0) return false;
    if (extra_bits == 0) return true;
    if (full_bytes >= lhs.size()) return true;
    const uint8_t mask = static_cast<uint8_t>(0xffu << (8u - extra_bits));
    return (lhs[full_bytes] & mask) == (rhs[full_bytes] & mask);
}

} // namespace

Router::Router(const Config& config)
    : strict_sni_host_(config.strict_sni_host),
      limit_req_max_keys_(std::max<size_t>(1, config.limit_req_max_keys)) {
    hosts_.reserve(config.virtual_hosts.size());
    for (const auto& zone : config.limit_req_zones) {
        zones_[zone.name].zone = &zone;
    }

    if (!config.jwt_secret.empty() || !config.jwt_public_key_pem.empty()) {
        JwtValidator::Config jwt_config;
        jwt_config.hmac_secret = config.jwt_secret;
        jwt_config.public_key_pem = config.jwt_public_key_pem;
        jwt_config.required_issuer = config.jwt_issuer;
        jwt_config.required_audience = config.jwt_audience;
        jwt_config.clock_skew = std::chrono::seconds(config.jwt_clock_skew_seconds);
        jwt_config.allowed_algorithms = config.jwt_algorithms;
        jwt_validator_ = std::make_unique<JwtValidator>(std::move(jwt_config));
    }

    for (const auto& upstream_config : config.upstreams) {
        auto upstream = std::make_unique<UpstreamRuntime>();
        upstream->backends.reserve(upstream_config.servers.size());
        for (const auto& server : upstream_config.servers) {
            const auto colon = server.rfind(':');
            if (colon == std::string::npos || colon == 0 || colon + 1 >= server.size()) continue;
            unsigned int port = 0;
            const auto port_text = std::string_view(server).substr(colon + 1);
            const auto parsed = std::from_chars(port_text.data(),
                                                port_text.data() + port_text.size(), port);
            if (parsed.ec != std::errc{} || parsed.ptr != port_text.data() + port_text.size() ||
                port == 0 || port > 65535) continue;
            Backend backend;
            backend.address = server;
            backend.host = server.substr(0, colon);
            backend.port = static_cast<uint16_t>(port);
            upstream->backends.push_back(std::move(backend));
        }
        if (upstream->backends.empty()) continue;

        LBAlgorithm algorithm = LBAlgorithm::ROUND_ROBIN;
        if (upstream_config.algorithm == "least_connections") {
            algorithm = LBAlgorithm::LEAST_CONNECTIONS;
        } else if (upstream_config.algorithm == "ewma") {
            algorithm = LBAlgorithm::EWMA;
        } else if (upstream_config.algorithm == "consistent_hash") {
            algorithm = LBAlgorithm::CONSISTENT_HASH;
        } else if (upstream_config.algorithm == "random") {
            algorithm = LBAlgorithm::RANDOM;
        }
        upstream->balancer = LoadBalancer::create(algorithm, upstream->backends);
        upstreams_.emplace(upstream_config.name, std::move(upstream));
    }

    re2::RE2::Options options;
    options.set_log_errors(false);
    options.set_max_mem(1 << 20);  // 1 MB per pattern bounds compile time and size

    for (const auto& host_config : config.virtual_hosts) {
        CompiledHost compiled;
        compiled.config = &host_config;
        if (host_config.name.size() > 2 && host_config.name[0] == '*' &&
            host_config.name[1] == '.') {
            compiled.wildcard = true;
            compiled.suffix = host_config.name.substr(1);  // ".example.com"
        }

        compiled.locations.reserve(host_config.locations.size());
        for (const auto& location_config : host_config.locations) {
            CompiledLocation location;
            location.config = &location_config;
            if (location_config.match_type == LocationMatch::REGEX) {
                auto regex = std::make_unique<re2::RE2>(location_config.pattern, options);
                if (!regex->ok()) {
                    LOG_ERROR("Ignoring location with invalid regex '" +
                              location_config.pattern + "': " + regex->error());
                    continue;
                }
                location.regex = std::move(regex);
            }
            for (const auto& rule : location_config.rewrites) {
                auto regex = std::make_unique<re2::RE2>(rule.pattern, options);
                if (!regex->ok()) {
                    // Validated at load time; a null entry fails closed (500).
                    LOG_ERROR("Invalid rewrite regex '" + rule.pattern + "'");
                    regex.reset();
                }
                location.rewrites.push_back(std::move(regex));
            }
            compiled.locations.push_back(std::move(location));
        }

        hosts_.push_back(std::move(compiled));
    }

    for (const auto& host : hosts_) {
        if (host.config->is_default) {
            default_host_ = &host;
            break;
        }
    }
    if (!default_host_ && !hosts_.empty()) {
        default_host_ = &hosts_.front();
    }
}

// `config` must not be null. The compiled hosts/locations and limit_req zones
// point into it, so the router shares its ownership.
Router::Router(std::shared_ptr<const Config> config) : Router(*config) {
    owned_config_ = std::move(config);
}

Router::~Router() = default;

Backend* Router::select_upstream(std::string_view name, std::string_view key) const {
    auto it = upstreams_.find(std::string(name));
    if (it == upstreams_.end()) return nullptr;
    std::lock_guard lock(it->second->mutex);
    Backend* selected = it->second->balancer->select(key);
    if (!selected) {
        // Every member is marked down: trying one beats refusing the request
        for (auto& backend : it->second->backends) backend.down_until = {};
        selected = it->second->balancer->select(key);
    }
    return selected;
}

Backend* Router::connect_upstream(std::string_view name, std::string_view key,
                                  const std::function<bool(const Backend&)>& connect) const {
    auto it = upstreams_.find(std::string(name));
    if (it == upstreams_.end()) return nullptr;
    for (size_t left = it->second->backends.size();;) {
        Backend* backend = select_upstream(name, key);
        if (!backend || connect(*backend)) return backend;
        {
            std::lock_guard lock(it->second->mutex);
            backend->down_until = std::chrono::steady_clock::now() + UPSTREAM_DOWN_TIME;
        }
        LOG_WARN("Upstream " + std::string(name) + ": cannot connect to " + backend->address);
        if (--left == 0) return backend;
        report_upstream_result(name, backend, std::chrono::nanoseconds{0}, false);
    }
}

void Router::report_upstream_result(std::string_view name, Backend* backend,
                                    std::chrono::nanoseconds latency, bool success) const {
    auto it = upstreams_.find(std::string(name));
    if (it == upstreams_.end() || !backend) return;
    std::lock_guard lock(it->second->mutex);
    it->second->balancer->report_result(backend, latency, success);
}

SendRateLimiter::SendRateLimiter(uint64_t rate, uint64_t after, Clock::time_point now)
    : rate_(static_cast<double>(rate)),
      capacity_(std::max(1.0, static_cast<double>(rate) / 4.0)),
      free_bytes_(after),
      last_(now) {}

void SendRateLimiter::refill(Clock::time_point now) {
    if (now <= last_) return;
    const double elapsed = std::chrono::duration<double>(now - last_).count();
    last_ = now;
    tokens_ = std::min(capacity_, tokens_ + elapsed * rate_);
}

size_t SendRateLimiter::allowance(Clock::time_point now, size_t max_chunk) {
    if (unlimited()) return max_chunk;
    if (free_bytes_ > 0) {
        return static_cast<size_t>(std::min<uint64_t>(free_bytes_, max_chunk));
    }
    refill(now);
    if (tokens_ < 1.0) return 0;
    const double whole = std::floor(tokens_);
    if (whole >= static_cast<double>(max_chunk)) return max_chunk;
    return static_cast<size_t>(whole);
}

void SendRateLimiter::consume(size_t bytes) {
    if (unlimited()) return;
    const uint64_t from_free = std::min<uint64_t>(free_bytes_, bytes);
    free_bytes_ -= from_free;
    tokens_ -= static_cast<double>(bytes - from_free);
}

std::chrono::milliseconds SendRateLimiter::wait_time() const {
    if (unlimited() || free_bytes_ > 0 || tokens_ >= 1.0) return std::chrono::milliseconds(0);
    const double seconds = (1.0 - tokens_) / rate_;
    const auto ms = static_cast<long long>(std::ceil(seconds * 1000.0));
    return std::chrono::milliseconds(std::clamp<long long>(ms, 1, 1000));
}

bool Router::cors_origin_allowed(const CorsConfig& cors, std::string_view origin) {
    if (!cors.enabled || origin.empty()) return false;
    if (cors.allow_any) return true;
    return std::ranges::any_of(cors.allow_origins, [&](const auto& allowed) {
        return iequals(allowed, origin);
    });
}

bool Router::is_cors_preflight(const HttpRequest& req) {
    return req.method == HttpMethod::OPTIONS && !req.get_header("origin").empty() &&
           !req.get_header("access-control-request-method").empty();
}

void Router::apply_cors_headers(const CorsConfig& cors, const HttpRequest& req,
                                HttpResponse& resp) {
    if (!cors.enabled) return;
    resp.headers["Vary"] = "Origin";
    const auto origin = req.get_header("origin");
    if (!cors_origin_allowed(cors, origin)) return;
    if (cors.allow_any) {
        resp.headers["Access-Control-Allow-Origin"] = "*";
        return;
    }
    // Only a configured (validated) value is reflected, never the raw header.
    for (const auto& allowed : cors.allow_origins) {
        if (iequals(allowed, origin)) {
            resp.headers["Access-Control-Allow-Origin"] = allowed;
            break;
        }
    }
    if (cors.allow_credentials) resp.headers["Access-Control-Allow-Credentials"] = "true";
}

HttpResponse Router::make_preflight_response(const CorsConfig& cors, const HttpRequest& req) {
    HttpResponse resp;
    resp.status_code = 204;
    resp.status_text = "No Content";
    apply_cors_headers(cors, req, resp);
    if (!resp.headers.contains("Access-Control-Allow-Origin")) return resp;
    if (!cors.allow_methods.empty()) {
        resp.headers["Access-Control-Allow-Methods"] = cors.allow_methods;
    }
    if (!cors.allow_headers.empty()) {
        resp.headers["Access-Control-Allow-Headers"] = cors.allow_headers;
    }
    if (cors.max_age >= 0) {
        resp.headers["Access-Control-Max-Age"] = std::to_string(cors.max_age);
    }
    return resp;
}

std::optional<std::string> Router::expand_rewrite(const re2::RE2& regex, std::string_view path,
                                                  std::string_view replacement) {
    constexpr int kMaxGroups = 9;
    const int groups = std::min(regex.NumberOfCapturingGroups(), kMaxGroups);
    std::array<re2::StringPiece, kMaxGroups + 1> captures{};
    if (groups < 0 ||
        !regex.Match(re2::StringPiece(path.data(), path.size()), 0, path.size(),
                     re2::RE2::UNANCHORED, captures.data(), groups + 1)) {
        return std::nullopt;
    }

    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(replacement.size() + path.size());
    for (size_t i = 0; i < replacement.size(); ++i) {
        const char c = replacement[i];
        if (c != '$' || i + 1 >= replacement.size() || replacement[i + 1] < '1' ||
            replacement[i + 1] > '9') {
            out.push_back(c);
            continue;
        }
        const int group = replacement[i + 1] - '0';
        ++i;
        if (group > groups) continue;
        // Captures come from the decoded path: re-encode everything that
        // could change the meaning of the URL or split a header.
        for (const char b : std::string_view(captures[static_cast<size_t>(group)].data(),
                                             captures[static_cast<size_t>(group)].size())) {
            const auto u = static_cast<unsigned char>(b);
            const bool safe = std::isalnum(u) || b == '/' || b == '-' || b == '.' ||
                              b == '_' || b == '~' || b == '!' || b == '$' || b == '&' ||
                              b == '\'' || b == '(' || b == ')' || b == '*' || b == '+' ||
                              b == ',' || b == ';' || b == '=' || b == ':' || b == '@';
            if (safe) {
                out.push_back(b);
            } else {
                out.push_back('%');
                out.push_back(kHex[u >> 4]);
                out.push_back(kHex[u & 0x0f]);
            }
        }
    }
    return out;
}

std::optional<std::string> Router::normalize_request_host(std::string_view raw) {
    if (raw.empty() || raw.size() > MAX_AUTHORITY_LENGTH) return std::nullopt;

    // Trim surrounding whitespace; anything else is rejected below.
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.front()))) {
        raw.remove_prefix(1);
    }
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.back()))) {
        raw.remove_suffix(1);
    }
    if (raw.empty()) return std::nullopt;

    std::string_view name = raw;
    if (name.front() == '[') {
        // IPv6 literal: "[::1]" or "[::1]:8443"
        const auto close = name.find(']');
        if (close == std::string_view::npos) return std::nullopt;
        const auto tail = name.substr(close + 1);
        if (!tail.empty() && (tail.front() != ':' || tail.size() == 1)) return std::nullopt;
        for (size_t i = 1; i < tail.size(); ++i) {
            if (!std::isdigit(static_cast<unsigned char>(tail[i]))) return std::nullopt;
        }
        name = name.substr(0, close + 1);
    } else {
        const auto colon = name.rfind(':');
        if (colon != std::string_view::npos) {
            const auto port = name.substr(colon + 1);
            if (port.empty() || port.size() > 5) return std::nullopt;
            for (const char c : port) {
                if (!std::isdigit(static_cast<unsigned char>(c))) return std::nullopt;
            }
            name = name.substr(0, colon);
        }
    }

    // A single trailing dot denotes the DNS root and is not significant.
    if (name.size() > 1 && name.back() == '.') name.remove_suffix(1);

    if (name.empty() || name.size() > MAX_HOST_NAME_LENGTH) return std::nullopt;

    for (const char c : name) {
        const unsigned char u = static_cast<unsigned char>(c);
        const bool ok = std::isalnum(u) || u == '-' || u == '.' || u == '_' || u == ':' ||
                        u == '[' || u == ']';
        if (!ok) return std::nullopt;
    }

    return to_lower_copy(name);
}

std::optional<std::string> Router::normalize_path(std::string_view raw) {
    if (raw.empty() || raw.front() != '/') return std::nullopt;

    auto hex_value = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };

    std::string decoded;
    decoded.reserve(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        char c = raw[i];
        if (c == '%') {
            if (i + 2 >= raw.size()) return std::nullopt;
            const int hi = hex_value(raw[i + 1]);
            const int lo = hex_value(raw[i + 2]);
            if (hi < 0 || lo < 0) return std::nullopt;
            c = static_cast<char>((hi << 4) | lo);
            // An encoded separator would turn into a path separator only
            // after routing decisions were made.
            if (c == '/' || c == '\\') return std::nullopt;
            i += 2;
        }
        const auto u = static_cast<unsigned char>(c);
        if (u < 0x20 || u == 0x7f || c == '\\') return std::nullopt;
        decoded.push_back(c);
    }

    // Reject dot segments ("." and "..") anywhere in the path.
    size_t start = 1;
    while (start <= decoded.size()) {
        auto end = decoded.find('/', start);
        if (end == std::string::npos) end = decoded.size();
        const std::string_view segment(decoded.data() + start, end - start);
        if (segment == "." || segment == "..") return std::nullopt;
        start = end + 1;
    }

    return decoded;
}

const Router::CompiledHost* Router::select_compiled_host(std::string_view raw_authority) const {
    if (hosts_.empty()) return nullptr;

    const auto normalized = normalize_request_host(raw_authority);
    if (!normalized) {
        // Untrusted input that is not a host name: fail closed on the default.
        return default_host_;
    }

    // Exact names (including aliases) win over every wildcard.
    for (const auto& host : hosts_) {
        if (!host.wildcard && host.config->name == *normalized) return &host;
        for (const auto& alias : host.config->server_names) {
            if (alias == *normalized) return &host;
        }
    }

    // Then the longest matching wildcard suffix.
    const CompiledHost* best = nullptr;
    size_t best_length = 0;
    for (const auto& host : hosts_) {
        if (!host.wildcard) continue;
        if (normalized->size() <= host.suffix.size()) continue;
        if (!normalized->ends_with(host.suffix)) {
            continue;
        }
        if (host.suffix.size() > best_length) {
            best = &host;
            best_length = host.suffix.size();
        }
    }
    if (best) return best;

    return default_host_;
}

const VirtualHost* Router::select_host(std::string_view raw_authority) const {
    const auto* host = select_compiled_host(raw_authority);
    return host ? host->config : nullptr;
}

const Router::CompiledLocation* Router::match_compiled_location(const CompiledHost& host,
                                                                std::string_view path,
                                                                size_t* index) {
    const CompiledLocation* best_prefix = nullptr;
    size_t best_prefix_index = 0;
    size_t best_prefix_length = 0;

    for (size_t i = 0; i < host.locations.size(); ++i) {
        const auto& location = host.locations[i];
        if (location.config->match_type != LocationMatch::EXACT) continue;
        if (path == location.config->pattern) {
            if (index) *index = i;
            return &location;
        }
    }

    for (size_t i = 0; i < host.locations.size(); ++i) {
        const auto& location = host.locations[i];
        if (location.config->match_type != LocationMatch::PREFIX) continue;
        const auto& pattern = location.config->pattern;
        if (path.size() < pattern.size()) continue;
        if (!path.starts_with(pattern)) continue;
        if (pattern.size() > best_prefix_length) {
            best_prefix = &location;
            best_prefix_index = i;
            best_prefix_length = pattern.size();
        }
    }
    if (best_prefix) {
        if (index) *index = best_prefix_index;
        return best_prefix;
    }

    for (size_t i = 0; i < host.locations.size(); ++i) {
        const auto& location = host.locations[i];
        if (location.config->match_type != LocationMatch::REGEX || !location.regex) continue;
        if (re2::RE2::PartialMatch(re2::StringPiece(path.data(), path.size()), *location.regex)) {
            if (index) *index = i;
            return &location;
        }
    }

    return nullptr;
}

const LocationConfig* Router::match_location(const VirtualHost& host,
                                             std::string_view path) const {
    for (const auto& compiled : hosts_) {
        if (compiled.config != &host) continue;
        const auto* location = match_compiled_location(compiled, path, nullptr);
        return location ? location->config : nullptr;
    }
    return nullptr;
}

const ErrorPage* Router::find_error_page(const LocationConfig* location, int status_code) {
    if (!location) return nullptr;
    for (const auto& page : location->error_pages) {
        if (page.status_code == status_code) return &page;
    }
    return nullptr;
}

bool Router::ip_allowed(const LocationConfig& location, std::string_view client_ip) {
    if (location.ip_rules.empty()) return true;

    bool ipv6 = false;
    std::array<uint8_t, 16> address{};
    if (!parse_client_address(client_ip, ipv6, address)) {
        // Unparsable peer address with rules in place: fail closed.
        return false;
    }

    for (const auto& rule : location.ip_rules) {
        if (rule.match_all) return rule.allow;
        if (rule.ipv6 != ipv6) continue;
        if (prefix_matches(address, rule.address, rule.prefix_bits)) return rule.allow;
    }
    return true;
}

bool Router::verify_basic_auth(const LocationConfig& location, std::string_view header_value) {
    if (location.basic_auth_users.empty()) return false;

    constexpr std::string_view kScheme = "basic ";
    if (header_value.size() <= kScheme.size()) return false;
    if (!iequals(header_value.substr(0, kScheme.size()), kScheme)) return false;

    auto encoded = header_value.substr(kScheme.size());
    while (!encoded.empty() && encoded.front() == ' ') encoded.remove_prefix(1);
    while (!encoded.empty() && encoded.back() == ' ') encoded.remove_suffix(1);

    const auto decoded = base64_decode(encoded, MAX_CREDENTIAL_LENGTH);
    if (!decoded) return false;

    const auto colon = decoded->find(':');
    if (colon == std::string::npos) return false;
    const std::string_view username(decoded->data(), colon);
    const std::string_view password(decoded->data() + colon + 1, decoded->size() - colon - 1);

    std::array<uint8_t, SHA256_DIGEST_LENGTH> actual{};
    SHA256(reinterpret_cast<const unsigned char*>(password.data()), password.size(), actual.data());

    // Every credential is inspected so that the answer does not depend on the
    // position of the user in the list.
    bool authenticated = false;
    for (const auto& user : location.basic_auth_users) {
        const auto expected = expected_digest(user.hash);
        if (!expected) continue;
        const bool same_user = user.username.size() == username.size() &&
                               CRYPTO_memcmp(user.username.data(), username.data(),
                                             username.size()) == 0;
        const bool same_secret =
            CRYPTO_memcmp(expected->data(), actual.data(), SHA256_DIGEST_LENGTH) == 0;
        authenticated = authenticated || (same_user && same_secret);
    }

    OPENSSL_cleanse(actual.data(), actual.size());
    return authenticated;
}

namespace {

// Holds one limit_conn slot; the destructor gives it back.
struct ConnSlot {
    std::shared_ptr<void> state_owner;
    std::mutex* mutex = nullptr;
    std::unordered_map<std::string, int>* active = nullptr;
    std::string key;

    ConnSlot() = default;
    ConnSlot(const ConnSlot&) = delete;
    ConnSlot& operator=(const ConnSlot&) = delete;
    ~ConnSlot() {
        std::lock_guard lock(*mutex);
        auto it = active->find(key);
        if (it != active->end() && --it->second <= 0) active->erase(it);
    }
};

} // namespace

std::shared_ptr<void> Router::acquire_conn_slot(std::string key, int limit) const {
    auto& state = *conn_limits_;
    {
        std::lock_guard lock(state.mutex);
        int& count = state.active[key];
        if (count >= limit) {
            if (count == 0) state.active.erase(key);
            return nullptr;
        }
        ++count;
    }
    auto slot = std::make_shared<ConnSlot>();
    slot->state_owner = conn_limits_;
    slot->mutex = &state.mutex;
    slot->active = &state.active;
    slot->key = std::move(key);
    return slot;
}

bool Router::rate_limit_allow(const std::string& key, const LocationConfig& location) const {
    const auto now = std::chrono::steady_clock::now();

    std::lock_guard lock(rate_mutex_);
    if (rate_buckets_.size() >= MAX_RATE_BUCKETS) {
        rate_buckets_.clear();
    }

    auto [it, inserted] = rate_buckets_.try_emplace(key);
    if (inserted) {
        it->second.tokens = location.rate_limit_burst;
        it->second.last_refill = now;
    } else {
        const double elapsed =
            std::chrono::duration<double>(now - it->second.last_refill).count();
        it->second.last_refill = now;
        it->second.tokens =
            std::min(location.rate_limit_burst,
                     it->second.tokens + elapsed * location.rate_limit_rps);
    }

    if (it->second.tokens < 1.0) return false;
    it->second.tokens -= 1.0;
    return true;
}

std::optional<std::string> Router::resolve_try_file(const std::filesystem::path& root,
                                                    std::string_view candidate,
                                                    std::string_view uri_path) {
    constexpr std::string_view kUriPlaceholder = "$uri";

    std::string expanded;
    expanded.reserve(candidate.size() + uri_path.size());
    for (size_t i = 0; i < candidate.size();) {
        if (candidate.compare(i, kUriPlaceholder.size(), kUriPlaceholder) == 0) {
            expanded.append(uri_path);
            i += kUriPlaceholder.size();
            continue;
        }
        expanded.push_back(candidate[i]);
        ++i;
    }

    if (expanded.empty() || expanded.front() != '/') return std::nullopt;
    if (expanded.contains("..")) return std::nullopt;
    if (expanded.contains('\0')) return std::nullopt;

    std::error_code ec;
    const auto full = root / expanded.substr(1);
    if (!std::filesystem::is_regular_file(full, ec)) return std::nullopt;

    // The containment check is repeated by FileHandler on the returned path.
    return expanded;
}

std::string Router::limit_req_key(const LimitReqZone& zone, const HttpRequest& req,
                                  std::string_view client_ip) {
    constexpr size_t MAX_KEY_LENGTH = 256;
    std::string_view value;
    std::string decoded_sub;
    if (zone.key == LimitReqKey::HEADER) {
        value = req.get_header(zone.header_name);
    } else if (zone.key == LimitReqKey::JWT_SUB) {
        std::string_view auth = req.get_header("authorization");
        if (auth.size() > 7 && iequals(auth.substr(0, 7), "bearer ")) {
            const auto token = auth.substr(7);
            const auto dot1 = token.find('.');
            const auto dot2 = dot1 == std::string_view::npos ? dot1 : token.find('.', dot1 + 1);
            if (dot2 != std::string_view::npos && dot2 - dot1 - 1 <= 8192) {
                std::string b64(token.substr(dot1 + 1, dot2 - dot1 - 1));
                std::ranges::replace(b64, '-', '+');
                std::ranges::replace(b64, '_', '/');
                while (b64.size() % 4 != 0) b64.push_back('=');
                if (auto payload = base64_decode(b64, 8192)) {
                    // Minimal extraction of a plain "sub":"..." string claim.
                    const auto pos = payload->find("\"sub\"");
                    if (pos != std::string::npos) {
                        size_t i = pos + 5;
                        while (i < payload->size() && ((*payload)[i] == ' ' || (*payload)[i] == ':')) ++i;
                        if (i < payload->size() && (*payload)[i] == '"') {
                            const auto end = payload->find('"', i + 1);
                            if (end != std::string::npos) {
                                decoded_sub = payload->substr(i + 1, end - i - 1);
                                if (decoded_sub.contains('\\')) decoded_sub.clear();
                            }
                        }
                    }
                }
            }
        }
        value = decoded_sub;
    }
    if (zone.key == LimitReqKey::IP || value.empty() || value.size() > MAX_KEY_LENGTH) {
        return "ip:" + std::string(client_ip);
    }
    return (zone.key == LimitReqKey::HEADER ? "h:" : "sub:") + std::string(value);
}

bool Router::limit_req_allow(std::string_view zone_name, const std::string& key) const {
    const auto now = std::chrono::steady_clock::now();
    std::lock_guard lock(zone_mutex_);
    auto zone_it = zones_.find(std::string(zone_name));
    if (zone_it == zones_.end() || !zone_it->second.zone) return false;
    auto& state = zone_it->second;
    const double capacity = state.zone->burst + 1.0;

    auto it = state.buckets.find(key);
    if (it == state.buckets.end()) {
        while (state.buckets.size() >= limit_req_max_keys_ && !state.lru.empty()) {
            state.buckets.erase(state.lru.back());
            state.lru.pop_back();
        }
        state.lru.push_front(key);
        TokenBucket bucket;
        bucket.tokens = capacity;
        bucket.last_refill = now;
        it = state.buckets.emplace(key, std::make_pair(bucket, state.lru.begin())).first;
    } else {
        state.lru.splice(state.lru.begin(), state.lru, it->second.second);
        auto& bucket = it->second.first;
        const double elapsed = std::chrono::duration<double>(now - bucket.last_refill).count();
        bucket.last_refill = now;
        bucket.tokens = std::min(capacity, bucket.tokens + elapsed * state.zone->rate);
    }
    auto& bucket = it->second.first;
    if (bucket.tokens < 1.0) return false;
    bucket.tokens -= 1.0;
    return true;
}

bool Router::sni_host_mismatch(std::string_view sni, std::string_view authority) const {
    if (sni.empty()) return false;
    const auto host = normalize_request_host(authority);
    if (host && iequals(*host, sni)) return false;
    return select_compiled_host(sni) != select_compiled_host(authority);
}

RouteResult Router::route(const HttpRequest& req, std::string_view client_ip) const {
    RouteResult result;
    if (hosts_.empty()) return result;

    std::string_view authority = req.get_header("host");
    if (authority.empty()) authority = req.get_header(":authority");

    const auto* compiled_host = select_compiled_host(authority);
    if (!compiled_host) return result;

    if (strict_sni_host_ && sni_host_mismatch(req.tls_sni, authority)) {
        result.handled = true;
        result.response = HttpResponse::make_error(421, "Misdirected Request");
        result.response.status_text = "Misdirected Request";
        return result;
    }

    result.host = compiled_host->config;
    result.document_root = compiled_host->config->document_root;
    result.index_file = compiled_host->config->index_file;

    if (compiled_host->config->cors.enabled) result.cors = &compiled_host->config->cors;

    auto make_redirect = [&](int code, std::string url) {
        result.handled = true;
        result.response = HttpResponse::make_error(code, "Redirecting");
        result.response.status_text = code == 301   ? "Moved Permanently"
                                      : code == 302 ? "Found"
                                      : code == 303 ? "See Other"
                                      : code == 307 ? "Temporary Redirect"
                                                    : "Permanent Redirect";
        result.response.headers["Location"] = std::move(url);
    };
    auto fail = [&](int code, std::string_view message) {
        result.handled = true;
        result.response = HttpResponse::make_error(code, message);
    };

    // Rewrites operate on the canonical path; every result is canonicalized
    // again with normalize_path before it is matched or served.
    std::string path = req.path;
    std::optional<std::string> query;  // Set by an internal rewrite with '?'
    size_t location_index = 0;
    const CompiledLocation* compiled_location = nullptr;
    for (int iteration = 0;; ++iteration) {
        if (iteration > MAX_REWRITE_ITERATIONS) {
            LOG_WARN("rewrite cycle limit exceeded for " + req.path);
            fail(500, "Rewrite cycle");
            return result;
        }

        compiled_location = match_compiled_location(*compiled_host, path, &location_index);
        if (!compiled_location) {
            result.location = nullptr;
            if (path != req.path) result.path_override = path;
            result.query_override = std::move(query);
            if (result.cors && is_cors_preflight(req)) {
                result.handled = true;
                result.response = make_preflight_response(*result.cors, req);
            }
            return result;
        }

        const auto& location = *compiled_location->config;
        result.location = &location;
        result.cors = location.cors.enabled              ? &location.cors
                      : compiled_host->config->cors.enabled ? &compiled_host->config->cors
                                                            : nullptr;

        if (location.deny_all || !ip_allowed(location, client_ip)) {
            fail(403, "Access denied");
            return result;
        }

        // Browsers never send credentials with a preflight, so it is answered
        // before authentication.
        if (result.cors && is_cors_preflight(req)) {
            result.handled = true;
            result.response = make_preflight_response(*result.cors, req);
            return result;
        }

        if ((!location.basic_auth_realm.empty()) && (!verify_basic_auth(location, req.get_header("authorization")))) {
            fail(401, "Authentication required");
            // The realm comes from the configuration; quotes are stripped so
            // the header cannot be split.
            std::string realm = location.basic_auth_realm;
            realm.erase(std::ranges::remove_if(realm,
                                       [](unsigned char c) {
                                           return c == '"' || c == '\\' || c == '\r' ||
                                                  c == '\n';
                                       }).begin(),
                        realm.end());
            result.response.headers["WWW-Authenticate"] =
                "Basic realm=\"" + realm + "\", charset=\"UTF-8\"";
            return result;
        }

        if (location.auth_jwt) {
            const auto token = JwtValidator::extract_bearer_token(
                req.get_header("authorization"));
            if (!token || token->size() > 8192 || !jwt_validator_ ||
                !jwt_validator_->validate(*token).valid) {
                fail(401, "Authentication required");
                result.response.headers["WWW-Authenticate"] = "Bearer";
                return result;
            }
        }

        if (location.limit_conn > 0) {
            std::string key;
            key.reserve(32 + client_ip.size());
            key.append(compiled_host->config->name);
            key.push_back('\0');
            key.append(std::to_string(location_index));
            key.push_back('\0');
            key.append(client_ip);
            result.conn_slot = acquire_conn_slot(std::move(key), location.limit_conn);
            if (!result.conn_slot) {
                fail(503, "Service Unavailable");
                return result;
            }
        }

        if (location.rate_limit_rps > 0.0) {
            std::string key;
            key.reserve(32 + client_ip.size());
            key.append(compiled_host->config->name);
            key.push_back('\0');
            key.append(std::to_string(location_index));
            key.push_back('\0');
            key.append(client_ip);
            if (!rate_limit_allow(key, location)) {
                fail(429, "Too Many Requests");
                return result;
            }
        }

        if (!location.limit_req_zone.empty()) {
            auto zone_it = zones_.find(location.limit_req_zone);
            const bool allowed =
                zone_it != zones_.end() && zone_it->second.zone &&
                limit_req_allow(location.limit_req_zone,
                                limit_req_key(*zone_it->second.zone, req, client_ip));
            if (!allowed) {
                fail(429, "Too Many Requests");
                return result;
            }
        }

        if (location.redirect_code != 0) {
            make_redirect(location.redirect_code, location.redirect_url);
            return result;
        }

        bool restart = false;
        for (size_t i = 0; i < location.rewrites.size(); ++i) {
            const auto& rule = location.rewrites[i];
            const auto* regex = i < compiled_location->rewrites.size()
                                    ? compiled_location->rewrites[i].get()
                                    : nullptr;
            if (!regex) {
                fail(500, "Invalid rewrite");
                return result;
            }
            auto expanded = expand_rewrite(*regex, path, rule.replacement);
            if (!expanded) continue;

            const bool absolute = expanded->starts_with("http://") ||
                                  expanded->starts_with("https://");
            if (absolute || rule.flag == RewriteFlag::REDIRECT ||
                rule.flag == RewriteFlag::PERMANENT) {
                std::string target = std::move(*expanded);
                if (!target.contains('?') && !req.query_string.empty()) {
                    target += "?" + req.query_string;
                }
                for (const char c : target) {
                    const auto u = static_cast<unsigned char>(c);
                    if (u <= 0x20 || u == 0x7f) {
                        fail(500, "Invalid redirect target");
                        return result;
                    }
                }
                make_redirect(rule.flag == RewriteFlag::PERMANENT ? 301 : 302,
                              std::move(target));
                return result;
            }

            // Internal rewrite: a '?' in the replacement replaces the query,
            // otherwise the current query is kept.
            const auto query_pos = expanded->find('?');
            if (query_pos != std::string::npos) {
                std::string new_query = expanded->substr(query_pos + 1);
                for (const char c : new_query) {
                    const auto u = static_cast<unsigned char>(c);
                    if (u <= 0x20 || u == 0x7f || c == '#') {
                        fail(500, "Invalid rewrite query");
                        return result;
                    }
                }
                query = std::move(new_query);
                expanded->resize(query_pos);
            }
            auto canonical = normalize_path(*expanded);
            if (!canonical) {
                fail(400, "Invalid rewritten path");
                return result;
            }
            path = std::move(*canonical);
            if (rule.flag == RewriteFlag::LAST) {
                restart = true;
                break;
            }
        }
        if (!restart) break;
    }

    const auto& location = *compiled_location->config;
    if (path != req.path) result.path_override = path;
    result.query_override = query;
    result.limit_rate = location.limit_rate;
    result.limit_rate_after = location.limit_rate_after;

    if (!location.root.empty()) result.document_root = location.root;
    if (!location.index_file.empty()) result.index_file = location.index_file;

    if (!location.try_files.empty()) {
        bool resolved = false;
        for (const auto& candidate : location.try_files) {
            if (candidate == "=404") {
                result.handled = true;
                result.response = HttpResponse::make_error(404, "File not found");
                return result;
            }
            if (auto file = resolve_try_file(result.document_root, candidate, path)) {
                result.path_override = std::move(*file);
                resolved = true;
                break;
            }
        }
        if (!resolved) {
            result.handled = true;
            result.response = HttpResponse::make_error(404, "File not found");
            return result;
        }
    }

    return result;
}

} // namespace js
