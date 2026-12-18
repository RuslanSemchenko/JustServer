#include "core/router.hpp"
#include "core/logger.hpp"

#include <re2/re2.h>

#include <openssl/crypto.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <arpa/inet.h>

namespace js {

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
    std::transform(result.begin(), result.end(), result.begin(),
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

    if (hash.size() > kB64Prefix.size() && hash.substr(0, kB64Prefix.size()) == kB64Prefix) {
        auto raw = base64_decode(hash.substr(kB64Prefix.size()), SHA256_DIGEST_LENGTH);
        if (!raw || raw->size() != SHA256_DIGEST_LENGTH) return std::nullopt;
        std::array<uint8_t, SHA256_DIGEST_LENGTH> digest{};
        std::memcpy(digest.data(), raw->data(), SHA256_DIGEST_LENGTH);
        return digest;
    }
    if (hash.size() > kHexPrefix.size() && hash.substr(0, kHexPrefix.size()) == kHexPrefix) {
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

    if (value.find(':') != std::string::npos) {
        in6_addr parsed{};
        if (inet_pton(AF_INET6, value.c_str(), &parsed) != 1) return false;
        std::array<uint8_t, 16> bytes{};
        std::memcpy(bytes.data(), &parsed, sizeof(parsed));

        static constexpr std::array<uint8_t, 12> kV4MappedPrefix = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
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

Router::Router(const Config& config) {
    hosts_.reserve(config.virtual_hosts.size());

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

Router::~Router() = default;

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
        if (normalized->compare(normalized->size() - host.suffix.size(), host.suffix.size(),
                                host.suffix) != 0) {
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
                                                                size_t* index) const {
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
        if (path.compare(0, pattern.size(), pattern) != 0) continue;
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
    if (expanded.find("..") != std::string::npos) return std::nullopt;
    if (expanded.find('\0') != std::string::npos) return std::nullopt;

    std::error_code ec;
    const auto full = root / expanded.substr(1);
    if (!std::filesystem::is_regular_file(full, ec)) return std::nullopt;

    // The containment check is repeated by FileHandler on the returned path.
    return expanded;
}

RouteResult Router::route(const HttpRequest& req, std::string_view client_ip) const {
    RouteResult result;
    if (hosts_.empty()) return result;

    std::string_view authority = req.get_header("host");
    if (authority.empty()) authority = req.get_header(":authority");

    const auto* compiled_host = select_compiled_host(authority);
    if (!compiled_host) return result;

    result.host = compiled_host->config;
    result.document_root = compiled_host->config->document_root;
    result.index_file = compiled_host->config->index_file;

    size_t location_index = 0;
    const auto* compiled_location =
        match_compiled_location(*compiled_host, req.path, &location_index);
    if (!compiled_location) return result;

    const auto& location = *compiled_location->config;
    result.location = &location;

    if (location.deny_all) {
        result.handled = true;
        result.response = HttpResponse::make_error(403, "Access denied");
        return result;
    }

    if (!ip_allowed(location, client_ip)) {
        result.handled = true;
        result.response = HttpResponse::make_error(403, "Access denied");
        return result;
    }

    if (!location.basic_auth_realm.empty()) {
        if (!verify_basic_auth(location, req.get_header("authorization"))) {
            result.handled = true;
            result.response = HttpResponse::make_error(401, "Authentication required");
            // The realm comes from the configuration; quotes are stripped so
            // the header cannot be split.
            std::string realm = location.basic_auth_realm;
            realm.erase(std::remove_if(realm.begin(), realm.end(),
                                       [](unsigned char c) {
                                           return c == '"' || c == '\\' || c == '\r' ||
                                                  c == '\n';
                                       }),
                        realm.end());
            result.response.headers["WWW-Authenticate"] =
                "Basic realm=\"" + realm + "\", charset=\"UTF-8\"";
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
            result.handled = true;
            result.response = HttpResponse::make_error(429, "Too Many Requests");
            return result;
        }
    }

    if (location.redirect_code != 0) {
        result.handled = true;
        result.response = HttpResponse::make_error(location.redirect_code, "Redirecting");
        result.response.status_text = location.redirect_code == 301 ? "Moved Permanently"
                                      : location.redirect_code == 302 ? "Found"
                                      : location.redirect_code == 307 ? "Temporary Redirect"
                                                                      : "Permanent Redirect";
        result.response.headers["Location"] = location.redirect_url;
        return result;
    }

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
            if (auto path = resolve_try_file(result.document_root, candidate, req.path)) {
                result.path_override = std::move(*path);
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
