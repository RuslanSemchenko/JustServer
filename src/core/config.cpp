#include "core/config.hpp"
#include "core/logger.hpp"
#include "core/admin_api.hpp"
#include <cstdint>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstring>
#include <optional>
#include <set>
#include <arpa/inet.h>
#include <glob.h>
#include <unistd.h>
#include <re2/re2.h>

namespace js {

// Range-checked integer parsing for configuration values. A malformed or
// out-of-range value never throws and never wraps: the default is kept and the
// operator is told about it.
static int parse_int_range(std::string_view key, std::string_view value,
                           int min_value, int max_value, int fallback) {
    int parsed = 0;
    const char* begin = value.data();
    const char* end = begin + value.size();
    auto result = std::from_chars(begin, end, parsed);
    if (result.ec != std::errc{} || result.ptr != end) {
        LOG_WARN("Invalid integer for " + std::string(key) + ": '" + std::string(value) +
                 "', using " + std::to_string(fallback));
        return fallback;
    }
    if (parsed < min_value || parsed > max_value) {
        LOG_WARN("Value out of range for " + std::string(key) + ": " + std::string(value) +
                 ", using " + std::to_string(fallback));
        return fallback;
    }
    return parsed;
}

// Same contract as parse_int_range for values that do not fit in an int
// (sizes, byte counts). Nothing is ever narrowed without a range check.
static long long parse_ll_range(std::string_view key, std::string_view value,
                                long long min_value, long long max_value,
                                long long fallback) {
    long long parsed = 0;
    const char* begin = value.data();
    const char* end = begin + value.size();
    auto result = std::from_chars(begin, end, parsed);
    if (result.ec != std::errc{} || result.ptr != end) {
        LOG_WARN("Invalid integer for " + std::string(key) + ": '" + std::string(value) +
                 "', using " + std::to_string(fallback));
        return fallback;
    }
    if (parsed < min_value || parsed > max_value) {
        LOG_WARN("Value out of range for " + std::string(key) + ": " + std::string(value) +
                 ", using " + std::to_string(fallback));
        return fallback;
    }
    return parsed;
}

// Range-checked floating point parsing (rates and burst sizes).
static double parse_double_range(std::string_view key, std::string_view value,
                                 double min_value, double max_value, double fallback) {
    double parsed = 0.0;
    const char* begin = value.data();
    const char* end = begin + value.size();
    auto result = std::from_chars(begin, end, parsed);
    if (result.ec != std::errc{} || result.ptr != end ||
        parsed < min_value || parsed > max_value) {
        LOG_WARN("Invalid or out-of-range number for " + std::string(key) + ": '" +
                 std::string(value) + "', using default");
        return fallback;
    }
    return parsed;
}

static std::string trim(std::string_view sv) {
    auto start = sv.find_first_not_of(" \t\r\n");
    if (start == std::string_view::npos) return {};
    auto end = sv.find_last_not_of(" \t\r\n");
    return std::string(sv.substr(start, end - start + 1));
}

static std::vector<std::string> split_list(std::string_view value) {
    std::vector<std::string> items;
    size_t pos = 0;
    while (pos <= value.size()) {
        auto comma = value.find(',', pos);
        auto item = trim(value.substr(pos, comma == std::string_view::npos
                                              ? std::string_view::npos
                                              : comma - pos));
        if (!item.empty()) items.push_back(std::move(item));
        if (comma == std::string_view::npos) break;
        pos = comma + 1;
    }
    return items;
}

static void set_config_bool(Config& config, std::string_view key, std::string_view value,
                            bool& target) {
    if (value == "true" || value == "1" || value == "on") {
        target = true;
    } else if (value == "false" || value == "0" || value == "off") { target = false;
    } else {
        const std::string message = "invalid boolean for " + std::string(key);
        LOG_ERROR("Config error: " + message);
        config.config_errors.push_back(message);
    }
}

namespace {
std::optional<IpRule> parse_ip_rule(std::string_view spec, bool allow);
} // namespace

Config Config::defaults() {
    return Config{};
}

// Apply one top-level "key = value" pair. Unknown keys are ignored so that a
// configuration written for a newer build still loads.
static void apply_flat_key(Config& config, const std::string& key, const std::string& value) {
    if (key == "bind_address") {
        config.bind_address = value;
    } else if (key == "port") {
        config.port = static_cast<uint16_t>(parse_int_range(key, value, 1, 65535, config.port));
    } else if (key == "backlog") {
        config.backlog = parse_int_range(key, value, 1, 65535, config.backlog);
    } else if (key == "worker_threads") {
        config.worker_threads = parse_int_range(key, value, 1, 4096, config.worker_threads);
    } else if (key == "tls_cert") { config.tls_cert_path = value;
    } else if (key == "tls_key") { config.tls_key_path = value;
    } else if (key == "tls_enabled") { config.tls_enabled = (value == "true" || value == "1");
    } else if (key == "ocsp_staple_file") { config.ocsp_staple_file = value;
    } else if (key == "tls_session_tickets") {
        config.tls_session_tickets = (value == "true" || value == "1");
    } else if (key == "tls_session_timeout") {
        config.tls_session_timeout =
            parse_int_range(key, value, 0, 86400, config.tls_session_timeout);
    } else if (key == "mtls_enabled") { config.mtls_enabled = (value == "true" || value == "1");
    } else if (key == "mtls_ca_cert") { config.mtls_ca_cert = value;
    } else if (key == "mtls_verify_depth") {
        config.mtls_verify_depth =
            parse_int_range(key, value, 1, 10, config.mtls_verify_depth);
    } else if (key == "http2_cleartext") { config.http2_cleartext = (value == "true" || value == "1");
    } else if (key == "http2_websockets") { config.http2_websockets = (value == "true" || value == "1");
    } else if (key == "http3_enabled") { config.http3_enabled = (value == "true" || value == "1");
    } else if (key == "http3_require_retry") {
        config.http3_require_retry = (value == "true" || value == "1");
    } else if (key == "http3_port") {
        config.http3_port = static_cast<uint16_t>(
            parse_int_range(key, value, 0, 65535, config.http3_port));
    } else if (key == "http3_alt_svc") { config.http3_alt_svc = (value == "true" || value == "1");
    } else if (key == "http3_alt_svc_max_age") {
        config.http3_alt_svc_max_age =
            parse_int_range(key, value, 1, 2592000, config.http3_alt_svc_max_age);
    } else if (key == "acme_enabled") { config.acme_enabled = (value == "true" || value == "1");
    } else if (key == "acme_email") { config.acme_email = value;
    } else if (key == "acme_domains") { config.acme_domains = split_list(value);
    } else if (key == "acme_storage") { config.acme_storage_path = value;
    } else if (key == "acme_use_staging") { config.acme_use_staging = (value == "true" || value == "1");
    } else if (key == "acme_directory_url") { config.acme_directory_url = value;
    } else if (key == "acme_account_key_secret") { config.acme_account_key_secret = value;
    } else if (key == "proxy_protocol") { config.proxy_protocol = (value == "true" || value == "1");
    } else if (key == "proxy_protocol_trusted") {
        config.proxy_protocol_trusted.clear();
        for (const auto& item : split_list(value)) {
            auto rule = parse_ip_rule(item, true);
            if (!rule || rule->match_all || config.proxy_protocol_trusted.size() >= 256) {
                // Fail closed: a typo must not silently trust the wrong peers.
                config.config_errors.push_back("Invalid proxy_protocol_trusted entry '" +
                                               item + "'");
                continue;
            }
            config.proxy_protocol_trusted.push_back(*rule);
        }
    }
    else if (key == "proxy_cache_max_bytes") {
        config.proxy_cache_max_bytes = static_cast<size_t>(parse_ll_range(
            key, value, 0, 1LL << 40, static_cast<long long>(config.proxy_cache_max_bytes)));
    } else if (key == "proxy_cache_max_entries") {
        config.proxy_cache_max_entries = static_cast<size_t>(parse_ll_range(
            key, value, 0, 10000000, static_cast<long long>(config.proxy_cache_max_entries)));
    } else if (key == "proxy_keepalive") {
        config.proxy_keepalive = parse_int_range(key, value, 0, 1024, config.proxy_keepalive);
    } else if (key == "proxy_keepalive_timeout") {
        config.proxy_keepalive_timeout =
            parse_int_range(key, value, 1, 3600, config.proxy_keepalive_timeout);
    } else if (key == "proxy_websocket_max_tunnels") {
        config.proxy_websocket_max_tunnels =
            parse_int_range(key, value, 0, 100000, config.proxy_websocket_max_tunnels);
    } else if (key == "proxy_websocket_idle_timeout") {
        config.proxy_websocket_idle_timeout =
            parse_int_range(key, value, 1, 86400, config.proxy_websocket_idle_timeout);
    } else if (key == "max_connections_per_ip") {
        config.max_connections_per_ip =
            parse_int_range(key, value, 1, 1000000, config.max_connections_per_ip);
    } else if (key == "header_read_timeout_ms") {
        config.header_read_timeout_ms =
            parse_int_range(key, value, 1, 3600000, config.header_read_timeout_ms);
    } else if (key == "request_body_timeout_ms") {
        config.request_body_timeout_ms =
            parse_int_range(key, value, 1, 3600000, config.request_body_timeout_ms);
    } else if (key == "keepalive_timeout") {
        config.keepalive_timeout =
            parse_int_range(key, value, 0, 3600, config.keepalive_timeout);
    } else if (key == "keepalive_requests") {
        config.keepalive_requests =
            parse_int_range(key, value, 1, 1000000, config.keepalive_requests);
    } else if (key == "max_request_size") {
        config.max_request_size = static_cast<size_t>(parse_ll_range(
            key, value, 1, 1LL << 32, static_cast<long long>(config.max_request_size)));
    } else if (key == "document_root") { config.document_root = value;
    } else if (key == "index_file") { config.index_file = value;
    } else if (key == "chroot_enabled") { config.chroot_enabled = (value == "true" || value == "1");
    } else if (key == "landlock") { config.landlock = (value == "true" || value == "1");
    } else if (key == "fastcgi_socket") { config.fastcgi_socket = value;
    } else if (key == "fastcgi_enabled") { config.fastcgi_enabled = (value == "true" || value == "1");
    } else if (key == "waf_enabled") { config.waf_enabled = (value == "true" || value == "1");
    } else if (key == "waf_body_inspection_limit") {
        config.waf_body_inspection_limit = static_cast<size_t>(parse_ll_range(
            key, value, 0, 1LL << 32,
            static_cast<long long>(config.waf_body_inspection_limit)));
    } else if (key == "compression_enabled") {
        set_config_bool(config, key, value, config.compression_enabled);
    } else if (key == "compression_min_size") {
        config.compression_min_size = static_cast<size_t>(parse_ll_range(
            key, value, 0, 1LL << 30, static_cast<long long>(config.compression_min_size)));
    } else if (key == "compression_algorithms") {
        config.compression_algorithms = split_list(value);
    } else if (key == "jwt_secret") { config.jwt_secret = value;
    } else if (key == "jwt_public_key") { config.jwt_public_key_path = value;
    } else if (key == "jwt_public_key_pem") {
        config.jwt_public_key_pem = value;
        size_t newline = 0;
        while ((newline = config.jwt_public_key_pem.find("\\n", newline)) != std::string::npos) {
            config.jwt_public_key_pem.replace(newline, 2, "\n");
            ++newline;
        }
    }
    else if (key == "jwt_issuer") { config.jwt_issuer = value;
    } else if (key == "jwt_audience") { config.jwt_audience = value;
    } else if (key == "jwt_algorithms") { config.jwt_algorithms = split_list(value);
    } else if (key == "jwt_clock_skew_seconds") {
        config.jwt_clock_skew_seconds = parse_int_range(key, value, 0, 3600,
                                                        config.jwt_clock_skew_seconds);
    } else if (key == "tracing_enabled") {
        set_config_bool(config, key, value, config.tracing_enabled);
    } else if (key == "antibot_enabled") {
        set_config_bool(config, key, value, config.antibot_enabled);
    } else if (key == "antibot_ja3_enabled") {
        set_config_bool(config, key, value, config.antibot_ja3_enabled);
    } else if (key == "antibot_rate_limit_enabled") {
        set_config_bool(config, key, value, config.antibot_rate_limit_enabled);
    } else if (key == "antibot_rate_limit_rps") {
        config.antibot_rate_limit_rps = parse_double_range(key, value, 0.0, 1e9,
                                                           config.antibot_rate_limit_rps);
    } else if (key == "antibot_rate_limit_burst") {
        config.antibot_rate_limit_burst = parse_double_range(key, value, 0.0, 1e9,
                                                             config.antibot_rate_limit_burst);
    } else if (key == "antibot_js_challenge_enabled") {
        set_config_bool(config, key, value, config.antibot_js_challenge_enabled);
    } else if (key == "antibot_pow_enabled") {
        set_config_bool(config, key, value, config.antibot_pow_enabled);
    } else if (key == "antibot_pow_difficulty") {
        config.antibot_pow_difficulty = parse_int_range(key, value, 1, 32,
                                                        config.antibot_pow_difficulty);
    } else if (key == "microcache_ttl_seconds") {
        config.microcache_ttl_seconds = parse_int_range(key, value, 0, 3600,
                                                        config.microcache_ttl_seconds);
    } else if (key == "microcache_max_entries") {
        config.microcache_max_entries = static_cast<size_t>(parse_ll_range(
            key, value, 0, 10000000, static_cast<long long>(config.microcache_max_entries)));
    } else if (key == "microcache_max_bytes") {
        config.microcache_max_bytes = static_cast<size_t>(parse_ll_range(
            key, value, 0, 1LL << 40, static_cast<long long>(config.microcache_max_bytes)));
    } else if (key == "antibot_geoip_enabled") { config.geoip_enabled = (value == "true" || value == "1");
    } else if (key == "antibot_geoip_database") { config.geoip_database_path = value;
    } else if (key == "antibot_blocked_countries") { config.geoip_blocked_countries = split_list(value);
    } else if (key == "wasm_enabled") { config.wasm_enabled = (value == "true" || value == "1");
    } else if (key == "wasm_plugin_dir") { config.wasm_plugin_dir = value;
    } else if (key == "wasm_max_memory_mb") {
        config.wasm_max_memory_bytes = static_cast<size_t>(
            parse_ll_range(key, value, 1, 4096,
                           static_cast<long long>(config.wasm_max_memory_bytes /
                                                  (1024 * 1024)))) * 1024 * 1024;
    } else if (key == "wasm_timeout_ms") {
        config.wasm_execution_timeout_ms =
            parse_int_range(key, value, 1, 600000, config.wasm_execution_timeout_ms);
    } else if (key == "log_level") { config.log_level = value;
    // Access log
    } else if (key == "access_log_enabled") { config.access_log_enabled = (value == "true" || value == "1");
    } else if (key == "access_log_path") { config.access_log_path = value;
    } else if (key == "access_log_format") {
        if (value == "combined" || value == "json") {
            config.access_log_format = value;
        } else {
            LOG_WARN("Unknown access_log_format '" + value + "', using combined");
            config.access_log_format = "combined";
        }
    }
    else if (key == "access_log_max_size_mb") {
        config.access_log_max_size_mb = parse_int_range(key, value, 0, 1024 * 1024,
                                                        config.access_log_max_size_mb);
    } else if (key == "access_log_keep") {
        config.access_log_keep = parse_int_range(key, value, 0, 1000, config.access_log_keep);
    // Graceful shutdown
    } else if (key == "shutdown_grace_period_ms") {
        config.shutdown_grace_period_ms = parse_int_range(key, value, 0, 600000,
                                                          config.shutdown_grace_period_ms);
    // Health endpoints
    } else if (key == "health_endpoints_enabled") {
        config.health_endpoints_enabled = (value == "true" || value == "1");
    } else if (key == "strict_sni_host") {
        config.strict_sni_host = (value == "true" || value == "1");
    } else if (key == "limit_req_max_keys") {
        config.limit_req_max_keys = static_cast<size_t>(parse_ll_range(
            key, value, 1, 10000000, static_cast<long long>(config.limit_req_max_keys)));
    } else if (key == "precompressed_static") {
        config.precompressed_static = (value == "true" || value == "1");
    // Rate limiting
    } else if (key == "rate_limit_rps") {
        config.rate_limit_rps =
            parse_double_range(key, value, 0.0, 1e9, config.rate_limit_rps);
    } else if (key == "rate_limit_burst") {
        config.rate_limit_burst =
            parse_double_range(key, value, 0.0, 1e9, config.rate_limit_burst);
    // Global limits
    } else if (key == "max_total_connections") {
        config.max_total_connections =
            parse_int_range(key, value, 1, 10000000, config.max_total_connections);
    } else if (key == "max_memory_bytes") {
        config.max_memory_bytes = static_cast<size_t>(parse_ll_range(
            key, value, 0, 1LL << 42, static_cast<long long>(config.max_memory_bytes)));
    } else if (key == "max_open_files") {
        config.max_open_files = parse_int_range(key, value, 0, 10000000, config.max_open_files);
    // Privilege dropping
    } else if (key == "drop_uid") {
        config.drop_uid = parse_int_range(key, value, -1, 0x7ffffffe, config.drop_uid);
    } else if (key == "drop_gid") {
        config.drop_gid = parse_int_range(key, value, -1, 0x7ffffffe, config.drop_gid);
    // Metrics access
    } else if (key == "metrics_localhost_only") { config.metrics_localhost_only = (value == "true" || value == "1");
    } else if (key == "admin_listen") { config.admin_listen = value;
    } else if (key == "admin_token") { config.admin_token = value;
    // Server header
    } else if (key == "server_header") { config.server_header = value;
    // Security headers
    } else if (key == "security_headers_enabled") { config.security_headers.enabled = (value == "true" || value == "1");
    } else if (key == "csp_enabled") { config.security_headers.csp_enabled = (value == "true" || value == "1");
    } else if (key == "csp_value") { config.security_headers.csp_value = value;
    } else if (key == "hsts_enabled") { config.security_headers.hsts_enabled = (value == "true" || value == "1");
    } else if (key == "hsts_value") { config.security_headers.hsts_value = value;
    } else if (key == "xcto_enabled") { config.security_headers.xcto_enabled = (value == "true" || value == "1");
    } else if (key == "xxss_enabled") { config.security_headers.xxss_enabled = (value == "true" || value == "1");
    } else if (key == "xfo_enabled") { config.security_headers.xfo_enabled = (value == "true" || value == "1");
    } else if (key == "xfo_value") { config.security_headers.xfo_value = value;
    } else if (key == "referrer_policy_enabled") { config.security_headers.referrer_policy_enabled = (value == "true" || value == "1");
    } else if (key == "referrer_policy_value") { config.security_headers.referrer_policy_value = value;
}
}

namespace {

// Hard limits for the block syntax. They bound the work a (trusted but
// possibly generated) configuration file can create.
constexpr size_t MAX_INCLUDE_DEPTH = 4;
constexpr size_t MAX_INCLUDE_FILES = 64;
constexpr size_t MAX_INCLUDE_PATTERN_LENGTH = 4096;
constexpr size_t MAX_HOST_NAME_LENGTH = 253;
constexpr size_t MAX_VIRTUAL_HOSTS = 256;
constexpr size_t MAX_LOCATIONS_PER_HOST = 256;
constexpr size_t MAX_LOCATION_PATTERN_LENGTH = 1024;
constexpr size_t MAX_BASIC_AUTH_USERS = 256;
constexpr size_t MAX_BASIC_AUTH_HASH_LENGTH = 512;
constexpr size_t MAX_TRY_FILES = 16;
constexpr size_t MAX_REWRITES = 32;
constexpr size_t MAX_CORS_ORIGINS = 64;
constexpr size_t MAX_URL_LENGTH = 2048;
constexpr long long MAX_LIMIT_RATE = 10LL * 1024 * 1024 * 1024;  // 10 GiB/s
constexpr long long MAX_LIMIT_RATE_AFTER = 1LL << 50;
constexpr int MAX_PROXY_TIMEOUT_MS = 600000;
constexpr size_t MAX_ZONE_NAME_LENGTH = 64;
constexpr size_t MAX_LIMIT_REQ_ZONES = 64;

// A configuration line split into its leading keyword and the rest. Both
// "key = value" and "key value" spellings are accepted inside blocks, which
// keeps directives such as "deny" or "redirect 301 /new" readable.
struct Directive {
    std::string key;
    std::string args;
    bool had_equals = false;
};

Directive split_directive(std::string_view line) {
    Directive directive;
    size_t end = 0;
    while (end < line.size() && line[end] != '=' &&
           !std::isspace(static_cast<unsigned char>(line[end]))) {
        ++end;
    }
    directive.key = std::string(line.substr(0, end));
    auto rest = trim(line.substr(end));
    if (!rest.empty() && rest.front() == '=') {
        directive.had_equals = true;
        rest = trim(std::string_view(rest).substr(1));
    }
    directive.args = std::move(rest);
    return directive;
}

std::vector<std::string> split_ws(std::string_view value) {
    std::vector<std::string> items;
    size_t pos = 0;
    while (pos < value.size()) {
        while (pos < value.size() && std::isspace(static_cast<unsigned char>(value[pos]))) ++pos;
        if (pos >= value.size()) break;
        size_t end = pos;
        while (end < value.size() && !std::isspace(static_cast<unsigned char>(value[end]))) ++end;
        items.emplace_back(value.substr(pos, end - pos));
        pos = end;
    }
    return items;
}

std::string to_lower_copy(std::string_view value) {
    std::string result(value);
    std::transform(result.begin(), result.end(), result.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return result;
}

// Host names coming from the configuration are trusted, but a typo must not
// produce a pattern that can never be matched, so they are validated too.
bool is_valid_config_host_name(std::string_view name) {
    if (name.empty() || name.size() > MAX_HOST_NAME_LENGTH) return false;
    size_t start = 0;
    if (name.size() > 2 && name[0] == '*' && name[1] == '.') start = 2;
    if (start >= name.size()) return false;
    for (size_t i = start; i < name.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(name[i]);
        const bool ok = std::isalnum(c) || c == '-' || c == '.' || c == '_';
        if (!ok) return false;
    }
    return true;
}

// Parse "1.2.3.4", "1.2.3.0/24", "2001:db8::/32" or "all".
std::optional<IpRule> parse_ip_rule(std::string_view spec, bool allow) {
    IpRule rule;
    rule.allow = allow;
    if (spec == "all" || spec == "any") {
        rule.match_all = true;
        return rule;
    }

    const std::string text(spec);
    const auto slash = text.find('/');
    const std::string address_text = slash == std::string::npos ? text : text.substr(0, slash);
    rule.ipv6 = address_text.contains(':');

    if (rule.ipv6) {
        in6_addr parsed{};
        if (inet_pton(AF_INET6, address_text.c_str(), &parsed) != 1) return std::nullopt;
        std::memcpy(rule.address.data(), &parsed, sizeof(parsed));
        rule.prefix_bits = 128;
    } else {
        in_addr parsed{};
        if (inet_pton(AF_INET, address_text.c_str(), &parsed) != 1) return std::nullopt;
        std::memcpy(rule.address.data(), &parsed, sizeof(parsed));
        rule.prefix_bits = 32;
    }

    if (slash != std::string::npos) {
        const int max_bits = rule.ipv6 ? 128 : 32;
        const int bits = parse_int_range("cidr prefix", text.substr(slash + 1), 0, max_bits, -1);
        if (bits < 0) return std::nullopt;
        rule.prefix_bits = static_cast<uint8_t>(bits);
    }
    return rule;
}

void apply_basic_auth(LocationConfig& location, const std::string& args) {
    std::string realm;
    size_t pos = 0;
    if (!args.empty() && args.front() == '"') {
        const auto close = args.find('"', 1);
        if (close == std::string::npos) {
            LOG_WARN("Unterminated basic_auth realm in location " + location.pattern);
            return;
        }
        realm = args.substr(1, close - 1);
        pos = close + 1;
    } else {
        const auto space = args.find_first_of(" \t");
        realm = args.substr(0, space);
        pos = space == std::string::npos ? args.size() : space;
    }

    if (realm.empty()) {
        LOG_WARN("basic_auth without a realm in location " + location.pattern);
        return;
    }
    location.basic_auth_realm = std::move(realm);

    for (const auto& token : split_ws(std::string_view(args).substr(pos))) {
        const auto colon = token.find(':');
        if (colon == std::string::npos || colon == 0 || colon + 1 >= token.size()) {
            LOG_WARN("Ignoring malformed basic_auth credential in location " + location.pattern);
            continue;
        }
        if (token.size() - colon - 1 > MAX_BASIC_AUTH_HASH_LENGTH) continue;
        if (location.basic_auth_users.size() >= MAX_BASIC_AUTH_USERS) break;
        BasicAuthUser user;
        user.username = token.substr(0, colon);
        user.hash = token.substr(colon + 1);
        location.basic_auth_users.push_back(std::move(user));
    }

    if (location.basic_auth_users.empty()) {
        // Fail closed: a realm without usable credentials rejects everything.
        LOG_WARN("basic_auth in location " + location.pattern +
                 " has no usable credentials, the location will always answer 401");
    }
}

// A Location target must never be able to split the response header.
bool is_safe_url(std::string_view url) {
    if (url.empty() || url.size() > MAX_URL_LENGTH) return false;
    return std::ranges::all_of(url, [](unsigned char u) { return u > 0x20 && u != 0x7f; });
}

bool is_header_token(std::string_view value) {
    if (value.empty() || value.size() > 64) return false;
    return std::ranges::all_of(value, [](unsigned char u) {
        return std::isalnum(u) || u == '-' || u == '_';
    });
}

// "https://example.com" or "http://host:8080"; no path, no userinfo.
bool is_valid_origin(std::string_view origin) {
    std::string_view rest;
    if (origin.substr(0, 8) == "https://") rest = origin.substr(8);
    else if (origin.substr(0, 7) == "http://") rest = origin.substr(7);
    else return false;
    if (rest.empty() || rest.size() > MAX_HOST_NAME_LENGTH + 6) return false;
    const auto colon = rest.rfind(':');
    std::string_view host = rest;
    if (colon != std::string_view::npos) {
        const auto port = rest.substr(colon + 1);
        if (port.empty() || port.size() > 5) return false;
        for (const char c : port) {
            if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        }
        host = rest.substr(0, colon);
    }
    if (host.empty()) return false;
    return std::ranges::all_of(host, [](unsigned char u) {
        return std::isalnum(u) || u == '-' || u == '.';
    });
}

void config_error(std::vector<std::string>& errors, const std::string& message) {
    LOG_ERROR("Config error: " + message);
    errors.push_back(message);
}

// Shared by location and host scope. Returns false for non-CORS keys.
bool apply_cors_directive(CorsConfig& cors, const Directive& directive,
                          const std::string& where, std::vector<std::string>& errors) {
    const auto& key = directive.key;
    if (key.rfind("cors_", 0) != 0) return false;

    std::string normalized = directive.args;
    std::replace(normalized.begin(), normalized.end(), ',', ' ');
    const auto items = split_ws(normalized);

    if (key == "cors_allow_origins") {
        if (items.empty()) {
            config_error(errors, "cors_allow_origins without values in " + where);
            return true;
        }
        for (const auto& origin : items) {
            if (origin == "*") {
                cors.allow_any = true;
            } else if (is_valid_origin(origin) && cors.allow_origins.size() < MAX_CORS_ORIGINS) {
                cors.allow_origins.push_back(to_lower_copy(origin));
            } else {
                config_error(errors, std::string("Invalid CORS origin '").append(origin)
                                         .append("' in ").append(where));
                return true;
            }
        }
        cors.enabled = true;
    } else if (key == "cors_allow_methods" || key == "cors_allow_headers") {
        std::string joined;
        for (const auto& item : items) {
            if (!is_header_token(item)) {
                config_error(errors, std::string("Invalid token '").append(item).append("' for ")
                                         .append(key).append(" in ").append(where));
                return true;
            }
            if (!joined.empty()) joined += ", ";
            joined += item;
        }
        if (key == "cors_allow_methods") cors.allow_methods = std::move(joined);
        else cors.allow_headers = std::move(joined);
    } else if (key == "cors_allow_credentials") {
        if (directive.args == "true" || directive.args == "1") cors.allow_credentials = true;
        else if (directive.args == "false" || directive.args == "0") cors.allow_credentials = false;
        else config_error(errors, "cors_allow_credentials must be true/false in " + where);
    } else if (key == "cors_max_age") {
        const int age = parse_int_range(key, directive.args, 0, 86400, -1);
        if (age < 0) config_error(errors, "cors_max_age must be 0-86400 in " + where);
        else cors.max_age = age;
    } else {
        return false;
    }
    return true;
}

// Called when a block is closed, so the directive order does not matter.
bool validate_cors(const CorsConfig& cors, const std::string& where,
                   std::vector<std::string>& errors) {
    if (cors.allow_any && cors.allow_credentials) {
        config_error(errors, "cors_allow_origins * cannot be combined with "
                             "cors_allow_credentials in " + where);
        return false;
    }
    return true;
}

std::optional<RewriteRule> parse_rewrite(const std::vector<std::string>& args,
                                         std::string& error) {
    if (args.size() < 2 || args.size() > 3) {
        error = "rewrite needs <regex> <replacement> [last|redirect|permanent]";
        return std::nullopt;
    }
    RewriteRule rule;
    rule.pattern = args[0];
    rule.replacement = args[1];
    if (args.size() == 3) {
        if (args[2] == "last") {
            rule.flag = RewriteFlag::LAST;
        } else if (args[2] == "redirect") { rule.flag = RewriteFlag::REDIRECT;
        } else if (args[2] == "permanent") { rule.flag = RewriteFlag::PERMANENT;
        } else {
            error = "unknown rewrite flag '" + args[2] + "'";
            return std::nullopt;
        }
    }
    if (rule.pattern.size() > MAX_LOCATION_PATTERN_LENGTH) {
        error = "rewrite regex too long";
        return std::nullopt;
    }
    re2::RE2::Options options;
    options.set_log_errors(false);
    options.set_max_mem(1 << 20);
    re2::RE2 regex(rule.pattern, options);
    if (!regex.ok()) {
        error = "invalid rewrite regex '" + rule.pattern + "': " + regex.error();
        return std::nullopt;
    }
    const auto& repl = rule.replacement;
    if (!is_safe_url(repl)) {
        error = "rewrite replacement contains control characters or whitespace";
        return std::nullopt;
    }
    const bool absolute = repl.rfind("http://", 0) == 0 || repl.rfind("https://", 0) == 0;
    if (!absolute && repl.front() != '/') {
        error = "rewrite replacement must start with '/' or http(s)://";
        return std::nullopt;
    }
    for (size_t i = 0; i < repl.size(); ++i) {
        if (repl[i] != '$') continue;
        if (i + 1 >= repl.size() || repl[i + 1] < '1' || repl[i + 1] > '9' ||
            repl[i + 1] - '0' > regex.NumberOfCapturingGroups()) {
            error = "rewrite replacement references an unknown capture group";
            return std::nullopt;
        }
        ++i;
    }
    return rule;
}

bool is_valid_zone_name(std::string_view name) {
    if (name.empty() || name.size() > MAX_ZONE_NAME_LENGTH) return false;
    return std::all_of(name.begin(), name.end(), [](unsigned char c) {
        return std::isalnum(c) || c == '_' || c == '-';
    });
}

// "http[s]://host:port[/prefix]". Only IPv4 literals (and "localhost") are
// accepted because the upstream is connected without name resolution.
bool parse_proxy_pass(std::string_view spec, LocationConfig& location) {
    constexpr std::string_view scheme = "http://";
    constexpr std::string_view tls_scheme = "https://";
    if (spec.size() > MAX_URL_LENGTH) return false;
    bool tls = false;
    if (spec.starts_with(tls_scheme)) {
        tls = true;
        spec.remove_prefix(tls_scheme.size());
    } else if (spec.starts_with(scheme)) {
        spec.remove_prefix(scheme.size());
    } else {
        return false;
    }
    const auto slash = spec.find('/');
    const auto authority = spec.substr(0, slash);
    std::string prefix(slash == std::string_view::npos ? std::string_view{} : spec.substr(slash));
    const auto colon = authority.rfind(':');
    if (colon == std::string_view::npos) return false;
    std::string host(authority.substr(0, colon));
    if (host == "localhost") host = "127.0.0.1";
    in_addr parsed{};
    if (inet_pton(AF_INET, host.c_str(), &parsed) != 1) return false;
    const auto port_text = authority.substr(colon + 1);
    int port = 0;
    const auto res = std::from_chars(port_text.data(), port_text.data() + port_text.size(), port);
    if (res.ec != std::errc{} || res.ptr != port_text.data() + port_text.size() ||
        port < 1 || port > 65535) {
        return false;
    }
    for (const char c : prefix) {
        const auto u = static_cast<unsigned char>(c);
        if (u <= 0x20 || u == 0x7f || c == '?' || c == '#') return false;
    }
    if (prefix.contains("..")) return false;
    while (!prefix.empty() && prefix.back() == '/') prefix.pop_back();
    location.proxy_pass_host = std::move(host);
    location.proxy_pass_port = static_cast<uint16_t>(port);
    location.proxy_pass_prefix = std::move(prefix);
    location.proxy_pass_tls = tls;
    return true;
}

// SNI / verification name: a DNS name (letters, digits, '-', '.') or an
// IPv4 literal, at most 253 bytes.
bool is_valid_server_name(std::string_view name) {
    if (name.empty() || name.size() > 253 || name.front() == '.' || name.front() == '-') {
        return false;
    }
    return std::all_of(name.begin(), name.end(), [](unsigned char c) {
        return std::isalnum(c) || c == '-' || c == '.';
    });
}

// "<name> key=<ip|header:Name|jwt_sub> rate=<N>r/s burst=<M>"
void apply_limit_req_zone(Config& config, std::string_view args_text) {
    const auto args = split_ws(args_text);
    auto fail = [&](const std::string& message) {
        config_error(config.config_errors,
                     "limit_req_zone '" + std::string(args_text) + "': " + message);
    };
    if (args.size() < 3 || args.size() > 4 || !is_valid_zone_name(args[0])) {
        fail("expected <name> key=... rate=<N>r/s [burst=<M>]");
        return;
    }
    if (config.limit_req_zones.size() >= MAX_LIMIT_REQ_ZONES) {
        fail("too many zones");
        return;
    }
    LimitReqZone zone;
    zone.name = args[0];
    bool have_key = false;
    bool have_rate = false;
    for (size_t i = 1; i < args.size(); ++i) {
        const std::string_view arg = args[i];
        if (arg.starts_with("key=")) {
            const auto key = arg.substr(4);
            if (key == "ip") {
                zone.key = LimitReqKey::IP;
            } else if (key == "jwt_sub") {
                zone.key = LimitReqKey::JWT_SUB;
            } else if (key.starts_with("header:") && key.size() > 7 && key.size() <= 7 + 128) {
                zone.key = LimitReqKey::HEADER;
                zone.header_name = to_lower_copy(key.substr(7));
                if (!is_valid_zone_name(zone.header_name)) {
                    fail("invalid header name");
                    return;
                }
            } else {
                fail("unknown key");
                return;
            }
            have_key = true;
        } else if (arg.starts_with("rate=") && arg.ends_with("r/s")) {
            zone.rate = parse_double_range("limit_req_zone rate", arg.substr(5, arg.size() - 8),
                                           0.0, 1e6, 0.0);
            have_rate = zone.rate > 0.0;
        } else if (arg.starts_with("burst=")) {
            zone.burst = static_cast<double>(
                parse_int_range("limit_req_zone burst", arg.substr(6), 0, 1000000, -1));
            if (zone.burst < 0.0) {
                fail("invalid burst");
                return;
            }
        } else {
            fail("unknown argument '" + std::string(arg) + "'");
            return;
        }
    }
    if (!have_key || !have_rate) {
        fail("key= and a positive rate= are required");
        return;
    }
    for (const auto& existing : config.limit_req_zones) {
        if (existing.name == zone.name) {
            fail("duplicate zone");
            return;
        }
    }
    config.limit_req_zones.push_back(std::move(zone));
}

void apply_upstream(Config& config, std::string_view args_text) {
    const auto args = split_ws(args_text);
    auto fail = [&](const std::string& message) {
        config_error(config.config_errors, "upstream '" + std::string(args_text) +
                                           "': " + message);
    };
    if (args.empty() || !is_valid_zone_name(args.front())) {
        fail("invalid or missing name");
        return;
    }
    if (config.upstreams.size() >= 64) {
        fail("maximum number of upstream groups reached");
        return;
    }
    if (std::any_of(config.upstreams.begin(), config.upstreams.end(), [&](const auto& upstream) {
            return upstream.name == args.front();
        })) {
        fail("duplicate name");
        return;
    }

    UpstreamConfig upstream;
    upstream.name = args.front();
    for (size_t i = 1; i < args.size(); ++i) {
        const std::string_view arg(args[i]);
        if (arg.starts_with("algorithm=")) {
            const auto algorithm = arg.substr(10);
            if (algorithm != "round_robin" && algorithm != "least_connections" &&
                algorithm != "ewma" && algorithm != "consistent_hash") {
                fail("unsupported algorithm");
                return;
            }
            upstream.algorithm = algorithm;
        } else if (arg.starts_with("server=")) {
            const auto endpoint = arg.substr(7);
            const auto colon = endpoint.rfind(':');
            if (colon == std::string_view::npos || colon == 0 || colon + 1 >= endpoint.size()) {
                fail("server must be an IPv4 address and port");
                return;
            }
            in_addr address{};
            const std::string host(endpoint.substr(0, colon));
            if (inet_pton(AF_INET, host.c_str(), &address) != 1) {
                fail("server must use an IPv4 literal");
                return;
            }
            const auto port_text = endpoint.substr(colon + 1);
            int port = 0;
            const auto parsed = std::from_chars(port_text.data(),
                                                port_text.data() + port_text.size(), port);
            if (parsed.ec != std::errc{} || parsed.ptr != port_text.data() + port_text.size() ||
                port < 1 || port > 65535) {
                fail("server port must be between 1 and 65535");
                return;
            }
            if (upstream.servers.size() >= 128) {
                fail("maximum number of servers reached");
                return;
            }
            upstream.servers.emplace_back(endpoint);
        } else {
            fail("unknown argument '" + args[i] + "'");
            return;
        }
    }
    if (upstream.servers.empty()) {
        fail("at least one server is required");
        return;
    }
    config.upstreams.push_back(std::move(upstream));
}

bool parse_named_proxy_pass(std::string_view spec, LocationConfig& location) {
    constexpr std::string_view scheme = "http://";
    if (!spec.starts_with(scheme) || spec.size() > MAX_URL_LENGTH) return false;
    spec.remove_prefix(scheme.size());
    const auto slash = spec.find('/');
    const auto name = spec.substr(0, slash);
    if (!is_valid_zone_name(name) || name.contains(':')) return false;
    std::string prefix(slash == std::string_view::npos ? std::string_view{} : spec.substr(slash));
    for (const char c : prefix) {
        const auto u = static_cast<unsigned char>(c);
        if (u <= 0x20 || u == 0x7f || c == '?' || c == '#') return false;
    }
    if (prefix.contains("..")) return false;
    while (!prefix.empty() && prefix.back() == '/') prefix.pop_back();
    location.proxy_upstream = std::string(name);
    location.proxy_pass_prefix = std::move(prefix);
    location.proxy_pass_tls = false;
    return true;
}

void apply_location_directive(LocationConfig& location, const Directive& directive,
                              std::vector<std::string>& errors) {
    const auto args = split_ws(directive.args);
    const std::string where = "location " + location.pattern;
    // Every fatal error turns the location into "deny": fail closed.
    auto fail = [&](const std::string& message) {
        config_error(errors, message + " in " + where);
        location.deny_all = true;
    };

    const size_t errors_before = errors.size();
    if (apply_cors_directive(location.cors, directive, where, errors)) {
        if (errors.size() != errors_before) location.deny_all = true;
        return;
    }

    if (directive.key == "root") {
        if (!directive.args.empty()) location.root = directive.args;
    } else if (directive.key == "index_file" || directive.key == "index") {
        if (!directive.args.empty()) location.index_file = directive.args;
    } else if (directive.key == "redirect") {
        std::string url;
        int code = 302;
        if (args.size() >= 2) {
            code = parse_int_range("redirect", args[0], 300, 399, 0);
            url = args[1];
        } else if (args.size() == 1) {
            url = args[0];
        }
        if (url.empty() ||
            (code != 301 && code != 302 && code != 307 && code != 308)) {
            LOG_WARN("Invalid redirect in location " + location.pattern + ", ignored");
            return;
        }
        if (!is_safe_url(url)) {
            fail("redirect target contains control characters");
            return;
        }
        location.redirect_code = code;
        location.redirect_url = std::move(url);
    } else if (directive.key == "return") {
        if (args.size() != 2) {
            fail("return needs <301|302|303|307|308> <url>");
            return;
        }
        const int code = parse_int_range("return", args[0], 300, 399, 0);
        if (code != 301 && code != 302 && code != 303 && code != 307 && code != 308) {
            fail("return code must be 301, 302, 303, 307 or 308");
            return;
        }
        if (!is_safe_url(args[1])) {
            fail("return target contains control characters or whitespace");
            return;
        }
        location.redirect_code = code;
        location.redirect_url = args[1];
    } else if (directive.key == "rewrite") {
        if (location.rewrites.size() >= MAX_REWRITES) {
            fail("too many rewrite rules");
            return;
        }
        std::string error;
        if (auto rule = parse_rewrite(args, error)) {
            location.rewrites.push_back(std::move(*rule));
        } else {
            fail(error);
        }
    } else if (directive.key == "limit_rate" || directive.key == "limit_rate_after") {
        const long long max = directive.key == "limit_rate" ? MAX_LIMIT_RATE
                                                            : MAX_LIMIT_RATE_AFTER;
        const long long value = parse_ll_range(directive.key, directive.args, 0, max, -1);
        if (value < 0) {
            fail(directive.key + " must be between 0 and " + std::to_string(max));
            return;
        }
        if (directive.key == "limit_rate") location.limit_rate = static_cast<uint64_t>(value);
        else location.limit_rate_after = static_cast<uint64_t>(value);
    } else if (directive.key == "proxy_pass") {
        if (!parse_proxy_pass(directive.args, location) &&
            !parse_named_proxy_pass(directive.args, location)) {
            fail("invalid proxy_pass upstream '" + directive.args + "'");
        }
    } else if (directive.key == "auth_jwt" || directive.key == "microcache") {
        if (args.size() != 1 || (args[0] != "on" && args[0] != "off")) {
            fail(directive.key + " must be on or off");
        } else if (directive.key == "auth_jwt") {
            location.auth_jwt = args[0] == "on";
        } else {
            location.microcache = args[0] == "on";
        }
    } else if (directive.key == "proxy_connect_timeout" ||
               directive.key == "proxy_read_timeout") {
        const int value = parse_int_range(directive.key, directive.args, 1,
                                          MAX_PROXY_TIMEOUT_MS, -1);
        if (value < 0) {
            fail("invalid " + directive.key);
            return;
        }
        if (directive.key == "proxy_connect_timeout") location.proxy_connect_timeout_ms = value;
        else location.proxy_read_timeout_ms = value;
    } else if (directive.key == "proxy_ssl_verify") {
        if (directive.args == "on") {
            location.proxy_ssl_verify = true;
        } else if (directive.args == "off") {
            location.proxy_ssl_verify = false;
            LOG_WARN("proxy_ssl_verify off in location " + location.pattern +
                     ": upstream TLS certificates are NOT verified (insecure)");
        } else {
            fail("proxy_ssl_verify must be on or off");
        }
    } else if (directive.key == "proxy_ssl_ca") {
        if (args.size() != 1 || args[0].size() > MAX_URL_LENGTH ||
            access(args[0].c_str(), R_OK) != 0) {
            fail("proxy_ssl_ca must be one readable file");
            return;
        }
        location.proxy_ssl_ca = args[0];
    } else if (directive.key == "proxy_ssl_server_name") {
        if (args.size() != 1 || !is_valid_server_name(args[0])) {
            fail("invalid proxy_ssl_server_name '" + directive.args + "'");
            return;
        }
        location.proxy_ssl_server_name = args[0];
    } else if (directive.key == "limit_req") {
        const std::string_view spec = directive.args;
        if (!spec.starts_with("zone=") || !is_valid_zone_name(spec.substr(5))) {
            fail("invalid limit_req '" + directive.args + "'");
            return;
        }
        location.limit_req_zone = std::string(spec.substr(5));
    } else if (directive.key == "limit_conn") {
        const int value = parse_int_range(directive.key, directive.args, 0, 100000, -1);
        if (value < 0) {
            fail("limit_conn must be between 0 and 100000");
            return;
        }
        location.limit_conn = value;
    } else if (directive.key == "proxy_cache") {
        if (args.size() == 1 && (args[0] == "on" || args[0] == "off")) {
            location.proxy_cache = args[0] == "on";
        } else {
            fail("proxy_cache must be 'on' or 'off'");
        }
    } else if (directive.key == "deny") {
        if (args.empty() || args[0] == "true" || args[0] == "1") {
            location.deny_all = true;
        } else if (args[0] == "false" || args[0] == "0") {
            location.deny_all = false;
        } else if (auto rule = parse_ip_rule(args[0], false)) {
            location.ip_rules.push_back(*rule);
        } else {
            LOG_WARN("Invalid deny address '" + args[0] + "' in location " + location.pattern);
        }
    } else if (directive.key == "allow") {
        if (args.empty()) {
            LOG_WARN("allow without an address in location " + location.pattern);
        } else if (auto rule = parse_ip_rule(args[0], true)) {
            location.ip_rules.push_back(*rule);
        } else {
            LOG_WARN("Invalid allow address '" + args[0] + "' in location " + location.pattern);
        }
    } else if (directive.key == "basic_auth") {
        apply_basic_auth(location, directive.args);
    } else if (directive.key == "rate_limit") {
        if (args.size() < 2) {
            LOG_WARN("rate_limit needs <rps> <burst> in location " + location.pattern);
            return;
        }
        const double rps = parse_double_range("rate_limit rps", args[0], 0.0, 1e9, 0.0);
        const double burst = parse_double_range("rate_limit burst", args[1], 0.0, 1e9, 0.0);
        if (rps <= 0.0 || burst <= 0.0) {
            LOG_WARN("rate_limit disabled in location " + location.pattern +
                     ": rps and burst must both be positive");
            return;
        }
        location.rate_limit_rps = rps;
        location.rate_limit_burst = burst;
    } else if (directive.key == "try_files") {
        for (const auto& candidate : args) {
            if (location.try_files.size() >= MAX_TRY_FILES) break;
            location.try_files.push_back(candidate);
        }
    } else if (directive.key == "error_page") {
        if (args.size() < 2) {
            LOG_WARN("error_page needs <code> <path> in location " + location.pattern);
            return;
        }
        const int code = parse_int_range("error_page", args[0], 400, 599, 0);
        if (code == 0 || args[1].empty() || args[1].front() != '/') {
            LOG_WARN("Invalid error_page in location " + location.pattern + ", ignored");
            return;
        }
        location.error_pages.push_back(ErrorPage{code, args[1]});
    } else {
        LOG_WARN("Unknown location directive: " + directive.key);
    }
}

void apply_host_directive(VirtualHost& host, const Directive& directive,
                          std::vector<std::string>& errors) {
    if (apply_cors_directive(host.cors, directive, "host " + host.name, errors)) return;
    if (directive.key == "document_root") {
        if (!directive.args.empty()) host.document_root = directive.args;
    } else if (directive.key == "index_file" || directive.key == "index") {
        if (!directive.args.empty()) host.index_file = directive.args;
    } else if (directive.key == "server_name") {
        std::string normalized = directive.args;
        std::replace(normalized.begin(), normalized.end(), ',', ' ');
        for (const auto& name : split_ws(normalized)) {
            if (!is_valid_config_host_name(name)) {
                LOG_WARN("Ignoring invalid server_name: " + name);
                continue;
            }
            host.server_names.push_back(to_lower_copy(name));
        }
    } else if (directive.key == "ssl_certificate") {
        host.ssl_certificate = directive.args;
    } else if (directive.key == "ssl_certificate_key") {
        host.ssl_certificate_key = directive.args;
    } else if (directive.key == "default") {
        host.is_default = directive.args.empty() || directive.args == "true" ||
                          directive.args == "1";
    } else {
        LOG_WARN("Unknown host directive: " + directive.key);
    }
}

bool parse_location_header(const Directive& directive, LocationConfig& location) {
    std::string pattern = directive.args;
    if (directive.had_equals) {
        location.match_type = LocationMatch::EXACT;
    } else if (!pattern.empty() && pattern.front() == '~') {
        location.match_type = LocationMatch::REGEX;
        pattern = trim(std::string_view(pattern).substr(1));
    } else {
        location.match_type = LocationMatch::PREFIX;
    }

    if (pattern.empty() || pattern.size() > MAX_LOCATION_PATTERN_LENGTH) return false;
    if (location.match_type != LocationMatch::REGEX && pattern.front() != '/') return false;

    location.pattern = std::move(pattern);
    return true;
}

// Bookkeeping shared by a whole load_from_file() call so that "include"
// cycles and fan-out stay bounded.
struct ParseState {
    size_t files_parsed = 0;
    std::set<std::string> visited;
};

void parse_config_file(const std::string& path, Config& config, ParseState& state, size_t depth);

void parse_include(const std::string& pattern, Config& config, ParseState& state, size_t depth) {
    if (depth > MAX_INCLUDE_DEPTH) {
        LOG_WARN("Include depth limit reached, ignoring: " + pattern);
        return;
    }
    if (pattern.empty() || pattern.size() > MAX_INCLUDE_PATTERN_LENGTH) {
        LOG_WARN("Ignoring malformed include pattern");
        return;
    }

    glob_t matches{};
    // Configuration is parsed by one thread at a time (start-up or reload).
    const int rc = glob(pattern.c_str(), 0, nullptr, &matches);  // NOLINT(concurrency-mt-unsafe)
    if (rc == 0) {
        for (size_t i = 0; i < matches.gl_pathc; ++i) {
            if (state.files_parsed >= MAX_INCLUDE_FILES) {
                LOG_WARN("Include file limit reached, ignoring the rest of: " + pattern);
                break;
            }
            parse_config_file(matches.gl_pathv[i], config, state, depth);
        }
    } else if (rc != GLOB_NOMATCH) {
        LOG_WARN("Failed to expand include pattern: " + pattern);
    } else {
        LOG_WARN("Include pattern matched no files: " + pattern);
    }
    globfree(&matches);
}

void parse_config_file(const std::string& path, Config& config, ParseState& state, size_t depth) {
    if (depth > MAX_INCLUDE_DEPTH) {
        LOG_WARN("Include depth limit reached, ignoring: " + path);
        return;
    }
    if (state.files_parsed >= MAX_INCLUDE_FILES) {
        LOG_WARN("Include file limit reached, ignoring: " + path);
        return;
    }

    std::error_code ec;
    auto canonical = std::filesystem::weakly_canonical(path, ec);
    const std::string identity = ec ? path : canonical.string();
    if (!state.visited.insert(identity).second) {
        LOG_WARN("Config file included more than once, skipping: " + path);
        return;
    }

    std::ifstream file(path);
    if (!file.is_open()) {
        LOG_WARN("Config file not found, using defaults: " + path);
        return;
    }
    ++state.files_parsed;

    enum class Scope : std::uint8_t { TOP, HOST, LOCATION };
    Scope scope = Scope::TOP;
    size_t skip_depth = 0;
    bool host_valid = true;
    bool location_valid = true;
    VirtualHost host;
    LocationConfig location;
    size_t host_errors_start = 0;

    std::string line;
    size_t line_number = 0;
    while (std::getline(file, line)) {
        ++line_number;
        const auto trimmed = trim(line);
        if (trimmed.empty() || trimmed[0] == '#') continue;

        if (skip_depth > 0) {
            if (trimmed.back() == '{') ++skip_depth;
            else if (trimmed == "}") --skip_depth;
            continue;
        }

        if (trimmed == "}") {
            if (scope == Scope::LOCATION) {
                if (location_valid &&
                    !validate_cors(location.cors, "location " + location.pattern,
                                   config.config_errors)) {
                    location.deny_all = true;
                }
                if (!location_valid) {
                    // Already reported when the header was rejected.
                } else if (host.locations.size() >= MAX_LOCATIONS_PER_HOST) {
                    LOG_WARN("Too many locations in host " + host.name + ", ignoring extras");
                } else {
                    host.locations.push_back(std::move(location));
                }
                location = LocationConfig{};
                location_valid = true;
                scope = Scope::HOST;
            } else if (scope == Scope::HOST) {
                // An invalid host CORS policy is dropped: CORS off is the
                // restrictive default.
                if (!validate_cors(host.cors, "host " + host.name, config.config_errors) ||
                    config.config_errors.size() != host_errors_start) {
                    host.cors = CorsConfig{};
                }
                if (!host_valid) {
                    // Already reported when the header was rejected.
                } else if (config.virtual_hosts.size() >= MAX_VIRTUAL_HOSTS) {
                    LOG_WARN("Too many host blocks, ignoring " + host.name);
                } else {
                    config.virtual_hosts.push_back(std::move(host));
                }
                host = VirtualHost{};
                host_valid = true;
                scope = Scope::TOP;
            } else {
                LOG_WARN("Unexpected '}' in " + path + ":" + std::to_string(line_number));
            }
            continue;
        }

        const bool opens_block = trimmed.back() == '{';
        const auto header = opens_block
                                ? trim(std::string_view(trimmed).substr(0, trimmed.size() - 1))
                                : trimmed;
        const auto directive = split_directive(header);

        if (opens_block) {
            if (directive.key == "host" && scope == Scope::TOP) {
                host = VirtualHost{};
                host_errors_start = config.config_errors.size();
                host.document_root = config.document_root;
                host.index_file = config.index_file;
                host_valid = false;

                std::string names = directive.args;
                std::replace(names.begin(), names.end(), ',', ' ');
                for (const auto& name : split_ws(names)) {
                    if (!is_valid_config_host_name(name)) {
                        LOG_WARN("Ignoring invalid host name: " + name);
                        continue;
                    }
                    if (host.name.empty()) {
                        host.name = to_lower_copy(name);
                        host_valid = true;
                    } else {
                        host.server_names.push_back(to_lower_copy(name));
                    }
                }
                if (!host_valid) {
                    LOG_WARN("host block without a valid name in " + path + ":" +
                             std::to_string(line_number) + ", ignored");
                }
                scope = Scope::HOST;
            } else if (directive.key == "location" && scope == Scope::HOST) {
                location = LocationConfig{};
                location_valid = parse_location_header(directive, location);
                if (!location_valid) {
                    LOG_WARN("Invalid location header in " + path + ":" +
                             std::to_string(line_number) + ", ignored");
                }
                scope = Scope::LOCATION;
            } else {
                LOG_WARN("Unexpected block '" + directive.key + "' in " + path + ":" +
                         std::to_string(line_number) + ", skipped");
                skip_depth = 1;
            }
            continue;
        }

        if (scope == Scope::LOCATION) {
            apply_location_directive(location, directive, config.config_errors);
            continue;
        }
        if (scope == Scope::HOST) {
            apply_host_directive(host, directive, config.config_errors);
            continue;
        }

        if (directive.key == "upstream" && !directive.had_equals) {
            apply_upstream(config, directive.args);
            continue;
        }
        if (directive.key == "limit_req_zone" && !directive.had_equals) {
            apply_limit_req_zone(config, directive.args);
            continue;
        }
        if (directive.key == "include") {
            parse_include(directive.args, config, state, depth + 1);
            continue;
        }

        // Legacy flat syntax: strictly "key = value", unknown keys ignored.
        const auto eq_pos = trimmed.find('=');
        if (eq_pos == std::string::npos) continue;
        const auto key = trim(std::string_view(trimmed).substr(0, eq_pos));
        const auto value = trim(std::string_view(trimmed).substr(eq_pos + 1));
        apply_flat_key(config, key, value);
    }

    if (scope != Scope::TOP || skip_depth > 0) {
        LOG_WARN("Unterminated block at end of " + path);
    }
}

} // namespace

Config Config::load_from_file(const std::string& path) {
    Config config = defaults();

    ParseState state;
    parse_config_file(path, config, state, 0);

    for (const auto& algorithm : config.compression_algorithms) {
        if (algorithm != "zstd" && algorithm != "br" && algorithm != "gzip") {
            config_error(config.config_errors, "unsupported compression algorithm '" +
                                                   algorithm + "'");
            config.compression_enabled = false;
            break;
        }
    }
    if (config.compression_enabled && config.compression_algorithms.empty()) {
        config_error(config.config_errors, "compression_enabled requires at least one algorithm");
        config.compression_enabled = false;
    }

    bool jwt_configuration_valid = true;
    if (config.jwt_algorithms.empty()) {
        config_error(config.config_errors, "jwt_algorithms must not be empty");
        jwt_configuration_valid = false;
    }
    for (const auto& algorithm : config.jwt_algorithms) {
        if (algorithm != "HS256" && algorithm != "RS256" && algorithm != "ES256") {
            config_error(config.config_errors, "unsupported JWT algorithm '" + algorithm + "'");
            jwt_configuration_valid = false;
            break;
        }
    }
    if (config.jwt_secret.size() > 4096 || config.jwt_issuer.size() > 256 ||
        config.jwt_audience.size() > 256 || config.jwt_public_key_path.size() > 4096 ||
        config.jwt_public_key_pem.size() > (1U << 20)) {
        config_error(config.config_errors, "JWT configuration value exceeds its size limit");
        jwt_configuration_valid = false;
    }
    if (!config.jwt_public_key_path.empty() && !config.jwt_public_key_pem.empty()) {
        config_error(config.config_errors, "configure either jwt_public_key or jwt_public_key_pem");
        jwt_configuration_valid = false;
    } else if (!config.jwt_public_key_path.empty() &&
               config.jwt_public_key_path.size() <= 4096) {
        std::ifstream key_file(config.jwt_public_key_path, std::ios::binary);
        if (!key_file.is_open()) {
            config_error(config.config_errors, "jwt_public_key is not readable: " +
                                                   config.jwt_public_key_path);
            jwt_configuration_valid = false;
        } else {
            std::string key_contents((1U << 20) + 1, '\0');
            key_file.read(key_contents.data(), static_cast<std::streamsize>(key_contents.size()));
            const auto bytes_read = static_cast<size_t>(key_file.gcount());
            key_contents.resize(bytes_read);
            if (bytes_read > (1U << 20) ||
                !key_contents.contains("-----BEGIN ")) {
                config.jwt_public_key_pem.clear();
                config_error(config.config_errors, "jwt_public_key is not a valid PEM file");
                jwt_configuration_valid = false;
            } else {
                config.jwt_public_key_pem = std::move(key_contents);
            }
        }
    } else if (!config.jwt_public_key_pem.empty() &&
               !config.jwt_public_key_pem.contains("-----BEGIN ")) {
        config_error(config.config_errors, "jwt_public_key_pem is not a PEM key");
        jwt_configuration_valid = false;
    }
    if (!config.jwt_secret.empty() && config.jwt_secret.size() < 16) {
        config_error(config.config_errors, "jwt_secret must contain at least 16 bytes");
        jwt_configuration_valid = false;
    }

    // Exactly one host must be reachable for a non-matching authority.
    if (!config.virtual_hosts.empty()) {
        auto default_it = std::find_if(config.virtual_hosts.begin(), config.virtual_hosts.end(),
                                       [](const VirtualHost& host) { return host.is_default; });
        if (default_it == config.virtual_hosts.end()) {
            config.virtual_hosts.front().is_default = true;
        }
    }

    // Admin API: fail closed. A bad address or a missing/weak token keeps
    // the API disabled and is reported as a configuration error.
    if (!config.admin_listen.empty()) {
        if (!parse_admin_listen(config.admin_listen)) {
            config.config_errors.push_back("admin_listen must be a loopback address or "
                                           "unix:/path, got '" + config.admin_listen + "'");
            config.admin_listen.clear();
        } else if (config.admin_token.size() < ADMIN_TOKEN_MIN_LENGTH ||
                   config.admin_token.size() > ADMIN_TOKEN_MAX_LENGTH) {
            config.config_errors.emplace_back("admin_token (16..256 bytes) is required when "
                                           "admin_listen is set");
            config.admin_listen.clear();
        }
    }

    // mTLS without a CA cannot verify anyone: fail closed.
    if (config.mtls_enabled && config.mtls_ca_cert.empty()) {
        config.config_errors.emplace_back("mtls_enabled requires mtls_ca_cert");
    }

    // A location referring to an unknown zone fails closed.
    for (auto& host : config.virtual_hosts) {
        for (auto& location : host.locations) {
            if (location.auth_jwt &&
                (config.jwt_secret.empty() && config.jwt_public_key_pem.empty())) {
                config_error(config.config_errors, "auth_jwt requires jwt_secret or a public key "
                                                   "in location " + location.pattern);
                location.deny_all = true;
            } else if (location.auth_jwt && !jwt_configuration_valid) {
                config_error(config.config_errors, "auth_jwt has invalid JWT settings in location " +
                                                   location.pattern);
                location.deny_all = true;
            }
            if (!location.proxy_upstream.empty()) {
                const bool known = std::any_of(
                    config.upstreams.begin(), config.upstreams.end(), [&](const auto& upstream) {
                        return upstream.name == location.proxy_upstream;
                    });
                if (!known) {
                    config_error(config.config_errors, "proxy_pass refers to unknown upstream '" +
                                                           location.proxy_upstream + "' in location " +
                                                           location.pattern);
                    location.deny_all = true;
                }
            }
            if (location.limit_req_zone.empty()) continue;
            const bool known = std::any_of(
                config.limit_req_zones.begin(), config.limit_req_zones.end(),
                [&](const LimitReqZone& zone) { return zone.name == location.limit_req_zone; });
            if (!known) {
                config_error(config.config_errors, "limit_req refers to unknown zone '" +
                                                       location.limit_req_zone +
                                                       "' in location " + location.pattern);
                location.deny_all = true;
            }
        }
    }

    return config;
}

std::string build_alt_svc_value(const Config& config) {
    if (!config.tls_enabled || !config.http3_enabled || !config.http3_alt_svc) return {};
    const unsigned port = config.http3_port != 0 ? config.http3_port : config.port;
    return "h3=\":" + std::to_string(port) + "\"; ma=" +
           std::to_string(config.http3_alt_svc_max_age);
}

} // namespace js
