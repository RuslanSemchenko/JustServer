#include "core/config.hpp"
#include "core/logger.hpp"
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
        !(parsed >= min_value && parsed <= max_value)) {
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

Config Config::defaults() {
    return Config{};
}

// Apply one top-level "key = value" pair. Unknown keys are ignored so that a
// configuration written for a newer build still loads.
static void apply_flat_key(Config& config, const std::string& key, const std::string& value) {
    if (key == "bind_address") config.bind_address = value;
    else if (key == "port")
        config.port = static_cast<uint16_t>(parse_int_range(key, value, 1, 65535, config.port));
    else if (key == "backlog")
        config.backlog = parse_int_range(key, value, 1, 65535, config.backlog);
    else if (key == "worker_threads")
        config.worker_threads = parse_int_range(key, value, 1, 4096, config.worker_threads);
    else if (key == "tls_cert") config.tls_cert_path = value;
    else if (key == "tls_key") config.tls_key_path = value;
    else if (key == "tls_enabled") config.tls_enabled = (value == "true" || value == "1");
    else if (key == "http3_enabled") config.http3_enabled = (value == "true" || value == "1");
    else if (key == "http3_port")
        config.http3_port = static_cast<uint16_t>(
            parse_int_range(key, value, 0, 65535, config.http3_port));
    else if (key == "acme_enabled") config.acme_enabled = (value == "true" || value == "1");
    else if (key == "acme_email") config.acme_email = value;
    else if (key == "acme_domains") config.acme_domains = split_list(value);
    else if (key == "acme_storage") config.acme_storage_path = value;
    else if (key == "acme_use_staging") config.acme_use_staging = (value == "true" || value == "1");
    else if (key == "acme_directory_url") config.acme_directory_url = value;
    else if (key == "max_connections_per_ip")
        config.max_connections_per_ip =
            parse_int_range(key, value, 1, 1000000, config.max_connections_per_ip);
    else if (key == "header_read_timeout_ms")
        config.header_read_timeout_ms =
            parse_int_range(key, value, 1, 3600000, config.header_read_timeout_ms);
    else if (key == "request_body_timeout_ms")
        config.request_body_timeout_ms =
            parse_int_range(key, value, 1, 3600000, config.request_body_timeout_ms);
    else if (key == "max_request_size")
        config.max_request_size = static_cast<size_t>(parse_ll_range(
            key, value, 1, 1LL << 32, static_cast<long long>(config.max_request_size)));
    else if (key == "document_root") config.document_root = value;
    else if (key == "index_file") config.index_file = value;
    else if (key == "chroot_enabled") config.chroot_enabled = (value == "true" || value == "1");
    else if (key == "fastcgi_socket") config.fastcgi_socket = value;
    else if (key == "fastcgi_enabled") config.fastcgi_enabled = (value == "true" || value == "1");
    else if (key == "waf_enabled") config.waf_enabled = (value == "true" || value == "1");
    else if (key == "waf_body_inspection_limit")
        config.waf_body_inspection_limit = static_cast<size_t>(parse_ll_range(
            key, value, 0, 1LL << 32,
            static_cast<long long>(config.waf_body_inspection_limit)));
    else if (key == "antibot_geoip_enabled") config.geoip_enabled = (value == "true" || value == "1");
    else if (key == "antibot_geoip_database") config.geoip_database_path = value;
    else if (key == "antibot_blocked_countries") config.geoip_blocked_countries = split_list(value);
    else if (key == "wasm_enabled") config.wasm_enabled = (value == "true" || value == "1");
    else if (key == "wasm_plugin_dir") config.wasm_plugin_dir = value;
    else if (key == "wasm_max_memory_mb")
        config.wasm_max_memory_bytes = static_cast<size_t>(
            parse_ll_range(key, value, 1, 4096,
                           static_cast<long long>(config.wasm_max_memory_bytes /
                                                  (1024 * 1024)))) * 1024 * 1024;
    else if (key == "wasm_timeout_ms")
        config.wasm_execution_timeout_ms =
            parse_int_range(key, value, 1, 600000, config.wasm_execution_timeout_ms);
    else if (key == "log_level") config.log_level = value;
    // Access log
    else if (key == "access_log_enabled") config.access_log_enabled = (value == "true" || value == "1");
    else if (key == "access_log_path") config.access_log_path = value;
    else if (key == "access_log_format") {
        if (value == "combined" || value == "json") {
            config.access_log_format = value;
        } else {
            LOG_WARN("Unknown access_log_format '" + value + "', using combined");
            config.access_log_format = "combined";
        }
    }
    else if (key == "access_log_max_size_mb")
        config.access_log_max_size_mb = parse_int_range(key, value, 0, 1024 * 1024,
                                                        config.access_log_max_size_mb);
    else if (key == "access_log_keep")
        config.access_log_keep = parse_int_range(key, value, 0, 1000, config.access_log_keep);
    // Graceful shutdown
    else if (key == "shutdown_grace_period_ms")
        config.shutdown_grace_period_ms = parse_int_range(key, value, 0, 600000,
                                                          config.shutdown_grace_period_ms);
    // Health endpoints
    else if (key == "health_endpoints_enabled")
        config.health_endpoints_enabled = (value == "true" || value == "1");
    // Rate limiting
    else if (key == "rate_limit_rps")
        config.rate_limit_rps =
            parse_double_range(key, value, 0.0, 1e9, config.rate_limit_rps);
    else if (key == "rate_limit_burst")
        config.rate_limit_burst =
            parse_double_range(key, value, 0.0, 1e9, config.rate_limit_burst);
    // Global limits
    else if (key == "max_total_connections")
        config.max_total_connections =
            parse_int_range(key, value, 1, 10000000, config.max_total_connections);
    else if (key == "max_memory_bytes")
        config.max_memory_bytes = static_cast<size_t>(parse_ll_range(
            key, value, 0, 1LL << 42, static_cast<long long>(config.max_memory_bytes)));
    else if (key == "max_open_files")
        config.max_open_files = parse_int_range(key, value, 0, 10000000, config.max_open_files);
    // Privilege dropping
    else if (key == "drop_uid")
        config.drop_uid = parse_int_range(key, value, -1, 0x7ffffffe, config.drop_uid);
    else if (key == "drop_gid")
        config.drop_gid = parse_int_range(key, value, -1, 0x7ffffffe, config.drop_gid);
    // Metrics access
    else if (key == "metrics_localhost_only") config.metrics_localhost_only = (value == "true" || value == "1");
    // Server header
    else if (key == "server_header") config.server_header = value;
    // Security headers
    else if (key == "security_headers_enabled") config.security_headers.enabled = (value == "true" || value == "1");
    else if (key == "csp_enabled") config.security_headers.csp_enabled = (value == "true" || value == "1");
    else if (key == "csp_value") config.security_headers.csp_value = value;
    else if (key == "hsts_enabled") config.security_headers.hsts_enabled = (value == "true" || value == "1");
    else if (key == "hsts_value") config.security_headers.hsts_value = value;
    else if (key == "xcto_enabled") config.security_headers.xcto_enabled = (value == "true" || value == "1");
    else if (key == "xxss_enabled") config.security_headers.xxss_enabled = (value == "true" || value == "1");
    else if (key == "xfo_enabled") config.security_headers.xfo_enabled = (value == "true" || value == "1");
    else if (key == "xfo_value") config.security_headers.xfo_value = value;
    else if (key == "referrer_policy_enabled") config.security_headers.referrer_policy_enabled = (value == "true" || value == "1");
    else if (key == "referrer_policy_value") config.security_headers.referrer_policy_value = value;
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
    rule.ipv6 = address_text.find(':') != std::string::npos;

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

void apply_location_directive(LocationConfig& location, const Directive& directive) {
    const auto args = split_ws(directive.args);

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
        location.redirect_code = code;
        location.redirect_url = std::move(url);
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

void apply_host_directive(VirtualHost& host, const Directive& directive) {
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
    const int rc = glob(pattern.c_str(), 0, nullptr, &matches);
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

    enum class Scope { TOP, HOST, LOCATION };
    Scope scope = Scope::TOP;
    size_t skip_depth = 0;
    bool host_valid = true;
    bool location_valid = true;
    VirtualHost host;
    LocationConfig location;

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
            apply_location_directive(location, directive);
            continue;
        }
        if (scope == Scope::HOST) {
            apply_host_directive(host, directive);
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

    // Exactly one host must be reachable for a non-matching authority.
    if (!config.virtual_hosts.empty()) {
        auto default_it = std::find_if(config.virtual_hosts.begin(), config.virtual_hosts.end(),
                                       [](const VirtualHost& host) { return host.is_default; });
        if (default_it == config.virtual_hosts.end()) {
            config.virtual_hosts.front().is_default = true;
        }
    }

    return config;
}

} // namespace js
