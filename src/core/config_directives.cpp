// Directives inside host, location, upstream and limit_req_zone.
#include "config_internal.hpp"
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

using namespace config_detail;

namespace config_detail {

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

} // namespace config_detail

} // namespace js
