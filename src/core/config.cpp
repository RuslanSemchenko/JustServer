// Loading a configuration file: includes, blocks and cross-checks.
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

namespace {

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

Config Config::defaults() {
    return Config{};
}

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
