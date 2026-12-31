#pragma once

// Shared by the translation units that implement js::Config loading. Not installed.

#include "core/config.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace js::config_detail {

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

int parse_int_range(std::string_view key, std::string_view value,
                           int min_value, int max_value, int fallback);
long long parse_ll_range(std::string_view key, std::string_view value,
                                long long min_value, long long max_value,
                                long long fallback);
double parse_double_range(std::string_view key, std::string_view value,
                                 double min_value, double max_value, double fallback);
std::string trim(std::string_view sv);
std::vector<std::string> split_list(std::string_view value);
void set_config_bool(Config& config, std::string_view key, std::string_view value,
                            bool& target);
Directive split_directive(std::string_view line);
std::vector<std::string> split_ws(std::string_view value);
std::string to_lower_copy(std::string_view value);
bool is_valid_config_host_name(std::string_view name);
std::optional<IpRule> parse_ip_rule(std::string_view spec, bool allow);
void config_error(std::vector<std::string>& errors, const std::string& message);
void apply_basic_auth(LocationConfig& location, const std::string& args);
bool is_safe_url(std::string_view url);
bool is_header_token(std::string_view value);
bool is_valid_origin(std::string_view origin);
bool apply_cors_directive(CorsConfig& cors, const Directive& directive,
                          const std::string& where, std::vector<std::string>& errors);
bool validate_cors(const CorsConfig& cors, const std::string& where,
                   std::vector<std::string>& errors);
std::optional<RewriteRule> parse_rewrite(const std::vector<std::string>& args,
                                         std::string& error);
bool is_valid_zone_name(std::string_view name);
bool parse_proxy_pass(std::string_view spec, LocationConfig& location);
bool is_valid_server_name(std::string_view name);
void apply_limit_req_zone(Config& config, std::string_view args_text);
void apply_upstream(Config& config, std::string_view args_text);
bool parse_named_proxy_pass(std::string_view spec, LocationConfig& location);
void apply_location_directive(LocationConfig& location, const Directive& directive,
                              std::vector<std::string>& errors);
void apply_host_directive(VirtualHost& host, const Directive& directive,
                          std::vector<std::string>& errors);
bool parse_location_header(const Directive& directive, LocationConfig& location);
// One top-level "key = value" pair; unknown keys are ignored.
void apply_flat_key(Config& config, const std::string& key, const std::string& value);

} // namespace js::config_detail
