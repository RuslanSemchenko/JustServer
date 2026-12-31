// Parsing and validation of single configuration values.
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

// Range-checked integer parsing for configuration values. A malformed or
// out-of-range value never throws and never wraps: the default is kept and the
// operator is told about it.
int parse_int_range(std::string_view key, std::string_view value,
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
long long parse_ll_range(std::string_view key, std::string_view value,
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
double parse_double_range(std::string_view key, std::string_view value,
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

std::string trim(std::string_view sv) {
    auto start = sv.find_first_not_of(" \t\r\n");
    if (start == std::string_view::npos) return {};
    auto end = sv.find_last_not_of(" \t\r\n");
    return std::string(sv.substr(start, end - start + 1));
}

std::vector<std::string> split_list(std::string_view value) {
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

void set_config_bool(Config& config, std::string_view key, std::string_view value,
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

void config_error(std::vector<std::string>& errors, const std::string& message) {
    LOG_ERROR("Config error: " + message);
    errors.push_back(message);
}

} // namespace config_detail

} // namespace js
