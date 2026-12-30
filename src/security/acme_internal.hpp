#pragma once

// Internal helpers shared by the ACME client translation units
// (acme_client.cpp, acme_jose.cpp, acme_protocol.cpp). Not a public API.

#include "net/http_client.hpp"

#include <algorithm>
#include <charconv>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <variant>
#include <vector>

namespace js {
namespace acme_detail {

struct Json {
    using Object = std::unordered_map<std::string, Json>;
    using Array = std::vector<Json>;
    std::variant<std::nullptr_t, bool, int64_t, std::string, Array, Object> value = nullptr;

    const Json* get(std::string_view key) const {
        const auto* object = std::get_if<Object>(&value);
        if (!object) return nullptr;
        auto it = object->find(std::string(key));
        return it == object->end() ? nullptr : &it->second;
    }

    std::string string() const {
        if (const auto* result = std::get_if<std::string>(&value)) return *result;
        return {};
    }

    const Array* array() const { return std::get_if<Array>(&value); }
};

class JsonParser {
public:
    explicit JsonParser(std::string_view input) : input_(input) {}

    std::optional<Json> parse() {
        skip_space();
        auto result = parse_value(0);
        skip_space();
        if (!result || position_ != input_.size()) return std::nullopt;
        return result;
    }

private:
    void skip_space() {
        while (position_ < input_.size() &&
               (input_[position_] == ' ' || input_[position_] == '\t' ||
                input_[position_] == '\r' || input_[position_] == '\n')) {
            ++position_;
        }
    }

    bool consume(std::string_view token) {
        if (input_.substr(position_, token.size()) != token) return false;
        position_ += token.size();
        return true;
    }

    static void append_utf8(std::string& out, uint32_t cp) {
        if (cp <= 0x7f) {
            out += static_cast<char>(cp);
        } else if (cp <= 0x7ff) {
            out += static_cast<char>(0xc0 | (cp >> 6));
            out += static_cast<char>(0x80 | (cp & 0x3f));
        } else if (cp <= 0xffff) {
            out += static_cast<char>(0xe0 | (cp >> 12));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
            out += static_cast<char>(0x80 | (cp & 0x3f));
        } else {
            out += static_cast<char>(0xf0 | (cp >> 18));
            out += static_cast<char>(0x80 | ((cp >> 12) & 0x3f));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
            out += static_cast<char>(0x80 | (cp & 0x3f));
        }
    }

    bool hex4(uint32_t& result) {
        if (input_.size() - position_ < 4) return false;
        result = 0;
        for (size_t i = 0; i < 4; ++i) {
            char ch = input_[position_++];
            unsigned value;
            if (ch >= '0' && ch <= '9') value = static_cast<unsigned>(ch - '0');
            else if (ch >= 'a' && ch <= 'f') value = static_cast<unsigned>(ch - 'a' + 10);
            else if (ch >= 'A' && ch <= 'F') value = static_cast<unsigned>(ch - 'A' + 10);
            else return false;
            result = (result << 4) | value;
        }
        return true;
    }

    std::optional<std::string> parse_string() {
        if (position_ >= input_.size() || input_[position_] != '"') return std::nullopt;
        ++position_;
        std::string result;
        while (position_ < input_.size()) {
            unsigned char ch = static_cast<unsigned char>(input_[position_++]);
            if (ch == '"') return result;
            if (ch < 0x20) return std::nullopt;
            if (ch != '\\') {
                result += static_cast<char>(ch);
                continue;
            }
            if (position_ >= input_.size()) return std::nullopt;
            char escape = input_[position_++];
            switch (escape) {
                case '"': result += '"'; break;
                case '\\': result += '\\'; break;
                case '/': result += '/'; break;
                case 'b': result += '\b'; break;
                case 'f': result += '\f'; break;
                case 'n': result += '\n'; break;
                case 'r': result += '\r'; break;
                case 't': result += '\t'; break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!hex4(cp)) return std::nullopt;
                    if (cp >= 0xd800 && cp <= 0xdbff) {
                        if (!consume("\\u")) return std::nullopt;
                        uint32_t low = 0;
                        if (!hex4(low) || low < 0xdc00 || low > 0xdfff) return std::nullopt;
                        cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                    } else if (cp >= 0xdc00 && cp <= 0xdfff) {
                        return std::nullopt;
                    }
                    append_utf8(result, cp);
                    break;
                }
                default: return std::nullopt;
            }
        }
        return std::nullopt;
    }

    std::optional<Json> parse_value(size_t depth) {
        if (depth > 64 || position_ >= input_.size()) return std::nullopt;
        skip_space();
        if (position_ >= input_.size()) return std::nullopt;
        char ch = input_[position_];
        if (ch == '"') {
            auto string = parse_string();
            if (!string) return std::nullopt;
            Json result;
            result.value = std::move(*string);
            return result;
        }
        if (consume("true")) { Json result; result.value = true; return result; }
        if (consume("false")) { Json result; result.value = false; return result; }
        if (consume("null")) return Json{};
        if (ch == '[') {
            ++position_;
            Json::Array array;
            skip_space();
            if (position_ < input_.size() && input_[position_] == ']') {
                ++position_;
                Json result;
                result.value = std::move(array);
                return result;
            }
            while (array.size() < 10000) {
                auto item = parse_value(depth + 1);
                if (!item) return std::nullopt;
                array.push_back(std::move(*item));
                skip_space();
                if (position_ < input_.size() && input_[position_] == ']') {
                    ++position_;
                    Json result;
                    result.value = std::move(array);
                    return result;
                }
                if (position_ >= input_.size() || input_[position_] != ',') return std::nullopt;
                ++position_;
            }
            return std::nullopt;
        }
        if (ch == '{') {
            ++position_;
            Json::Object object;
            skip_space();
            if (position_ < input_.size() && input_[position_] == '}') {
                ++position_;
                Json result;
                result.value = std::move(object);
                return result;
            }
            while (object.size() < 10000) {
                auto key = parse_string();
                if (!key) return std::nullopt;
                skip_space();
                if (position_ >= input_.size() || input_[position_] != ':') return std::nullopt;
                ++position_;
                auto value = parse_value(depth + 1);
                if (!value || !object.emplace(std::move(*key), std::move(*value)).second)
                    return std::nullopt;
                skip_space();
                if (position_ < input_.size() && input_[position_] == '}') {
                    ++position_;
                    Json result;
                    result.value = std::move(object);
                    return result;
                }
                if (position_ >= input_.size() || input_[position_] != ',') return std::nullopt;
                ++position_;
                skip_space();
            }
            return std::nullopt;
        }
        size_t start = position_;
        if (ch == '-') ++position_;
        if (position_ >= input_.size() || !std::isdigit(static_cast<unsigned char>(input_[position_])))
            return std::nullopt;
        if (input_[position_] == '0') {
            ++position_;
        } else {
            while (position_ < input_.size() &&
                   std::isdigit(static_cast<unsigned char>(input_[position_]))) ++position_;
        }
        if (position_ < input_.size() &&
            (input_[position_] == '.' || input_[position_] == 'e' || input_[position_] == 'E')) {
            return std::nullopt;
        }
        int64_t number = 0;
        auto [end, ec] = std::from_chars(input_.data() + start, input_.data() + position_, number);
        if (ec != std::errc{} || end != input_.data() + position_) return std::nullopt;
        Json result;
        result.value = number;
        return result;
    }

    std::string_view input_;
    size_t position_ = 0;
};

// Transport policy for every ACME URL. The protocol carries the account
// credentials, the authorization tokens and the issued certificate, so a
// plaintext endpoint must never be contacted. The single exception is a
// loopback origin, which exists only so that a local test harness can run
// without TLS; a real server configuration always names a remote host.
inline bool loopback_http_url(std::string_view url) {
    constexpr std::string_view prefixes[] = {"http://127.0.0.1", "http://localhost"};
    return std::ranges::any_of(prefixes, [url](std::string_view prefix) {
        if (!url.starts_with(prefix)) return false;
        // The authority must end here, otherwise "http://localhost.evil.test"
        // would pass as loopback.
        const auto rest = url.substr(prefix.size());
        return rest.empty() || rest.front() == '/' || rest.front() == ':' ||
               rest.front() == '?' || rest.front() == '#';
    });
}

inline bool secure_acme_url(std::string_view url) {
    if (url.starts_with("https://")) return url.size() > std::string_view("https://").size();
    return loopback_http_url(url);
}

// Defined in acme_jose.cpp
std::string json_string(std::string_view value);
std::string encode_base64url(std::string_view data);
std::optional<std::string> base64url_digest(std::string_view data);

// Defined in acme_protocol.cpp
bool successful_status(const HttpClientResponse& response);
std::string acme_error(const HttpClientResponse& response);
std::chrono::seconds retry_after(const HttpClientResponse& response,
                                 std::chrono::seconds fallback);
void sleep_before_poll(const HttpClientResponse& response,
                       std::chrono::seconds fallback,
                       std::chrono::steady_clock::time_point deadline);
std::optional<std::string> absolute_url(std::string_view base, std::string_view reference);

} // namespace acme_detail
} // namespace js
