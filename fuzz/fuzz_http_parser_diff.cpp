// Differential fuzz target for the HTTP/1.1 parser.
// The input is parsed by js::HttpParser and by a small, strict reference parser
// that lives in this file (no external dependencies). Invariant: whenever our
// parser reports COMPLETE, the reference parser must accept the same request and
// agree on method, path and body. The reference follows the strict rules of
// RFC 9112: tchar-only method/header names, single SP in the request line,
// digits-only Content-Length, Transfer-Encoding exactly "chunked", TE+CL
// rejected, strict chunk framing (hex size, CRLF after data, trailer section).
// Run: ./fuzz_http_parser_diff -max_len=8192

#include "http/http_parser.hpp"
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace {

constexpr size_t MAX_HEADER_SECTION_SIZE = 16 * 1024;

struct RefRequest {
    std::string method;
    std::string path;
    std::string body;
};

bool is_tchar(unsigned char c) {
    if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) return true;
    switch (c) {
        case '!': case '#': case '$': case '%': case '&': case '\'': case '*': case '+':
        case '-': case '.': case '^': case '_': case '`': case '|': case '~':
            return true;
        default:
            return false;
    }
}

bool is_token(std::string_view s) {
    if (s.empty()) return false;
    for (char ch : s) {
        if (!is_tchar(static_cast<unsigned char>(ch))) return false;
    }
    return true;
}

// Field value: VCHAR / obs-text / SP / HTAB, no other control characters.
bool is_field_value(std::string_view s) {
    for (char ch : s) {
        auto c = static_cast<unsigned char>(ch);
        if (c == '\t' || c == ' ') continue;
        if (c < 0x21 || c == 0x7F) return false;
    }
    return true;
}

// Request target: visible ASCII only, non-empty.
bool is_target(std::string_view s) {
    if (s.empty()) return false;
    for (char ch : s) {
        auto c = static_cast<unsigned char>(ch);
        if (c < 0x21 || c > 0x7E) return false;
    }
    return true;
}

std::string lower(std::string_view s) {
    std::string out(s);
    for (auto& ch : out) {
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    }
    return out;
}

std::string_view trim_ows(std::string_view v) {
    while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
    while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.remove_suffix(1);
    return v;
}

// Digits only, bounded so that no overflow can happen.
std::optional<size_t> parse_decimal(std::string_view s) {
    if (s.empty() || s.size() > 15) return std::nullopt;
    size_t v = 0;
    for (char ch : s) {
        if (ch < '0' || ch > '9') return std::nullopt;
        v = v * 10 + static_cast<size_t>(ch - '0');
    }
    return v;
}

std::optional<size_t> parse_hex(std::string_view s) {
    if (s.empty() || s.size() > 16) return std::nullopt;
    size_t v = 0;
    for (char ch : s) {
        unsigned d;
        if (ch >= '0' && ch <= '9') d = static_cast<unsigned>(ch - '0');
        else if (ch >= 'a' && ch <= 'f') d = static_cast<unsigned>(ch - 'a' + 10);
        else if (ch >= 'A' && ch <= 'F') d = static_cast<unsigned>(ch - 'A' + 10);
        else return std::nullopt;
        v = v * 16 + d;
    }
    return v;
}

// Returns the parsed request, or std::nullopt if the input is invalid or incomplete.
std::optional<RefRequest> reference_parse(std::string_view in) {
    auto header_end = in.find("\r\n\r\n");
    if (header_end == std::string_view::npos || header_end > MAX_HEADER_SECTION_SIZE) {
        return std::nullopt;
    }
    std::string_view head = in.substr(0, header_end);
    std::string_view rest = in.substr(header_end + 4);

    // Request line: method SP target SP version
    auto line_end = head.find("\r\n");
    std::string_view line = head.substr(0, line_end);
    auto sp1 = line.find(' ');
    if (sp1 == std::string_view::npos) return std::nullopt;
    auto sp2 = line.find(' ', sp1 + 1);
    if (sp2 == std::string_view::npos) return std::nullopt;
    std::string_view method = line.substr(0, sp1);
    std::string_view target = line.substr(sp1 + 1, sp2 - sp1 - 1);
    std::string_view version = line.substr(sp2 + 1);
    if (!is_token(method) || !is_target(target)) return std::nullopt;
    if (version != "HTTP/1.0" && version != "HTTP/1.1") return std::nullopt;

    RefRequest req;
    req.method = std::string(method);
    req.path = std::string(target.substr(0, target.find('?')));

    // Header fields
    std::optional<size_t> content_length;
    bool chunked = false;
    std::string_view fields = (line_end == std::string_view::npos)
                                  ? std::string_view{}
                                  : head.substr(line_end + 2);
    while (!fields.empty()) {
        auto e = fields.find("\r\n");
        std::string_view f = fields.substr(0, e);
        fields = (e == std::string_view::npos) ? std::string_view{} : fields.substr(e + 2);

        auto colon = f.find(':');
        if (colon == std::string_view::npos) return std::nullopt;
        std::string_view name = f.substr(0, colon);
        std::string_view value = f.substr(colon + 1);
        if (!is_token(name) || !is_field_value(value)) return std::nullopt;
        value = trim_ows(value);

        auto lname = lower(name);
        if (lname == "content-length") {
            if (content_length) return std::nullopt;  // duplicate
            content_length = parse_decimal(value);
            if (!content_length) return std::nullopt;
        } else if (lname == "transfer-encoding") {
            if (chunked || lower(value) != "chunked") return std::nullopt;
            chunked = true;
        }
    }
    if (chunked && content_length) return std::nullopt;  // TE + CL: smuggling vector

    if (!chunked) {
        size_t len = content_length.value_or(0);
        if (rest.size() < len) return std::nullopt;
        req.body = std::string(rest.substr(0, len));
        return req;
    }

    // Chunked body
    for (;;) {
        auto e = rest.find("\r\n");
        if (e == std::string_view::npos) return std::nullopt;
        std::string_view size_line = rest.substr(0, e);
        rest.remove_prefix(e + 2);
        auto semi = size_line.find(';');
        if (semi != std::string_view::npos) {
            if (!is_field_value(size_line.substr(semi + 1))) return std::nullopt;
            size_line = size_line.substr(0, semi);
        }
        auto size = parse_hex(size_line);
        if (!size) return std::nullopt;
        if (*size == 0) break;
        if (*size > rest.size() || rest.size() - *size < 2) return std::nullopt;
        if (rest.substr(*size, 2) != "\r\n") return std::nullopt;
        req.body.append(rest.substr(0, *size));
        rest.remove_prefix(*size + 2);
    }
    // Trailer section, terminated by an empty line
    for (;;) {
        auto e = rest.find("\r\n");
        if (e == std::string_view::npos) return std::nullopt;
        std::string_view f = rest.substr(0, e);
        rest.remove_prefix(e + 2);
        if (f.empty()) break;
        auto colon = f.find(':');
        if (colon == std::string_view::npos || !is_token(f.substr(0, colon)) ||
            !is_field_value(f.substr(colon + 1))) {
            return std::nullopt;
        }
    }
    return req;
}

[[noreturn]] void mismatch(const char* what) {
    std::fprintf(stderr, "http_parser differential mismatch: %s\n", what);
    std::abort();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::string_view input(reinterpret_cast<const char*>(data), size);

    js::HttpParser parser;
    auto state = parser.feed(std::span<const char>(input.data(), input.size()));

    // Incremental feeding must not change the verdict on a complete request.
    if (state == js::HttpParser::State::COMPLETE && size > 2) {
        js::HttpParser split;
        size_t mid = size / 2;
        auto s1 = split.feed(std::span<const char>(input.data(), mid));
        auto s2 = (s1 == js::HttpParser::State::COMPLETE)
                      ? s1
                      : split.feed(std::span<const char>(input.data() + mid, size - mid));
        if (s1 == js::HttpParser::State::ERROR || s2 == js::HttpParser::State::ERROR) {
            mismatch("split feed rejected a request accepted in one piece");
        }
    }

    if (state != js::HttpParser::State::COMPLETE) return 0;

    auto ref = reference_parse(input);
    if (!ref) mismatch("accepted by HttpParser, rejected by the strict reference parser");

    const auto& req = parser.request();
    if (req.method_str != ref->method) mismatch("method differs");
    if (req.path != ref->path) mismatch("path differs");
    if (req.body != ref->body) mismatch("body differs");
    return 0;
}
