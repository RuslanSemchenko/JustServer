#include "security/multipart.hpp"

#include <algorithm>
#include <cctype>

namespace js {
namespace {

bool iequals(std::string_view a, std::string_view b) {
    return std::ranges::equal(a, b, [](unsigned char x, unsigned char y) {
        return std::tolower(x) == std::tolower(y);
    });
}

bool consume(std::string_view& text, std::string_view expected) {
    if (!iequals(text.substr(0, expected.size()), expected)) return false;
    text.remove_prefix(expected.size());
    return true;
}

void skip_spaces(std::string_view& text) {
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
}

std::optional<std::string_view> boundary_of(std::string_view content_type) {
    if (!consume(content_type, "multipart/form-data;")) return std::nullopt;
    skip_spaces(content_type);
    if (!consume(content_type, "boundary=")) return std::nullopt;
    if (content_type.size() >= 2 && content_type.front() == '"' && content_type.back() == '"') {
        content_type = content_type.substr(1, content_type.size() - 2);
    }
    constexpr std::string_view PUNCTUATION = "'()+_,-./:=?";
    const bool valid = !content_type.empty() && content_type.size() <= 70 &&
        std::ranges::all_of(content_type, [&](unsigned char c) {
            return std::isalnum(c) || PUNCTUATION.contains(static_cast<char>(c));
        });
    if (!valid) return std::nullopt;
    return content_type;
}

// Takes `"..."` off the front. Quotes and backslashes inside are refused:
// parsers disagree on how to escape them.
std::optional<std::string_view> quoted(std::string_view& text) {
    if (!consume(text, "\"")) return std::nullopt;
    const auto end = text.find('"');
    if (end == std::string_view::npos) return std::nullopt;
    const auto value = text.substr(0, end);
    if (value.contains('\\')) return std::nullopt;
    text.remove_prefix(end + 1);
    return value;
}

// Accepts `form-data; name="..."` with an optional `; filename="..."` and tells
// whether the part is a file
std::optional<bool> is_file(std::string_view disposition) {
    skip_spaces(disposition);
    if (!consume(disposition, "form-data; name=") || !quoted(disposition)) return std::nullopt;
    if (disposition.empty()) return false;
    if (!consume(disposition, "; filename=")) return std::nullopt;
    const auto filename = quoted(disposition);
    if (!filename || !disposition.empty()) return std::nullopt;
    return !filename->empty();
}

// Appends one part (headers, blank line, content) to `out`
bool add_part(std::string_view part, std::string& out) {
    const auto blank = part.find("\r\n\r\n");
    if (blank == std::string_view::npos) return false;
    auto headers = part.substr(0, blank + 2);
    std::optional<bool> file;
    while (!headers.empty()) {
        const auto end = headers.find("\r\n");
        auto line = headers.substr(0, end);
        headers.remove_prefix(end + 2);
        const auto colon = line.find(':');
        if (colon == 0 || colon == std::string_view::npos ||
            line.find_first_of(std::string_view("\r\n\0", 3)) != std::string_view::npos ||
            line.substr(0, colon).find_first_of(" \t") != std::string_view::npos) {
            return false;
        }
        out.append(line).push_back('\n');
        if (!iequals(line.substr(0, colon), "content-disposition")) continue;
        if (file) return false;  // a second Content-Disposition
        file = is_file(line.substr(colon + 1));
        if (!file) return false;
    }
    if (!file) return false;
    if (!*file) out.append(part.substr(blank + 4)).push_back('\n');
    return true;
}

} // namespace

std::optional<std::string> multipart_inspectable(std::string_view content_type,
                                                 std::string_view body) {
    const auto boundary = boundary_of(content_type);
    if (!boundary) return std::nullopt;
    const std::string delimiter = "--" + std::string(*boundary);
    if (!body.starts_with(delimiter)) return std::nullopt;

    std::string out;
    size_t position = delimiter.size();
    for (;;) {
        const auto rest = body.substr(position);
        if (rest == "--" || rest == "--\r\n") {
            if (out.empty()) return std::nullopt;
            return out;
        }
        if (!rest.starts_with("\r\n")) return std::nullopt;
        position += 2;
        // Every further occurrence of the delimiter has to be a real one: a
        // lenient parser might also split after a bare LF, inside a file
        const auto next = body.find(delimiter, position);
        if (next == std::string_view::npos || next < position + 2 ||
            body.substr(next - 2, 2) != "\r\n") {
            return std::nullopt;
        }
        if (!add_part(body.substr(position, next - 2 - position), out)) return std::nullopt;
        position = next + delimiter.size();
    }
}

} // namespace js
