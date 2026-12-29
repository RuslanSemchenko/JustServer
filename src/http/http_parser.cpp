#include "http/http_parser.hpp"
#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <cstring>

namespace js {

// RFC 9110 tchar lookup table, built at compile time.
static constexpr auto TCHAR_TABLE = [] {
    std::array<bool, 256> t{};
    for (int c = '0'; c <= '9'; ++c) t[static_cast<size_t>(c)] = true;
    for (int c = 'a'; c <= 'z'; ++c) t[static_cast<size_t>(c)] = true;
    for (int c = 'A'; c <= 'Z'; ++c) t[static_cast<size_t>(c)] = true;
    for (char c : std::string_view("!#$%&'*+-.^_`|~")) t[static_cast<unsigned char>(c)] = true;
    return t;
}();

// RFC 9110 token (tchar) check for methods and field names.
static bool is_http_token(std::string_view s) {
    if (s.empty()) return false;
    for (unsigned char c : s) {
        if (!TCHAR_TABLE[c]) return false;
    }
    return true;
}

// ASCII case-insensitive comparison against a lowercase literal.
static bool iequals_lower(std::string_view s, std::string_view lower) {
    if (s.size() != lower.size()) return false;
    for (size_t i = 0; i < s.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c + 32);
        if (c != static_cast<unsigned char>(lower[i])) return false;
    }
    return true;
}

// Request target must be visible ASCII only (no SP, CTL or bytes >= 0x7f).
static bool is_valid_request_target(std::string_view s) {
    if (s.empty()) return false;
    for (unsigned char c : s) {
        if (c <= 0x20 || c >= 0x7f) return false;
    }
    return true;
}

std::string_view HttpRequest::get_header(std::string_view name) const {
    // Case-insensitive header lookup
    std::string lower_name(name);
    std::transform(lower_name.begin(), lower_name.end(), lower_name.begin(),
                   [](unsigned char c) { return std::tolower(c); });

    for (const auto& [key, val] : headers) {
        std::string lower_key(key);
        std::transform(lower_key.begin(), lower_key.end(), lower_key.begin(),
                       [](unsigned char c) { return std::tolower(c); });
        if (lower_key == lower_name) {
            return val;
        }
    }
    return {};
}

bool HttpRequest::has_header(std::string_view name) const {
    return !get_header(name).empty();
}

std::string HttpResponse::serialize() const {
    std::string result;
    result.reserve(512 + body.size());

    result += "HTTP/1.1 ";
    result += std::to_string(status_code);
    result += " ";
    result += status_text;
    result += "\r\n";

    for (const auto& [key, val] : headers) {
        result += key;
        result += ": ";
        result += val;
        result += "\r\n";
    }

    // Always include Content-Length
    bool has_cl = false;
    for (const auto& [key, val] : headers) {
        std::string lower_key(key);
        std::transform(lower_key.begin(), lower_key.end(), lower_key.begin(),
                       [](unsigned char c) { return std::tolower(c); });
        if (lower_key == "content-length") { has_cl = true; break; }
    }
    if (!has_cl) {
        result += "Content-Length: ";
        result += std::to_string(body.size());
        result += "\r\n";
    }

    result += "\r\n";
    result += body;
    return result;
}

HttpResponse HttpResponse::make_error(int code, std::string_view message) {
    HttpResponse resp;
    resp.status_code = code;

    switch (code) {
        case 400: resp.status_text = "Bad Request"; break;
        case 403: resp.status_text = "Forbidden"; break;
        case 404: resp.status_text = "Not Found"; break;
        case 405: resp.status_text = "Method Not Allowed"; break;
        case 408: resp.status_text = "Request Timeout"; break;
        case 413: resp.status_text = "Payload Too Large"; break;
        case 429: resp.status_text = "Too Many Requests"; break;
        case 500: resp.status_text = "Internal Server Error"; break;
        case 501: resp.status_text = "Not Implemented"; break;
        case 502: resp.status_text = "Bad Gateway"; break;
        default: resp.status_text = "Error"; break;
    }

    resp.headers["Content-Type"] = "text/html; charset=utf-8";
    resp.headers["Connection"] = "close";

    resp.body = "<!DOCTYPE html><html><head><title>";
    resp.body += std::to_string(code);
    resp.body += " ";
    resp.body += resp.status_text;
    resp.body += "</title></head><body><h1>";
    resp.body += std::to_string(code);
    resp.body += " ";
    resp.body += resp.status_text;
    resp.body += "</h1><p>";
    resp.body += message;
    resp.body += "</p><hr><p>JustServer/" JS_VERSION_STRING "</p></body></html>";

    return resp;
}

HttpResponse HttpResponse::make_redirect(std::string_view location, int code) {
    HttpResponse resp;
    resp.status_code = code;
    resp.status_text = (code == 301) ? "Moved Permanently" : "Found";
    resp.headers["Location"] = std::string(location);
    resp.headers["Connection"] = "close";
    resp.body = "";
    return resp;
}

HttpParser::State HttpParser::fail(std::string message, int status) {
    error_ = std::move(message);
    error_status_ = status;
    return State::ERROR;
}

HttpParser::State HttpParser::feed(std::span<const char> data) {
    // A parser that already failed stays failed.
    if (!error_.empty()) return State::ERROR;

    buffer_.append(data.data(), data.size());

    if (!headers_done_) {
        // Look for end of headers
        auto header_end = buffer_.find("\r\n\r\n");

        // Enforce the header section size limit before any parsing, regardless of
        // whether the terminator has arrived: a complete oversized header section
        // delivered in a single feed must be rejected too.
        size_t header_section_size = (header_end == std::string::npos)
                                         ? buffer_.size()
                                         : header_end;
        if (header_section_size > MAX_HEADER_SECTION_SIZE) {
            error_ = "Headers too large";
            return State::ERROR;
        }

        if (header_end == std::string::npos) {
            return State::INCOMPLETE;
        }

        // Parse headers
        std::string_view header_section(buffer_.data(), header_end);

        // Parse request line
        // A request without header fields (valid for HTTP/1.0) has no CRLF
        // inside the section: the whole section is the request line.
        auto first_line_end = header_section.find("\r\n");
        if (first_line_end == std::string_view::npos) {
            first_line_end = header_section.size();
        }
        if (first_line_end == 0) {
            error_ = "Invalid request line";
            return State::ERROR;
        }

        if (!parse_request_line(header_section.substr(0, first_line_end))) {
            return State::ERROR;
        }

        // Parse header lines
        auto remaining = first_line_end < header_section.size()
                             ? header_section.substr(first_line_end + 2)
                             : std::string_view{};
        while (!remaining.empty()) {
            auto line_end = remaining.find("\r\n");
            std::string_view line;
            if (line_end == std::string_view::npos) {
                line = remaining;
                remaining = {};
            } else {
                line = remaining.substr(0, line_end);
                remaining = remaining.substr(line_end + 2);
            }

            if (!line.empty()) {
                if (!parse_header_line(line)) {
                    return State::ERROR;
                }
            }
        }

        // Validate headers for request smuggling protection
        if (!validate_headers()) {
            return State::ERROR;
        }

        headers_done_ = true;

        // Record where the body starts in the buffer
        body_start_offset_ = header_end + 4;

        parse_uri();
    }

    if (headers_done_) {
        if (use_chunked_) {
            return feed_chunked();
        }

        // Content-Length based body reading
        if (body_start_offset_ < buffer_.size()) {
            body_received_ = buffer_.size() - body_start_offset_;
            request_.body = buffer_.substr(body_start_offset_);
        }

        if (body_received_ >= content_length_) {
            // Trim body to content_length
            if (request_.body.size() > content_length_) {
                request_.body.resize(content_length_);
            }
            return State::COMPLETE;
        }
        return State::INCOMPLETE;
    }

    return State::INCOMPLETE;
}

std::string_view HttpParser::leftover() const {
    if (!headers_done_ || !error_.empty()) return {};
    size_t end = body_start_offset_;
    if (!use_chunked_) {
        if (content_length_ > buffer_.size() - std::min(end, buffer_.size())) return {};
        end += content_length_;
    }
    if (end >= buffer_.size()) return {};
    return std::string_view(buffer_).substr(end);
}

HttpParser::State HttpParser::feed_chunked() {
    // body_start_offset_ is the first unconsumed byte; it is advanced only
    // after a syntactic element has been fully validated, so a fragmented
    // feed resumes exactly where the previous one stopped.
    while (chunk_state_ != ChunkState::DONE) {
        const size_t pos = body_start_offset_;
        const size_t available = buffer_.size() - pos;

        switch (chunk_state_) {
            case ChunkState::SIZE: {
                auto crlf = buffer_.find("\r\n", pos);
                if (crlf == std::string::npos) {
                    if (available > MAX_CHUNK_LINE_SIZE) return fail("Chunk size line too long");
                    if (buffer_.find('\n', pos) != std::string::npos) {
                        return fail("Bare LF in chunk size line");
                    }
                    return State::INCOMPLETE;
                }
                if (crlf - pos > MAX_CHUNK_LINE_SIZE) return fail("Chunk size line too long");
                std::string_view line(buffer_.data() + pos, crlf - pos);
                if (line.find_first_of(std::string_view("\r\n\0", 3)) != std::string_view::npos) {
                    return fail("Invalid character in chunk size line");
                }
                std::string_view size_str = line;
                auto semi = line.find(';');
                if (semi != std::string_view::npos) {
                    size_str = line.substr(0, semi);
                    for (unsigned char c : line.substr(semi)) {
                        if ((c < 0x20 && c != '\t') || c >= 0x7f) return fail("Invalid chunk extension");
                    }
                }
                if (size_str.empty()) return fail("Empty chunk size");
                // At most 16 hex digits (64 bits); unbounded leading zeros are
                // an ambiguity other parsers may resolve differently.
                if (size_str.size() > 16) return fail("Chunk size too long");

                size_t chunk_size = 0;
                for (const char c : size_str) {
                    unsigned digit = 0;
                    if (c >= '0' && c <= '9') digit = static_cast<unsigned>(c - '0');
                    else if (c >= 'a' && c <= 'f') digit = static_cast<unsigned>(c - 'a' + 10);
                    else if (c >= 'A' && c <= 'F') digit = static_cast<unsigned>(c - 'A' + 10);
                    else return fail("Invalid chunk size");
                    if (chunk_size > (SIZE_MAX >> 4)) return fail("Chunk size overflow");
                    chunk_size = (chunk_size << 4) | digit;
                }

                body_start_offset_ = crlf + 2;
                if (chunk_size == 0) {
                    chunk_state_ = ChunkState::TRAILERS;
                } else {
                    current_chunk_remaining_ = chunk_size;
                    chunk_state_ = ChunkState::DATA;
                }
                break;
            }
            case ChunkState::DATA: {
                if (available == 0) return State::INCOMPLETE;
                const size_t to_read = std::min(available, current_chunk_remaining_);
                request_.body.append(buffer_.data() + pos, to_read);
                current_chunk_remaining_ -= to_read;
                body_start_offset_ = pos + to_read;
                if (current_chunk_remaining_ == 0) chunk_state_ = ChunkState::DATA_CRLF;
                break;
            }
            case ChunkState::DATA_CRLF: {
                if (available >= 1 && buffer_[pos] != '\r') return fail("Missing CRLF after chunk data");
                if (available >= 2 && buffer_[pos + 1] != '\n') return fail("Missing CRLF after chunk data");
                if (available < 2) return State::INCOMPLETE;
                body_start_offset_ = pos + 2;
                chunk_state_ = ChunkState::SIZE;
                break;
            }
            case ChunkState::TRAILERS: {
                auto crlf = buffer_.find("\r\n", pos);
                if (crlf == std::string::npos) {
                    if (trailer_bytes_ + available > MAX_TRAILER_SIZE) {
                        return fail("Trailer section too large");
                    }
                    if (available >= 1 && buffer_[pos] != '\r' &&
                        buffer_.find('\n', pos) != std::string::npos) {
                        return fail("Bare LF in trailer section");
                    }
                    if (available >= 2 && buffer_[pos] == '\r') {
                        return fail("Missing CRLF after last chunk");
                    }
                    return State::INCOMPLETE;
                }
                const size_t line_len = crlf - pos;
                trailer_bytes_ += line_len + 2;
                if (trailer_bytes_ > MAX_TRAILER_SIZE) return fail("Trailer section too large");
                body_start_offset_ = crlf + 2;
                if (line_len == 0) {
                    chunk_state_ = ChunkState::DONE;
                    break;
                }
                // Trailer fields are validated but never merged into the
                // request headers, so they cannot override framing or routing.
                std::string_view line(buffer_.data() + pos, line_len);
                if (line.find_first_of(std::string_view("\r\n\0", 3)) != std::string_view::npos) {
                    return fail("Invalid character in trailer");
                }
                auto colon = line.find(':');
                if (colon == std::string_view::npos || !is_http_token(line.substr(0, colon))) {
                    return fail("Invalid trailer field");
                }
                for (unsigned char c : line.substr(colon + 1)) {
                    if ((c < 0x20 && c != '\t') || c == 0x7f) return fail("Control character in trailer");
                }
                break;
            }
            case ChunkState::DONE:
                break;
        }
    }
    return State::COMPLETE;
}

void HttpParser::reset() {
    request_ = HttpRequest{};
    buffer_.clear();
    error_.clear();
    error_status_ = 400;
    headers_done_ = false;
    content_length_ = 0;
    has_content_length_ = false;
    has_transfer_encoding_chunked_ = false;
    transfer_encoding_count_ = 0;
    http2_settings_count_ = 0;
    use_chunked_ = false;
    body_received_ = 0;
    body_start_offset_ = 0;
    content_length_count_ = 0;
    chunk_state_ = ChunkState::SIZE;
    current_chunk_remaining_ = 0;
    trailer_bytes_ = 0;
}

bool HttpParser::parse_request_line(std::string_view line) {
    // Reject lines with null bytes
    if (line.find('\0') != std::string_view::npos) {
        error_ = "Null byte in request line";
        return false;
    }

    // METHOD SP URI SP VERSION
    auto sp1 = line.find(' ');
    if (sp1 == std::string_view::npos) {
        error_ = "Invalid request line: no method";
        return false;
    }

    auto method = line.substr(0, sp1);
    if (!is_http_token(method)) {
        error_ = "Invalid method token";
        return false;
    }
    request_.method_str = std::string(method);

    if (method == "GET") request_.method = HttpMethod::GET;
    else if (method == "POST") request_.method = HttpMethod::POST;
    else if (method == "PUT") request_.method = HttpMethod::PUT;
    else if (method == "DELETE") request_.method = HttpMethod::DELETE_;
    else if (method == "HEAD") request_.method = HttpMethod::HEAD;
    else if (method == "OPTIONS") request_.method = HttpMethod::OPTIONS;
    else if (method == "PATCH") request_.method = HttpMethod::PATCH;
    else request_.method = HttpMethod::UNKNOWN;

    auto rest = line.substr(sp1 + 1);
    auto sp2 = rest.find(' ');
    if (sp2 == std::string_view::npos) {
        error_ = "Invalid request line: no URI";
        return false;
    }

    if (!is_valid_request_target(rest.substr(0, sp2))) {
        error_ = "Invalid character in request target";
        return false;
    }
    request_.uri = std::string(rest.substr(0, sp2));
    request_.version = std::string(rest.substr(sp2 + 1));

    // Validate HTTP version
    if (request_.version != "HTTP/1.0" && request_.version != "HTTP/1.1") {
        error_ = "Unsupported HTTP version: " + request_.version;
        return false;
    }

    return true;
}

bool HttpParser::parse_header_line(std::string_view line) {
    // NUL, bare CR and bare LF are rejected below: in the name by the tchar
    // check, in the value by the control character check.
    auto colon = line.find(':');
    if (colon == std::string_view::npos) {
        error_ = "Invalid header line";
        return false;
    }

    auto name = line.substr(0, colon);
    auto value = line.substr(colon + 1);

    if (!is_http_token(name)) {
        // Reject header names with spaces (HTTP desync vector)
        error_ = name.find_first_of(" \t") != std::string_view::npos
                     ? "Space in header name (request smuggling vector)"
                     : "Invalid character in header name";
        return false;
    }

    // Field values: no control characters except HTAB (RFC 9110 5.5)
    for (unsigned char c : value) {
        if ((c < 0x20 && c != '\t') || c == 0x7f) {
            error_ = c == 0 ? "Null byte in header" : "Control character in header value";
            return false;
        }
    }

    // Trim whitespace from value
    auto vstart = value.find_first_not_of(" \t");
    if (vstart != std::string_view::npos) {
        value = value.substr(vstart);
    }
    auto vend = value.find_last_not_of(" \t");
    if (vend != std::string_view::npos) {
        value = value.substr(0, vend + 1);
    }

    // Track Content-Length for smuggling protection
    if (iequals_lower(name, "content-length")) {
        content_length_count_++;
        if (content_length_count_ > 1) {
            error_ = "Duplicate Content-Length header (request smuggling attempt)";
            return false;
        }
        has_content_length_ = true;
        // At most 15 digits: far above any body limit, and no ambiguity from
        // unbounded leading zeros.
        if (value.empty() || value.size() > 15 ||
            value.find_first_not_of("0123456789") != std::string_view::npos) {
            error_ = "Invalid Content-Length value";
            return false;
        }
        auto result = std::from_chars(value.data(), value.data() + value.size(), content_length_);
        if (result.ec != std::errc() || result.ptr != value.data() + value.size()) {
            error_ = "Invalid Content-Length value";
            return false;
        }
    }

    // Track Transfer-Encoding
    // Only exactly "chunked" is supported: any other coding (501) or a list
    // of codings / a repeated header (400) is rejected.
    if (iequals_lower(name, "transfer-encoding")) {
        transfer_encoding_count_++;
        if (transfer_encoding_count_ > 1) {
            error_ = "Duplicate Transfer-Encoding header";
            return false;
        }
        if (!iequals_lower(value, "chunked")) {
            const bool is_list = value.empty() ||
                                 value.find_first_of(", \t;") != std::string_view::npos;
            error_ = "Unsupported Transfer-Encoding";
            error_status_ = is_list ? 400 : 501;
            return false;
        }
        has_transfer_encoding_chunked_ = true;
    }

    if (iequals_lower(name, "http2-settings") && http2_settings_count_ < 2) {
        http2_settings_count_++;
    }

    request_.headers[std::string(name)] = std::string(value);
    return true;
}

bool HttpParser::validate_headers() {
    // Request Smuggling Protection (RFC 9112 Section 6.1): a message with both
    // Transfer-Encoding and Content-Length is rejected outright.
    if (has_transfer_encoding_chunked_ && has_content_length_) {
        error_ = "Both Transfer-Encoding and Content-Length (request smuggling attempt)";
        return false;
    }
    if (has_transfer_encoding_chunked_) {
        if (request_.version != "HTTP/1.1") {
            error_ = "Transfer-Encoding requires HTTP/1.1";
            return false;
        }
        use_chunked_ = true;
    }
    // If only Content-Length, content_length_ is already set from parse_header_line

    return true;
}

void HttpParser::parse_uri() {
    auto qmark = request_.uri.find('?');
    if (qmark != std::string::npos) {
        request_.path = request_.uri.substr(0, qmark);
        request_.query_string = request_.uri.substr(qmark + 1);
    } else {
        request_.path = request_.uri;
    }
}

} // namespace js
