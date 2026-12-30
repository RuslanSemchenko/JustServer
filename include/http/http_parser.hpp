#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace js {

enum class HttpMethod : std::uint8_t {
    GET,
    POST,
    PUT,
    DELETE_,
    HEAD,
    OPTIONS,
    PATCH,
    UNKNOWN,
};

struct HttpRequest {
    HttpMethod method = HttpMethod::UNKNOWN;
    std::string method_str;
    std::string uri;
    std::string path;
    std::string query_string;
    std::string version;
    std::unordered_map<std::string, std::string> headers;
    std::string body;
    std::string tls_sni;  // TLS SNI of the connection, empty for plain/none

    std::string_view get_header(std::string_view name) const;
    bool has_header(std::string_view name) const;
};

struct HttpResponse {
    int status_code = 200;
    std::string status_text = "OK";
    std::unordered_map<std::string, std::string> headers;
    std::string body;

    // Trailing header fields sent after the body (HTTP/2 and HTTP/3 only, e.g. grpc-status)
    std::vector<std::pair<std::string, std::string>> trailers;

    std::string serialize() const;

    static HttpResponse make_error(int code, std::string_view message);
    static HttpResponse make_redirect(std::string_view location, int code = 301);
};

class HttpParser {
public:
    enum class State : std::uint8_t {
        INCOMPLETE,
        COMPLETE,
        ERROR,
    };

    // Feed data into parser, returns state
    State feed(std::span<const char> data);

    // Get parsed request (only valid when state == COMPLETE)
    const HttpRequest& request() const { return request_; }

    // Reset for next request
    void reset();

    // Bytes received after the end of the current request (only meaningful
    // when feed() returned COMPLETE): the start of a pipelined next request.
    std::string_view leftover() const;

    // Get error message
    std::string_view error() const { return error_; }

    // HTTP status to answer with when feed() returned ERROR (400 or 501)
    int error_status() const { return error_status_; }

    // Number of HTTP2-Settings header lines seen (h2c upgrade needs exactly one;
    // repeated headers overwrite each other in request().headers)
    int http2_settings_count() const { return http2_settings_count_; }

    // Maximum size of the HTTP/1.1 header section (request line + headers)
    static constexpr size_t MAX_HEADER_SECTION_SIZE = 16 * 1024;
    // Maximum length of one chunk-size line (size + extensions)
    static constexpr size_t MAX_CHUNK_LINE_SIZE = 4096;
    // Maximum total size of the chunked trailer section
    static constexpr size_t MAX_TRAILER_SIZE = 8 * 1024;

private:
    enum class ChunkState : std::uint8_t {
        SIZE,
        DATA,
        DATA_CRLF,
        TRAILERS,
        DONE,
    };

    State fail(std::string message, int status = 400);
    State feed_chunked();

    bool parse_request_line(std::string_view line);
    bool parse_header_line(std::string_view line);
    bool validate_headers();
    void parse_uri();

    HttpRequest request_;
    std::string buffer_;
    std::string error_;
    int error_status_ = 400;
    bool headers_done_ = false;
    size_t content_length_ = 0;
    bool has_content_length_ = false;
    bool has_transfer_encoding_chunked_ = false;
    int transfer_encoding_count_ = 0;
    int http2_settings_count_ = 0;
    bool use_chunked_ = false;
    size_t body_received_ = 0;
    size_t body_start_offset_ = 0;

    // Duplicate Content-Length detection
    int content_length_count_ = 0;

    // Chunked transfer encoding state
    ChunkState chunk_state_ = ChunkState::SIZE;
    size_t current_chunk_remaining_ = 0;
    size_t trailer_bytes_ = 0;
};

} // namespace js
