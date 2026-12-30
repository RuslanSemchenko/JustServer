#pragma once

#include "http/http_parser.hpp"
#include <string>
#include <string_view>
#include <unordered_map>
#include <optional>
#include <chrono>
#include <cstdint>

namespace js {

class FastCGIClient {
public:
    explicit FastCGIClient(std::string_view socket_path);

    // Send a request to FastCGI backend and get response
    std::optional<HttpResponse> send_request(
        const HttpRequest& req,
        std::string_view script_filename,
        std::string_view document_root
    );

    // Override the built-in deadlines. Only used by tests to keep runtimes
    // short; production code relies on the defaults below.
    void set_timeouts(std::chrono::milliseconds connect_timeout,
                      std::chrono::milliseconds response_timeout);

private:
    // FastCGI record types
    static constexpr uint8_t FCGI_BEGIN_REQUEST = 1;
    static constexpr uint8_t FCGI_ABORT_REQUEST = 2;
    static constexpr uint8_t FCGI_END_REQUEST = 3;
    static constexpr uint8_t FCGI_PARAMS = 4;
    static constexpr uint8_t FCGI_STDIN = 5;
    static constexpr uint8_t FCGI_STDOUT = 6;
    static constexpr uint8_t FCGI_STDERR = 7;

    static constexpr uint16_t FCGI_RESPONDER = 1;
    static constexpr uint8_t FCGI_KEEP_CONN = 0;

    struct Header {
        uint8_t version;
        uint8_t type;
        uint16_t request_id;
        uint16_t content_length;
        uint8_t padding_length;
        uint8_t reserved;
    } __attribute__((packed));

    static std::string build_header(uint8_t type, uint16_t request_id, uint16_t content_length);
    static std::string build_begin_request(uint16_t request_id);
    static std::string encode_params(const std::unordered_map<std::string, std::string>& params);
    static std::string encode_name_value(std::string_view name, std::string_view value);

    // Bounded deadlines: the backend must never be able to pin a worker thread
    static constexpr std::chrono::milliseconds CONNECT_TIMEOUT{2000};
    static constexpr std::chrono::milliseconds RESPONSE_TIMEOUT{30000};
    // Per-syscall timeout, so a stalled backend is noticed well before the
    // overall deadline and the deadline check is actually reached.
    static constexpr std::chrono::milliseconds IO_TIMEOUT{1000};

    using Clock = std::chrono::steady_clock;

    int connect_to_socket();
    static bool read_exact(int fd, char* buffer, size_t length, Clock::time_point deadline);
    static std::optional<std::string> read_response(int fd, Clock::time_point deadline);
    static std::optional<HttpResponse> parse_fcgi_response(std::string_view raw);

    std::string socket_path_;
    std::chrono::milliseconds connect_timeout_{CONNECT_TIMEOUT};
    std::chrono::milliseconds response_timeout_{RESPONSE_TIMEOUT};
};

} // namespace js
