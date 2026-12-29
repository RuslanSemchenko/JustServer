#include "net/fastcgi_client.hpp"
#include "core/logger.hpp"

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <cstring>
#include <algorithm>
#include <arpa/inet.h>
#include <charconv>
#include <cerrno>
#include <fcntl.h>
#include <poll.h>

namespace js {

namespace {

// Apply a per-syscall timeout so a silent backend cannot block a worker forever
bool set_socket_timeout(int fd, int option, std::chrono::milliseconds timeout) {
    struct timeval tv{};
    tv.tv_sec = static_cast<time_t>(timeout.count() / 1000);
    tv.tv_usec = static_cast<suseconds_t>((timeout.count() % 1000) * 1000);
    return setsockopt(fd, SOL_SOCKET, option, &tv, sizeof(tv)) == 0;
}

} // namespace

FastCGIClient::FastCGIClient(std::string_view socket_path)
    : socket_path_(socket_path) {}

void FastCGIClient::set_timeouts(std::chrono::milliseconds connect_timeout,
                                   std::chrono::milliseconds response_timeout) {
    if (connect_timeout.count() > 0) connect_timeout_ = connect_timeout;
    if (response_timeout.count() > 0) response_timeout_ = response_timeout;
}

int FastCGIClient::connect_to_socket() {
    if (socket_path_.size() >= sizeof(sockaddr_un::sun_path)) {
        LOG_ERROR("FastCGI: socket path too long");
        return -1;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        LOG_ERROR("FastCGI: failed to create socket");
        return -1;
    }

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, socket_path_.c_str(), sizeof(addr.sun_path) - 1);

    // Non-blocking connect with a bounded wait
    if (connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        if (errno != EINPROGRESS) {
            LOG_ERROR("FastCGI: failed to connect to " + socket_path_);
            close(fd);
            return -1;
        }

        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        int pr = poll(&pfd, 1, static_cast<int>(connect_timeout_.count()));
        if (pr <= 0) {
            LOG_ERROR("FastCGI: connect timed out for " + socket_path_);
            close(fd);
            return -1;
        }

        int err = 0;
        socklen_t err_len = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &err_len) != 0 || err != 0) {
            LOG_ERROR("FastCGI: failed to connect to " + socket_path_);
            close(fd);
            return -1;
        }
    }

    // Back to blocking mode, but with send/receive timeouts bounding every call
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) {
        LOG_ERROR("FastCGI: failed to reset socket mode");
        close(fd);
        return -1;
    }

    auto io_timeout = std::min(IO_TIMEOUT, response_timeout_);
    if (!set_socket_timeout(fd, SO_SNDTIMEO, io_timeout) ||
        !set_socket_timeout(fd, SO_RCVTIMEO, io_timeout)) {
        LOG_ERROR("FastCGI: failed to set socket timeouts");
        close(fd);
        return -1;
    }

    return fd;
}

std::string FastCGIClient::build_header(uint8_t type, uint16_t request_id, uint16_t content_length) {
    Header hdr{};
    hdr.version = 1;
    hdr.type = type;
    hdr.request_id = htons(request_id);
    hdr.content_length = htons(content_length);
    hdr.padding_length = 0;
    hdr.reserved = 0;

    return std::string(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
}

std::string FastCGIClient::build_begin_request(uint16_t request_id) {
    auto header = build_header(FCGI_BEGIN_REQUEST, request_id, 8);

    // Begin request body: role (2 bytes) + flags (1 byte) + reserved (5 bytes)
    char body[8] = {};
    uint16_t role = htons(FCGI_RESPONDER);
    std::memcpy(body, &role, 2);
    body[2] = FCGI_KEEP_CONN;

    return header + std::string(body, 8);
}

std::string FastCGIClient::encode_name_value(std::string_view name, std::string_view value) {
    std::string result;

    auto encode_length = [&result](size_t len) {
        if (len < 128) {
            result += static_cast<char>(len);
        } else {
            uint32_t nl = htonl(static_cast<uint32_t>(len) | 0x80000000u);
            result.append(reinterpret_cast<const char*>(&nl), 4);
        }
    };

    encode_length(name.size());
    encode_length(value.size());
    result.append(name.data(), name.size());
    result.append(value.data(), value.size());

    return result;
}

std::string FastCGIClient::encode_params(const std::unordered_map<std::string, std::string>& params) {
    std::string all_params;
    for (const auto& [name, value] : params) {
        all_params += encode_name_value(name, value);
    }
    return all_params;
}

std::optional<HttpResponse> FastCGIClient::send_request(
    const HttpRequest& req,
    std::string_view script_filename,
    std::string_view document_root
) {
    int fd = connect_to_socket();
    if (fd < 0) return std::nullopt;

    uint16_t request_id = 1;
    std::string packet;

    // 1. Begin request
    packet += build_begin_request(request_id);

    // 2. Params
    std::unordered_map<std::string, std::string> params = {
        {"REQUEST_METHOD", req.method_str},
        {"REQUEST_URI", req.uri},
        {"SCRIPT_NAME", req.path},
        {"SCRIPT_FILENAME", std::string(script_filename)},
        {"QUERY_STRING", req.query_string},
        {"DOCUMENT_ROOT", std::string(document_root)},
        {"SERVER_SOFTWARE", "JustServer/" JS_VERSION_STRING},
        {"SERVER_PROTOCOL", req.version},
        {"GATEWAY_INTERFACE", "CGI/1.1"},
        {"CONTENT_LENGTH", std::to_string(req.body.size())},
    };

    // Forward relevant HTTP headers
    for (const auto& [name, value] : req.headers) {
        std::string env_name = "HTTP_";
        for (char c : name) {
            env_name += (c == '-') ? '_' : static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        }
        params[env_name] = value;
    }

    auto ct = req.get_header("Content-Type");
    if (!ct.empty()) {
        params["CONTENT_TYPE"] = std::string(ct);
    }

    auto encoded_params = encode_params(params);

    // Send params in chunks if needed
    size_t offset = 0;
    while (offset < encoded_params.size()) {
        size_t chunk = std::min(encoded_params.size() - offset, size_t(65535));
        packet += build_header(FCGI_PARAMS, request_id, static_cast<uint16_t>(chunk));
        packet += encoded_params.substr(offset, chunk);
        offset += chunk;
    }
    // Empty PARAMS record to signal end
    packet += build_header(FCGI_PARAMS, request_id, 0);

    // 3. STDIN (request body)
    if (!req.body.empty()) {
        size_t body_offset = 0;
        while (body_offset < req.body.size()) {
            size_t chunk = std::min(req.body.size() - body_offset, size_t(65535));
            packet += build_header(FCGI_STDIN, request_id, static_cast<uint16_t>(chunk));
            packet += req.body.substr(body_offset, chunk);
            body_offset += chunk;
        }
    }
    // Empty STDIN to signal end
    packet += build_header(FCGI_STDIN, request_id, 0);

    // Overall deadline for the whole exchange
    auto deadline = Clock::now() + response_timeout_;

    // Send all at once
    auto total = packet.size();
    size_t sent = 0;
    while (sent < total) {
        if (Clock::now() >= deadline) {
            LOG_ERROR("FastCGI: deadline exceeded while sending request");
            close(fd);
            return std::nullopt;
        }
        auto n = write(fd, packet.data() + sent, total - sent);
        if (n <= 0) {
            if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
                continue; // Per-call timeout or signal: re-check the deadline
            }
            LOG_ERROR("FastCGI: write failed");
            close(fd);
            return std::nullopt;
        }
        sent += static_cast<size_t>(n);
    }

    // Read response
    auto raw_response = read_response(fd, deadline);
    close(fd);

    if (!raw_response) return std::nullopt;

    return parse_fcgi_response(*raw_response);
}

// Read exactly `length` bytes, bounded by the overall deadline.
bool FastCGIClient::read_exact(int fd, char* buffer, size_t length, Clock::time_point deadline) {
    size_t total_read = 0;
    while (total_read < length) {
        if (Clock::now() >= deadline) {
            LOG_ERROR("FastCGI: deadline exceeded while reading response");
            return false;
        }
        auto n = read(fd, buffer + total_read, length - total_read);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
            continue; // Per-call timeout or signal: re-check the deadline
        }
        if (n <= 0) return false;
        total_read += static_cast<size_t>(n);
    }
    return true;
}

std::optional<std::string> FastCGIClient::read_response(int fd, Clock::time_point deadline) {
    std::string stdout_data;
    size_t stderr_bytes = 0;

    while (true) {
        if (Clock::now() >= deadline) {
            LOG_ERROR("FastCGI: deadline exceeded while reading response");
            return std::nullopt;
        }

        Header hdr{};
        auto n = read(fd, &hdr, sizeof(hdr));
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
            continue; // Per-call timeout or signal: re-check the deadline
        }
        if (n <= 0) break;
        if (n != sizeof(hdr)) {
            // Partial header: finish it within the deadline
            if (!read_exact(fd, reinterpret_cast<char*>(&hdr) + n,
                            sizeof(hdr) - static_cast<size_t>(n), deadline)) {
                LOG_ERROR("FastCGI: incomplete header");
                return std::nullopt;
            }
        }

        uint16_t content_length = ntohs(hdr.content_length);
        uint8_t padding_length = hdr.padding_length;

        // Validate content_length to prevent integer overflow / excessive allocation
        // FastCGI spec allows up to 65535 bytes per record, but we cap at a sane limit
        static constexpr size_t MAX_FCGI_CONTENT = 65535;
        if (static_cast<size_t>(content_length) > MAX_FCGI_CONTENT) {
            LOG_ERROR("FastCGI: content_length exceeds maximum (" +
                      std::to_string(content_length) + ")");
            return std::nullopt;
        }

        // Guard total accumulated data against unbounded growth
        static constexpr size_t MAX_FCGI_RESPONSE = 64 * 1024 * 1024; // 64 MB
        if (stdout_data.size() + static_cast<size_t>(content_length) > MAX_FCGI_RESPONSE) {
            LOG_ERROR("FastCGI: response exceeds maximum size");
            return std::nullopt;
        }

        std::string content(static_cast<size_t>(content_length), '\0');
        if (!read_exact(fd, content.data(), static_cast<size_t>(content_length), deadline)) {
            LOG_ERROR("FastCGI: read content failed");
            return std::nullopt;
        }

        // Skip padding (padding_length is uint8_t, max 255 -- no overflow possible)
        if (padding_length > 0) {
            char pad[256];
            if (!read_exact(fd, pad, static_cast<size_t>(padding_length), deadline)) {
                LOG_ERROR("FastCGI: read padding failed");
                return std::nullopt;
            }
        }

        switch (hdr.type) {
            case FCGI_STDOUT:
                stdout_data += content;
                break;
            case FCGI_STDERR: {
                // Bounded: log each record (truncated) instead of accumulating,
                // and fail closed when a backend floods stderr.
                static constexpr size_t MAX_FCGI_STDERR = 1024 * 1024;
                static constexpr size_t MAX_STDERR_LOG = 1024;
                stderr_bytes += content.size();
                if (stderr_bytes > MAX_FCGI_STDERR) {
                    LOG_ERROR("FastCGI: stderr output exceeds maximum size");
                    return std::nullopt;
                }
                if (!content.empty()) {
                    LOG_WARN("FastCGI stderr: " + content.substr(0, MAX_STDERR_LOG));
                }
                break;
            }
            case FCGI_END_REQUEST:
                return stdout_data;
            default:
                break;
        }
    }

    return stdout_data.empty() ? std::nullopt : std::optional(stdout_data);
}

std::optional<HttpResponse> FastCGIClient::parse_fcgi_response(std::string_view raw) {
    HttpResponse resp;
    resp.status_code = 200;
    resp.status_text = "OK";

    // FastCGI response has headers followed by \r\n\r\n then body
    auto header_end = raw.find("\r\n\r\n");
    if (header_end == std::string_view::npos) {
        // No headers, treat entire output as body
        resp.body = std::string(raw);
        resp.headers["Content-Type"] = "text/html; charset=utf-8";
        return resp;
    }

    // Parse CGI headers
    auto header_section = raw.substr(0, header_end);
    while (!header_section.empty()) {
        auto line_end = header_section.find("\r\n");
        std::string_view line;
        if (line_end == std::string_view::npos) {
            line = header_section;
            header_section = {};
        } else {
            line = header_section.substr(0, line_end);
            header_section = header_section.substr(line_end + 2);
        }

        auto colon = line.find(':');
        if (colon == std::string_view::npos) continue;

        auto name = line.substr(0, colon);
        auto value = line.substr(colon + 1);
        auto vstart = value.find_first_not_of(" \t");
        if (vstart != std::string_view::npos) value = value.substr(vstart);

        if (name == "Status") {
            // Parse the status code without throwing: a malformed CGI Status
            // from the backend must become a controlled error, not a crash.
            auto sp = value.find(' ');
            auto code_str = (sp == std::string_view::npos) ? value : value.substr(0, sp);
            int code = 0;
            auto* begin = code_str.data();
            auto* end = code_str.data() + code_str.size();
            auto [ptr, ec] = std::from_chars(begin, end, code);
            if (ec != std::errc{} || ptr != end || code < 100 || code > 599) {
                LOG_ERROR("FastCGI: invalid CGI Status header");
                return std::nullopt;
            }
            resp.status_code = code;
            if (sp != std::string_view::npos) {
                resp.status_text = std::string(value.substr(sp + 1));
            }
        } else {
            resp.headers[std::string(name)] = std::string(value);
        }
    }

    resp.body = std::string(raw.substr(header_end + 4));
    resp.headers["Connection"] = "close";

    return resp;
}

} // namespace js
