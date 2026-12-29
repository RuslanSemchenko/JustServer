#include "core/admin_api.hpp"
#include "core/logger.hpp"

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <unistd.h>

#include <cerrno>
#include <charconv>
#include <cstring>

namespace js {

namespace {

bool iequals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        auto lower = [](char c) {
            return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
        };
        if (lower(a[i]) != lower(b[i])) return false;
    }
    return true;
}

std::string_view trim_ows(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
    return s;
}

std::string json_escape(std::string_view s) {
    std::string out;
    for (char c : s) {
        const auto u = static_cast<unsigned char>(c);
        if (c == '"' || c == '\\') {
            out += '\\';
            out += c;
        } else if (u >= 0x20 && u < 0x7f) {
            out += c;
        }
    }
    return out;
}

const char* status_text(int status) {
    switch (status) {
        case 200: return "OK";
        case 202: return "Accepted";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 413: return "Payload Too Large";
        default: return "Internal Server Error";
    }
}

AdminResponse error(int status, std::string_view message) {
    return {status, "{\"error\":\"" + std::string(message) + "\"}"};
}

bool is_loopback_v4(const in_addr& addr) {
    return (ntohl(addr.s_addr) >> 24) == 127;
}

} // namespace

std::optional<AdminListenAddress> parse_admin_listen(std::string_view value) {
    AdminListenAddress result;
    if (value.size() > 5 && value.substr(0, 5) == "unix:") {
        auto path = value.substr(5);
        sockaddr_un probe{};
        if (path.empty() || path.front() != '/' || path.size() >= sizeof(probe.sun_path)) {
            return std::nullopt;
        }
        for (char c : path) {
            const auto u = static_cast<unsigned char>(c);
            if (u < 0x21 || u == 0x7f) return std::nullopt;
        }
        result.is_unix = true;
        result.path.assign(path);
        return result;
    }

    std::string_view host;
    std::string_view port;
    if (!value.empty() && value.front() == '[') {
        const auto close = value.find(']');
        if (close == std::string_view::npos || close + 1 >= value.size() ||
            value[close + 1] != ':') {
            return std::nullopt;
        }
        host = value.substr(1, close - 1);
        port = value.substr(close + 2);
    } else {
        const auto colon = value.rfind(':');
        if (colon == std::string_view::npos) return std::nullopt;
        host = value.substr(0, colon);
        port = value.substr(colon + 1);
    }

    unsigned parsed_port = 0;
    auto [ptr, ec] = std::from_chars(port.data(), port.data() + port.size(), parsed_port);
    if (port.empty() || ec != std::errc{} || ptr != port.data() + port.size() ||
        parsed_port == 0 || parsed_port > 65535) {
        return std::nullopt;
    }
    result.port = static_cast<uint16_t>(parsed_port);

    if (host == "localhost") host = "127.0.0.1";
    if (host.size() >= INET6_ADDRSTRLEN) return std::nullopt;
    const std::string host_str(host);
    in_addr v4{};
    in6_addr v6{};
    if (inet_pton(AF_INET, host_str.c_str(), &v4) == 1) {
        if (!is_loopback_v4(v4)) return std::nullopt;
    } else if (inet_pton(AF_INET6, host_str.c_str(), &v6) == 1) {
        if (!IN6_IS_ADDR_LOOPBACK(&v6)) return std::nullopt;
        result.ipv6 = true;
    } else {
        return std::nullopt;
    }
    result.host = host_str;
    return result;
}

bool constant_time_equals(std::string_view provided, std::string_view expected) {
    // Loop over the expected secret only; a length mismatch is folded into
    // the result instead of returning early.
    volatile unsigned char diff = static_cast<unsigned char>(provided.size() != expected.size());
    for (size_t i = 0; i < expected.size(); ++i) {
        const auto p = i < provided.size() ? static_cast<unsigned char>(provided[i]) : 0;
        diff = static_cast<unsigned char>(diff | (p ^ static_cast<unsigned char>(expected[i])));
    }
    return diff == 0;
}

AdminApi::AdminApi(AdminListenAddress address, std::string token, Hooks hooks)
    : address_(std::move(address)), token_(std::move(token)), hooks_(std::move(hooks)) {}

AdminApi::~AdminApi() {
    stop();
}

AdminResponse AdminApi::handle(std::string_view method, std::string_view path,
                               std::string_view authorization) const {
    // Authenticate first so that unauthenticated clients learn nothing.
    constexpr std::string_view scheme = "Bearer ";
    authorization = trim_ows(authorization);
    if (token_.size() < ADMIN_TOKEN_MIN_LENGTH || authorization.size() <= scheme.size() ||
        !iequals(authorization.substr(0, scheme.size()), scheme) ||
        !constant_time_equals(trim_ows(authorization.substr(scheme.size())), token_)) {
        return error(401, "unauthorized");
    }

    if (path == "/status") {
        if (method != "GET") return error(405, "method not allowed");
        return {200, hooks_.status_json ? hooks_.status_json() : "{}"};
    }
    if (path == "/cache/purge") {
        if (method != "POST") return error(405, "method not allowed");
        std::string body = "{\"purged\":[";
        if (hooks_.purge) {
            bool first = true;
            for (const auto& name : hooks_.purge()) {
                if (!first) body += ',';
                body += "\"" + json_escape(name) + "\"";
                first = false;
            }
        }
        body += "]}";
        return {200, body};
    }
    if (path == "/reload") {
        if (method != "POST") return error(405, "method not allowed");
        if (hooks_.reload) hooks_.reload();
        return {202, "{\"reload\":\"scheduled\"}"};
    }
    return error(404, "not found");
}

AdminResponse AdminApi::handle_raw(std::string_view request) const {
    if (request.size() > MAX_REQUEST_BYTES) return error(413, "request too large");
    const auto head_end = request.find("\r\n\r\n");
    if (head_end == std::string_view::npos) return error(400, "bad request");
    std::string_view head = request.substr(0, head_end);

    const auto line_end = head.find("\r\n");
    std::string_view request_line = head.substr(0, line_end);
    const auto sp1 = request_line.find(' ');
    const auto sp2 = sp1 == std::string_view::npos ? sp1 : request_line.find(' ', sp1 + 1);
    if (sp1 == std::string_view::npos || sp2 == std::string_view::npos) {
        return error(400, "bad request");
    }
    const auto method = request_line.substr(0, sp1);
    const auto path = request_line.substr(sp1 + 1, sp2 - sp1 - 1);
    const auto version = request_line.substr(sp2 + 1);
    if (version != "HTTP/1.1" && version != "HTTP/1.0") return error(400, "bad request");

    std::string_view authorization;
    bool seen_auth = false;
    std::string_view rest = line_end == std::string_view::npos ? std::string_view{}
                                                               : head.substr(line_end + 2);
    while (!rest.empty()) {
        const auto eol = rest.find("\r\n");
        const auto line = rest.substr(0, eol);
        rest = eol == std::string_view::npos ? std::string_view{} : rest.substr(eol + 2);
        const auto colon = line.find(':');
        if (colon == std::string_view::npos || colon == 0) return error(400, "bad request");
        if (iequals(line.substr(0, colon), "authorization")) {
            // Fail closed on ambiguous credentials
            if (seen_auth) return error(400, "bad request");
            seen_auth = true;
            authorization = line.substr(colon + 1);
        }
    }
    return handle(method, path, authorization);
}

bool AdminApi::start() {
    if (address_.is_unix) {
        listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (listen_fd_ < 0) return false;
        // Remove a stale socket from a previous run, but never another file type
        struct stat st{};
        if (::lstat(address_.path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode)) {
            ::unlink(address_.path.c_str());
        }
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::memcpy(addr.sun_path, address_.path.data(), address_.path.size());
        const mode_t old_mask = ::umask(0077);
        const int rc = ::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        ::umask(old_mask);
        if (rc != 0) {
            LOG_ERROR("Admin API: bind " + address_.path + " failed: " + js::safe_strerror(errno));
            ::close(listen_fd_);
            listen_fd_ = -1;
            return false;
        }
    } else {
        const int family = address_.ipv6 ? AF_INET6 : AF_INET;
        listen_fd_ = ::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (listen_fd_ < 0) return false;
        int one = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        int rc = -1;
        if (address_.ipv6) {
            sockaddr_in6 addr{};
            addr.sin6_family = AF_INET6;
            addr.sin6_port = htons(address_.port);
            inet_pton(AF_INET6, address_.host.c_str(), &addr.sin6_addr);
            rc = ::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        } else {
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(address_.port);
            inet_pton(AF_INET, address_.host.c_str(), &addr.sin_addr);
            rc = ::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        }
        if (rc != 0) {
            LOG_ERROR("Admin API: bind failed: " + std::string(js::safe_strerror(errno)));
            ::close(listen_fd_);
            listen_fd_ = -1;
            return false;
        }
    }
    if (::listen(listen_fd_, 16) != 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
        return false;
    }
    running_ = true;
    thread_ = std::thread(&AdminApi::loop, this);
    LOG_INFO("Admin API listening on " +
             (address_.is_unix ? "unix:" + address_.path
                               : address_.host + ":" + std::to_string(address_.port)));
    return true;
}

void AdminApi::stop() {
    running_ = false;
    if (listen_fd_ >= 0) ::shutdown(listen_fd_, SHUT_RDWR);
    if (thread_.joinable()) thread_.join();
    if (listen_fd_ >= 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
}

void AdminApi::loop() {
    while (running_) {
        pollfd event{listen_fd_, POLLIN, 0};
        if (::poll(&event, 1, 500) <= 0) continue;
        const int client = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
        if (client < 0) continue;
        serve_client(client);
        ::close(client);
    }
}

void AdminApi::serve_client(int fd) const {
    timeval timeout{2, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    std::string request;
    char buf[1024];
    while (request.size() <= MAX_REQUEST_BYTES &&
           request.find("\r\n\r\n") == std::string::npos) {
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) return;
        request.append(buf, static_cast<size_t>(n));
    }

    const auto resp = handle_raw(request);
    std::string out = "HTTP/1.1 " + std::to_string(resp.status) + " " +
                      status_text(resp.status) + "\r\n"
                      "Content-Type: application/json\r\n"
                      "Cache-Control: no-store\r\n"
                      "Connection: close\r\n";
    if (resp.status == 401) out += "WWW-Authenticate: Bearer\r\n";
    out += "Content-Length: " + std::to_string(resp.body.size()) + "\r\n\r\n" + resp.body;
    size_t sent = 0;
    while (sent < out.size()) {
        const ssize_t n = ::send(fd, out.data() + sent, out.size() - sent, MSG_NOSIGNAL);
        if (n <= 0) return;
        sent += static_cast<size_t>(n);
    }
}

} // namespace js
