#include "core/sd_notify.hpp"

#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <limits>

namespace js {

namespace {

// Range-checked unsigned parse of an entire string
template <typename T>
std::optional<T> parse_unsigned(const char* text, T max) {
    if (text == nullptr || *text == '\0') return std::nullopt;
    const char* end = text + std::strlen(text);
    T value{};
    auto [ptr, ec] = std::from_chars(text, end, value);
    if (ec != std::errc{} || ptr != end || value > max) return std::nullopt;
    return value;
}

bool pid_matches(const char* pid_text, pid_t self) {
    auto pid = parse_unsigned<unsigned long long>(
        pid_text, static_cast<unsigned long long>(std::numeric_limits<pid_t>::max()));
    return pid && static_cast<pid_t>(*pid) == self;
}

constexpr int MAX_LISTEN_FDS = 64;

} // namespace

SdNotifier::~SdNotifier() {
    if (fd_ >= 0) ::close(fd_);
}

bool SdNotifier::init_from_env() {
    // Read-only environment access; nothing in the server calls setenv().
    watchdog_interval_ = parse_watchdog(std::getenv("WATCHDOG_USEC"),  // NOLINT(concurrency-mt-unsafe)
                                        std::getenv("WATCHDOG_PID"), ::getpid());  // NOLINT(concurrency-mt-unsafe)
    const char* socket_path = std::getenv("NOTIFY_SOCKET");  // NOLINT(concurrency-mt-unsafe)
    if (socket_path == nullptr || *socket_path == '\0') return false;
    return init(socket_path);
}

bool SdNotifier::init(std::string_view socket_path) {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    sockaddr_un probe{};
    // Only absolute paths and abstract names are valid; bound the length
    if (socket_path.size() < 2 || socket_path.size() >= sizeof(probe.sun_path)) return false;
    if (socket_path.front() != '/' && socket_path.front() != '@') return false;

    address_.assign(socket_path);
    if (address_.front() == '@') address_.front() = '\0';

    fd_ = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    return fd_ >= 0;
}

bool SdNotifier::notify(std::string_view state) const {
    if (fd_ < 0 || state.empty()) return false;
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, address_.data(), address_.size());
    const auto len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + address_.size() +
                                            (address_.front() == '\0' ? 0 : 1));
    ssize_t n;
    do {
        n = ::sendto(fd_, state.data(), state.size(), MSG_NOSIGNAL,
                     reinterpret_cast<const sockaddr*>(&addr), len);
    } while (n < 0 && errno == EINTR);
    return n == static_cast<ssize_t>(state.size());
}

std::optional<std::chrono::microseconds> SdNotifier::parse_watchdog(const char* usec,
                                                                    const char* pid,
                                                                    pid_t self) {
    // WATCHDOG_PID is optional; when set it must name this process
    if (pid != nullptr && !pid_matches(pid, self)) return std::nullopt;
    // Upper bound: one day keeps the arithmetic far from overflow
    auto value = parse_unsigned<unsigned long long>(usec, 86400ULL * 1000000ULL);
    if (!value || *value < 2) return std::nullopt;
    return std::chrono::microseconds(static_cast<long long>(*value / 2));
}

int parse_listen_fds(const char* listen_pid, const char* listen_fds, pid_t self) {
    if (!pid_matches(listen_pid, self)) return 0;
    auto count = parse_unsigned<unsigned>(listen_fds, MAX_LISTEN_FDS);
    if (!count) return 0;
    return static_cast<int>(*count);
}

std::vector<int> take_listen_fds() {
    std::vector<int> fds;
    const int count = parse_listen_fds(std::getenv("LISTEN_PID"), std::getenv("LISTEN_FDS"),  // NOLINT(concurrency-mt-unsafe)
                                       ::getpid());
    for (int fd = SD_LISTEN_FDS_START; fd < SD_LISTEN_FDS_START + count; ++fd) {
        const int flags = ::fcntl(fd, F_GETFD);
        if (flags < 0) continue;
        ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
        fds.push_back(fd);
    }
    return fds;
}

std::vector<std::string> parse_listen_fdnames(const char* names, size_t count) {
    // sd_listen_fds_with_names(3): names are at most 255 printable bytes
    constexpr size_t MAX_NAME = 255;
    std::vector<std::string> result(count);
    if (names == nullptr || count == 0) return result;
    std::string_view all(names);
    if (all.size() > (MAX_NAME + 1) * static_cast<size_t>(MAX_LISTEN_FDS)) return result;

    std::vector<std::string_view> parts;
    size_t start = 0;
    while (true) {
        const size_t colon = all.find(':', start);
        parts.push_back(all.substr(start, colon == std::string_view::npos ? std::string_view::npos
                                                                          : colon - start));
        if (colon == std::string_view::npos) break;
        start = colon + 1;
        if (parts.size() > count) return result;
    }
    if (parts.size() != count) return result;

    for (size_t i = 0; i < count; ++i) {
        bool valid = parts[i].size() <= MAX_NAME;
        for (char c : parts[i]) {
            const auto u = static_cast<unsigned char>(c);
            if (u < 0x21 || u > 0x7e) valid = false;
        }
        if (valid) result[i].assign(parts[i]);
    }
    return result;
}

bool classify_listen_socket(int fd, ListenSocket& out) {
    out = ListenSocket{};
    out.fd = fd;
    int type = 0;
    socklen_t len = sizeof(type);
    if (::getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) != 0) return false;
    out.type = type;
    if (type == SOCK_STREAM) {
        int accepting = 0;
        len = sizeof(accepting);
        out.listening = ::getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &accepting, &len) == 0 &&
                        accepting != 0;
    }
    sockaddr_storage local{};
    len = sizeof(local);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&local), &len) != 0) return false;
    out.family = local.ss_family;
    if (local.ss_family == AF_INET && len >= sizeof(sockaddr_in)) {
        sockaddr_in a{};
        std::memcpy(&a, &local, sizeof(a));
        out.port = ntohs(a.sin_port);
    } else if (local.ss_family == AF_INET6 && len >= sizeof(sockaddr_in6)) {
        sockaddr_in6 a{};
        std::memcpy(&a, &local, sizeof(a));
        out.port = ntohs(a.sin6_port);
    }
    return true;
}

std::vector<ListenSocket> take_listen_sockets() {
    std::vector<ListenSocket> sockets;
    const int count = parse_listen_fds(std::getenv("LISTEN_PID"), std::getenv("LISTEN_FDS"),  // NOLINT(concurrency-mt-unsafe)
                                       ::getpid());
    auto names = parse_listen_fdnames(std::getenv("LISTEN_FDNAMES"), static_cast<size_t>(count));  // NOLINT(concurrency-mt-unsafe)
    for (int i = 0; i < count; ++i) {
        const int fd = SD_LISTEN_FDS_START + i;
        const int flags = ::fcntl(fd, F_GETFD);
        if (flags < 0) continue;
        ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
        ListenSocket sock;
        if (!classify_listen_socket(fd, sock)) {
            sock = ListenSocket{};
            sock.fd = fd;
        }
        sock.name = std::move(names[static_cast<size_t>(i)]);
        sockets.push_back(std::move(sock));
    }
    return sockets;
}

namespace {

bool is_inet_datagram(const ListenSocket& s) {
    return s.type == SOCK_DGRAM && (s.family == AF_INET || s.family == AF_INET6);
}

} // namespace

int select_quic_socket(const std::vector<ListenSocket>& sockets, uint16_t port) {
    for (size_t i = 0; i < sockets.size(); ++i) {
        const auto& s = sockets[i];
        if (is_inet_datagram(s) && (s.name == "http3" || s.name == "quic")) {
            return static_cast<int>(i);
        }
    }
    for (size_t i = 0; i < sockets.size(); ++i) {
        if (is_inet_datagram(sockets[i]) && sockets[i].port == port) return static_cast<int>(i);
    }
    return -1;
}

bool is_tcp_listener(const ListenSocket& socket) {
    return socket.type == SOCK_STREAM && socket.listening &&
           (socket.family == AF_INET || socket.family == AF_INET6);
}

} // namespace js
