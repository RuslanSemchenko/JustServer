#pragma once

#include <sys/types.h>

#include <cstdint>

#include <chrono>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace js {

// Minimal systemd service notification protocol (sd_notify(3)) without
// libsystemd: datagrams are sent to the unix socket named in $NOTIFY_SOCKET.
// A leading '@' selects the Linux abstract namespace.
class SdNotifier {
public:
    SdNotifier() = default;
    ~SdNotifier();
    SdNotifier(const SdNotifier&) = delete;
    SdNotifier& operator=(const SdNotifier&) = delete;

    // Read NOTIFY_SOCKET / WATCHDOG_USEC / WATCHDOG_PID from the environment.
    // Must be called in normal context before any sandbox is installed.
    // Returns false when notifications are not requested (not an error).
    bool init_from_env();

    // Open a datagram socket for `socket_path` (as found in NOTIFY_SOCKET).
    bool init(std::string_view socket_path);

    bool enabled() const { return fd_ >= 0; }

    // Send one state message, e.g. "READY=1". Never blocks.
    bool notify(std::string_view state) const;

    // Watchdog ping interval (WATCHDOG_USEC / 2), if the watchdog is enabled
    std::optional<std::chrono::microseconds> watchdog_interval() const { return watchdog_interval_; }

    // Parse WATCHDOG_USEC / WATCHDOG_PID; returns half of the timeout or
    // nullopt when the watchdog is disabled, invalid or meant for another pid.
    static std::optional<std::chrono::microseconds> parse_watchdog(const char* usec,
                                                                   const char* pid,
                                                                   pid_t self);

private:
    int fd_ = -1;
    std::string address_;   // sun_path bytes (abstract: leading '\0')
    std::optional<std::chrono::microseconds> watchdog_interval_;
};

// systemd socket activation (sd_listen_fds(3)): file descriptors start at 3.
constexpr int SD_LISTEN_FDS_START = 3;

// Number of inherited fds announced by LISTEN_FDS for this pid, or 0 when no
// (valid) activation is present. Bounded to a sane maximum.
int parse_listen_fds(const char* listen_pid, const char* listen_fds, pid_t self);

// Inherited listening sockets from the environment (marked close-on-exec).
// The environment is left untouched: unsetenv() is not thread-safe.
std::vector<int> take_listen_fds();

// One inherited socket, classified for matching against the configuration.
struct ListenSocket {
    int fd = -1;
    std::string name;       // From LISTEN_FDNAMES, empty if absent/invalid
    int family = 0;         // AF_INET / AF_INET6 / AF_UNIX (getsockname)
    int type = 0;           // SOCK_STREAM / SOCK_DGRAM
    bool listening = false; // SO_ACCEPTCONN (stream sockets only)
    uint16_t port = 0;      // Local port for AF_INET / AF_INET6
};

// Split LISTEN_FDNAMES (colon separated) into exactly `count` names. Names
// that are too long or contain non-printable bytes become empty; a list with
// the wrong number of entries is ignored entirely (all names empty).
std::vector<std::string> parse_listen_fdnames(const char* names, size_t count);

// Classify `fd` via getsockopt/getsockname; false if it is not a socket.
bool classify_listen_socket(int fd, ListenSocket& out);

// All inherited sockets with names and classification (close-on-exec set).
std::vector<ListenSocket> take_listen_sockets();

// Index of the inherited UDP socket meant for HTTP/3, or -1. A socket named
// "http3" or "quic" (FileDescriptorName=) wins; otherwise the first IPv4/IPv6
// datagram socket bound to `port` is used.
int select_quic_socket(const std::vector<ListenSocket>& sockets, uint16_t port);

// True for an inherited socket the TCP reactor can accept on (IPv4/IPv6 stream).
bool is_tcp_listener(const ListenSocket& socket);

} // namespace js
