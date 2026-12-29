#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace js {

// Where the admin API listens. Only loopback TCP (127.0.0.0/8, ::1,
// "localhost") or an absolute unix socket path ("unix:/run/x.sock") is
// accepted: the admin API must never be reachable from the network.
struct AdminListenAddress {
    bool is_unix = false;
    std::string path;       // unix socket path
    std::string host;       // numeric loopback address
    bool ipv6 = false;
    uint16_t port = 0;
};

std::optional<AdminListenAddress> parse_admin_listen(std::string_view value);

// Minimum admin_token length accepted by the configuration.
constexpr size_t ADMIN_TOKEN_MIN_LENGTH = 16;
constexpr size_t ADMIN_TOKEN_MAX_LENGTH = 256;

// Timing-safe comparison: the run time depends only on `expected`'s length.
bool constant_time_equals(std::string_view provided, std::string_view expected);

struct AdminResponse {
    int status = 200;
    std::string body;       // application/json
};

class AdminApi {
public:
    struct Hooks {
        std::function<std::string()> status_json;           // GET /status
        std::function<std::vector<std::string>()> purge;    // POST /cache/purge
        std::function<void()> reload;                       // POST /reload
    };

    AdminApi(AdminListenAddress address, std::string token, Hooks hooks);
    ~AdminApi();
    AdminApi(const AdminApi&) = delete;
    AdminApi& operator=(const AdminApi&) = delete;

    // Bind the listener (call before privileges are dropped) and start the thread.
    bool start();
    void stop();

    // Request dispatch, independent of the socket (unit-tested).
    AdminResponse handle(std::string_view method, std::string_view path,
                         std::string_view authorization) const;

    // Parse a raw request head; nullopt -> 400. Bounded by MAX_REQUEST_BYTES.
    AdminResponse handle_raw(std::string_view request) const;

    static constexpr size_t MAX_REQUEST_BYTES = 8192;

private:
    void loop();
    void serve_client(int fd) const;

    AdminListenAddress address_;
    std::string token_;
    Hooks hooks_;
    int listen_fd_ = -1;
    std::atomic<bool> running_{false};
    std::thread thread_;
};

} // namespace js
