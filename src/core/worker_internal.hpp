#pragma once

// Shared by the translation units that implement js::Worker. Not installed.

#include "core/worker.hpp"
#include "http/compression.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <string_view>

namespace js::worker_detail {

using ConnClock = std::chrono::steady_clock;

// Writes are split into chunks of at most this size while limit_rate is
// active, so a single write never exceeds the bucket by much.
constexpr size_t RATE_LIMITED_CHUNK = 16 * 1024;
constexpr size_t READ_CHUNK = 16 * 1024;
constexpr int TLS_HANDSHAKE_TIMEOUT_MS = 5000;
// A response must make progress at least this often (slow-reading client).
constexpr int WRITE_IDLE_TIMEOUT_MS = 30000;

// Router snapshot of the request the current thread is handling. Pinned at
// the outermost request entry point so that a SIGHUP reload never swaps the
// router (and the Config its RouteResult pointers refer to) mid-request.
inline thread_local std::shared_ptr<const Router> t_router_pin;
inline thread_local int t_router_pin_depth = 0;

class RouterPinScope {
public:
    explicit RouterPinScope(const SharedRouter* shared) : active_(shared != nullptr) {
        if (active_ && t_router_pin_depth++ == 0) t_router_pin = shared->load();
    }
    ~RouterPinScope() {
        if (active_ && --t_router_pin_depth == 0) t_router_pin.reset();
    }
    RouterPinScope(const RouterPinScope&) = delete;
    RouterPinScope& operator=(const RouterPinScope&) = delete;

private:
    bool active_;
};

uint8_t compression_mask(const Config& config);
bool set_blocking(int fd, bool blocking);
// Case-insensitive search for `token` in a comma-separated header value.
bool header_has_token(std::string_view value, std::string_view token);

} // namespace js::worker_detail
