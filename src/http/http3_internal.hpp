#pragma once

// Internal helpers shared by the HTTP/3 translation units
// (http3.cpp, http3_tls.cpp, http3_callbacks.cpp).
// Not part of the public API.

#include "http/http3.hpp"

#include <ngtcp2/ngtcp2.h>

#include <sys/socket.h>
#include <algorithm>
#include <cstring>
#include <ctime>

// Helper: get current timestamp in nanoseconds for ngtcp2
inline ngtcp2_tstamp get_timestamp_ns() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<ngtcp2_tstamp>(ts.tv_sec) * 1000000000ULL +
           static_cast<ngtcp2_tstamp>(ts.tv_nsec);
}

namespace js {

inline bool copy_socket_address(sockaddr_storage& destination, socklen_t& destination_len,
                                const sockaddr* source, socklen_t source_len) {
    if (!source || source_len == 0 || source_len > sizeof(destination)) return false;
    std::memcpy(&destination, source, source_len);
    destination_len = source_len;
    return true;
}

// === Helper: convert between ngtcp2_cid and QuicConnectionId ===

[[maybe_unused]] inline QuicConnectionId from_ngtcp2_cid(const ngtcp2_cid* cid) {
    QuicConnectionId result;
    result.len = cid->datalen;
    result.len = std::min(result.len, result.data.size());
    std::memcpy(result.data.data(), cid->data, result.len);
    return result;
}

[[maybe_unused]] inline ngtcp2_cid to_ngtcp2_cid(const QuicConnectionId& cid) {
    ngtcp2_cid result;
    ngtcp2_cid_init(&result, cid.data.data(), cid.len);
    return result;
}

} // namespace js
