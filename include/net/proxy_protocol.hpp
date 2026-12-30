#pragma once

#include "core/config.hpp"
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace js {

// HAProxy PROXY protocol v1 (text) and v2 (binary) header parsing.
// The parser is strict and bounded: a v1 line is at most 107 bytes including
// CRLF, a v2 header carries at most 536 bytes of addresses and TLVs.
struct ProxyHeader {
    int version = 0;          // 1 or 2
    bool local = false;       // v2 LOCAL command: keep the real peer address
    bool unspec = false;      // v1 UNKNOWN / v2 AF_UNSPEC: keep the real peer address
    bool ipv6 = false;
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    size_t consumed = 0;      // Header length in bytes
};

enum class ProxyParseStatus : std::uint8_t {
    OK,
    INCOMPLETE,               // Valid prefix, more bytes are needed
    INVALID,
};

struct ProxyParseResult {
    ProxyParseStatus status = ProxyParseStatus::INVALID;
    ProxyHeader header;
};

constexpr size_t PROXY_V1_MAX_LENGTH = 107;
constexpr size_t PROXY_V2_HEADER_LENGTH = 16;
constexpr size_t PROXY_V2_MAX_PAYLOAD = 536;
constexpr size_t PROXY_MAX_HEADER_LENGTH = PROXY_V2_HEADER_LENGTH + PROXY_V2_MAX_PAYLOAD;

// Parse a PROXY header from the start of `data` (the initial connection buffer).
ProxyParseResult parse_proxy_header(std::span<const uint8_t> data);

// True if `ip` (textual IPv4/IPv6) is covered by one of the CIDR rules.
bool ip_matches_any(std::string_view ip, std::span<const IpRule> rules);

enum class ProxyReadStatus : std::uint8_t {
    DONE,                     // Header consumed, effective address available
    NEED_MORE,                // Wait for readability (the caller owns the timeout)
    FAILED,                   // Untrusted peer, invalid header or EOF: close
};

// Incremental, non-blocking reader of one PROXY header. Never blocks and
// never consumes a byte after the header: the TLS/HTTP bytes that follow
// stay in the socket. At most PROXY_MAX_HEADER_LENGTH bytes are buffered.
class ProxyHeaderReader {
public:
    // `fd` must be non-blocking for the call to never wait.
    ProxyReadStatus step(int fd, const std::string& peer_ip, std::span<const IpRule> trusted);

    // Effective client address after DONE.
    const std::string& client_ip() const { return client_ip_; }

private:
    std::string buffered_;
    std::string client_ip_;
};

} // namespace js
