#include "net/proxy_protocol.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <arpa/inet.h>
#include <sys/socket.h>

namespace js {

namespace {

constexpr std::array<uint8_t, 12> V2_SIGNATURE = {
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A};
constexpr std::string_view V1_PREFIX = "PROXY ";
constexpr size_t MAX_V1_ADDRESS_LENGTH = 45;

bool is_prefix_of(std::span<const uint8_t> data, std::span<const uint8_t> pattern) {
    const size_t n = std::min(data.size(), pattern.size());
    return std::memcmp(data.data(), pattern.data(), n) == 0;
}

// Decimal port: 1-5 digits, no sign, no leading zero, at most 65535.
bool parse_port(std::string_view text, uint16_t& out) {
    if (text.empty() || text.size() > 5) return false;
    if (text.size() > 1 && text[0] == '0') return false;
    uint32_t value = 0;
    for (const char c : text) {
        if (c < '0' || c > '9') return false;
        value = value * 10 + static_cast<uint32_t>(c - '0');
    }
    if (value > 65535) return false;
    out = static_cast<uint16_t>(value);
    return true;
}

bool parse_v1_address(std::string_view text, bool ipv6, std::string& out) {
    if (text.empty() || text.size() > MAX_V1_ADDRESS_LENGTH) return false;
    char buf[MAX_V1_ADDRESS_LENGTH + 1] = {};
    std::memcpy(buf, text.data(), text.size());
    std::array<uint8_t, 16> bin{};
    if (inet_pton(ipv6 ? AF_INET6 : AF_INET, buf, bin.data()) != 1) return false;
    char norm[INET6_ADDRSTRLEN] = {};
    if (!inet_ntop(ipv6 ? AF_INET6 : AF_INET, bin.data(), norm, sizeof(norm))) return false;
    out = norm;
    return true;
}

ProxyParseResult parse_v1(std::span<const uint8_t> data) {
    ProxyParseResult result;
    const auto prefix = std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(V1_PREFIX.data()), V1_PREFIX.size());
    if (!is_prefix_of(data, prefix)) return result;

    const size_t limit = std::min(data.size(), PROXY_V1_MAX_LENGTH);
    size_t line_end = 0;
    bool found = false;
    for (size_t i = 0; i < limit; ++i) {
        const uint8_t c = data[i];
        if (c == '\r') {
            if (i + 1 >= data.size()) {
                result.status = i + 1 >= PROXY_V1_MAX_LENGTH ? ProxyParseStatus::INVALID
                                                             : ProxyParseStatus::INCOMPLETE;
                return result;
            }
            if (data[i + 1] != '\n' || i + 2 > PROXY_V1_MAX_LENGTH) return result;
            line_end = i;
            found = true;
            break;
        }
        if (c < 0x20 || c > 0x7e) return result;
    }
    if (!found) {
        result.status = data.size() < PROXY_V1_MAX_LENGTH ? ProxyParseStatus::INCOMPLETE
                                                          : ProxyParseStatus::INVALID;
        return result;
    }

    std::string_view line(reinterpret_cast<const char*>(data.data()), line_end);
    line.remove_prefix(V1_PREFIX.size());

    ProxyHeader header;
    header.version = 1;
    header.consumed = line_end + 2;

    if (line == "UNKNOWN" || line.starts_with("UNKNOWN ")) {
        header.unspec = true;
        result.status = ProxyParseStatus::OK;
        result.header = std::move(header);
        return result;
    }

    std::array<std::string_view, 5> fields{};
    size_t count = 0;
    size_t pos = 0;
    while (true) {
        const size_t space = line.find(' ', pos);
        const auto field = line.substr(pos, space == std::string_view::npos ? std::string_view::npos
                                                                             : space - pos);
        if (field.empty() || count >= fields.size()) return result;
        fields[count++] = field;
        if (space == std::string_view::npos) break;
        pos = space + 1;
    }
    if (count != 5) return result;

    if (fields[0] == "TCP4") header.ipv6 = false;
    else if (fields[0] == "TCP6") header.ipv6 = true;
    else return result;

    if (!parse_v1_address(fields[1], header.ipv6, header.src_ip) ||
        !parse_v1_address(fields[2], header.ipv6, header.dst_ip) ||
        !parse_port(fields[3], header.src_port) ||
        !parse_port(fields[4], header.dst_port)) {
        return result;
    }
    result.status = ProxyParseStatus::OK;
    result.header = std::move(header);
    return result;
}

bool tlvs_valid(std::span<const uint8_t> tlvs) {
    size_t pos = 0;
    while (pos < tlvs.size()) {
        if (tlvs.size() - pos < 3) return false;
        const size_t len = (static_cast<size_t>(tlvs[pos + 1]) << 8) | tlvs[pos + 2];
        pos += 3;
        if (len > tlvs.size() - pos) return false;
        pos += len;
    }
    return true;
}

ProxyParseResult parse_v2(std::span<const uint8_t> data) {
    ProxyParseResult result;
    if (data.size() < PROXY_V2_HEADER_LENGTH) {
        result.status = ProxyParseStatus::INCOMPLETE;
        return result;
    }
    const uint8_t ver_cmd = data[12];
    const uint8_t fam = data[13];
    const size_t len = (static_cast<size_t>(data[14]) << 8) | data[15];
    if ((ver_cmd >> 4) != 2) return result;
    const uint8_t cmd = ver_cmd & 0x0F;
    if (cmd > 1) return result;
    if (len > PROXY_V2_MAX_PAYLOAD) return result;
    if (data.size() - PROXY_V2_HEADER_LENGTH < len) {
        result.status = ProxyParseStatus::INCOMPLETE;
        return result;
    }

    const uint8_t family = fam >> 4;
    const uint8_t transport = fam & 0x0F;
    if (family > 3 || transport > 2) return result;
    if ((family == 0) != (transport == 0)) return result;

    size_t addr_len = 0;
    if (family == 1) addr_len = 12;
    else if (family == 2) addr_len = 36;
    else if (family == 3) addr_len = 216;
    if (len < addr_len) return result;

    const auto payload = data.subspan(PROXY_V2_HEADER_LENGTH, len);
    if (!tlvs_valid(payload.subspan(addr_len))) return result;

    ProxyHeader header;
    header.version = 2;
    header.consumed = PROXY_V2_HEADER_LENGTH + len;

    if (cmd == 0) {
        header.local = true;
    } else if (family == 0) {
        header.unspec = true;
    } else if (transport == 1 && (family == 1 || family == 2)) {
        header.ipv6 = family == 2;
        const int af = header.ipv6 ? AF_INET6 : AF_INET;
        const size_t alen = header.ipv6 ? 16 : 4;
        char buf[INET6_ADDRSTRLEN] = {};
        if (!inet_ntop(af, payload.data(), buf, sizeof(buf))) return result;
        header.src_ip = buf;
        if (!inet_ntop(af, payload.data() + alen, buf, sizeof(buf))) return result;
        header.dst_ip = buf;
        header.src_port = static_cast<uint16_t>((payload[2 * alen] << 8) | payload[2 * alen + 1]);
        header.dst_port = static_cast<uint16_t>((payload[2 * alen + 2] << 8) | payload[2 * alen + 3]);
    } else {
        // Only TCP over IPv4/IPv6 is supported for the PROXY command.
        return result;
    }
    result.status = ProxyParseStatus::OK;
    result.header = std::move(header);
    return result;
}

// Consume exactly `len` bytes that a previous MSG_PEEK already saw.
bool consume_peeked(int fd, char* buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        const ssize_t n = recv(fd, buf + got, len - got, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

} // namespace

ProxyParseResult parse_proxy_header(std::span<const uint8_t> data) {
    if (data.empty()) return {ProxyParseStatus::INCOMPLETE, {}};
    if (data[0] == V2_SIGNATURE[0]) {
        if (!is_prefix_of(data, V2_SIGNATURE)) return {};
        return parse_v2(data);
    }
    return parse_v1(data);
}

bool ip_matches_any(std::string_view ip, std::span<const IpRule> rules) {
    if (ip.empty() || ip.size() > MAX_V1_ADDRESS_LENGTH) return false;
    char buf[MAX_V1_ADDRESS_LENGTH + 1] = {};
    std::memcpy(buf, ip.data(), ip.size());
    std::array<uint8_t, 16> addr{};
    const bool ipv6 = ip.find(':') != std::string_view::npos;
    if (inet_pton(ipv6 ? AF_INET6 : AF_INET, buf, addr.data()) != 1) return false;

    for (const auto& rule : rules) {
        if (rule.match_all) return true;
        if (rule.ipv6 != ipv6) continue;
        const size_t bits = std::min<size_t>(rule.prefix_bits, ipv6 ? 128 : 32);
        const size_t full = bits / 8;
        if (std::memcmp(addr.data(), rule.address.data(), full) != 0) continue;
        const size_t rest = bits % 8;
        if (rest != 0) {
            const auto mask = static_cast<uint8_t>(0xFF << (8 - rest));
            if ((addr[full] & mask) != (rule.address[full] & mask)) continue;
        }
        return true;
    }
    return false;
}

ProxyReadStatus ProxyHeaderReader::step(int fd, const std::string& peer_ip,
                                        std::span<const IpRule> trusted) {
    if (!ip_matches_any(peer_ip, trusted)) return ProxyReadStatus::FAILED;

    // Peek, then consume only bytes that belong to the header: while the
    // header is incomplete every available byte is part of it; once it is
    // complete exactly the missing tail is consumed and the TLS/HTTP bytes
    // that follow stay in the socket.
    std::array<char, PROXY_MAX_HEADER_LENGTH> peeked{};
    while (true) {
        if (buffered_.size() >= PROXY_MAX_HEADER_LENGTH) return ProxyReadStatus::FAILED;
        const size_t room = PROXY_MAX_HEADER_LENGTH - buffered_.size();
        const ssize_t n = recv(fd, peeked.data(), room, MSG_PEEK | MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return ProxyReadStatus::NEED_MORE;
            return ProxyReadStatus::FAILED;
        }
        if (n == 0) return ProxyReadStatus::FAILED;  // EOF before a complete header
        const auto got = static_cast<size_t>(n);

        std::string candidate = buffered_;
        candidate.append(peeked.data(), got);
        const auto parsed = parse_proxy_header(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(candidate.data()), candidate.size()));
        if (parsed.status == ProxyParseStatus::INVALID) return ProxyReadStatus::FAILED;
        if (parsed.status == ProxyParseStatus::INCOMPLETE) {
            if (!consume_peeked(fd, peeked.data(), got)) return ProxyReadStatus::FAILED;
            buffered_.append(peeked.data(), got);
            continue;
        }
        const size_t consumed = parsed.header.consumed;
        if (consumed <= buffered_.size() || consumed > candidate.size()) {
            return ProxyReadStatus::FAILED;
        }
        if (!consume_peeked(fd, peeked.data(), consumed - buffered_.size())) {
            return ProxyReadStatus::FAILED;
        }
        buffered_.clear();
        client_ip_ = (parsed.header.local || parsed.header.unspec) ? peer_ip
                                                                    : parsed.header.src_ip;
        return ProxyReadStatus::DONE;
    }
}

} // namespace js
