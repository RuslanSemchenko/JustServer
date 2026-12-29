#include "net/proxy_protocol.hpp"
#include <cassert>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>
#include <sys/socket.h>
#include <unistd.h>

namespace {

js::ProxyParseResult parse(std::string_view text) {
    return js::parse_proxy_header(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(text.data()), text.size()));
}

js::ProxyParseResult parse(const std::vector<uint8_t>& bytes) {
    return js::parse_proxy_header(bytes);
}

std::vector<uint8_t> v2_header(uint8_t ver_cmd, uint8_t fam, const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> out = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51,
                                0x55, 0x49, 0x54, 0x0A, ver_cmd, fam,
                                static_cast<uint8_t>(payload.size() >> 8),
                                static_cast<uint8_t>(payload.size() & 0xFF)};
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

js::IpRule rule(std::array<uint8_t, 16> addr, uint8_t bits, bool ipv6) {
    js::IpRule r;
    r.allow = true;
    r.ipv6 = ipv6;
    r.prefix_bits = bits;
    r.address = addr;
    return r;
}

void test_v1() {
    auto r = parse("PROXY TCP4 192.0.2.1 198.51.100.2 56324 443\r\nGET /");
    assert(r.status == js::ProxyParseStatus::OK);
    assert(r.header.version == 1);
    assert(r.header.src_ip == "192.0.2.1");
    assert(r.header.dst_ip == "198.51.100.2");
    assert(r.header.src_port == 56324 && r.header.dst_port == 443);
    assert(r.header.consumed == std::strlen("PROXY TCP4 192.0.2.1 198.51.100.2 56324 443\r\n"));

    r = parse("PROXY TCP6 2001:db8::1 2001:db8::2 1 65535\r\n");
    assert(r.status == js::ProxyParseStatus::OK && r.header.ipv6);
    assert(r.header.src_ip == "2001:db8::1");

    r = parse("PROXY UNKNOWN\r\n");
    assert(r.status == js::ProxyParseStatus::OK && r.header.unspec);
    r = parse("PROXY UNKNOWN ffff::1 ffff::2 1 2\r\n");
    assert(r.status == js::ProxyParseStatus::OK && r.header.unspec);

    assert(parse("PROXY TCP4 192.0.2.1").status == js::ProxyParseStatus::INCOMPLETE);
    assert(parse("PRO").status == js::ProxyParseStatus::INCOMPLETE);

    const char* invalid[] = {
        "PROXY TCP4 192.0.2.1 198.51.100.2 56324 65536\r\n",
        "PROXY TCP4 192.0.2.1 198.51.100.2 056324 443\r\n",
        "PROXY TCP4 192.0.2.1  198.51.100.2 1 2\r\n",
        "PROXY TCP4 2001:db8::1 198.51.100.2 1 2\r\n",
        "PROXY TCP6 192.0.2.1 198.51.100.2 1 2\r\n",
        "PROXY TCP4 192.0.2.1 198.51.100.2 1 2 3\r\n",
        "PROXY UDP4 192.0.2.1 198.51.100.2 1 2\r\n",
        "PROXY TCP4 192.0.2.1 198.51.100.2 1 2\n",
        "PROXY TCP4 192.0.2.1 198.51.100.2 -1 2\r\n",
        "GET / HTTP/1.1\r\n",
    };
    for (const char* text : invalid) {
        assert(parse(text).status == js::ProxyParseStatus::INVALID);
    }

    // 107 bytes is the hard limit, including CRLF.
    std::string longest = "PROXY UNKNOWN " + std::string(107 - 16, 'x') + "\r\n";
    assert(longest.size() == 107);
    assert(parse(longest).status == js::ProxyParseStatus::OK);
    std::string too_long = "PROXY UNKNOWN " + std::string(107 - 15, 'x') + "\r\n";
    assert(parse(too_long).status == js::ProxyParseStatus::INVALID);
    assert(parse("PROXY UNKNOWN " + std::string(200, 'x')).status ==
           js::ProxyParseStatus::INVALID);
    std::cout << "  [PASS] PROXY v1\n";
}

void test_v2() {
    std::vector<uint8_t> v4 = {192, 0, 2, 1, 198, 51, 100, 2, 0xDC, 0x04, 0x01, 0xBB};
    auto r = parse(v2_header(0x21, 0x11, v4));
    assert(r.status == js::ProxyParseStatus::OK);
    assert(r.header.version == 2 && !r.header.ipv6);
    assert(r.header.src_ip == "192.0.2.1" && r.header.src_port == 56324);
    assert(r.header.dst_port == 443 && r.header.consumed == 16 + 12);

    std::vector<uint8_t> v6(36, 0);
    v6[0] = 0x20; v6[1] = 0x01; v6[2] = 0x0d; v6[3] = 0xb8; v6[15] = 1;
    v6[35] = 80;  // destination port
    r = parse(v2_header(0x21, 0x21, v6));
    assert(r.status == js::ProxyParseStatus::OK && r.header.ipv6);
    assert(r.header.src_ip == "2001:db8::1" && r.header.src_port == 0);
    assert(r.header.dst_ip == "::" && r.header.dst_port == 80);

    // TLVs after the addresses: valid, then truncated.
    auto with_tlv = v4;
    with_tlv.insert(with_tlv.end(), {0x04, 0x00, 0x02, 'a', 'b'});
    assert(parse(v2_header(0x21, 0x11, with_tlv)).status == js::ProxyParseStatus::OK);
    auto bad_tlv = v4;
    bad_tlv.insert(bad_tlv.end(), {0x04, 0x00, 0x05, 'a'});
    assert(parse(v2_header(0x21, 0x11, bad_tlv)).status == js::ProxyParseStatus::INVALID);

    // LOCAL and UNSPEC keep the peer address.
    r = parse(v2_header(0x20, 0x00, {}));
    assert(r.status == js::ProxyParseStatus::OK && r.header.local);
    r = parse(v2_header(0x21, 0x00, {}));
    assert(r.status == js::ProxyParseStatus::OK && r.header.unspec);

    assert(parse(v2_header(0x11, 0x11, v4)).status == js::ProxyParseStatus::INVALID); // version
    assert(parse(v2_header(0x22, 0x11, v4)).status == js::ProxyParseStatus::INVALID); // command
    assert(parse(v2_header(0x21, 0x12, v4)).status == js::ProxyParseStatus::INVALID); // UDP
    assert(parse(v2_header(0x21, 0x11, {1, 2, 3})).status == js::ProxyParseStatus::INVALID);
    assert(parse(v2_header(0x21, 0x41, v4)).status == js::ProxyParseStatus::INVALID);

    // Length limit: 536 bytes of addresses + TLVs.
    std::vector<uint8_t> max_payload = v4;
    max_payload.push_back(0x20);
    const size_t tlv_len = 536 - max_payload.size() - 2;
    max_payload.push_back(static_cast<uint8_t>(tlv_len >> 8));
    max_payload.push_back(static_cast<uint8_t>(tlv_len & 0xFF));
    max_payload.resize(536, 0);
    assert(parse(v2_header(0x21, 0x11, max_payload)).status == js::ProxyParseStatus::OK);
    max_payload.push_back(0);
    assert(parse(v2_header(0x21, 0x11, max_payload)).status == js::ProxyParseStatus::INVALID);

    auto full = v2_header(0x21, 0x11, v4);
    for (size_t n = 1; n < full.size(); ++n) {
        std::vector<uint8_t> prefix(full.begin(), full.begin() + static_cast<long>(n));
        assert(parse(prefix).status == js::ProxyParseStatus::INCOMPLETE);
    }
    std::cout << "  [PASS] PROXY v2\n";
}

void test_trusted_and_socket() {
    std::vector<js::IpRule> rules = {
        rule({10, 0, 0, 0}, 8, false),
        rule({0x20, 0x01, 0x0d, 0xb8}, 32, true),
        rule({192, 168, 1, 128}, 25, false),
    };
    assert(js::ip_matches_any("10.1.2.3", rules));
    assert(!js::ip_matches_any("11.0.0.1", rules));
    assert(js::ip_matches_any("2001:db8::5", rules));
    assert(!js::ip_matches_any("2001:db9::5", rules));
    assert(js::ip_matches_any("192.168.1.200", rules));
    assert(!js::ip_matches_any("192.168.1.100", rules));
    assert(!js::ip_matches_any("not-an-ip", rules));
    assert(!js::ip_matches_any("10.1.2.3", {}));

    auto run = [&](const std::string& wire, const std::string& peer) {
        int fds[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        assert(write(fds[1], wire.data(), wire.size()) == static_cast<ssize_t>(wire.size()));
        shutdown(fds[1], SHUT_WR);
        js::ProxyHeaderReader reader;
        std::optional<std::string> ip;
        if (reader.step(fds[0], peer, rules) == js::ProxyReadStatus::DONE) {
            ip = reader.client_ip();
        }
        char rest[64] = {};
        const ssize_t n = ip ? read(fds[0], rest, sizeof(rest)) : 0;
        close(fds[0]);
        close(fds[1]);
        return std::make_pair(ip, std::string(rest, n > 0 ? static_cast<size_t>(n) : 0));
    };

    // Exactly the header is consumed; the request bytes stay in the socket.
    auto [ip, rest] = run("PROXY TCP4 203.0.113.7 10.0.0.1 5000 80\r\nGET / HTTP/1.1\r\n", "10.0.0.2");
    assert(ip && *ip == "203.0.113.7");
    assert(rest == "GET / HTTP/1.1\r\n");

    auto v2 = v2_header(0x21, 0x11, {203, 0, 113, 9, 10, 0, 0, 1, 0, 1, 0, 2});
    auto [ip2, rest2] = run(std::string(v2.begin(), v2.end()) + "\x16\x03\x01", "10.0.0.2");
    assert(ip2 && *ip2 == "203.0.113.9" && rest2 == "\x16\x03\x01");

    auto local = v2_header(0x20, 0x00, {});
    auto [ip3, rest3] = run(std::string(local.begin(), local.end()) + "x", "10.0.0.2");
    assert(ip3 && *ip3 == "10.0.0.2" && rest3 == "x");

    // Untrusted peer, missing header, truncated header.
    assert(!run("PROXY TCP4 203.0.113.7 10.0.0.1 5000 80\r\n", "8.8.8.8").first);
    assert(!run("GET / HTTP/1.1\r\nHost: a\r\n\r\n", "10.0.0.2").first);
    assert(!run("PROXY TCP4 203.0.113.7", "10.0.0.2").first);
    assert(!run("PROXY UNKNOWN " + std::string(200, 'x') + "\r\n", "10.0.0.2").first);

    // Non-blocking: a header that arrives byte by byte needs several steps,
    // never blocks and leaves the following bytes in the socket.
    auto incremental = [&](const std::string& header, const std::string& tail) {
        int fds[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, fds) == 0);
        js::ProxyHeaderReader reader;
        assert(reader.step(fds[0], "10.0.0.2", rules) == js::ProxyReadStatus::NEED_MORE);
        for (size_t i = 0; i + 1 < header.size(); ++i) {
            assert(write(fds[1], &header[i], 1) == 1);
            assert(reader.step(fds[0], "10.0.0.2", rules) == js::ProxyReadStatus::NEED_MORE);
        }
        const std::string last = header.substr(header.size() - 1) + tail;
        assert(write(fds[1], last.data(), last.size()) == static_cast<ssize_t>(last.size()));
        assert(reader.step(fds[0], "10.0.0.2", rules) == js::ProxyReadStatus::DONE);
        char rest[64] = {};
        const ssize_t n = read(fds[0], rest, sizeof(rest));
        close(fds[0]);
        close(fds[1]);
        assert(std::string(rest, n > 0 ? static_cast<size_t>(n) : 0) == tail);
        return reader.client_ip();
    };
    assert(incremental("PROXY TCP4 203.0.113.7 10.0.0.1 5000 80\r\n", "GET /") ==
           "203.0.113.7");
    assert(incremental(std::string(v2.begin(), v2.end()), "\x16\x03") == "203.0.113.9");

    // Untrusted peers fail before anything is read.
    {
        int fds[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, fds) == 0);
        js::ProxyHeaderReader reader;
        assert(reader.step(fds[0], "8.8.8.8", rules) == js::ProxyReadStatus::FAILED);
        close(fds[0]);
        close(fds[1]);
    }
    std::cout << "  [PASS] PROXY trusted CIDRs and socket reader\n";
}

} // namespace

void run_proxy_protocol_tests() {
    std::cout << "=== PROXY Protocol Tests ===\n";
    test_v1();
    test_v2();
    test_trusted_and_socket();
    std::cout << "=== All PROXY protocol tests passed ===\n\n";
}
