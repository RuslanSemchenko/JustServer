#include "http/http2.hpp"
#include <iostream>
#include <functional>
#include <cstring>
#include <memory>

bool register_test(const char* name, std::function<bool()> func);

#define TEST(name) \
    static bool test_##name(); \
    static bool _reg_##name = register_test(#name, test_##name); \
    static bool test_##name()

#define ASSERT_TRUE(expr) \
    do { if (!(expr)) { std::cerr << "  FAIL: " << #expr << " at " << __FILE__ << ":" << __LINE__ << "\n"; return false; } } while(0)
#define ASSERT_FALSE(expr) ASSERT_TRUE(!(expr))
#define ASSERT_EQ(a, b) \
    do { if ((a) != (b)) { std::cerr << "  FAIL: " << #a << " != " << #b << " at " << __FILE__ << ":" << __LINE__ << "\n"; return false; } } while(0)

using namespace js;

// Literal without indexing, name "a", Huffman-coded value
static std::optional<std::string> decode_huffman_value(const std::vector<uint8_t>& coded) {
    std::vector<uint8_t> block = {0x00, 0x01, 'a'};
    size_t length = coded.size();
    if (length < 127) {
        block.push_back(static_cast<uint8_t>(0x80 | length));
    } else {
        block.push_back(0xff);
        for (length -= 127; length >= 128; length >>= 7) {
            block.push_back(static_cast<uint8_t>((length & 0x7f) | 0x80));
        }
        block.push_back(static_cast<uint8_t>(length));
    }
    block.insert(block.end(), coded.begin(), coded.end());
    HPACKDecoder decoder;
    auto result = decoder.decode(block);
    if (!result || result->size() != 1) return std::nullopt;
    return (*result)[0].second;
}

// Codes that straddle octet boundaries (RFC 7541 Appendix C)
TEST(hpack_huffman_rfc_vectors) {
    const std::vector<std::pair<std::string, std::vector<uint8_t>>> cases = {
        {"www.example.com", {0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff}},
        {"no-cache", {0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf}},
        {"custom-value", {0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf}},
        {"Mon, 21 Oct 2013 20:13:21 GMT", {0xd0, 0x7a, 0xbe, 0x94, 0x10, 0x54, 0xd4, 0x44, 0xa8, 0x20, 0x05, 0x95, 0x04, 0x0b, 0x81, 0x66, 0xe0, 0x82, 0xa6, 0x2d, 0x1b, 0xff}},
    };
    for (const auto& [text, coded] : cases) {
        auto decoded = decode_huffman_value(coded);
        ASSERT_TRUE(decoded.has_value());
        ASSERT_EQ(*decoded, text);
    }
    return true;
}

TEST(hpack_huffman_every_octet) {
    // Octets 0..255 in order, encoded with the Appendix B code
    const std::vector<uint8_t> coded = {
        0xff, 0xc7, 0xff, 0xfd, 0x8f, 0xff, 0xff, 0xe2, 0xff, 0xff, 0xfe, 0x3f,
        0xff, 0xff, 0xe4, 0xff, 0xff, 0xfe, 0x5f, 0xff, 0xff, 0xe6, 0xff, 0xff,
        0xfe, 0x7f, 0xff, 0xff, 0xe8, 0xff, 0xff, 0xea, 0xff, 0xff, 0xff, 0xf3,
        0xff, 0xff, 0xfa, 0x7f, 0xff, 0xff, 0xab, 0xff, 0xff, 0xff, 0xdf, 0xff,
        0xff, 0xeb, 0xff, 0xff, 0xfe, 0xcf, 0xff, 0xff, 0xed, 0xff, 0xff, 0xfe,
        0xef, 0xff, 0xff, 0xef, 0xff, 0xff, 0xff, 0x0f, 0xff, 0xff, 0xf1, 0xff,
        0xff, 0xff, 0x2f, 0xff, 0xff, 0xff, 0xbf, 0xff, 0xff, 0xcf, 0xff, 0xff,
        0xfd, 0x3f, 0xff, 0xff, 0xd7, 0xff, 0xff, 0xfd, 0xbf, 0xff, 0xff, 0xdf,
        0xff, 0xff, 0xfe, 0x3f, 0xff, 0xff, 0xe7, 0xff, 0xff, 0xfe, 0xbf, 0xff,
        0xff, 0xed, 0x4f, 0xe3, 0xf9, 0xff, 0xaf, 0xfc, 0xab, 0xf1, 0xfe, 0xbf,
        0xaf, 0xef, 0xe7, 0xfd, 0xfd, 0x2c, 0xbb, 0x00, 0x08, 0x99, 0x69, 0xb7,
        0x1d, 0x79, 0xfb, 0x9f, 0x7f, 0xff, 0x20, 0xff, 0xbf, 0xf3, 0xff, 0x50,
        0xdd, 0xbd, 0x7f, 0x06, 0x1c, 0x58, 0xf2, 0x65, 0xcd, 0x9f, 0x46, 0x9d,
        0x5a, 0xf6, 0x6d, 0xdd, 0xbf, 0x87, 0x1e, 0x5f, 0x9c, 0xff, 0x7f, 0xf7,
        0xff, 0xfc, 0x3f, 0xf9, 0xff, 0xe4, 0x5f, 0xff, 0x47, 0x19, 0x24, 0x2c,
        0xb3, 0x4e, 0x6e, 0x9d, 0x68, 0xa6, 0xa3, 0xd7, 0xda, 0xc4, 0x26, 0xde,
        0xfe, 0x3c, 0xfa, 0xf7, 0xff, 0xfb, 0xfe, 0x7f, 0xfb, 0xff, 0xdf, 0xff,
        0xff, 0xfc, 0xff, 0xfe, 0x6f, 0xff, 0xf4, 0xbf, 0xff, 0x9f, 0xff, 0xfa,
        0x3f, 0xff, 0xd3, 0xff, 0xff, 0x53, 0xff, 0xfd, 0x5f, 0xff, 0xfb, 0x3f,
        0xff, 0xeb, 0x7f, 0xff, 0xda, 0xff, 0xff, 0xb7, 0xff, 0xff, 0x73, 0xff,
        0xfe, 0xef, 0xff, 0xfd, 0xef, 0xff, 0xfe, 0xbf, 0xff, 0xfb, 0xff, 0xff,
        0xfd, 0x9f, 0xff, 0xfd, 0xbf, 0xff, 0xeb, 0xff, 0xff, 0xe0, 0xff, 0xff,
        0xee, 0xff, 0xff, 0xc3, 0xff, 0xff, 0x8b, 0xff, 0xff, 0x1f, 0xff, 0xfe,
        0x4f, 0xff, 0xee, 0x7f, 0xff, 0xb1, 0xff, 0xff, 0x97, 0xff, 0xfd, 0x9f,
        0xff, 0xfc, 0xdf, 0xff, 0xf9, 0xff, 0xff, 0xfb, 0xff, 0xff, 0xda, 0xff,
        0xfe, 0xef, 0xff, 0xf4, 0xff, 0xff, 0xb7, 0xff, 0xfe, 0xe7, 0xff, 0xfe,
        0x8f, 0xff, 0xfd, 0x3f, 0xff, 0xde, 0xff, 0xff, 0xd5, 0xff, 0xfe, 0xef,
        0xff, 0xfb, 0xdf, 0xff, 0xfe, 0x1f, 0xff, 0xdf, 0xff, 0xff, 0x7f, 0xff,
        0xff, 0x5f, 0xff, 0xfe, 0xcf, 0xff, 0xf0, 0x7f, 0xff, 0x87, 0xff, 0xfe,
        0x0f, 0xff, 0xf1, 0x7f, 0xff, 0xed, 0xff, 0xff, 0x87, 0xff, 0xff, 0x77,
        0xff, 0xfe, 0xff, 0xff, 0xea, 0xff, 0xff, 0x8b, 0xff, 0xfe, 0x3f, 0xff,
        0xf9, 0x3f, 0xff, 0xf8, 0x7f, 0xff, 0xcb, 0xff, 0xff, 0x37, 0xff, 0xff,
        0x1f, 0xff, 0xff, 0x83, 0xff, 0xff, 0xe1, 0xff, 0xfe, 0xbf, 0xff, 0xe3,
        0xff, 0xff, 0x3f, 0xff, 0xff, 0x2f, 0xff, 0xfa, 0x3f, 0xff, 0xfd, 0x9f,
        0xff, 0xff, 0x17, 0xff, 0xff, 0xc7, 0xff, 0xff, 0xf2, 0x7f, 0xff, 0xfd,
        0xef, 0xff, 0xff, 0xbf, 0xff, 0xff, 0xf2, 0xff, 0xff, 0xf8, 0xff, 0xff,
        0xfb, 0x7f, 0xff, 0x97, 0xff, 0xf8, 0xff, 0xff, 0xfe, 0x6f, 0xff, 0xff,
        0xc1, 0xff, 0xff, 0xf8, 0x7f, 0xff, 0xfe, 0x7f, 0xff, 0xff, 0xc5, 0xff,
        0xff, 0xe5, 0xff, 0xfe, 0x4f, 0xff, 0xf2, 0xff, 0xff, 0xfd, 0x1f, 0xff,
        0xff, 0x4f, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfe, 0x3f, 0xff, 0xff, 0xc9,
        0xff, 0xff, 0xf9, 0x7f, 0xff, 0xb3, 0xff, 0xff, 0xcf, 0xff, 0xfb, 0x7f,
        0xff, 0xcd, 0xff, 0xff, 0x4f, 0xff, 0xf9, 0xff, 0xff, 0xd1, 0xff, 0xff,
        0xcf, 0xff, 0xfe, 0xaf, 0xff, 0xfa, 0xff, 0xff, 0xfd, 0xdf, 0xff, 0xfe,
        0xff, 0xff, 0xff, 0x4f, 0xff, 0xff, 0x5f, 0xff, 0xff, 0xab, 0xff, 0xff,
        0xa7, 0xff, 0xff, 0xd7, 0xff, 0xff, 0xf9, 0xbf, 0xff, 0xfe, 0xcf, 0xff,
        0xff, 0xb7, 0xff, 0xff, 0xf3, 0xff, 0xff, 0xfe, 0x8f, 0xff, 0xff, 0xd3,
        0xff, 0xff, 0xfa, 0xbf, 0xff, 0xff, 0x5f, 0xff, 0xff, 0xff, 0x7f, 0xff,
        0xfe, 0xcf, 0xff, 0xff, 0xdb, 0xff, 0xff, 0xfb, 0xbf, 0xff, 0xff, 0x7f,
        0xff, 0xff, 0xf0, 0xff, 0xff, 0xfb, 0xbf,
    };
    std::string expected;
    for (int i = 0; i < 256; ++i) expected += static_cast<char>(i);
    auto decoded = decode_huffman_value(coded);
    ASSERT_TRUE(decoded.has_value());
    ASSERT_EQ(*decoded, expected);
    return true;
}

TEST(hpack_decode_indexed_header) {
    HPACKDecoder decoder;
    // Indexed header field: index 2 = :method GET
    uint8_t data[] = {0x82}; // 1000 0010 = indexed, index 2
    auto result = decoder.decode(std::span<const uint8_t>(data, 1));
    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->size(), 1u);
    ASSERT_EQ((*result)[0].first, ":method");
    ASSERT_EQ((*result)[0].second, "GET");
    return true;
}

TEST(hpack_decode_multiple_indexed) {
    HPACKDecoder decoder;
    // :method GET (82), :path / (84), :scheme https (87)
    uint8_t data[] = {0x82, 0x84, 0x87};
    auto result = decoder.decode(std::span<const uint8_t>(data, 3));
    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->size(), 3u);
    ASSERT_EQ((*result)[0].first, ":method");
    ASSERT_EQ((*result)[0].second, "GET");
    ASSERT_EQ((*result)[1].first, ":path");
    ASSERT_EQ((*result)[1].second, "/");
    ASSERT_EQ((*result)[2].first, ":scheme");
    ASSERT_EQ((*result)[2].second, "https");
    return true;
}

TEST(hpack_decode_literal_with_indexing) {
    HPACKDecoder decoder;
    // Literal with incremental indexing, new name
    // 0x40, name="x-custom", value="test"
    uint8_t data[] = {
        0x40,                                  // Literal with indexing, new name
        0x08,                                  // Name length = 8
        'x', '-', 'c', 'u', 's', 't', 'o', 'm',
        0x04,                                  // Value length = 4
        't', 'e', 's', 't'
    };
    auto result = decoder.decode(std::span<const uint8_t>(data, sizeof(data)));
    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->size(), 1u);
    ASSERT_EQ((*result)[0].first, "x-custom");
    ASSERT_EQ((*result)[0].second, "test");
    return true;
}

TEST(hpack_decode_literal_indexed_name) {
    HPACKDecoder decoder;
    // Literal without indexing, indexed name
    // Name index 1 = ":authority", value = "example.com"
    uint8_t data[] = {
        0x01,                                  // Without indexing, name index 1
        0x0b,                                  // Value length = 11
        'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'
    };
    auto result = decoder.decode(std::span<const uint8_t>(data, sizeof(data)));
    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->size(), 1u);
    ASSERT_EQ((*result)[0].first, ":authority");
    ASSERT_EQ((*result)[0].second, "example.com");
    return true;
}

TEST(hpack_encoder_indexed) {
    HPACKEncoder encoder;
    // Encode :method GET - should be fully indexed (index 2)
    std::vector<std::pair<std::string, std::string>> headers = {
        {":method", "GET"}
    };
    auto encoded = encoder.encode(headers);
    ASSERT_TRUE(!encoded.empty());
    ASSERT_EQ(static_cast<uint8_t>(encoded[0]), 0x82u); // Indexed, index 2
    return true;
}

TEST(hpack_roundtrip) {
    HPACKEncoder encoder;
    HPACKDecoder decoder;

    std::vector<std::pair<std::string, std::string>> headers = {
        {":method", "GET"},
        {":path", "/"},
        {":scheme", "https"},
    };

    auto encoded = encoder.encode(headers);
    auto decoded = decoder.decode(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(encoded.data()), encoded.size()));

    ASSERT_TRUE(decoded.has_value());
    ASSERT_EQ(decoded->size(), 3u);
    ASSERT_EQ((*decoded)[0].first, ":method");
    ASSERT_EQ((*decoded)[0].second, "GET");
    ASSERT_EQ((*decoded)[1].first, ":path");
    ASSERT_EQ((*decoded)[1].second, "/");
    ASSERT_EQ((*decoded)[2].first, ":scheme");
    ASSERT_EQ((*decoded)[2].second, "https");
    return true;
}

TEST(h2_connection_invalid_preface) {
    bool request_called = false;
    Http2Connection conn([&](const HttpRequest&) -> HttpResponse {
        request_called = true;
        return HttpResponse::make_error(200, "OK");
    });

    std::string garbage = "NOT A VALID PREFACE DATA HERE!!";
    auto output = conn.process_input(std::span<const char>(garbage.data(), garbage.size()));
    ASSERT_FALSE(output.empty());
    ASSERT_FALSE(conn.is_alive());
    ASSERT_FALSE(request_called);
    return true;
}

TEST(h2_connection_valid_preface_and_settings) {
    Http2Connection conn([](const HttpRequest&) -> HttpResponse {
        HttpResponse resp;
        resp.status_code = 200;
        resp.body = "OK";
        return resp;
    });

    // Send client preface
    std::string preface(Http2Connection::CLIENT_PREFACE);

    // Add empty SETTINGS frame
    char settings_frame[9] = {};
    settings_frame[3] = 0x04; // SETTINGS type
    // length = 0, flags = 0, stream_id = 0
    preface.append(settings_frame, 9);

    auto output = conn.process_input(std::span<const char>(preface.data(), preface.size()));
    ASSERT_TRUE(conn.is_alive());
    // Server should have sent its own SETTINGS + SETTINGS ACK
    ASSERT_TRUE(output.size() > 9);
    return true;
}

TEST(h2_frame_ping) {
    Http2Connection conn([](const HttpRequest&) -> HttpResponse {
        return HttpResponse::make_error(200, "OK");
    });

    // Send preface + empty settings
    std::string data(Http2Connection::CLIENT_PREFACE);
    char settings[9] = {};
    settings[3] = 0x04;
    data.append(settings, 9);

    auto output = conn.process_input(std::span<const char>(data.data(), data.size()));
    ASSERT_TRUE(output.size() > 9);
    ASSERT_TRUE(conn.is_alive());

    // Now send a PING frame
    char ping[9 + 8] = {};
    ping[2] = 8;          // Length = 8
    ping[3] = 0x06;       // Type = PING
    // 8 bytes of opaque data
    for (int i = 0; i < 8; ++i) ping[9 + i] = static_cast<char>(i + 1);

    std::string ping_data(ping, sizeof(ping));
    auto ping_output = conn.process_input(std::span<const char>(ping_data.data(), ping_data.size()));
    // Should get a PING ACK back
    ASSERT_TRUE(ping_output.size() >= 17); // 9 header + 8 payload
    return true;
}

// ===== Connection-level helpers: build client frames, parse server frames =====

namespace {

struct TestFrame {
    uint8_t type = 0;
    uint8_t flags = 0;
    uint32_t stream_id = 0;
    std::string payload;
};

std::string make_frame(uint8_t type, uint8_t flags, uint32_t stream_id, std::string_view payload) {
    std::string f(9, '\0');
    f[0] = static_cast<char>((payload.size() >> 16) & 0xFF);
    f[1] = static_cast<char>((payload.size() >> 8) & 0xFF);
    f[2] = static_cast<char>(payload.size() & 0xFF);
    f[3] = static_cast<char>(type);
    f[4] = static_cast<char>(flags);
    f[5] = static_cast<char>((stream_id >> 24) & 0x7F);
    f[6] = static_cast<char>((stream_id >> 16) & 0xFF);
    f[7] = static_cast<char>((stream_id >> 8) & 0xFF);
    f[8] = static_cast<char>(stream_id & 0xFF);
    f.append(payload);
    return f;
}

std::vector<TestFrame> parse_frames(std::string_view data) {
    std::vector<TestFrame> frames;
    while (data.size() >= 9) {
        size_t len = (static_cast<size_t>(static_cast<uint8_t>(data[0])) << 16) |
                     (static_cast<size_t>(static_cast<uint8_t>(data[1])) << 8) |
                     static_cast<size_t>(static_cast<uint8_t>(data[2]));
        if (data.size() < 9 + len) break;
        TestFrame f;
        f.type = static_cast<uint8_t>(data[3]);
        f.flags = static_cast<uint8_t>(data[4]);
        f.stream_id = (static_cast<uint32_t>(static_cast<uint8_t>(data[5]) & 0x7F) << 24) |
                      (static_cast<uint32_t>(static_cast<uint8_t>(data[6])) << 16) |
                      (static_cast<uint32_t>(static_cast<uint8_t>(data[7])) << 8) |
                      static_cast<uint32_t>(static_cast<uint8_t>(data[8]));
        f.payload = std::string(data.substr(9, len));
        frames.push_back(std::move(f));
        data.remove_prefix(9 + len);
    }
    return frames;
}

std::string feed(Http2Connection& conn, const std::string& data) {
    return conn.process_input(std::span<const char>(data.data(), data.size()));
}

std::string handshake_bytes() {
    std::string data(Http2Connection::CLIENT_PREFACE);
    data += make_frame(0x4, 0, 0, "");
    return data;
}

std::string request_headers_block(HPACKEncoder& enc, const std::string& method, const std::string& path,
                                  std::vector<std::pair<std::string, std::string>> extra = {}) {
    std::vector<std::pair<std::string, std::string>> h = {
        {":method", method}, {":scheme", "https"}, {":path", path}, {":authority", "localhost"}};
    for (auto& kv : extra) h.push_back(std::move(kv));
    return enc.encode(h);
}

std::string window_update(uint32_t stream_id, uint32_t inc) {
    std::string p(4, '\0');
    p[0] = static_cast<char>((inc >> 24) & 0x7F);
    p[1] = static_cast<char>((inc >> 16) & 0xFF);
    p[2] = static_cast<char>((inc >> 8) & 0xFF);
    p[3] = static_cast<char>(inc & 0xFF);
    return make_frame(0x8, 0, stream_id, p);
}

size_t data_bytes_for(const std::vector<TestFrame>& frames, uint32_t stream_id, bool* end_stream = nullptr) {
    size_t total = 0;
    for (const auto& f : frames) {
        if (f.type == 0x0 && f.stream_id == stream_id) {
            total += f.payload.size();
            if (end_stream && (f.flags & 0x1)) *end_stream = true;
        }
    }
    return total;
}

} // namespace

TEST(h2_connect_validation) {
    auto run = [](std::vector<std::pair<std::string, std::string>> h, bool* called) {
        Http2Connection conn([called](const HttpRequest&) -> HttpResponse {
            *called = true;
            return HttpResponse::make_error(200, "OK");
        });
        HPACKEncoder enc;
        return parse_frames(feed(conn, handshake_bytes() + make_frame(0x1, 0x5, 1, enc.encode(h))));
    };
    auto has_type = [](const std::vector<TestFrame>& fr, uint8_t t) {
        for (const auto& f : fr) if (f.stream_id == 1 && f.type == t) return true;
        return false;
    };
    bool called = false;
    // Missing :authority, or :path/:scheme present -> RST_STREAM
    ASSERT_TRUE(has_type(run({{":method", "CONNECT"}}, &called), 0x3));
    ASSERT_TRUE(has_type(run({{":method", "CONNECT"}, {":authority", "a:443"}, {":path", "/"}}, &called), 0x3));
    ASSERT_TRUE(has_type(run({{":method", "CONNECT"}, {":authority", "a:443"}, {":scheme", "https"}}, &called), 0x3));
    // Well-formed CONNECT -> 405, handler not called
    auto fr = run({{":method", "CONNECT"}, {":authority", "a:443"}}, &called);
    ASSERT_TRUE(has_type(fr, 0x1));
    ASSERT_FALSE(called);
    for (const auto& f : fr) {
        if (f.type != 0x1) continue;
        HPACKDecoder dec;
        auto d = dec.decode(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(f.payload.data()), f.payload.size()));
        ASSERT_TRUE(d.has_value());
        ASSERT_EQ((*d)[0].second, "405");
    }
    return true;
}

TEST(h2_get_request_roundtrip) {
    std::string seen_cookie;
    Http2Connection conn([&](const HttpRequest& req) -> HttpResponse {
        seen_cookie = std::string(req.get_header("cookie"));
        HttpResponse resp;
        resp.body = "hello h2";
        resp.headers["Content-Type"] = "text/plain";
        resp.headers["Connection"] = "close"; // must be stripped for HTTP/2
        return resp;
    });

    HPACKEncoder enc;
    auto block = request_headers_block(enc, "GET", "/index.html", {{"cookie", "a=1"}, {"cookie", "b=2"}});
    auto out = feed(conn, handshake_bytes() + make_frame(0x1, 0x4 | 0x1, 1, block));
    auto frames = parse_frames(out);

    bool got_headers = false;
    for (const auto& f : frames) {
        if (f.type == 0x1 && f.stream_id == 1) {
            got_headers = true;
            HPACKDecoder dec;
            auto decoded = dec.decode(std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(f.payload.data()), f.payload.size()));
            ASSERT_TRUE(decoded.has_value());
            ASSERT_EQ((*decoded)[0].first, ":status");
            ASSERT_EQ((*decoded)[0].second, "200");
            for (const auto& [n, v] : *decoded) {
                ASSERT_TRUE(n != "connection");
                ASSERT_TRUE(n != "server"); // no hardcoded Server header
            }
        }
    }
    ASSERT_TRUE(got_headers);
    bool end = false;
    ASSERT_EQ(data_bytes_for(frames, 1, &end), 8u);
    ASSERT_TRUE(end);
    ASSERT_EQ(seen_cookie, "a=1; b=2");
    ASSERT_EQ(conn.active_streams(), 0u); // finished streams are released
    return true;
}

TEST(h2_flow_control_large_response) {
    const size_t body_size = 200 * 1024; // > 65535 initial window
    Http2Connection conn([&](const HttpRequest&) -> HttpResponse {
        HttpResponse resp;
        resp.body = std::string(body_size, 'x');
        return resp;
    });

    HPACKEncoder enc;
    auto out = feed(conn, handshake_bytes() +
                    make_frame(0x1, 0x5, 1, request_headers_block(enc, "GET", "/big")));
    auto frames = parse_frames(out);
    bool end = false;
    size_t sent = data_bytes_for(frames, 1, &end);
    ASSERT_EQ(sent, 65535u); // Exactly the initial window
    ASSERT_FALSE(end);
    ASSERT_TRUE(conn.has_pending_output());

    // Grant more credit on both levels until everything arrives
    size_t total = sent;
    for (int i = 0; i < 10 && !end; ++i) {
        auto more = feed(conn, window_update(0, 65535) + window_update(1, 65535));
        total += data_bytes_for(parse_frames(more), 1, &end);
    }
    ASSERT_EQ(total, body_size);
    ASSERT_TRUE(end);
    ASSERT_FALSE(conn.has_pending_output());
    return true;
}

TEST(h2_continuation_and_trailers) {
    Http2Connection conn([&](const HttpRequest& req) -> HttpResponse {
        HttpResponse resp;
        resp.body = std::string(req.get_header("x-long"));
        resp.trailers.emplace_back("grpc-status", "0");
        return resp;
    });

    HPACKEncoder enc;
    std::string long_value(3000, 'v');
    auto block = request_headers_block(enc, "POST", "/svc", {{"x-long", long_value}});
    // Split the header block across HEADERS + CONTINUATION
    std::string first = block.substr(0, 100);
    std::string rest = block.substr(100);
    std::string data = handshake_bytes() +
                       make_frame(0x1, 0x0, 1, first) +           // HEADERS, no END_HEADERS
                       make_frame(0x9, 0x4, 1, rest) +            // CONTINUATION + END_HEADERS
                       make_frame(0x0, 0x1, 1, "body");           // DATA + END_STREAM
    auto frames = parse_frames(feed(conn, data));

    int header_frames = 0;
    bool trailer_end_stream = false;
    for (const auto& f : frames) {
        if (f.type == 0x1 && f.stream_id == 1) {
            ++header_frames;
            if (header_frames == 2) trailer_end_stream = (f.flags & 0x1) != 0;
        }
    }
    ASSERT_EQ(header_frames, 2); // response headers + trailers
    ASSERT_TRUE(trailer_end_stream);
    ASSERT_EQ(data_bytes_for(frames, 1), long_value.size());
    return true;
}

TEST(h2_protocol_errors) {
    // Oversized frame -> GOAWAY(FRAME_SIZE_ERROR)
    {
        Http2Connection conn([](const HttpRequest&) { return HttpResponse{}; });
        std::string big(20000, 'a');
        auto out = feed(conn, handshake_bytes() + make_frame(0x0, 0, 1, big));
        auto frames = parse_frames(out);
        ASSERT_FALSE(conn.is_alive());
        ASSERT_EQ(frames.back().type, 0x7);
        ASSERT_EQ(static_cast<uint8_t>(frames.back().payload[7]), 0x6);
    }
    // Interleaving another frame inside a header block -> GOAWAY(PROTOCOL_ERROR)
    {
        Http2Connection conn([](const HttpRequest&) { return HttpResponse{}; });
        HPACKEncoder enc;
        auto block = request_headers_block(enc, "GET", "/");
        auto out = feed(conn, handshake_bytes() + make_frame(0x1, 0x0, 1, block) +
                        make_frame(0x6, 0, 0, std::string(8, '\0')));
        auto frames = parse_frames(out);
        ASSERT_FALSE(conn.is_alive());
        ASSERT_FALSE(frames.empty());
        ASSERT_EQ(frames.back().type, 0x7);
    }
    // Missing :path -> stream reset, connection survives
    {
        bool called = false;
        Http2Connection conn([&](const HttpRequest&) { called = true; return HttpResponse{}; });
        HPACKEncoder enc;
        auto block = enc.encode({{":method", "GET"}, {":scheme", "https"}});
        auto frames = parse_frames(feed(conn, handshake_bytes() + make_frame(0x1, 0x5, 1, block)));
        ASSERT_FALSE(called);
        ASSERT_TRUE(conn.is_alive());
        ASSERT_EQ(frames.back().type, 0x3); // RST_STREAM
    }
    return true;
}

TEST(h2_request_body_limit) {
    bool called = false;
    Http2Connection conn([&](const HttpRequest&) { called = true; return HttpResponse{}; });
    conn.set_max_request_body(1000);

    HPACKEncoder enc;
    auto data = handshake_bytes() +
                make_frame(0x1, 0x4, 1, request_headers_block(enc, "POST", "/upload")) +
                make_frame(0x0, 0x0, 1, std::string(1500, 'b'));
    auto frames = parse_frames(feed(conn, data));
    ASSERT_FALSE(called);

    bool saw_413 = false;
    for (const auto& f : frames) {
        if (f.type == 0x1 && f.stream_id == 1) {
            HPACKDecoder dec;
            auto decoded = dec.decode(std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(f.payload.data()), f.payload.size()));
            ASSERT_TRUE(decoded.has_value());
            saw_413 = ((*decoded)[0].second == "413");
        }
    }
    ASSERT_TRUE(saw_413);
    ASSERT_TRUE(conn.is_alive());
    return true;
}

TEST(hpack_rejects_oversized_table_size_update) {
    HPACKDecoder decoder;
    // Dynamic Table Size Update to 8192, above our advertised 4096 -> COMPRESSION_ERROR
    uint8_t data[] = {0x3f, 0xe1, 0x3f};
    auto result = decoder.decode(std::span<const uint8_t>(data, sizeof(data)));
    ASSERT_FALSE(result.has_value());
    return true;
}

TEST(hpack_accepts_table_size_update_at_limit) {
    HPACKDecoder decoder;
    // Update to exactly 4096, then an indexed field
    uint8_t data[] = {0x3f, 0xe1, 0x1f, 0x82};
    auto result = decoder.decode(std::span<const uint8_t>(data, sizeof(data)));
    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->size(), 1u);
    ASSERT_EQ((*result)[0].first, ":method");
    return true;
}

TEST(hpack_rejects_table_size_update_after_field) {
    HPACKDecoder decoder;
    // Indexed field first, then an update: forbidden by RFC 7541 Section 4.2
    uint8_t data[] = {0x82, 0x20};
    auto result = decoder.decode(std::span<const uint8_t>(data, sizeof(data)));
    ASSERT_FALSE(result.has_value());
    return true;
}

TEST(hpack_limits_table_size_updates_per_block) {
    {
        HPACKDecoder decoder;
        uint8_t two[] = {0x20, 0x20, 0x82};
        auto result = decoder.decode(std::span<const uint8_t>(two, sizeof(two)));
        ASSERT_TRUE(result.has_value());
        ASSERT_EQ(result->size(), 1u);
    }
    {
        HPACKDecoder decoder;
        uint8_t three[] = {0x20, 0x20, 0x20};
        auto result = decoder.decode(std::span<const uint8_t>(three, sizeof(three)));
        ASSERT_FALSE(result.has_value());
    }
    return true;
}

TEST(h2_settings_advertise_header_table_size) {
    Http2Connection conn([](const HttpRequest&) { return HttpResponse{}; });
    auto frames = parse_frames(feed(conn, handshake_bytes()));

    bool found = false;
    for (const auto& f : frames) {
        if (f.type != 0x4 || (f.flags & 0x1) != 0) continue;
        for (size_t i = 0; i + 6 <= f.payload.size(); i += 6) {
            uint16_t id = static_cast<uint16_t>(
                (static_cast<uint16_t>(static_cast<uint8_t>(f.payload[i])) << 8) |
                static_cast<uint16_t>(static_cast<uint8_t>(f.payload[i + 1])));
            if (id != 0x1) continue;
            uint32_t value = (static_cast<uint32_t>(static_cast<uint8_t>(f.payload[i + 2])) << 24) |
                             (static_cast<uint32_t>(static_cast<uint8_t>(f.payload[i + 3])) << 16) |
                             (static_cast<uint32_t>(static_cast<uint8_t>(f.payload[i + 4])) << 8) |
                             static_cast<uint32_t>(static_cast<uint8_t>(f.payload[i + 5]));
            found = true;
            ASSERT_EQ(value, static_cast<uint32_t>(HPACKDecoder::LOCAL_MAX_HEADER_TABLE_SIZE));
        }
    }
    ASSERT_TRUE(found);
    return true;
}

TEST(h2_input_larger_than_buffer_limit) {
    // A single read bigger than MAX_BUFFERED_INPUT must still be parsed frame by frame
    Http2Connection conn([](const HttpRequest&) { return HttpResponse{}; });

    const size_t ping_count = 1000; // 1000 * 17 bytes > MAX_BUFFERED_INPUT
    std::string data = handshake_bytes();
    for (size_t i = 0; i < ping_count; ++i) {
        data += make_frame(0x6, 0, 0, std::string(8, static_cast<char>(i & 0xFF)));
    }
    ASSERT_TRUE(data.size() > Http2Connection::MAX_BUFFERED_INPUT);

    auto frames = parse_frames(feed(conn, data));
    ASSERT_TRUE(conn.is_alive());

    size_t acks = 0;
    for (const auto& f : frames) {
        if (f.type == 0x6 && (f.flags & 0x1) != 0) ++acks;
    }
    ASSERT_EQ(acks, ping_count);
    return true;
}

TEST(h2_split_frame_across_reads) {
    // The same frame delivered in two reads must be parsed exactly once
    Http2Connection conn([](const HttpRequest&) { return HttpResponse{}; });
    feed(conn, handshake_bytes());

    auto ping = make_frame(0x6, 0, 0, std::string(8, 'p'));
    auto first = parse_frames(feed(conn, ping.substr(0, 5)));
    ASSERT_TRUE(first.empty());

    auto second = parse_frames(feed(conn, ping.substr(5)));
    ASSERT_EQ(second.size(), 1u);
    ASSERT_EQ(second[0].type, 0x6);
    ASSERT_TRUE((second[0].flags & 0x1) != 0);
    ASSERT_TRUE(conn.is_alive());
    return true;
}

TEST(h2_duplicate_pseudo_header_rejected) {
    bool called = false;
    Http2Connection conn([&](const HttpRequest&) { called = true; return HttpResponse{}; });

    HPACKEncoder enc;
    auto block = enc.encode({{":method", "GET"}, {":method", "POST"},
                             {":scheme", "https"}, {":path", "/"}});
    auto frames = parse_frames(feed(conn, handshake_bytes() + make_frame(0x1, 0x5, 1, block)));
    ASSERT_FALSE(called);
    ASSERT_TRUE(conn.is_alive());
    ASSERT_EQ(frames.back().type, 0x3); // RST_STREAM
    return true;
}

TEST(h2_empty_pseudo_header_rejected) {
    bool called = false;
    Http2Connection conn([&](const HttpRequest&) { called = true; return HttpResponse{}; });

    HPACKEncoder enc;
    auto block = enc.encode({{":method", "GET"}, {":scheme", ""}, {":path", "/"}});
    auto frames = parse_frames(feed(conn, handshake_bytes() + make_frame(0x1, 0x5, 1, block)));
    ASSERT_FALSE(called);
    ASSERT_TRUE(conn.is_alive());
    ASSERT_EQ(frames.back().type, 0x3); // RST_STREAM
    return true;
}

TEST(h2_host_authority_mismatch_rejected) {
    bool called = false;
    Http2Connection conn([&](const HttpRequest&) { called = true; return HttpResponse{}; });

    HPACKEncoder enc;
    auto block = request_headers_block(enc, "GET", "/", {{"host", "evil.example"}});
    auto frames = parse_frames(feed(conn, handshake_bytes() + make_frame(0x1, 0x5, 1, block)));
    ASSERT_FALSE(called);
    ASSERT_TRUE(conn.is_alive());
    ASSERT_EQ(frames.back().type, 0x3); // RST_STREAM
    return true;
}

TEST(h2_host_authority_match_is_case_insensitive) {
    bool called = false;
    Http2Connection conn([&](const HttpRequest&) { called = true; return HttpResponse{}; });

    HPACKEncoder enc;
    // :authority is "localhost" in the helper
    auto block = request_headers_block(enc, "GET", "/", {{"host", "LOCALHOST"}});
    feed(conn, handshake_bytes() + make_frame(0x1, 0x5, 1, block));
    ASSERT_TRUE(called);
    ASSERT_TRUE(conn.is_alive());
    return true;
}

TEST(h2_head_request_has_no_body) {
    Http2Connection conn([](const HttpRequest&) {
        HttpResponse resp;
        resp.body = "not sent for HEAD";
        return resp;
    });
    HPACKEncoder enc;
    auto frames = parse_frames(feed(conn, handshake_bytes() +
                                    make_frame(0x1, 0x5, 1, request_headers_block(enc, "HEAD", "/"))));
    ASSERT_EQ(data_bytes_for(frames, 1), 0u);
    bool end_on_headers = false;
    for (const auto& f : frames) {
        if (f.type == 0x1 && f.stream_id == 1) end_on_headers = (f.flags & 0x1) != 0;
    }
    ASSERT_TRUE(end_on_headers);
    return true;
}

// ===== RFC 8441 extended CONNECT =====

namespace {

std::vector<std::pair<std::string, std::string>> ws_connect_headers() {
    return {{":method", "CONNECT"}, {":protocol", "websocket"}, {":scheme", "https"},
            {":path", "/chat"}, {":authority", "localhost"}, {"sec-websocket-version", "13"}};
}

// Opener that echoes tunnel data in upper case and counts invocations
void enable_echo_tunnel(Http2Connection& conn, int* opened, size_t reply_size = 0) {
    conn.enable_extended_connect([opened, reply_size](const HttpRequest& req, std::string_view proto) {
        ++*opened;
        H2TunnelOpen result;
        if (proto != "websocket" || req.path != "/chat") {
            result.response = HttpResponse::make_error(404, "nope");
            return result;
        }
        result.response.status_code = 200;
        result.on_data = [reply_size](std::string_view data, bool& close) {
            if (data == "bye") close = true;
            if (reply_size) return std::string(reply_size, 'r');
            std::string out(data);
            for (auto& c : out) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            return out;
        };
        return result;
    });
}

bool advertises_connect_protocol(const std::vector<TestFrame>& frames) {
    for (const auto& f : frames) {
        if (f.type != 0x4 || (f.flags & 0x1)) continue;
        for (size_t i = 0; i + 6 <= f.payload.size(); i += 6) {
            if (f.payload[i] == 0 && f.payload[i + 1] == 0x8 && f.payload[i + 5] == 1) return true;
        }
    }
    return false;
}

std::string first_status(const std::vector<TestFrame>& frames, uint32_t stream_id, bool* end_stream = nullptr) {
    for (const auto& f : frames) {
        if (f.type != 0x1 || f.stream_id != stream_id) continue;
        HPACKDecoder dec;
        auto d = dec.decode(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(f.payload.data()), f.payload.size()));
        if (!d || d->empty()) return {};
        if (end_stream) *end_stream = (f.flags & 0x1) != 0;
        return (*d)[0].second;
    }
    return {};
}

bool has_rst(const std::vector<TestFrame>& frames, uint32_t stream_id, uint32_t code) {
    for (const auto& f : frames) {
        if (f.type == 0x3 && f.stream_id == stream_id && f.payload.size() == 4 &&
            static_cast<uint8_t>(f.payload[3]) == code) {
            return true;
        }
    }
    return false;
}

} // namespace

TEST(h2_extended_connect_disabled_by_default) {
    bool called = false;
    Http2Connection conn([&](const HttpRequest&) { called = true; return HttpResponse{}; });
    HPACKEncoder enc;
    auto frames = parse_frames(feed(conn, handshake_bytes() +
                                    make_frame(0x1, 0x4, 1, enc.encode(ws_connect_headers()))));
    ASSERT_FALSE(advertises_connect_protocol(frames));
    ASSERT_TRUE(has_rst(frames, 1, 0x1)); // :protocol is an unknown pseudo-header
    ASSERT_FALSE(called);
    return true;
}

TEST(h2_extended_connect_validation) {
    auto run = [](std::vector<std::pair<std::string, std::string>> h, uint8_t flags, int* opened) {
        Http2Connection conn([](const HttpRequest&) { return HttpResponse{}; });
        enable_echo_tunnel(conn, opened);
        HPACKEncoder enc;
        return parse_frames(feed(conn, handshake_bytes() + make_frame(0x1, flags, 1, enc.encode(h))));
    };
    auto without = [](std::string_view name) {
        auto h = ws_connect_headers();
        h.erase(std::remove_if(h.begin(), h.end(), [&](const auto& kv) { return kv.first == name; }), h.end());
        return h;
    };
    int opened = 0;
    ASSERT_TRUE(has_rst(run(without(":path"), 0x4, &opened), 1, 0x1));
    ASSERT_TRUE(has_rst(run(without(":scheme"), 0x4, &opened), 1, 0x1));
    ASSERT_TRUE(has_rst(run(without(":authority"), 0x4, &opened), 1, 0x1));
    // END_STREAM on the HEADERS of a tunnel is malformed
    ASSERT_TRUE(has_rst(run(ws_connect_headers(), 0x5, &opened), 1, 0x1));
    // :protocol with a method other than CONNECT
    auto get = ws_connect_headers();
    get[0].second = "GET";
    ASSERT_TRUE(has_rst(run(get, 0x4, &opened), 1, 0x1));
    // Duplicate and empty :protocol
    auto dup = ws_connect_headers();
    dup.insert(dup.begin() + 1, {":protocol", "websocket"});
    ASSERT_TRUE(has_rst(run(dup, 0x4, &opened), 1, 0x1));
    auto empty = ws_connect_headers();
    empty[1].second = "";
    ASSERT_TRUE(has_rst(run(empty, 0x4, &opened), 1, 0x1));
    // Path must be absolute
    auto rel = ws_connect_headers();
    rel[3].second = "chat";
    ASSERT_TRUE(has_rst(run(rel, 0x4, &opened), 1, 0x1));
    ASSERT_EQ(opened, 0);

    // Plain CONNECT stays rejected with 405 even with extended CONNECT enabled
    auto plain = run({{":method", "CONNECT"}, {":authority", "a:443"}}, 0x4, &opened);
    ASSERT_EQ(first_status(plain, 1), "405");
    ASSERT_EQ(opened, 0);
    return true;
}

TEST(h2_extended_connect_tunnel_roundtrip) {
    bool handler_called = false;
    Http2Connection conn([&](const HttpRequest&) { handler_called = true; return HttpResponse{}; });
    int opened = 0;
    enable_echo_tunnel(conn, &opened);
    HPACKEncoder enc;
    auto frames = parse_frames(feed(conn, handshake_bytes() +
                                    make_frame(0x1, 0x4, 1, enc.encode(ws_connect_headers()))));
    ASSERT_TRUE(advertises_connect_protocol(frames));
    bool end = true;
    ASSERT_EQ(first_status(frames, 1, &end), "200");
    ASSERT_FALSE(end); // tunnel stays open
    ASSERT_EQ(opened, 1);
    ASSERT_FALSE(handler_called);

    // DATA both ways
    frames = parse_frames(feed(conn, make_frame(0x0, 0, 1, "hello")));
    std::string echoed;
    for (const auto& f : frames) if (f.type == 0x0 && f.stream_id == 1) echoed += f.payload;
    ASSERT_EQ(echoed, "HELLO");
    ASSERT_EQ(conn.active_streams(), 1u);
    ASSERT_FALSE(conn.has_pending_output());

    // Client half-closes: server flushes and ends its half
    frames = parse_frames(feed(conn, make_frame(0x0, 0x1, 1, "x")));
    end = false;
    ASSERT_EQ(data_bytes_for(frames, 1, &end), 1u);
    ASSERT_TRUE(end);
    ASSERT_EQ(conn.active_streams(), 0u);

    // Unknown path -> opener's 404, no tunnel
    frames = parse_frames(feed(conn, make_frame(0x1, 0x4, 3, enc.encode(
        {{":method", "CONNECT"}, {":protocol", "websocket"}, {":scheme", "https"},
         {":path", "/other"}, {":authority", "localhost"}}))));
    ASSERT_EQ(first_status(frames, 3), "404");
    ASSERT_EQ(conn.active_streams(), 0u);
    return true;
}

TEST(h2_extended_connect_server_close_and_flow_control) {
    Http2Connection conn([](const HttpRequest&) { return HttpResponse{}; });
    int opened = 0;
    enable_echo_tunnel(conn, &opened, 70000); // larger than the initial window
    HPACKEncoder enc;
    feed(conn, handshake_bytes() + make_frame(0x1, 0x4, 1, enc.encode(ws_connect_headers())));

    auto frames = parse_frames(feed(conn, make_frame(0x0, 0, 1, "bye")));
    bool end = false;
    ASSERT_EQ(data_bytes_for(frames, 1, &end), 65535u);
    ASSERT_FALSE(end);
    ASSERT_TRUE(conn.has_pending_output());

    frames = parse_frames(feed(conn, window_update(0, 65535) + window_update(1, 65535)));
    end = false;
    ASSERT_EQ(data_bytes_for(frames, 1, &end), 70000u - 65535u);
    ASSERT_TRUE(end);
    // Our half closed while the client's is open: stream reset with NO_ERROR
    ASSERT_TRUE(has_rst(frames, 1, 0x0));
    ASSERT_EQ(conn.active_streams(), 0u);
    return true;
}

TEST(h2_extended_connect_tunnel_buffer_limit) {
    Http2Connection conn([](const HttpRequest&) { return HttpResponse{}; });
    int opened = 0;
    enable_echo_tunnel(conn, &opened, Http2Connection::MAX_TUNNEL_BUFFER / 2);
    HPACKEncoder enc;
    feed(conn, handshake_bytes() + make_frame(0x1, 0x4, 1, enc.encode(ws_connect_headers())));
    // The client never grants window: output piles up until the stream is cancelled
    bool cancelled = false;
    for (int i = 0; i < 4 && !cancelled; ++i) {
        cancelled = has_rst(parse_frames(feed(conn, make_frame(0x0, 0, 1, "x"))), 1, 0x8);
    }
    ASSERT_TRUE(cancelled);
    ASSERT_EQ(conn.active_streams(), 0u);
    return true;
}

// ===== h2c upgrade (RFC 7540 Section 3.2) =====

namespace {

std::string setting(uint16_t id, uint32_t value) {
    std::string s(6, '\0');
    s[0] = static_cast<char>(id >> 8);
    s[1] = static_cast<char>(id & 0xFF);
    s[2] = static_cast<char>((value >> 24) & 0xFF);
    s[3] = static_cast<char>((value >> 16) & 0xFF);
    s[4] = static_cast<char>((value >> 8) & 0xFF);
    s[5] = static_cast<char>(value & 0xFF);
    return s;
}

uint32_t window_increment_for(const std::vector<TestFrame>& frames, uint32_t stream_id) {
    uint32_t total = 0;
    for (const auto& f : frames) {
        if (f.type != 0x8 || f.stream_id != stream_id || f.payload.size() != 4) continue;
        total += (static_cast<uint32_t>(static_cast<uint8_t>(f.payload[0]) & 0x7F) << 24) |
                 (static_cast<uint32_t>(static_cast<uint8_t>(f.payload[1])) << 16) |
                 (static_cast<uint32_t>(static_cast<uint8_t>(f.payload[2])) << 8) |
                 static_cast<uint32_t>(static_cast<uint8_t>(f.payload[3]));
    }
    return total;
}

} // namespace

TEST(h2_upgrade_serves_stream_one) {
    HttpRequest seen;
    Http2Connection conn([&](const HttpRequest& req) {
        seen = req;
        HttpResponse resp;
        resp.status_code = 200;
        resp.body = std::string(100, 'b');
        return resp;
    });
    // The client's initial window from HTTP2-Settings limits stream 1 right away
    ASSERT_TRUE(conn.apply_upgrade_settings(setting(0x3, 100) + setting(0x4, 10)));
    HttpRequest req;
    req.method = HttpMethod::GET;
    req.method_str = "GET";
    req.uri = req.path = "/x";
    req.version = "HTTP/1.1";
    req.headers["Host"] = "localhost";
    auto frames = parse_frames(conn.accept_upgrade(req));
    ASSERT_TRUE(!frames.empty());
    ASSERT_EQ(frames[0].type, 0x4);           // server preface first
    ASSERT_EQ(frames[0].flags & 0x1, 0);
    ASSERT_EQ(first_status(frames, 1), "200");
    ASSERT_EQ(data_bytes_for(frames, 1), 10u);
    ASSERT_EQ(seen.path, "/x");
    ASSERT_EQ(seen.version, "HTTP/2");

    // Client preface: no second server SETTINGS, only the ACK
    frames = parse_frames(feed(conn, handshake_bytes()));
    for (const auto& f : frames) {
        if (f.type == 0x4) ASSERT_TRUE((f.flags & 0x1) != 0);
    }
    bool end_stream = false;
    frames = parse_frames(feed(conn, window_update(1, 1000) + window_update(0, 1000)));
    ASSERT_EQ(data_bytes_for(frames, 1, &end_stream), 90u);
    ASSERT_TRUE(end_stream);
    ASSERT_EQ(conn.active_streams(), 0u);
    // Stream 1 is taken: a new client stream must use a higher id
    HPACKEncoder enc;
    frames = parse_frames(feed(conn, make_frame(0x1, 0x5, 3, request_headers_block(enc, "GET", "/y"))));
    ASSERT_EQ(first_status(frames, 3), "200");
    ASSERT_TRUE(conn.is_alive());
    return true;
}

TEST(h2_upgrade_settings_rejected) {
    auto handler = [](const HttpRequest&) { return HttpResponse{}; };
    {
        Http2Connection conn(handler);
        ASSERT_FALSE(conn.apply_upgrade_settings(std::string(5, '\0')));   // not a multiple of 6
    }
    {
        Http2Connection conn(handler);
        ASSERT_FALSE(conn.apply_upgrade_settings(setting(0x2, 2)));        // ENABLE_PUSH > 1
    }
    {
        Http2Connection conn(handler);
        ASSERT_FALSE(conn.apply_upgrade_settings(setting(0x4, 0x80000000u)));
    }
    {
        Http2Connection conn(handler);
        ASSERT_FALSE(conn.apply_upgrade_settings(setting(0x5, 100)));      // MAX_FRAME_SIZE too small
    }
    {
        Http2Connection conn(handler);
        ASSERT_TRUE(conn.apply_upgrade_settings(""));                       // empty is valid
        HttpRequest req;
        req.method_str = "GET";
        req.uri = req.path = "/";
        conn.accept_upgrade(req);
        // Only before the server preface
        ASSERT_FALSE(conn.apply_upgrade_settings(""));
        ASSERT_TRUE(conn.accept_upgrade(req).empty());
    }
    {
        // Not after the connection already started with prior knowledge
        Http2Connection conn(handler);
        feed(conn, handshake_bytes());
        ASSERT_FALSE(conn.apply_upgrade_settings(""));
        HttpRequest req;
        req.method_str = "GET";
        req.uri = req.path = "/";
        ASSERT_TRUE(conn.accept_upgrade(req).empty());
    }
    return true;
}

// ===== Asynchronous (polled) tunnels =====

namespace {

struct FakeBackend {
    std::string received;
    std::string to_client;
    size_t consumed = 0;
    bool close = false;
    bool reset = false;
    bool client_eof = false;
    int alive = 0;
};

// Held by the tunnel callbacks: released together with the stream
struct BackendToken {
    std::shared_ptr<FakeBackend> backend;
    explicit BackendToken(std::shared_ptr<FakeBackend> b) : backend(std::move(b)) { ++backend->alive; }
    ~BackendToken() { --backend->alive; }
};

void enable_polled_tunnel(Http2Connection& conn, std::shared_ptr<FakeBackend> backend) {
    conn.enable_extended_connect([backend](const HttpRequest&, std::string_view) {
        H2TunnelOpen result;
        result.response.status_code = 200;
        auto token = std::make_shared<BackendToken>(backend);
        result.on_data = [backend, token](std::string_view data, bool&) {
            backend->received.append(data);
            return std::string();
        };
        result.on_poll = [backend, token](size_t room, bool client_eof) {
            H2TunnelPollResult r;
            backend->client_eof = client_eof;
            const size_t take = std::min(room, backend->to_client.size());
            r.data = backend->to_client.substr(0, take);
            backend->to_client.erase(0, take);
            r.consumed = backend->consumed;
            backend->consumed = 0;
            r.close = backend->close;
            r.reset = backend->reset;
            return r;
        };
        return result;
    });
}

} // namespace

TEST(h2_polled_tunnel_flow_control) {
    Http2Connection conn([](const HttpRequest&) { return HttpResponse{}; });
    auto backend = std::make_shared<FakeBackend>();
    enable_polled_tunnel(conn, backend);
    HPACKEncoder enc;
    auto frames = parse_frames(feed(conn, handshake_bytes() +
                                    make_frame(0x1, 0x4, 1, enc.encode(ws_connect_headers()))));
    bool end_stream = true;
    ASSERT_EQ(first_status(frames, 1, &end_stream), "200");
    ASSERT_FALSE(end_stream);
    ASSERT_TRUE(conn.has_polled_tunnels());
    ASSERT_EQ(backend->alive, 1);

    // Client data is handed over but not credited back until consumed
    frames = parse_frames(feed(conn, make_frame(0x0, 0, 1, std::string(100, 'c'))));
    ASSERT_EQ(backend->received.size(), 100u);
    ASSERT_EQ(window_increment_for(frames, 1), 0u);
    ASSERT_EQ(window_increment_for(frames, 0), 100u);
    backend->consumed = 100;
    backend->to_client = "pong";
    frames = parse_frames(conn.poll_tunnels());
    ASSERT_EQ(window_increment_for(frames, 1), 100u);
    ASSERT_EQ(data_bytes_for(frames, 1), 4u);
    ASSERT_FALSE(backend->client_eof);

    // Nothing new: the poll produces nothing
    ASSERT_TRUE(conn.poll_tunnels().empty());

    // Clean backend close ends our half (END_STREAM) and releases the tunnel
    backend->close = true;
    frames = parse_frames(conn.poll_tunnels());
    end_stream = false;
    data_bytes_for(frames, 1, &end_stream);
    ASSERT_TRUE(end_stream);
    ASSERT_FALSE(conn.has_polled_tunnels());
    ASSERT_EQ(backend->alive, 0);
    return true;
}

TEST(h2_polled_tunnel_window_overflow_and_reset) {
    {
        Http2Connection conn([](const HttpRequest&) { return HttpResponse{}; });
        auto backend = std::make_shared<FakeBackend>();
        enable_polled_tunnel(conn, backend);
        HPACKEncoder enc;
        feed(conn, handshake_bytes() + make_frame(0x1, 0x4, 1, enc.encode(ws_connect_headers())));
        // Four full frames exceed the 65535-byte stream window we never re-opened
        std::string chunk(16384, 'x');
        bool flow_error = false;
        for (int i = 0; i < 4; ++i) {
            flow_error = has_rst(parse_frames(feed(conn, make_frame(0x0, 0, 1, chunk))), 1, 0x3);
        }
        ASSERT_TRUE(flow_error);
        ASSERT_EQ(backend->received.size(), 3u * 16384u);
        ASSERT_EQ(backend->alive, 0);
        ASSERT_TRUE(conn.is_alive());
    }
    {
        Http2Connection conn([](const HttpRequest&) { return HttpResponse{}; });
        auto backend = std::make_shared<FakeBackend>();
        enable_polled_tunnel(conn, backend);
        HPACKEncoder enc;
        feed(conn, handshake_bytes() + make_frame(0x1, 0x4, 1, enc.encode(ws_connect_headers())));
        // Backend failure resets only the stream (CONNECT_ERROR)
        backend->reset = true;
        ASSERT_TRUE(has_rst(parse_frames(conn.poll_tunnels()), 1, 0xa));
        ASSERT_EQ(backend->alive, 0);
        ASSERT_EQ(conn.active_streams(), 0u);
        ASSERT_TRUE(conn.is_alive());
    }
    {
        Http2Connection conn([](const HttpRequest&) { return HttpResponse{}; });
        auto backend = std::make_shared<FakeBackend>();
        enable_polled_tunnel(conn, backend);
        HPACKEncoder enc;
        feed(conn, handshake_bytes() + make_frame(0x1, 0x4, 1, enc.encode(ws_connect_headers())));
        // Client END_STREAM is reported to the backend; our half stays open
        feed(conn, make_frame(0x0, 0x1, 1, "last"));
        ASSERT_TRUE(conn.has_polled_tunnels());
        backend->to_client = "tail";
        auto frames = parse_frames(conn.poll_tunnels());
        ASSERT_TRUE(backend->client_eof);
        ASSERT_EQ(data_bytes_for(frames, 1), 4u);
        // Client RST_STREAM drops the tunnel
        std::string code(4, '\0');
        code[3] = 0x8;
        feed(conn, make_frame(0x3, 0, 1, code));
        ASSERT_EQ(backend->alive, 0);
        ASSERT_FALSE(conn.has_polled_tunnels());
    }
    return true;
}

TEST(http2_content_length_mismatch_resets_stream) {
    // RFC 9113 Section 8.1.1: the handler must never see such a request
    for (const std::string declared : {"3", "5", "4x", "-1", ""}) {
        bool called = false;
        Http2Connection conn([&called](const HttpRequest&) {
            called = true;
            return HttpResponse{};
        });
        HPACKEncoder enc;
        const auto block = request_headers_block(enc, "POST", "/", {{"content-length", declared}});
        auto frames = parse_frames(feed(conn, handshake_bytes() + make_frame(0x1, 0x4, 1, block) +
                                        make_frame(0x0, 0x1, 1, "body")));
        ASSERT_FALSE(called);
        ASSERT_TRUE(conn.is_alive());
        ASSERT_EQ(frames.back().type, 0x3); // RST_STREAM
    }
    return true;
}

TEST(http2_priority_self_dependency) {
    Http2Connection conn([](const HttpRequest&) { return HttpResponse{}; });
    std::string depends_on_1("\x00\x00\x00\x01\x10", 5);
    auto frames = parse_frames(feed(conn, handshake_bytes() + make_frame(0x2, 0, 1, depends_on_1)));
    ASSERT_FALSE(conn.is_alive()); // stream 1 is idle: connection error
    ASSERT_EQ(frames.back().type, 0x7);
    return true;
}
