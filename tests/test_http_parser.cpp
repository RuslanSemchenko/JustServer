#include "http/http_parser.hpp"
#include "http/file_handler.hpp"
#include <iostream>
#include <functional>
#include <string>
#include <cstring>
#include <filesystem>
#include <fstream>

// Defined in test_main.cpp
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

TEST(http_parser_basic_get) {
    HttpParser parser;
    std::string raw = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";
    auto state = parser.feed(std::span<const char>(raw.data(), raw.size()));
    ASSERT_EQ(state, HttpParser::State::COMPLETE);
    ASSERT_EQ(parser.request().method, HttpMethod::GET);
    ASSERT_EQ(parser.request().path, "/index.html");
    ASSERT_EQ(parser.request().version, "HTTP/1.1");
    return true;
}

TEST(http_parser_post_with_body) {
    HttpParser parser;
    std::string raw = "POST /api HTTP/1.1\r\nHost: example.com\r\nContent-Length: 13\r\n\r\nHello, World!";
    auto state = parser.feed(std::span<const char>(raw.data(), raw.size()));
    ASSERT_EQ(state, HttpParser::State::COMPLETE);
    ASSERT_EQ(parser.request().method, HttpMethod::POST);
    ASSERT_EQ(parser.request().body, "Hello, World!");
    return true;
}

TEST(http_parser_query_string) {
    HttpParser parser;
    std::string raw = "GET /search?q=test&page=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
    auto state = parser.feed(std::span<const char>(raw.data(), raw.size()));
    ASSERT_EQ(state, HttpParser::State::COMPLETE);
    ASSERT_EQ(parser.request().path, "/search");
    ASSERT_EQ(parser.request().query_string, "q=test&page=1");
    return true;
}

TEST(http_parser_duplicate_content_length_rejected) {
    HttpParser parser;
    std::string raw = "POST /api HTTP/1.1\r\nHost: example.com\r\n"
                      "Content-Length: 5\r\nContent-Length: 10\r\n\r\nHello";
    auto state = parser.feed(std::span<const char>(raw.data(), raw.size()));
    ASSERT_EQ(state, HttpParser::State::ERROR);
    // Should mention duplicate Content-Length
    std::string err(parser.error());
    ASSERT_TRUE(err.find("Duplicate") != std::string::npos || err.find("duplicate") != std::string::npos);
    return true;
}

TEST(http_parser_te_chunked_overrides_cl) {
    HttpParser parser;
    // When both Transfer-Encoding: chunked and Content-Length are present,
    // chunked takes priority (request smuggling protection)
    std::string raw = "POST /api HTTP/1.1\r\nHost: example.com\r\n"
                      "Content-Length: 100\r\nTransfer-Encoding: chunked\r\n\r\n"
                      "5\r\nHello\r\n0\r\n\r\n";
    auto state = parser.feed(std::span<const char>(raw.data(), raw.size()));
    ASSERT_EQ(state, HttpParser::State::COMPLETE);
    ASSERT_EQ(parser.request().body, "Hello");
    return true;
}

TEST(http_parser_chunked_encoding) {
    HttpParser parser;
    std::string raw = "POST /data HTTP/1.1\r\nHost: example.com\r\n"
                      "Transfer-Encoding: chunked\r\n\r\n"
                      "5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n";
    auto state = parser.feed(std::span<const char>(raw.data(), raw.size()));
    ASSERT_EQ(state, HttpParser::State::COMPLETE);
    ASSERT_EQ(parser.request().body, "Hello World");
    return true;
}

TEST(http_parser_null_byte_in_request_line) {
    HttpParser parser;
    // Manually construct with null byte
    std::string real_raw = "GET /index";
    real_raw += '\0';
    real_raw += ".html HTTP/1.1\r\nHost: example.com\r\n\r\n";
    auto state = parser.feed(std::span<const char>(real_raw.data(), real_raw.size()));
    ASSERT_EQ(state, HttpParser::State::ERROR);
    return true;
}

TEST(http_parser_space_in_header_name_rejected) {
    HttpParser parser;
    std::string raw = "GET / HTTP/1.1\r\nHost: example.com\r\nX Bad Header: value\r\n\r\n";
    auto state = parser.feed(std::span<const char>(raw.data(), raw.size()));
    ASSERT_EQ(state, HttpParser::State::ERROR);
    return true;
}

TEST(http_parser_headers_too_large) {
    HttpParser parser;
    std::string raw = "GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: ";
    raw += std::string(17000, 'A'); // Exceed 16KB header limit
    // Don't close headers yet
    auto state = parser.feed(std::span<const char>(raw.data(), raw.size()));
    ASSERT_EQ(state, HttpParser::State::ERROR);
    return true;
}

TEST(http_parser_headers_too_large_complete_in_one_feed) {
    HttpParser parser;
    // Oversized header section delivered complete (terminator included) in a
    // single feed must still be rejected
    std::string raw = "GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: ";
    raw += std::string(17000, 'A');
    raw += "\r\n\r\n";
    auto state = parser.feed(std::span<const char>(raw.data(), raw.size()));
    ASSERT_EQ(state, HttpParser::State::ERROR);
    std::string err(parser.error());
    ASSERT_TRUE(err.find("too large") != std::string::npos);
    return true;
}

TEST(http_parser_headers_too_large_fragmented) {
    HttpParser parser;
    std::string part1 = "GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: ";
    part1 += std::string(10000, 'A');
    std::string part2 = std::string(7000, 'B') + "\r\n\r\n";

    auto state = parser.feed(std::span<const char>(part1.data(), part1.size()));
    ASSERT_EQ(state, HttpParser::State::INCOMPLETE);

    state = parser.feed(std::span<const char>(part2.data(), part2.size()));
    ASSERT_EQ(state, HttpParser::State::ERROR);
    return true;
}

TEST(http_parser_incremental_feed) {
    HttpParser parser;
    std::string part1 = "GET /index.html HT";
    std::string part2 = "TP/1.1\r\nHost: example.com\r\n\r\n";

    auto state = parser.feed(std::span<const char>(part1.data(), part1.size()));
    ASSERT_EQ(state, HttpParser::State::INCOMPLETE);

    state = parser.feed(std::span<const char>(part2.data(), part2.size()));
    ASSERT_EQ(state, HttpParser::State::COMPLETE);
    ASSERT_EQ(parser.request().path, "/index.html");
    return true;
}

TEST(http_parser_reset) {
    HttpParser parser;
    std::string raw = "GET / HTTP/1.1\r\nHost: a.com\r\n\r\n";
    ASSERT_EQ(parser.feed(std::span<const char>(raw.data(), raw.size())), HttpParser::State::COMPLETE);
    parser.reset();

    std::string raw2 = "POST /api HTTP/1.1\r\nHost: b.com\r\nContent-Length: 3\r\n\r\nfoo";
    auto state = parser.feed(std::span<const char>(raw2.data(), raw2.size()));
    ASSERT_EQ(state, HttpParser::State::COMPLETE);
    ASSERT_EQ(parser.request().method, HttpMethod::POST);
    ASSERT_EQ(parser.request().body, "foo");
    return true;
}

TEST(http_response_serialize) {
    HttpResponse resp;
    resp.status_code = 200;
    resp.status_text = "OK";
    resp.headers["Content-Type"] = "text/plain";
    resp.body = "Hello";

    auto data = resp.serialize();
    ASSERT_TRUE(data.find("HTTP/1.1 200 OK") != std::string::npos);
    ASSERT_TRUE(data.find("Content-Type: text/plain") != std::string::npos);
    ASSERT_TRUE(data.find("Hello") != std::string::npos);
    return true;
}

TEST(http_response_make_error) {
    auto resp = HttpResponse::make_error(404, "Page not found");
    ASSERT_EQ(resp.status_code, 404);
    ASSERT_EQ(resp.status_text, "Not Found");
    ASSERT_TRUE(resp.body.find("Page not found") != std::string::npos);
    return true;
}

// ===== FileHandler tests (no dedicated test file in this suite) =====

namespace {

// Temporary document root with an index file that is a symlink to a file
// outside the root. Removed on destruction.
struct SymlinkIndexFixture {
    std::filesystem::path base;
    std::filesystem::path doc_root;
    std::filesystem::path outside_file;
    bool ok = false;

    SymlinkIndexFixture() {
        std::error_code ec;
        base = std::filesystem::temp_directory_path(ec) / "js_fh_test";
        std::filesystem::remove_all(base, ec);
        doc_root = base / "root";
        std::filesystem::create_directories(doc_root / "sub", ec);
        if (ec) return;

        outside_file = base / "secret.html";
        {
            std::ofstream out(outside_file);
            out << "TOP_SECRET";
        }
        {
            std::ofstream out(doc_root / "sub" / "safe.html");
            out << "PUBLIC";
        }
        std::filesystem::create_symlink(outside_file, doc_root / "sub" / "index.html", ec);
        ok = !ec;
    }

    ~SymlinkIndexFixture() {
        std::error_code ec;
        std::filesystem::remove_all(base, ec);
    }
};

HttpRequest make_get(const std::string& path) {
    HttpRequest req;
    req.method = HttpMethod::GET;
    req.method_str = "GET";
    req.path = path;
    req.uri = path;
    req.version = "HTTP/1.1";
    return req;
}

} // namespace

TEST(file_handler_index_symlink_escape_blocked) {
    SymlinkIndexFixture fx;
    ASSERT_TRUE(fx.ok);

    Config cfg;
    cfg.document_root = fx.doc_root;
    cfg.index_file = "index.html";
    FileHandler handler(cfg);

    auto resp = handler.serve(make_get("/sub/"));
    ASSERT_TRUE(resp.status_code == 403 || resp.status_code == 404);
    ASSERT_TRUE(resp.body.find("TOP_SECRET") == std::string::npos);
    return true;
}

TEST(file_handler_index_symlink_escape_blocked_sendfile) {
    SymlinkIndexFixture fx;
    ASSERT_TRUE(fx.ok);

    Config cfg;
    cfg.document_root = fx.doc_root;
    cfg.index_file = "index.html";
    FileHandler handler(cfg);

    auto info = handler.resolve_for_sendfile(make_get("/sub/"));
    ASSERT_FALSE(info.has_value());
    return true;
}

TEST(file_handler_serves_regular_file_inside_root) {
    SymlinkIndexFixture fx;
    ASSERT_TRUE(fx.ok);

    Config cfg;
    cfg.document_root = fx.doc_root;
    cfg.index_file = "index.html";
    FileHandler handler(cfg);

    auto resp = handler.serve(make_get("/sub/safe.html"));
    ASSERT_EQ(resp.status_code, 200);
    ASSERT_TRUE(resp.body.find("PUBLIC") != std::string::npos);
    return true;
}
