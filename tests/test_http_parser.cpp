#include "http/http_parser.hpp"
#include "http/file_handler.hpp"
#include "core/router.hpp"
#include <sys/stat.h>
#include <unistd.h>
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

TEST(http_parser_request_without_headers) {
    HttpParser parser;
    std::string raw = "GET /index.html HTTP/1.0\r\n\r\n";
    auto state = parser.feed(std::span<const char>(raw.data(), raw.size()));
    ASSERT_EQ(state, HttpParser::State::COMPLETE);
    ASSERT_EQ(parser.request().path, "/index.html");
    ASSERT_EQ(parser.request().version, "HTTP/1.0");

    HttpParser empty_line;
    std::string bad = "\r\n\r\n";
    ASSERT_EQ(empty_line.feed(std::span<const char>(bad.data(), bad.size())),
              HttpParser::State::ERROR);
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

TEST(http_parser_leftover_for_pipelining) {
    // Content-Length body followed by a second request
    HttpParser parser;
    std::string raw = "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc"
                      "GET /b HTTP/1.1\r\nHost: x\r\n\r\n";
    ASSERT_EQ(parser.feed(std::span<const char>(raw.data(), raw.size())),
              HttpParser::State::COMPLETE);
    ASSERT_EQ(parser.request().body, "abc");
    std::string next(parser.leftover());
    ASSERT_EQ(next, "GET /b HTTP/1.1\r\nHost: x\r\n\r\n");
    parser.reset();
    ASSERT_EQ(parser.feed(std::span<const char>(next.data(), next.size())),
              HttpParser::State::COMPLETE);
    ASSERT_EQ(parser.request().path, "/b");
    ASSERT_TRUE(parser.leftover().empty());

    // Chunked body followed by a partial request
    HttpParser chunked;
    std::string raw2 = "POST /c HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
                       "2\r\nhi\r\n0\r\n\r\nGET /d";
    ASSERT_EQ(chunked.feed(std::span<const char>(raw2.data(), raw2.size())),
              HttpParser::State::COMPLETE);
    ASSERT_EQ(std::string(chunked.leftover()), "GET /d");

    // Incomplete request: nothing is leftover
    HttpParser partial;
    std::string raw3 = "POST /e HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc";
    ASSERT_EQ(partial.feed(std::span<const char>(raw3.data(), raw3.size())),
              HttpParser::State::INCOMPLETE);
    ASSERT_TRUE(partial.leftover().empty());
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

TEST(http_parser_te_with_cl_rejected) {
    HttpParser parser;
    // Transfer-Encoding together with Content-Length is a request smuggling
    // vector and is rejected outright (fail closed).
    std::string raw = "POST /api HTTP/1.1\r\nHost: example.com\r\n"
                      "Content-Length: 100\r\nTransfer-Encoding: chunked\r\n\r\n"
                      "5\r\nHello\r\n0\r\n\r\n";
    auto state = parser.feed(std::span<const char>(raw.data(), raw.size()));
    ASSERT_EQ(state, HttpParser::State::ERROR);
    ASSERT_EQ(parser.error_status(), 400);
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

TEST(http_parser_invalid_token_chars_rejected) {
    // Found by fuzz_http_parser_diff: "T,ransfer-Encoding" was accepted.
    const char* cases[] = {
        "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nT,ransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "GET /i\xEEndex.html HTTP/1.1\r\nHost: a\r\n\r\n",
        "G(T / HTTP/1.1\r\nHost: a\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\r\nX\x01Y: v\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: example\x0e\x63om\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\x7f\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\r\n: empty-name\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0;\x01h\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nh: 5\x03\r\n\r\n",
        // Found by fuzz_http_parser_diff: unbounded leading zeros in sizes.
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n00000000000000000\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0000000000000000\r\n\r\n",
    };
    for (const char* c : cases) {
        HttpParser parser;
        std::string raw(c);
        ASSERT_EQ(parser.feed(std::span<const char>(raw.data(), raw.size())), HttpParser::State::ERROR);
    }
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
    ASSERT_TRUE(resp.body.find("JustServer/" JS_VERSION_STRING) != std::string::npos);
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

// ===== F-03: strict HTTP/1 framing =====

namespace {

HttpParser::State feed_all(HttpParser& parser, const std::string& raw) {
    return parser.feed(std::span<const char>(raw.data(), raw.size()));
}

// Feed one byte at a time; returns the final state.
HttpParser::State feed_bytewise(HttpParser& parser, const std::string& raw) {
    HttpParser::State state = HttpParser::State::INCOMPLETE;
    for (char c : raw) {
        state = parser.feed(std::span<const char>(&c, 1));
        if (state != HttpParser::State::INCOMPLETE) break;
    }
    return state;
}

const std::string kChunkedHead = "POST /data HTTP/1.1\r\nHost: example.com\r\n"
                                 "Transfer-Encoding: chunked\r\n\r\n";

} // namespace

TEST(http_parser_chunked_fragmented_feed) {
    const std::string raw = kChunkedHead + "5;ext=1\r\nHello\r\nA\r\n World!!!!\r\n0\r\nX-T: v\r\n\r\n";
    HttpParser whole;
    ASSERT_EQ(feed_all(whole, raw), HttpParser::State::COMPLETE);
    ASSERT_EQ(whole.request().body, "Hello World!!!!");

    HttpParser bytewise;
    ASSERT_EQ(feed_bytewise(bytewise, raw), HttpParser::State::COMPLETE);
    ASSERT_EQ(bytewise.request().body, "Hello World!!!!");
    // Trailers are never merged into the request headers
    ASSERT_TRUE(bytewise.request().get_header("X-T").empty());
    return true;
}

TEST(http_parser_te_only_exact_chunked) {
    struct Case { const char* te; int status; };
    const Case cases[] = {
        {"gzip", 501}, {"identity", 501}, {"chunked, gzip", 400}, {"gzip, chunked", 400},
        {"chunked;q=1", 400}, {"xchunked", 501}, {"", 400},
    };
    for (const auto& c : cases) {
        HttpParser parser;
        std::string raw = std::string("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: ") + c.te +
                          "\r\n\r\n0\r\n\r\n";
        ASSERT_EQ(feed_all(parser, raw), HttpParser::State::ERROR);
        ASSERT_EQ(parser.error_status(), c.status);
    }
    HttpParser upper;
    ASSERT_EQ(feed_all(upper, "POST / HTTP/1.1\r\nTransfer-Encoding: Chunked\r\n\r\n0\r\n\r\n"),
              HttpParser::State::COMPLETE);
    HttpParser dup;
    ASSERT_EQ(feed_all(dup, "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n"
                            "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
              HttpParser::State::ERROR);
    HttpParser cl_first;
    ASSERT_EQ(feed_all(cl_first, "POST / HTTP/1.1\r\nContent-Length: 3\r\n"
                                 "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
              HttpParser::State::ERROR);
    HttpParser http10;
    ASSERT_EQ(feed_all(http10, "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
              HttpParser::State::ERROR);
    return true;
}

TEST(http_parser_chunk_size_strict) {
    const char* bad_bodies[] = {
        "+5\r\nHello\r\n0\r\n\r\n",          // sign
        "0x5\r\nHello\r\n0\r\n\r\n",         // prefix
        " 5\r\nHello\r\n0\r\n\r\n",          // leading space
        "5 \r\nHello\r\n0\r\n\r\n",          // trailing space before CRLF
        "\r\nHello\r\n0\r\n\r\n",            // empty size
        ";ext\r\nHello\r\n0\r\n\r\n",        // ext without size
        "10000000000000000\r\nx\r\n",        // 2^64 overflow
        "FFFFFFFFFFFFFFFFF\r\nx\r\n",        // overflow
        "5\nHello\r\n0\r\n\r\n",             // bare LF
    };
    for (const char* body : bad_bodies) {
        HttpParser whole;
        ASSERT_EQ(feed_all(whole, kChunkedHead + body), HttpParser::State::ERROR);
        HttpParser bytewise;
        ASSERT_EQ(feed_bytewise(bytewise, kChunkedHead + body), HttpParser::State::ERROR);
    }
    HttpParser max_ok;
    ASSERT_EQ(feed_all(max_ok, kChunkedHead + "FFFFFFFFFFFFFFFF\r\nab"), HttpParser::State::INCOMPLETE);
    return true;
}

TEST(http_parser_chunk_crlf_strict) {
    const char* bad_bodies[] = {
        "5\r\nHelloXX0\r\n\r\n",             // no CRLF after data
        "5\r\nHello\n0\r\n\r\n",             // LF only after data
        "5\r\nHello\r\n0\r\n\n",             // bare LF after last chunk
        "5\r\nHello\r\n0\r\n\rX",            // CR not followed by LF
        "5\r\nHello\r\n0\r\nbad trailer\r\n\r\n",
        "5\r\nHello\r\n0\r\n: v\r\n\r\n",
    };
    for (const char* body : bad_bodies) {
        HttpParser whole;
        ASSERT_EQ(feed_all(whole, kChunkedHead + body), HttpParser::State::ERROR);
        HttpParser bytewise;
        ASSERT_EQ(feed_bytewise(bytewise, kChunkedHead + body), HttpParser::State::ERROR);
    }
    // Last chunk without the final CRLF is not complete yet
    HttpParser partial;
    ASSERT_EQ(feed_all(partial, kChunkedHead + "0\r\n"), HttpParser::State::INCOMPLETE);
    ASSERT_EQ(feed_all(partial, "\r\n"), HttpParser::State::COMPLETE);
    return true;
}

TEST(http_parser_trailer_size_limited) {
    std::string body = "0\r\nX-Big: " + std::string(HttpParser::MAX_TRAILER_SIZE, 'a') + "\r\n\r\n";
    HttpParser whole;
    ASSERT_EQ(feed_all(whole, kChunkedHead + body), HttpParser::State::ERROR);
    HttpParser no_end;  // oversized trailer that never terminates
    ASSERT_EQ(feed_all(no_end, kChunkedHead + "0\r\nX: " + std::string(HttpParser::MAX_TRAILER_SIZE, 'a')),
              HttpParser::State::ERROR);
    HttpParser line;  // oversized chunk-size line (extensions)
    ASSERT_EQ(feed_all(line, kChunkedHead + "5;" + std::string(HttpParser::MAX_CHUNK_LINE_SIZE, 'e')),
              HttpParser::State::ERROR);
    return true;
}

TEST(http_parser_content_length_strict) {
    const char* bad[] = {"+5", "5,5", "0x5", "-1", "", "99999999999999999999999"};
    for (const char* cl : bad) {
        HttpParser parser;
        ASSERT_EQ(feed_all(parser, std::string("POST / HTTP/1.1\r\nContent-Length: ") + cl + "\r\n\r\n"),
                  HttpParser::State::ERROR);
    }
    return true;
}

// ===== F-02: single strict path normalization =====

TEST(router_normalize_path_strict) {
    ASSERT_EQ(*Router::normalize_path("/a/b.html"), "/a/b.html");
    ASSERT_EQ(*Router::normalize_path("/a%20b"), "/a b");
    // Decoded exactly once: %25 2e stays a literal "%2e"
    ASSERT_EQ(*Router::normalize_path("/%252e%252e/x"), "/%2e%2e/x");
    ASSERT_EQ(*Router::normalize_path("/a..b"), "/a..b");
    const char* bad[] = {
        "", "a", "/%2f", "/a%2Fb", "/a%5cb", "/a%5Cb", "/a\\b", "/a%00b", "/%0d%0a",
        "/..", "/a/../b", "/%2e%2e/x", "/%2E%2e", "/./a", "/a/.", "/%", "/%4", "/%zz",
        "http://h/x",
    };
    for (const char* p : bad) {
        ASSERT_FALSE(Router::normalize_path(p).has_value());
    }
    return true;
}

// ===== F-04 / F-01 / precompressed: fd-based file access =====

namespace {

struct DocRootFixture {
    std::filesystem::path base;
    std::filesystem::path root;
    bool ok = false;

    DocRootFixture() {
        std::error_code ec;
        base = std::filesystem::temp_directory_path(ec) / "js_fh_openat2_test";
        std::filesystem::remove_all(base, ec);
        root = base / "root";
        std::filesystem::create_directories(root / "dir", ec);
        if (ec) return;
        write(base / "secret.txt", "TOP_SECRET");
        write(root / "app.js", "PLAIN");
        write(root / "app.js.br", "BROTLI");
        write(root / "app.js.gz", "GZIP");
        write(root / "only.css", "CSS");
        write(root / "only.css.gz", "CSSGZ");
        write(root / "index.php", "<?php");
        write(root / "dir" / "page.php", "<?php");
        std::filesystem::create_symlink(base / "secret.txt", root / "leak.txt", ec);
        if (ec) return;
        std::filesystem::create_symlink(base / "secret.txt", root / "evil.php", ec);
        if (ec) return;
        // A precompressed sibling that is a symlink to a file outside the root
        std::filesystem::create_symlink(base / "secret.txt", root / "only.css.br", ec);
        if (ec) return;
        std::filesystem::create_symlink(base, root / "up", ec);
        if (ec) return;
        ok = mkfifo((root / "fifo").c_str(), 0600) == 0;
    }

    ~DocRootFixture() {
        std::error_code ec;
        std::filesystem::remove_all(base, ec);
    }

    static void write(const std::filesystem::path& p, const std::string& content) {
        std::ofstream out(p, std::ios::binary);
        out << content;
    }
};

} // namespace

TEST(file_handler_openat2_blocks_symlink_escape) {
    DocRootFixture fx;
    ASSERT_TRUE(fx.ok);
    Config cfg;
    cfg.document_root = fx.root;
    FileHandler handler(cfg);

    for (const char* path : {"/leak.txt", "/up/secret.txt", "/../secret.txt"}) {
        auto resp = handler.serve(make_get(path));
        ASSERT_TRUE(resp.status_code == 403 || resp.status_code == 404);
        ASSERT_TRUE(resp.body.find("TOP_SECRET") == std::string::npos);
        ASSERT_FALSE(handler.resolve_for_sendfile(make_get(path)).has_value());
    }
    // A FIFO is neither blocking nor served
    auto fifo = handler.serve(make_get("/fifo"));
    ASSERT_EQ(fifo.status_code, 404);

    auto ok = handler.serve(make_get("/app.js"));
    ASSERT_EQ(ok.status_code, 200);
    ASSERT_EQ(ok.body, "PLAIN");
    ASSERT_TRUE(ok.headers.find("Content-Encoding") == ok.headers.end());

    // sendfile returns the very descriptor that was checked
    auto info = handler.resolve_for_sendfile(make_get("/app.js"));
    ASSERT_TRUE(info.has_value());
    struct stat st{};
    ASSERT_EQ(fstat(info->fd, &st), 0);
    ASSERT_TRUE(S_ISREG(st.st_mode));
    ASSERT_EQ(info->file_size, 5u);
    close(info->fd);
    return true;
}

TEST(file_handler_precompressed_static) {
    DocRootFixture fx;
    ASSERT_TRUE(fx.ok);

    auto with_ae = [](const std::string& path, const std::string& ae) {
        auto req = make_get(path);
        if (!ae.empty()) req.headers["Accept-Encoding"] = ae;
        return req;
    };

    Config off;
    off.document_root = fx.root;
    FileHandler disabled(off);
    auto plain = disabled.serve(with_ae("/app.js", "br, gzip"));
    ASSERT_EQ(plain.body, "PLAIN");
    ASSERT_TRUE(plain.headers.find("Content-Encoding") == plain.headers.end());

    Config on;
    on.document_root = fx.root;
    on.precompressed_static = true;
    FileHandler handler(on);

    auto br = handler.serve(with_ae("/app.js", "gzip, br"));
    ASSERT_EQ(br.body, "BROTLI");
    ASSERT_EQ(br.headers["Content-Encoding"], "br");
    ASSERT_EQ(br.headers["Vary"], "Accept-Encoding");
    ASSERT_TRUE(br.headers["Content-Type"].find("javascript") != std::string::npos);

    auto gz = handler.serve(with_ae("/app.js", "gzip"));
    ASSERT_EQ(gz.body, "GZIP");
    ASSERT_EQ(gz.headers["Content-Encoding"], "gzip");

    auto q0 = handler.serve(with_ae("/app.js", "br;q=0, gzip;q=0.5"));
    ASSERT_EQ(q0.body, "GZIP");

    auto none = handler.serve(with_ae("/app.js", ""));
    ASSERT_EQ(none.body, "PLAIN");
    ASSERT_EQ(none.headers["Vary"], "Accept-Encoding");
    ASSERT_TRUE(none.headers.find("Content-Encoding") == none.headers.end());

    // only.css.br is a symlink outside the root: never used, gzip wins
    auto css = handler.serve(with_ae("/only.css", "br, gzip"));
    ASSERT_EQ(css.body, "CSSGZ");
    ASSERT_EQ(css.headers["Content-Encoding"], "gzip");

    auto info = handler.resolve_for_sendfile(with_ae("/app.js", "br"));
    ASSERT_TRUE(info.has_value());
    ASSERT_TRUE(info->headers.find("Content-Encoding: br\r\n") != std::string::npos);
    ASSERT_TRUE(info->headers.find("Vary: Accept-Encoding\r\n") != std::string::npos);
    ASSERT_EQ(info->file_size, 6u);
    close(info->fd);
    return true;
}

TEST(fastcgi_script_resolution_contained) {
    DocRootFixture fx;
    ASSERT_TRUE(fx.ok);

    auto ok = FileHandler::resolve_script(fx.root, "/dir/page.php");
    ASSERT_TRUE(ok.ok);
    ASSERT_EQ(ok.path, (fx.root / "dir" / "page.php").string());

    auto traversal = FileHandler::resolve_script(fx.root, "/../root/index.php");
    ASSERT_FALSE(traversal.ok);
    ASSERT_EQ(traversal.status, 400);
    ASSERT_TRUE(traversal.path.empty());

    auto dot = FileHandler::resolve_script(fx.root, "/./index.php");
    ASSERT_FALSE(dot.ok);
    ASSERT_EQ(dot.status, 400);

    auto escape = FileHandler::resolve_script(fx.root, "/evil.php");
    ASSERT_FALSE(escape.ok);
    ASSERT_EQ(escape.status, 404);
    ASSERT_TRUE(escape.path.empty());

    auto via_link = FileHandler::resolve_script(fx.root, "/up/root/index.php");
    ASSERT_FALSE(via_link.ok);
    ASSERT_EQ(via_link.status, 404);

    auto missing = FileHandler::resolve_script(fx.root, "/nope.php");
    ASSERT_FALSE(missing.ok);
    ASSERT_EQ(missing.status, 404);

    auto dir = FileHandler::resolve_script(fx.root, "/dir");
    ASSERT_FALSE(dir.ok);
    return true;
}
