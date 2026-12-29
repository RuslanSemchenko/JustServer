// FileHandler path traversal and robustness tests
#include "http/file_handler.hpp"

#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <string>

bool register_test(const char* name, std::function<bool()> func);

#define FH_CHECK(expr) \
    do { if (!(expr)) { std::cerr << "  FAIL: " << #expr << " at " << __FILE__ << ":" << __LINE__ << "\n"; return false; } } while(0)

namespace {

namespace fs = std::filesystem;

// base/
//   secret.txt            TOP_SECRET (outside the root)
//   root/index.html       HOME
//   root/a/b.txt          0123456789
//   root/%2e%2e/x.txt     LITERAL (a directory really named "%2e%2e")
//   root/esc_file  -> ../secret.txt   (relative symlink escaping)
//   root/esc_abs   -> base/secret.txt (absolute symlink escaping)
//   root/esc_dir   -> ..              (directory symlink escaping)
//   root/in_link   -> a/b.txt         (symlink staying inside)
struct Fixture {
    fs::path base;
    fs::path root;
    bool ok = false;

    Fixture() {
        std::error_code ec;
        base = fs::temp_directory_path(ec) / ("js_fh_unit_" + std::to_string(getpid()));
        fs::remove_all(base, ec);
        root = base / "root";
        fs::create_directories(root / "a", ec);
        fs::create_directories(root / "%2e%2e", ec);
        if (ec) return;
        std::ofstream(base / "secret.txt") << "TOP_SECRET";
        std::ofstream(root / "index.html") << "HOME";
        std::ofstream(root / "a" / "b.txt") << "0123456789";
        std::ofstream(root / "%2e%2e" / "x.txt") << "LITERAL";
        fs::create_symlink("../secret.txt", root / "esc_file", ec);
        if (ec) return;
        fs::create_symlink(base / "secret.txt", root / "esc_abs", ec);
        if (ec) return;
        fs::create_directory_symlink("..", root / "esc_dir", ec);
        if (ec) return;
        fs::create_symlink("a/b.txt", root / "in_link", ec);
        ok = !ec;
    }

    ~Fixture() {
        std::error_code ec;
        fs::remove_all(base, ec);
    }
};

js::HttpRequest get(const std::string& path) {
    js::HttpRequest req;
    req.method = js::HttpMethod::GET;
    req.method_str = "GET";
    req.path = path;
    req.uri = path;
    req.version = "HTTP/1.1";
    return req;
}

js::Config config_for(const Fixture& fx) {
    js::Config cfg;
    cfg.document_root = fx.root;
    cfg.index_file = "index.html";
    return cfg;
}

bool not_leaked(const js::HttpResponse& resp) {
    return resp.status_code != 200 && resp.body.find("TOP_SECRET") == std::string::npos;
}

bool test_dot_dot_rejected() {
    Fixture fx;
    FH_CHECK(fx.ok);
    js::FileHandler handler(config_for(fx));
    for (const char* p : {"/../secret.txt", "/a/../../secret.txt", "/a/..", "/..",
                          "/./index.html", "/a/./b.txt", "/a/b.txt/..", "/a/../index.html"}) {
        auto resp = handler.serve(get(p));
        FH_CHECK(resp.status_code == 403);
        FH_CHECK(not_leaked(resp));
        FH_CHECK(!handler.resolve_for_sendfile(get(p)).has_value());
        FH_CHECK(!handler.serve_uri_path(p, {}).has_value());
    }
    return true;
}

// The handler never percent-decodes: "%2e%2e" is a literal name, never ".."
bool test_encoded_dots_not_decoded() {
    Fixture fx;
    FH_CHECK(fx.ok);
    js::FileHandler handler(config_for(fx));
    for (const char* p : {"/%2e%2e/secret.txt", "/%2E%2E/secret.txt", "/a/%2e%2e/%2e%2e/secret.txt",
                          "/%252e%252e/secret.txt", "/..%2fsecret.txt", "/%2e%2e%2fsecret.txt"}) {
        auto resp = handler.serve(get(p));
        FH_CHECK(not_leaked(resp));
    }
    // A directory literally named "%2e%2e" inside the root is just a name
    auto lit = handler.serve(get("/%2e%2e/x.txt"));
    FH_CHECK(lit.status_code == 200);
    FH_CHECK(lit.body == "LITERAL");
    return true;
}

bool test_backslash_and_control_chars_rejected() {
    Fixture fx;
    FH_CHECK(fx.ok);
    js::FileHandler handler(config_for(fx));
    for (std::string p : {std::string("/..\\secret.txt"), std::string("/a\\b.txt"),
                          std::string("/a/b.txt\r\n"), std::string("/a/b.txt\x7f"),
                          std::string("/a/b.txt\t")}) {
        auto resp = handler.serve(get(p));
        FH_CHECK(resp.status_code == 403);
    }
    return true;
}

bool test_null_bytes_rejected() {
    Fixture fx;
    FH_CHECK(fx.ok);
    js::FileHandler handler(config_for(fx));
    const std::string paths[] = {
        std::string("/a/b.txt\0.html", 14),
        std::string("/index.html\0", 12),
        std::string("/\0../secret.txt", 15),
    };
    for (const auto& p : paths) {
        auto resp = handler.serve(get(p));
        FH_CHECK(resp.status_code == 403);
        FH_CHECK(not_leaked(resp));
        FH_CHECK(!handler.resolve_for_sendfile(get(p)).has_value());
        FH_CHECK(!handler.serve_uri_path(p, {}).has_value());
    }
    FH_CHECK(!js::FileHandler::is_safe_uri_path(std::string_view("/a\0b", 4)));

    // open_beneath itself refuses embedded NUL, absolute and empty paths
    int root_fd = open(fx.root.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    FH_CHECK(root_fd >= 0);
    errno = 0;
    FH_CHECK(js::FileHandler::open_beneath(root_fd, std::string_view("a/b.txt\0x", 9), O_RDONLY) < 0);
    FH_CHECK(errno == EINVAL);
    FH_CHECK(js::FileHandler::open_beneath(root_fd, "/etc/passwd", O_RDONLY) < 0);
    FH_CHECK(js::FileHandler::open_beneath(root_fd, "", O_RDONLY) < 0);
    close(root_fd);
    return true;
}

bool test_symlink_escapes_blocked() {
    Fixture fx;
    FH_CHECK(fx.ok);
    js::FileHandler handler(config_for(fx));
    for (const char* p : {"/esc_file", "/esc_abs", "/esc_dir/secret.txt", "/esc_dir/root/index.html"}) {
        auto resp = handler.serve(get(p));
        FH_CHECK(resp.status_code == 403 || resp.status_code == 404);
        FH_CHECK(not_leaked(resp));
        FH_CHECK(!handler.resolve_for_sendfile(get(p)).has_value());
        FH_CHECK(!handler.serve_uri_path(p, {}).has_value());
        FH_CHECK(!js::FileHandler::resolve_script(fx.root, p).ok);
    }
    // A symlink that stays inside the root is fine
    auto in = handler.serve(get("/in_link"));
    FH_CHECK(in.status_code == 200);
    FH_CHECK(in.body == "0123456789");
    return true;
}

bool test_per_request_root_contained() {
    Fixture fx;
    FH_CHECK(fx.ok);
    js::FileHandler handler(config_for(fx));
    js::FileRequestContext ctx;
    ctx.document_root = fx.root / "a";
    auto ok = handler.serve(get("/b.txt"), ctx);
    FH_CHECK(ok.status_code == 200);
    // The parent root is outside this context's root
    auto up = handler.serve(get("/../index.html"), ctx);
    FH_CHECK(up.status_code == 403);
    // path_override is validated just like the request path
    ctx.path_override = "/../../secret.txt";
    auto ov = handler.serve(get("/b.txt"), ctx);
    FH_CHECK(ov.status_code == 403);
    FH_CHECK(not_leaked(ov));
    return true;
}

// Range is not implemented: any Range header (valid, malformed or absurd)
// must be ignored and the full entity returned, never a partial or bogus slice.
bool test_range_headers_ignored_safely() {
    Fixture fx;
    FH_CHECK(fx.ok);
    js::FileHandler handler(config_for(fx));
    for (const char* range : {"bytes=0-3", "bytes=5-", "bytes=-3", "bytes=9-0", "bytes=-0",
                              "bytes=18446744073709551615-18446744073709551616",
                              "bytes=-99999999999999999999", "bytes=0-1,2-3,4-5",
                              "bytes=abc", "bytes=", "items=0-1", "bytes=100-200"}) {
        auto req = get("/a/b.txt");
        req.headers["Range"] = range;
        auto resp = handler.serve(req);
        FH_CHECK(resp.status_code == 200);
        FH_CHECK(resp.body == "0123456789");
        FH_CHECK(resp.headers["Content-Length"] == "10");
        FH_CHECK(resp.headers.find("Content-Range") == resp.headers.end());

        auto info = handler.resolve_for_sendfile(req);
        FH_CHECK(info.has_value());
        FH_CHECK(info->file_size == 10u);
        FH_CHECK(info->headers.find("Content-Range") == std::string::npos);
        close(info->fd);
    }
    return true;
}

bool test_method_and_head() {
    Fixture fx;
    FH_CHECK(fx.ok);
    js::FileHandler handler(config_for(fx));
    auto post = get("/a/b.txt");
    post.method = js::HttpMethod::POST;
    post.method_str = "POST";
    FH_CHECK(handler.serve(post).status_code == 405);

    auto head = get("/a/b.txt");
    head.method = js::HttpMethod::HEAD;
    head.method_str = "HEAD";
    auto resp = handler.serve(head);
    FH_CHECK(resp.status_code == 200);
    FH_CHECK(resp.body.empty());
    FH_CHECK(resp.headers["Content-Length"] == "10");

    // Index file of the root and missing files
    FH_CHECK(handler.serve(get("/")).body == "HOME");
    FH_CHECK(handler.serve(get("/missing.txt")).status_code == 404);
    FH_CHECK(handler.serve(get("")).status_code == 403);
    FH_CHECK(handler.serve(get("relative.txt")).status_code == 403);
    return true;
}

[[maybe_unused]] bool r1 = register_test("file_handler_dot_dot_rejected", test_dot_dot_rejected);
[[maybe_unused]] bool r2 = register_test("file_handler_encoded_dots_not_decoded", test_encoded_dots_not_decoded);
[[maybe_unused]] bool r3 = register_test("file_handler_backslash_and_control_chars_rejected",
                                         test_backslash_and_control_chars_rejected);
[[maybe_unused]] bool r4 = register_test("file_handler_null_bytes_rejected", test_null_bytes_rejected);
[[maybe_unused]] bool r5 = register_test("file_handler_symlink_escapes_blocked", test_symlink_escapes_blocked);
[[maybe_unused]] bool r6 = register_test("file_handler_per_request_root_contained", test_per_request_root_contained);
[[maybe_unused]] bool r7 = register_test("file_handler_range_headers_ignored_safely",
                                         test_range_headers_ignored_safely);
[[maybe_unused]] bool r8 = register_test("file_handler_method_and_head", test_method_and_head);

} // namespace
