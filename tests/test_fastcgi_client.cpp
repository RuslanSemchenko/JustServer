// FastCGIClient unit tests: request record encoding and bounds on malformed
// backend responses, using an in-process fake backend on a Unix socket.
#include "net/fastcgi_client.hpp"

#include <sys/socket.h>
#include <sys/un.h>
#include <poll.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <functional>
#include <iostream>
#include <map>
#include <optional>
#include <string>
#include <thread>
#include <vector>

bool register_test(const char* name, std::function<bool()> func);

#define FC_CHECK(expr) \
    do { if (!(expr)) { std::cerr << "  FAIL: " << #expr << " at " << __FILE__ << ":" << __LINE__ << "\n"; return false; } } while(0)

namespace {

constexpr uint8_t kBegin = 1, kEnd = 3, kParams = 4, kStdin = 5, kStdout = 6, kStderr = 7;

std::string record(uint8_t type, std::string_view content, uint8_t padding = 0,
                   uint16_t request_id = 1) {
    std::string r;
    r += static_cast<char>(1);
    r += static_cast<char>(type);
    r += static_cast<char>(request_id >> 8);
    r += static_cast<char>(request_id & 0xff);
    r += static_cast<char>((content.size() >> 8) & 0xff);
    r += static_cast<char>(content.size() & 0xff);
    r += static_cast<char>(padding);
    r += '\0';
    r.append(content);
    r.append(padding, '\0');
    return r;
}

std::string end_request() { return record(kEnd, std::string(8, '\0')); }

std::string stdout_reply(std::string_view payload) {
    return record(kStdout, payload) + record(kStdout, "") + end_request();
}

// Accepts one connection, reads the complete request (until the empty STDIN
// record), stores it, sends `reply` and closes.
class FakeBackend {
public:
    FakeBackend(const std::string& path, std::string reply) : path_(path) {
        unlink(path_.c_str());
        listen_fd_ = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        path_.copy(addr.sun_path, sizeof(addr.sun_path) - 1);
        if (listen_fd_ < 0 ||
            bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            listen(listen_fd_, 1) != 0) {
            return;
        }
        thread_ = std::thread([this, reply = std::move(reply)]() { serve(reply); });
    }

    ~FakeBackend() {
        if (thread_.joinable()) thread_.join();
        if (listen_fd_ >= 0) close(listen_fd_);
        unlink(path_.c_str());
    }

    // Valid after the client call returned (joins the server thread)
    const std::string& received() {
        if (thread_.joinable()) thread_.join();
        return received_;
    }

private:
    void serve(const std::string& reply) {
        pollfd pfd{listen_fd_, POLLIN, 0};
        if (poll(&pfd, 1, 5000) <= 0) return;
        int fd = accept(listen_fd_, nullptr, nullptr);
        if (fd < 0) return;
        // Read records until the terminating empty STDIN
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        bool done = false;
        while (!done && std::chrono::steady_clock::now() < deadline) {
            pollfd p{fd, POLLIN, 0};
            if (poll(&p, 1, 200) <= 0) continue;
            char buf[65536];
            auto n = read(fd, buf, sizeof(buf));
            if (n <= 0) break;
            received_.append(buf, static_cast<size_t>(n));
            done = request_complete();
        }
        size_t sent = 0;
        while (sent < reply.size()) {
            auto n = send(fd, reply.data() + sent, reply.size() - sent, MSG_NOSIGNAL);
            if (n <= 0) break;
            sent += static_cast<size_t>(n);
        }
        shutdown(fd, SHUT_WR);
        close(fd);
    }

    bool request_complete() const {
        size_t off = 0;
        while (off + 8 <= received_.size()) {
            auto type = static_cast<uint8_t>(received_[off + 1]);
            size_t len = (static_cast<uint8_t>(received_[off + 4]) << 8) |
                         static_cast<uint8_t>(received_[off + 5]);
            size_t pad = static_cast<uint8_t>(received_[off + 6]);
            if (off + 8 + len + pad > received_.size()) return false;
            if (type == kStdin && len == 0) return true;
            off += 8 + len + pad;
        }
        return false;
    }

    std::string path_;
    int listen_fd_ = -1;
    std::thread thread_;
    std::string received_;
};

struct Record {
    uint8_t version = 0;
    uint8_t type = 0;
    uint16_t request_id = 0;
    std::string content;
};

// Strict decoder: nullopt on any truncation
std::optional<std::vector<Record>> decode_records(std::string_view raw) {
    std::vector<Record> out;
    size_t off = 0;
    while (off < raw.size()) {
        if (raw.size() - off < 8) return std::nullopt;
        Record r;
        r.version = static_cast<uint8_t>(raw[off]);
        r.type = static_cast<uint8_t>(raw[off + 1]);
        r.request_id = static_cast<uint16_t>((static_cast<uint8_t>(raw[off + 2]) << 8) |
                                             static_cast<uint8_t>(raw[off + 3]));
        size_t len = (static_cast<uint8_t>(raw[off + 4]) << 8) | static_cast<uint8_t>(raw[off + 5]);
        size_t pad = static_cast<uint8_t>(raw[off + 6]);
        if (raw.size() - off - 8 < len + pad) return std::nullopt;
        r.content = std::string(raw.substr(off + 8, len));
        out.push_back(std::move(r));
        off += 8 + len + pad;
    }
    return out;
}

// Strict FastCGI name-value pair decoder (1- or 4-byte lengths)
std::optional<std::map<std::string, std::string>> decode_params(std::string_view raw) {
    std::map<std::string, std::string> out;
    size_t off = 0;
    auto read_len = [&](size_t& len) -> bool {
        if (off >= raw.size()) return false;
        auto b0 = static_cast<uint8_t>(raw[off]);
        if ((b0 & 0x80) == 0) { len = b0; off += 1; return true; }
        if (raw.size() - off < 4) return false;
        len = (static_cast<size_t>(b0 & 0x7f) << 24) |
              (static_cast<size_t>(static_cast<uint8_t>(raw[off + 1])) << 16) |
              (static_cast<size_t>(static_cast<uint8_t>(raw[off + 2])) << 8) |
              static_cast<size_t>(static_cast<uint8_t>(raw[off + 3]));
        off += 4;
        return true;
    };
    while (off < raw.size()) {
        size_t nl = 0, vl = 0;
        if (!read_len(nl) || !read_len(vl)) return std::nullopt;
        if (raw.size() - off < nl || raw.size() - off - nl < vl) return std::nullopt;
        out[std::string(raw.substr(off, nl))] = std::string(raw.substr(off + nl, vl));
        off += nl + vl;
    }
    return out;
}

js::HttpRequest make_request() {
    js::HttpRequest req;
    req.method = js::HttpMethod::POST;
    req.method_str = "POST";
    req.uri = "/app.php?x=1";
    req.path = "/app.php";
    req.query_string = "x=1";
    req.version = "HTTP/1.1";
    return req;
}

std::string sock_path(const char* tag) {
    return "/tmp/js_fcgi_unit_" + std::to_string(getpid()) + "_" + tag + ".sock";
}

std::optional<js::HttpResponse> run_exchange(const char* tag, std::string reply,
                                             const js::HttpRequest& req,
                                             std::string* received = nullptr) {
    auto path = sock_path(tag);
    FakeBackend backend(path, std::move(reply));
    js::FastCGIClient client(path);
    client.set_timeouts(std::chrono::milliseconds(1000), std::chrono::milliseconds(3000));
    auto resp = client.send_request(req, "/srv/www/app.php", "/srv/www");
    if (received) *received = backend.received();
    return resp;
}

bool test_request_encoding() {
    auto req = make_request();
    req.body = "a=b&c=d";
    req.headers["X-Custom-Header"] = "hello";
    const std::string long_value(300, 'v');   // Forces the 4-byte length form
    req.headers["X-Long"] = long_value;

    std::string received;
    auto resp = run_exchange("enc", stdout_reply("Content-Type: text/plain\r\n\r\nok"), req, &received);
    FC_CHECK(resp.has_value());
    FC_CHECK(resp->status_code == 200);
    FC_CHECK(resp->body == "ok");
    FC_CHECK(resp->headers["Content-Type"] == "text/plain");

    auto records = decode_records(received);
    FC_CHECK(records.has_value());
    FC_CHECK(records->size() >= 5);
    for (const auto& r : *records) {
        FC_CHECK(r.version == 1);
        FC_CHECK(r.request_id == 1);
    }

    // BEGIN_REQUEST: role RESPONDER, no keep-alive
    const auto& begin = records->front();
    FC_CHECK(begin.type == kBegin);
    FC_CHECK(begin.content.size() == 8);
    FC_CHECK(begin.content[0] == 0 && begin.content[1] == 1);
    FC_CHECK(begin.content[2] == 0);

    std::string params_raw, stdin_raw;
    bool params_terminated = false, stdin_terminated = false;
    for (size_t i = 1; i < records->size(); ++i) {
        const auto& r = (*records)[i];
        if (r.type == kParams) {
            FC_CHECK(!params_terminated);
            if (r.content.empty()) params_terminated = true;
            params_raw += r.content;
        } else if (r.type == kStdin) {
            FC_CHECK(params_terminated);  // PARAMS stream precedes STDIN
            if (r.content.empty()) stdin_terminated = true;
            stdin_raw += r.content;
        } else {
            FC_CHECK(false);
        }
    }
    FC_CHECK(params_terminated && stdin_terminated);
    FC_CHECK(stdin_raw == "a=b&c=d");

    auto params = decode_params(params_raw);
    FC_CHECK(params.has_value());
    FC_CHECK((*params)["REQUEST_METHOD"] == "POST");
    FC_CHECK((*params)["SCRIPT_FILENAME"] == "/srv/www/app.php");
    FC_CHECK((*params)["DOCUMENT_ROOT"] == "/srv/www");
    FC_CHECK((*params)["QUERY_STRING"] == "x=1");
    FC_CHECK((*params)["CONTENT_LENGTH"] == "7");
    FC_CHECK((*params)["HTTP_X_CUSTOM_HEADER"] == "hello");
    FC_CHECK((*params)["HTTP_X_LONG"] == long_value);
    return true;
}

// Params and body above 65535 bytes must be split into several records
bool test_large_request_is_chunked() {
    auto req = make_request();
    req.body = std::string(150000, 'b');
    req.headers["X-Big"] = std::string(70000, 'h');

    std::string received;
    auto resp = run_exchange("chunk", stdout_reply("\r\n\r\nok"), req, &received);
    FC_CHECK(resp.has_value());

    auto records = decode_records(received);
    FC_CHECK(records.has_value());
    size_t stdin_records = 0, params_records = 0;
    std::string body, params_raw;
    for (const auto& r : *records) {
        if (r.type == kStdin) { ++stdin_records; body += r.content; }
        if (r.type == kParams) { ++params_records; params_raw += r.content; }
    }
    FC_CHECK(stdin_records >= 4);   // 3 data + terminator
    FC_CHECK(params_records >= 3);  // 2 data + terminator
    FC_CHECK(body == req.body);
    auto params = decode_params(params_raw);
    FC_CHECK(params.has_value());
    FC_CHECK((*params)["HTTP_X_BIG"].size() == 70000);
    return true;
}

bool test_padding_and_unknown_records() {
    std::string reply = record(kStdout, "Status: 201 Created\r\n", 5) +
                        record(42, "ignored-unknown-type", 3) +
                        record(kStderr, "warning from backend", 1) +
                        record(kStdout, "\r\nbody", 255) +
                        end_request();
    auto resp = run_exchange("pad", reply, make_request());
    FC_CHECK(resp.has_value());
    FC_CHECK(resp->status_code == 201);
    FC_CHECK(resp->status_text == "Created");
    FC_CHECK(resp->body == "body");
    return true;
}

bool test_truncated_content_rejected() {
    // Header announces 100 bytes, only 10 arrive before EOF
    std::string reply = record(kStdout, std::string(100, 'x'));
    reply.resize(8 + 10);
    FC_CHECK(!run_exchange("trunc_body", reply, make_request()).has_value());
    return true;
}

bool test_truncated_header_rejected() {
    std::string reply = record(kStdout, "\r\n\r\nok");
    reply.resize(4);
    FC_CHECK(!run_exchange("trunc_hdr", reply, make_request()).has_value());
    return true;
}

bool test_truncated_padding_rejected() {
    std::string reply = record(kStdout, "\r\n\r\nok", 200);
    reply.resize(reply.size() - 100);
    FC_CHECK(!run_exchange("trunc_pad", reply, make_request()).has_value());
    return true;
}

bool test_empty_reply_rejected() {
    FC_CHECK(!run_exchange("empty", "", make_request()).has_value());
    // END_REQUEST without any STDOUT: a response with an empty body
    auto only_end = run_exchange("only_end", end_request(), make_request());
    FC_CHECK(only_end.has_value());
    FC_CHECK(only_end->body.empty());
    return true;
}

// Regression: STDERR records were accumulated without any bound (and logged
// in full on every record), letting a backend exhaust worker memory.
bool test_stderr_flood_bounded() {
    std::string chunk(65535, 'e');
    std::string reply;
    for (int i = 0; i < 40; ++i) reply += record(kStderr, chunk);  // ~2.5 MiB
    reply += stdout_reply("\r\n\r\nok");
    FC_CHECK(!run_exchange("stderr", reply, make_request()).has_value());

    // Moderate stderr output stays accepted
    auto ok = run_exchange("stderr_ok", record(kStderr, "notice") + stdout_reply("\r\n\r\nok"),
                           make_request());
    FC_CHECK(ok.has_value());
    FC_CHECK(ok->body == "ok");
    return true;
}

bool test_no_header_terminator_is_body() {
    auto resp = run_exchange("nohdr", stdout_reply("just text"), make_request());
    FC_CHECK(resp.has_value());
    FC_CHECK(resp->status_code == 200);
    FC_CHECK(resp->body == "just text");
    return true;
}

bool test_missing_socket_fails() {
    js::FastCGIClient client(sock_path("does_not_exist"));
    client.set_timeouts(std::chrono::milliseconds(200), std::chrono::milliseconds(200));
    FC_CHECK(!client.send_request(make_request(), "/x.php", "/").has_value());

    js::FastCGIClient too_long("/tmp/" + std::string(200, 'p'));
    FC_CHECK(!too_long.send_request(make_request(), "/x.php", "/").has_value());
    return true;
}

[[maybe_unused]] bool r1 = register_test("fastcgi_request_encoding", test_request_encoding);
[[maybe_unused]] bool r2 = register_test("fastcgi_large_request_is_chunked", test_large_request_is_chunked);
[[maybe_unused]] bool r3 = register_test("fastcgi_padding_and_unknown_records", test_padding_and_unknown_records);
[[maybe_unused]] bool r4 = register_test("fastcgi_truncated_content_rejected", test_truncated_content_rejected);
[[maybe_unused]] bool r5 = register_test("fastcgi_truncated_header_rejected", test_truncated_header_rejected);
[[maybe_unused]] bool r6 = register_test("fastcgi_truncated_padding_rejected", test_truncated_padding_rejected);
[[maybe_unused]] bool r7 = register_test("fastcgi_empty_reply_rejected", test_empty_reply_rejected);
[[maybe_unused]] bool r8 = register_test("fastcgi_stderr_flood_bounded", test_stderr_flood_bounded);
[[maybe_unused]] bool r9 = register_test("fastcgi_no_header_terminator_is_body", test_no_header_terminator_is_body);
[[maybe_unused]] bool r10 = register_test("fastcgi_missing_socket_fails", test_missing_socket_fails);

} // namespace
