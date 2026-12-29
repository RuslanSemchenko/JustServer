// Micro-benchmarks for hot request-path code. Used by scripts/perf_check.sh to
// detect performance regressions between two builds.
// Output: one line per benchmark, "<name> <nanoseconds per operation>".
// Each benchmark is repeated and the fastest repetition is reported to reduce noise.

#include "http/grpc_handler.hpp"
#include "http/http_parser.hpp"
#include "http/websocket.hpp"
#include <chrono>
#include <cstdio>
#include <span>
#include <string>
#include <string_view>

namespace {

volatile size_t g_sink = 0;

template <typename Fn>
double run(size_t iters, Fn&& fn) {
    double best = 1e30;
    for (int rep = 0; rep < 7; ++rep) {
        auto start = std::chrono::steady_clock::now();
        for (size_t i = 0; i < iters; ++i) fn();
        auto end = std::chrono::steady_clock::now();
        double ns = std::chrono::duration<double, std::nano>(end - start).count() /
                    static_cast<double>(iters);
        if (ns < best) best = ns;
    }
    return best;
}

} // namespace

int main() {
    const std::string get_req =
        "GET /static/app.js?v=42 HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "User-Agent: Mozilla/5.0 (X11; Linux x86_64) bench\r\n"
        "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n"
        "Accept-Encoding: gzip, deflate, br\r\n"
        "Accept-Language: en-US,en;q=0.5\r\n"
        "Connection: keep-alive\r\n"
        "Cookie: session=abcdef0123456789; theme=dark\r\n\r\n";
    std::string post_req =
        "POST /api/items HTTP/1.1\r\nHost: example.com\r\n"
        "Content-Type: application/json\r\nContent-Length: 1024\r\n\r\n";
    post_req.append(1024, 'x');
    std::string chunked_req =
        "POST /upload HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
    for (int i = 0; i < 8; ++i) chunked_req += "80\r\n" + std::string(128, 'y') + "\r\n";
    chunked_req += "0\r\n\r\n";

    std::string grpc_body;
    for (int i = 0; i < 16; ++i) grpc_body += js::GrpcHandler::encode_message(std::string(256, 'g'));

    // Masked client frames (mask key 0 keeps the payload readable)
    std::string ws_frames;
    for (int i = 0; i < 16; ++i) {
        ws_frames += "\x82\xFE";
        ws_frames += '\x01';
        ws_frames += '\x00';
        ws_frames += std::string(4, '\0');
        ws_frames += std::string(256, 'w');
    }

    auto parse = [](const std::string& raw) {
        js::HttpParser p;
        auto st = p.feed(std::span<const char>(raw.data(), raw.size()));
        g_sink = g_sink + static_cast<size_t>(st) + p.request().body.size();
    };

    std::printf("http_parse_get %.2f\n", run(200000, [&] { parse(get_req); }));
    std::printf("http_parse_post_cl %.2f\n", run(200000, [&] { parse(post_req); }));
    std::printf("http_parse_chunked %.2f\n", run(200000, [&] { parse(chunked_req); }));
    std::printf("grpc_parse_messages %.2f\n", run(200000, [&] {
        auto m = js::GrpcHandler::parse_messages(grpc_body);
        g_sink = g_sink + (m ? m->size() : 0);
    }));
    std::printf("websocket_frames %.2f\n", run(50000, [&] {
        js::WsConnection c;
        c.set_on_message([](js::WsOpcode, std::string_view d) { g_sink = g_sink + d.size(); });
        auto out = c.process_input(std::span<const char>(ws_frames.data(), ws_frames.size()));
        g_sink = g_sink + out.size();
    }));
    return 0;
}
