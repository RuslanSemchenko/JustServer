// Fuzz target for HTTP/2 frame parser + HPACK decoder
// Build with: cmake -DBUILD_FUZZ=ON -DCMAKE_CXX_COMPILER=clang++ ..
// Run: ./fuzz_http2 -max_len=16384

#include "http/http2.hpp"
#include <cstdint>
#include <cstddef>
#include <span>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // Test HPACK decoder directly
    {
        js::HPACKDecoder decoder;
        decoder.decode(std::span<const uint8_t>(data, size));
    }

    // Test Http2Connection with fabricated preface + data
    {
        js::Http2Connection conn([](const js::HttpRequest&) -> js::HttpResponse {
            js::HttpResponse resp;
            resp.status_code = 200;
            resp.body = "OK";
            return resp;
        });

        // Prepend valid client preface to fuzz data
        std::string input(js::Http2Connection::CLIENT_PREFACE);
        input.append(reinterpret_cast<const char*>(data), size);

        conn.process_input(std::span<const char>(input.data(), input.size()));
    }

    // Same input with RFC 8441 extended CONNECT enabled: tunnels echo their
    // data (amplified for one byte value to exercise flow control and the
    // tunnel buffer limit) and close on a payload starting with 'q'.
    {
        js::Http2Connection conn([](const js::HttpRequest&) -> js::HttpResponse {
            js::HttpResponse resp;
            resp.status_code = 200;
            resp.body = "OK";
            return resp;
        });
        conn.enable_extended_connect([](const js::HttpRequest& req, std::string_view) {
            js::H2TunnelOpen result;
            result.response.status_code = req.path == "/deny" ? 403 : 200;
            result.on_data = [](std::string_view chunk, bool& close) {
                if (!chunk.empty() && chunk[0] == 'q') close = true;
                if (!chunk.empty() && chunk[0] == 'A') return std::string(256 * 1024, 'a');
                return std::string(chunk);
            };
            return result;
        });

        std::string input(js::Http2Connection::CLIENT_PREFACE);
        input.append(reinterpret_cast<const char*>(data), size);
        conn.process_input(std::span<const char>(input.data(), input.size()));
    }

    return 0;
}
