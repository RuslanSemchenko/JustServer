// Fuzz target for the WebSocket frame parser (WsConnection::process_input)
// Run: ./fuzz_websocket -max_len=65536

#include "http/websocket.hpp"
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const char* bytes = reinterpret_cast<const char*>(data);

    // Whole input in one read
    {
        js::WsConnection conn;
        conn.set_on_message([](js::WsOpcode, std::string_view) {});
        conn.set_on_close([](uint16_t, std::string_view) {});
        conn.set_on_ping([](std::string_view) {});
        (void)conn.process_input(std::span<const char>(bytes, size));
        (void)conn.is_alive();
    }

    // Byte-dribbled input: exercises partial-frame buffering. The first byte
    // picks the chunk size so the fuzzer can explore different split points.
    if (size > 1) {
        js::WsConnection conn;
        size_t step = static_cast<size_t>(data[0] % 16) + 1;
        for (size_t pos = 1; pos < size && conn.is_alive(); pos += step) {
            size_t n = (size - pos < step) ? size - pos : step;
            (void)conn.process_input(std::span<const char>(bytes + pos, n));
        }
    }
    return 0;
}
