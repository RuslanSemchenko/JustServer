#include "net/proxy.hpp"
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>

// Fuzz the upstream HTTP/1.x response framing used by the keep-alive pool and
// the response parser that follows it.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const std::string_view input(reinterpret_cast<const char*>(data), size);
    for (const bool head : {false, true}) {
        size_t length = 0;
        bool reusable = false;
        const auto framing = js::ReverseProxy::response_framing(input, head, length, reusable);
        if (framing == js::ReverseProxy::Framing::COMPLETE) {
            if (length == 0 || length > size) std::abort();
            // A complete prefix must frame identically on its own.
            size_t again = 0;
            bool again_reusable = false;
            if (js::ReverseProxy::response_framing(input.substr(0, length), head, again,
                                                   again_reusable) !=
                    js::ReverseProxy::Framing::COMPLETE ||
                again != length || again_reusable != reusable) {
                std::abort();
            }
        } else if (length != 0 || reusable) {
            std::abort();
        }
    }
    (void)js::ReverseProxy::parse_upstream_response(input, 1 << 20);
    return 0;
}
