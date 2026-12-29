#include "net/proxy_protocol.hpp"
#include <cstddef>
#include <cstdint>
#include <cstdlib>

// Fuzz the PROXY protocol v1/v2 parser on the initial connection buffer.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const auto result = js::parse_proxy_header(std::span<const uint8_t>(data, size));
    if (result.status == js::ProxyParseStatus::OK) {
        const auto& h = result.header;
        if (h.consumed == 0 || h.consumed > size || h.consumed > js::PROXY_MAX_HEADER_LENGTH) {
            std::abort();
        }
        if (h.version == 1 && h.consumed > js::PROXY_V1_MAX_LENGTH) std::abort();
        // The parse must be stable on exactly the consumed bytes.
        const auto again = js::parse_proxy_header(std::span<const uint8_t>(data, h.consumed));
        if (again.status != js::ProxyParseStatus::OK || again.header.src_ip != h.src_ip) {
            std::abort();
        }
    }
    return 0;
}
