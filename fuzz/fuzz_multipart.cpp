// Fuzz target for the multipart/form-data splitter used by the WAF
// The first line of the input is the Content-Type, the rest is the body

#include "security/multipart.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const std::string_view input(reinterpret_cast<const char*>(data), size);
    const auto newline = input.find('\n');
    if (newline == std::string_view::npos) return 0;
    const auto body = input.substr(newline + 1);
    const auto result = js::multipart_inspectable(input.substr(0, newline), body);
    // Only pieces of the body are returned, never more than it holds
    if (result && result->size() > body.size()) std::abort();
    return 0;
}
