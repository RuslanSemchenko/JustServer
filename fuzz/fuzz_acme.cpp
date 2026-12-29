// Fuzz target for ACME response parsing: the bounded JSON parser used for
// directory/order/challenge objects, relative URL resolution, the URL
// transport policy and the JOSE helpers.
// Run: ./fuzz_acme -max_len=16384

#include "security/acme_client.hpp"
#include "../src/security/acme_internal.hpp"
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>

namespace {

void walk(const js::acme_detail::Json& json, size_t depth) {
    if (depth > 128) std::abort();  // Parser caps nesting at 64
    if (const auto* array = json.array()) {
        for (const auto& item : *array) walk(item, depth + 1);
    } else if (const auto* object = std::get_if<js::acme_detail::Json::Object>(&json.value)) {
        for (const auto& [key, value] : *object) walk(value, depth + 1);
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::string_view input(reinterpret_cast<const char*>(data), size);

    if (auto json = js::acme_detail::JsonParser(input).parse()) {
        walk(*json, 0);
        // Fields the client reads from ACME objects
        for (const char* key : {"status", "newNonce", "newAccount", "newOrder", "finalize",
                                "certificate", "authorizations", "challenges", "token",
                                "type", "url", "detail"}) {
            if (const auto* field = json->get(key)) (void)field->string();
        }
    }

    // Split input: first line is the base URL, the rest is a reference
    auto newline = input.find('\n');
    std::string_view base = input.substr(0, newline);
    std::string_view ref = newline == std::string_view::npos ? std::string_view{}
                                                              : input.substr(newline + 1);
    if (auto url = js::acme_detail::absolute_url(base, ref)) {
        (void)js::acme_detail::secure_acme_url(*url);
    }
    (void)js::acme_detail::secure_acme_url(input);

    // Escaping must always yield a JSON string the parser accepts back
    std::string quoted = js::acme_detail::json_string(input);
    auto reparsed = js::acme_detail::JsonParser(quoted).parse();
    if (!reparsed) std::abort();

    (void)js::acme_detail::encode_base64url(input);
    return 0;
}
