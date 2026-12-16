// WebAssembly interpreter fuzzer (libFuzzer)
// Feeds malformed/mutated WASM modules to the in-tree interpreter and then
// drives the full plugin surface: host functions, exported hooks and the
// linear-memory read/write API. Everything a plugin can reach from untrusted
// module bytes must stay bounded here.

#include "plugins/wasm_interpreter.hpp"
#include "plugins/wasm_plugin.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace {

// Host functions that record calls instead of touching the real server.
// They return attacker-interesting values (long strings) so that the
// guest -> host string marshalling is exercised as well.
struct HostState {
    std::string long_value;
    std::size_t calls = 0;
};

js::PluginHostFunctions make_host_functions(HostState& state) {
    js::PluginHostFunctions funcs;
    funcs.get_request_method = [&state] { state.calls++; return std::string("POST"); };
    funcs.get_request_uri = [&state] { state.calls++; return std::string("/fuzz?a=1"); };
    funcs.get_request_header = [&state](const std::string&) {
        state.calls++;
        return state.long_value;
    };
    funcs.get_request_body = [&state] { state.calls++; return state.long_value; };
    funcs.get_client_ip = [&state] { state.calls++; return std::string("127.0.0.1"); };
    funcs.set_request_header = [&state](const std::string&, const std::string&) { state.calls++; };
    funcs.set_response_status = [&state](int) { state.calls++; };
    funcs.set_response_header = [&state](const std::string&, const std::string&) { state.calls++; };
    funcs.set_response_body = [&state](const std::string&) { state.calls++; };
    funcs.log_info = [&state](const std::string&) { state.calls++; };
    funcs.log_error = [&state](const std::string&) { state.calls++; };
    funcs.kv_get = [&state](const std::string&) -> std::optional<std::string> {
        state.calls++;
        return state.long_value;
    };
    funcs.kv_set = [&state](const std::string&, const std::string&) { state.calls++; };
    return funcs;
}

uint32_t read_u32_le(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > 128 * 1024) return 0; // keep iterations fast

    HostState state;
    state.long_value.assign(4096, 'A');

    // Small memory limit and a short timeout: the fuzzer must prove the
    // interpreter honours both, and the run has to stay fast.
    js::WasmInterpreter runtime(1024 * 1024, std::chrono::milliseconds{10});
    runtime.set_host_functions(make_host_functions(state));

    if (!runtime.load_module_bytes(data, size)) {
        (void)runtime.last_error();
        return 0;
    }

    (void)runtime.get_info();

    static constexpr std::array<const char*, 7> kHooks = {
        "on_request", "on_response", "on_route", "on_auth", "on_log",
        "_start", "main",
    };
    for (const char* hook : kHooks) {
        (void)runtime.call_function(hook);
    }

    // Linear memory API with offsets taken from the input: offset + len must
    // never wrap or escape the module memory.
    std::array<uint8_t, 64> scratch{};
    const std::size_t probes = size >= 8 ? 8 : 1;
    for (std::size_t i = 0; i < probes; ++i) {
        uint32_t offset = 0;
        if (size >= sizeof(uint32_t)) {
            const std::size_t pos = (i * sizeof(uint32_t)) % (size - sizeof(uint32_t) + 1);
            offset = read_u32_le(data + pos);
        }
        const size_t len = scratch.size() - (i % scratch.size());
        (void)runtime.write_memory(offset, scratch.data(), len);
        (void)runtime.read_memory(offset, scratch.data(), len);
    }

    // Edge offsets that used to be the classic overflow candidates.
    for (uint32_t offset : {0u, 1u, 0xFFFFFFFFu, 0xFFFFFFF0u, 0x7FFFFFFFu, 0x80000000u}) {
        (void)runtime.write_memory(offset, scratch.data(), scratch.size());
        (void)runtime.read_memory(offset, scratch.data(), scratch.size());
    }

    // Re-entrancy: calling the hooks again must not depend on leftover state.
    for (const char* hook : kHooks) {
        (void)runtime.call_function(hook);
    }
    (void)runtime.last_error();
    (void)state.calls;

    return 0;
}
