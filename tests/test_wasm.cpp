#include "plugins/wasm_interpreter.hpp"
#include "wasm_plugin_fixtures.hpp"

#include <limits>
#include <array>
#include <atomic>
#include <cassert>
#include <chrono>
#include <thread>
#include <cstdint>
#include <iostream>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

namespace {

void append_u32(std::vector<uint8_t>& out, uint32_t value) {
    do {
        uint8_t byte = static_cast<uint8_t>(value & 0x7f);
        value >>= 7;
        if (value != 0) byte |= 0x80;
        out.push_back(byte);
    } while (value != 0);
}

void append_string(std::vector<uint8_t>& out, std::string_view value) {
    append_u32(out, static_cast<uint32_t>(value.size()));
    out.insert(out.end(), value.begin(), value.end());
}

void append_section(std::vector<uint8_t>& module, uint8_t id,
                    const std::vector<uint8_t>& payload) {
    module.push_back(id);
    append_u32(module, static_cast<uint32_t>(payload.size()));
    module.insert(module.end(), payload.begin(), payload.end());
}

std::vector<uint8_t> module_with_function(std::vector<uint8_t> code,
                                          bool memory = false,
                                          std::vector<uint8_t> data = {}) {
    std::vector<uint8_t> module{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
    append_section(module, 1, {1, 0x60, 0, 1, 0x7f});
    append_section(module, 3, {1, 0});
    if (memory) append_section(module, 5, {1, 0, 1});
    std::vector<uint8_t> exports{static_cast<uint8_t>(memory ? 2 : 1)};
    append_string(exports, "main");
    exports.insert(exports.end(), {0, 0});
    if (memory) {
        append_string(exports, "memory");
        exports.insert(exports.end(), {2, 0});
    }
    append_section(module, 7, exports);
    std::vector<uint8_t> body{0};
    body.insert(body.end(), code.begin(), code.end());
    std::vector<uint8_t> code_section{1};
    append_u32(code_section, static_cast<uint32_t>(body.size()));
    code_section.insert(code_section.end(), body.begin(), body.end());
    append_section(module, 10, code_section);
    if (!data.empty()) {
        std::vector<uint8_t> segment{1, 0, 0x41, 0, 0x0b};
        append_u32(segment, static_cast<uint32_t>(data.size()));
        segment.insert(segment.end(), data.begin(), data.end());
        append_section(module, 11, segment);
    }
    return module;
}

std::vector<uint8_t> module_with_loop() {
    std::vector<uint8_t> module{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
    append_section(module, 1, {1, 0x60, 0, 0});
    append_section(module, 3, {1, 0});
    std::vector<uint8_t> exports{1};
    append_string(exports, "spin");
    exports.insert(exports.end(), {0, 0});
    append_section(module, 7, exports);
    std::vector<uint8_t> body{0, 0x03, 0x40, 0x0c, 0, 0x0b, 0x0b};
    std::vector<uint8_t> code{1};
    append_u32(code, static_cast<uint32_t>(body.size()));
    code.insert(code.end(), body.begin(), body.end());
    append_section(module, 10, code);
    return module;
}

std::vector<uint8_t> module_with_sum_loop() {
    std::vector<uint8_t> module{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
    append_section(module, 1, {1, 0x60, 0, 1, 0x7f});
    append_section(module, 3, {1, 0});
    std::vector<uint8_t> exports{1};
    append_string(exports, "main");
    exports.insert(exports.end(), {0, 0});
    append_section(module, 7, exports);
    std::vector<uint8_t> body{
        1, 2, 0x7f,
        0x41, 1, 0x21, 0,
        0x41, 0, 0x21, 1,
        0x02, 0x40,
        0x03, 0x40,
        0x20, 0, 0x41, 5, 0x4b, 0x0d, 1,
        0x20, 1, 0x20, 0, 0x6a, 0x21, 1,
        0x20, 0, 0x41, 1, 0x6a, 0x21, 0,
        0x0c, 0,
        0x0b, 0x0b, 0x20, 1, 0x0b
    };
    std::vector<uint8_t> code{1};
    append_u32(code, static_cast<uint32_t>(body.size()));
    code.insert(code.end(), body.begin(), body.end());
    append_section(module, 10, code);
    return module;
}

std::vector<uint8_t> module_with_log_import() {
    std::vector<uint8_t> module{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
    append_section(module, 1, {2, 0x60, 2, 0x7f, 0x7f, 0, 0x60, 0, 1, 0x7f});
    std::vector<uint8_t> imports{1};
    append_string(imports, "env");
    append_string(imports, "log_info");
    imports.insert(imports.end(), {0, 0});
    append_section(module, 2, imports);
    append_section(module, 3, {1, 1});
    append_section(module, 5, {1, 0, 1});
    std::vector<uint8_t> exports{2};
    append_string(exports, "on_request");
    exports.insert(exports.end(), {0, 1});
    append_string(exports, "memory");
    exports.insert(exports.end(), {2, 0});
    append_section(module, 7, exports);
    std::vector<uint8_t> body{0, 0x41, 0, 0x41, 5, 0x10, 0, 0x41, 0, 0x0b};
    std::vector<uint8_t> code{1};
    append_u32(code, static_cast<uint32_t>(body.size()));
    code.insert(code.end(), body.begin(), body.end());
    append_section(module, 10, code);
    std::vector<uint8_t> segment{1, 0, 0x41, 0, 0x0b};
    append_u32(segment, 5);
    segment.insert(segment.end(), {'h', 'e', 'l', 'l', 'o'});
    append_section(module, 11, segment);
    return module;
}

// Same shape as module_with_log_import(), but the pointer/length passed to the
// host import are supplied as raw signed-LEB bytes so that the tests can ask
// for out-of-memory and oversized strings.
std::vector<uint8_t> module_calling_log(const std::vector<uint8_t>& ptr_const,
                                        const std::vector<uint8_t>& len_const) {
    std::vector<uint8_t> module{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
    append_section(module, 1, {2, 0x60, 2, 0x7f, 0x7f, 0, 0x60, 0, 1, 0x7f});
    std::vector<uint8_t> imports{1};
    append_string(imports, "env");
    append_string(imports, "log_info");
    imports.insert(imports.end(), {0, 0});
    append_section(module, 2, imports);
    append_section(module, 3, {1, 1});
    append_section(module, 5, {1, 0, 1});
    std::vector<uint8_t> exports{1};
    append_string(exports, "on_request");
    exports.insert(exports.end(), {0, 1});
    append_section(module, 7, exports);
    std::vector<uint8_t> body{0, 0x41};
    body.insert(body.end(), ptr_const.begin(), ptr_const.end());
    body.push_back(0x41);
    body.insert(body.end(), len_const.begin(), len_const.end());
    body.insert(body.end(), {0x10, 0, 0x41, 0, 0x0b});
    std::vector<uint8_t> code{1};
    append_u32(code, static_cast<uint32_t>(body.size()));
    code.insert(code.end(), body.begin(), body.end());
    append_section(module, 10, code);
    return module;
}

std::vector<uint8_t> module_with_status_import() {
    std::vector<uint8_t> module{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
    append_section(module, 1, {
        2, 0x60, 1, 0x7f, 0, 0x60, 0, 1, 0x7f
    });
    std::vector<uint8_t> imports{1};
    append_string(imports, "env");
    append_string(imports, "set_response_status");
    imports.insert(imports.end(), {0, 0});
    append_section(module, 2, imports);
    append_section(module, 3, {1, 1});
    std::vector<uint8_t> exports{1};
    append_string(exports, "on_request");
    exports.insert(exports.end(), {0, 1});
    append_section(module, 7, exports);
    std::vector<uint8_t> body{0, 0x41, 0x93, 0x03, 0x10, 0, 0x41, 0, 0x0b};
    std::vector<uint8_t> code{1};
    append_u32(code, static_cast<uint32_t>(body.size()));
    code.insert(code.end(), body.begin(), body.end());
    append_section(module, 10, code);
    return module;
}

// A function that declares `local_count` locals and calls itself: every frame
// is proportional to the local count, so the budget has to stop it.
std::vector<uint8_t> module_with_recursive_locals(uint32_t local_count) {
    std::vector<uint8_t> module{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
    append_section(module, 1, {1, 0x60, 0, 1, 0x7f});
    append_section(module, 3, {1, 0});
    std::vector<uint8_t> exports{1};
    append_string(exports, "main");
    exports.insert(exports.end(), {0, 0});
    append_section(module, 7, exports);
    std::vector<uint8_t> body{1};
    append_u32(body, local_count);
    body.push_back(0x7f);
    body.insert(body.end(), {0x10, 0, 0x0b});
    std::vector<uint8_t> code{1};
    append_u32(code, static_cast<uint32_t>(body.size()));
    code.insert(code.end(), body.begin(), body.end());
    append_section(module, 10, code);
    return module;
}

// Module with several hand-written functions sharing the type table
// t0 = []->[i32], t1 = []->[i32 i32], t2 = [i32 i32]->[i32], t3 = [i32]->[i32].
// Function 0 is exported as "main"; each body includes its local declarations.
std::vector<uint8_t> multi_value_module(const std::vector<std::vector<uint8_t>>& bodies,
                                        const std::vector<uint8_t>& function_types,
                                        std::vector<uint8_t> types = {}) {
    if (types.empty()) {
        types = {4, 0x60, 0, 1, 0x7f, 0x60, 0, 2, 0x7f, 0x7f,
                 0x60, 2, 0x7f, 0x7f, 1, 0x7f, 0x60, 1, 0x7f, 1, 0x7f};
    }
    std::vector<uint8_t> module{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
    append_section(module, 1, types);
    std::vector<uint8_t> functions{static_cast<uint8_t>(function_types.size())};
    functions.insert(functions.end(), function_types.begin(), function_types.end());
    append_section(module, 3, functions);
    std::vector<uint8_t> exports{1};
    append_string(exports, "main");
    exports.insert(exports.end(), {0, 0});
    append_section(module, 7, exports);
    std::vector<uint8_t> code{static_cast<uint8_t>(bodies.size())};
    for (const auto& body : bodies) {
        append_u32(code, static_cast<uint32_t>(body.size()));
        code.insert(code.end(), body.begin(), body.end());
    }
    append_section(module, 10, code);
    return module;
}

bool multi_value_loads(const std::vector<std::vector<uint8_t>>& bodies,
                       const std::vector<uint8_t>& function_types) {
    js::WasmInterpreter runtime;
    auto module = multi_value_module(bodies, function_types);
    return runtime.load_module_bytes(module.data(), module.size());
}

std::optional<int32_t> multi_value_run(const std::vector<uint8_t>& main_body) {
    js::WasmInterpreter runtime;
    auto module = multi_value_module({main_body}, {0});
    if (!runtime.load_module_bytes(module.data(), module.size())) return std::nullopt;
    return runtime.call_function("main");
}

void run_multi_value_tests() {
    // A callee returning two values: 10 - 3.
    {
        js::WasmInterpreter runtime;
        auto module = multi_value_module(
            {{0, 0x10, 1, 0x6b, 0x0b}, {0, 0x41, 10, 0x41, 3, 0x0b}}, {0, 1});
        assert(runtime.load_module_bytes(module.data(), module.size()));
        assert(runtime.call_function("main") == 7);
    }
    // A block taking two params through a type index.
    assert(multi_value_run({0, 0x41, 5, 0x41, 6, 0x02, 2, 0x6a, 0x0b, 0x0b}) == 11);
    // A loop whose label carries its param: count 5 down to 0, then add 42.
    assert(multi_value_run({1, 1, 0x7f, 0x41, 5, 0x03, 3, 0x41, 1, 0x6b, 0x22, 0,
                            0x20, 0, 0x0d, 0, 0x0b, 0x41, 42, 0x6a, 0x0b}) == 42);
    // if/else with params: add when true, multiply when false.
    assert(multi_value_run({0, 0x41, 2, 0x41, 3, 0x41, 1, 0x04, 2, 0x6a, 0x05, 0x6c,
                            0x0b, 0x0b}) == 5);
    assert(multi_value_run({0, 0x41, 2, 0x41, 3, 0x41, 0, 0x04, 2, 0x6a, 0x05, 0x6c,
                            0x0b, 0x0b}) == 6);
    // if without else whose params equal its results (t3), condition false.
    assert(multi_value_run({0, 0x41, 9, 0x41, 0, 0x04, 3, 0x00, 0x0b, 0x0b}) == 9);
    // br out of a two-result block keeps the top two values only: 1 + 2.
    assert(multi_value_run({0, 0x02, 1, 0x41, 9, 0x41, 1, 0x41, 2, 0x0c, 0, 0x00,
                            0x0b, 0x6a, 0x0b}) == 3);
    // return from inside nested blocks unwinds them.
    assert(multi_value_run({0, 0x02, 0x40, 0x41, 8, 0x41, 4, 0x0f, 0x0b, 0x00,
                            0x0b}) == 4);
    {
        // An export returning two values has no meaning for a hook.
        js::WasmInterpreter runtime;
        auto module = multi_value_module({{0, 0x41, 1, 0x41, 2, 0x0b}}, {1});
        assert(runtime.load_module_bytes(module.data(), module.size()));
        assert(!runtime.call_function("main"));
        assert(runtime.last_error().find("multiple values") != std::string::npos);
    }
    {
        // Function returning two values via return from inside a block.
        js::WasmInterpreter runtime;
        auto module = multi_value_module(
            {{0, 0x10, 1, 0x6b, 0x0b},
             {0, 0x02, 0x40, 0x41, 7, 0x41, 20, 0x41, 5, 0x0f, 0x0b, 0x00, 0x0b}}, {0, 1});
        assert(runtime.load_module_bytes(module.data(), module.size()));
        assert(runtime.call_function("main") == 15);
    }

    // Negative cases rejected at load time.
    assert(!multi_value_loads({{0, 0x02, 50, 0x0b, 0x0b}}, {0}));          // bad type index
    assert(!multi_value_loads({{0, 0x02, 0xc0, 0x7f, 0x0b, 0x0b}}, {0}));  // overlong s33
    assert(!multi_value_loads({{0, 0x02, 0x7b, 0x0b, 0x0b}}, {0}));        // v128 / negative
    assert(!multi_value_loads({{0, 0x41, 1, 0x41, 1, 0x41, 1, 0x04, 2, 0x6a, 0x0b,
                                0x0b}}, {0}));                            // if w/o else, t2
    {
        std::vector<uint8_t> types{1, 0x60, 0};
        append_u32(types, 1025);
        types.insert(types.end(), 1025, 0x7f);
        js::WasmInterpreter runtime;
        auto module = multi_value_module({{0, 0x0b}}, {0}, types);
        assert(!runtime.load_module_bytes(module.data(), module.size()));
    }
    // Ill-typed bodies are rejected by the validator or trap in the executor.
    assert(!multi_value_run({0, 0x41, 1, 0x02, 2, 0x6a, 0x0b, 0x0b}));   // missing param
    assert(!multi_value_run({0, 0x42, 1, 0x41, 1, 0x02, 2, 0x6a, 0x0b, 0x0b})); // param type
    assert(!multi_value_run({0, 0x02, 1, 0x41, 1, 0x0b, 0x1a, 0x0b}));   // too few results
    assert(!multi_value_run({0, 0x02, 0x7f, 0x41, 1, 0x41, 2, 0x0b, 0x0b})); // extra value
    // Params cannot be taken from below the enclosing block's height.
    assert(!multi_value_run({0, 0x41, 1, 0x41, 2, 0x02, 0x40, 0x02, 2, 0x6a, 0x0b,
                             0x0b, 0x0b}));
    // A branch to a two-result label with only one value available.
    assert(!multi_value_run({0, 0x02, 1, 0x41, 1, 0x0c, 0, 0x0b, 0x6a, 0x0b}));
    // A function ending with the wrong number of results.
    assert(!multi_value_run({0, 0x41, 1, 0x41, 2, 0x0b}));
}

} // namespace

void run_wasm_tests() {
    run_multi_value_tests();
    {
        js::WasmInterpreter runtime;
        auto module = module_with_function({0x41, 40, 0x41, 2, 0x6a, 0x0b});
        assert(runtime.load_module_bytes(module.data(), module.size()));
        assert(runtime.call_function("main") == 42);
        assert(runtime.get_info().hooks.empty());
    }

    {
        js::WasmInterpreter runtime;
        auto module = module_with_function({
            0x41, 0, 0x04, 0x7f, 0x41, 1, 0x05, 0x41, 2, 0x0b, 0x0b
        });
        assert(runtime.load_module_bytes(module.data(), module.size()));
        assert(runtime.call_function("main") == 2);
    }

    {
        js::WasmInterpreter runtime;
        auto module = module_with_function({
            0x02, 0x7f, 0x41, 7, 0x0c, 0, 0x41, 99, 0x0b, 0x0b
        });
        assert(runtime.load_module_bytes(module.data(), module.size()));
        assert(runtime.call_function("main") == 7);
    }

    {
        js::WasmInterpreter runtime;
        auto module = module_with_sum_loop();
        assert(runtime.load_module_bytes(module.data(), module.size()));
        assert(runtime.call_function("main") == 15);
    }

    {
        js::WasmInterpreter runtime;
        auto module = module_with_function({
            0x41, 4, 0x41, 0xe3, 0x00, 0x36, 2, 0,
            0x41, 4, 0x28, 2, 0, 0x0b
        }, true, {42, 0, 0, 0});
        assert(runtime.load_module_bytes(module.data(), module.size()));
        assert(runtime.call_function("main") == 99);
        std::array<char, 4> bytes{};
        assert(runtime.read_memory(0, bytes.data(), bytes.size()));
        assert(bytes[0] == 42);
        assert(runtime.read_memory(4, bytes.data(), bytes.size()));
        assert(bytes[0] == 99);
        assert(!runtime.read_memory(65535, bytes.data(), bytes.size()));
    }

    {
        js::WasmInterpreter runtime;
        std::string logged;
        js::PluginHostFunctions host;
        host.log_info = [&](const std::string& value) { logged = value; };
        runtime.set_host_functions(host);
        auto module = module_with_log_import();
        assert(runtime.load_module_bytes(module.data(), module.size()));
        auto info = runtime.get_info();
        assert(info.hooks.size() == 1 && info.hooks[0] == js::PluginHook::ON_REQUEST);
        assert(runtime.call_function("on_request") == 0);
        assert(logged == "hello");
    }

    {
        auto module = module_with_status_import();
        const auto path = std::filesystem::temp_directory_path() / "justserver-test-plugin.wasm";
        {
            std::ofstream file(path, std::ios::binary);
            file.write(reinterpret_cast<const char*>(module.data()),
                       static_cast<std::streamsize>(module.size()));
        }
        js::PluginManager manager;
        assert(manager.load_plugin(path.string()));
        assert(manager.plugin_count() == 1);
        assert(manager.has_plugins_for(js::PluginHook::ON_REQUEST));

        js::HttpRequest request;
        request.method_str = "GET";
        request.uri = "/";
        js::HttpResponse response;
        auto result = manager.execute_hook(js::PluginHook::ON_REQUEST, request, response,
                                           "127.0.0.1");
        assert(result.continue_processing);
        assert(result.modified_response);
        assert(response.status_code == 403);
        assert(manager.unload_plugin(path.stem().string()));
        assert(manager.plugin_count() == 0);
        std::filesystem::remove(path);
    }

    {
        js::WasmInterpreter runtime(1024 * 1024, std::chrono::milliseconds{50});
        auto module = module_with_loop();
        assert(runtime.load_module_bytes(module.data(), module.size()));
        assert(!runtime.call_function("spin"));
        assert(runtime.last_error().find("budget") != std::string::npos);
    }

    {
        js::WasmInterpreter runtime;
        const uint8_t invalid[] = {0, 0, 0, 0};
        assert(!runtime.load_module_bytes(invalid, sizeof(invalid)));
        assert(!runtime.last_error().empty());
        assert(!runtime.call_function("missing"));
    }

    // A host import that fails must abort the invocation even though log_info
    // returns nothing (it used to be reported as a successful call).
    {
        js::WasmInterpreter runtime(64 * 1024, std::chrono::milliseconds{50});
        bool logged = false;
        js::PluginHostFunctions host;
        host.log_info = [&logged](const std::string&) { logged = true; };
        runtime.set_host_functions(host);
        // ptr = -1 (0xFFFFFFFF), len = 1: outside linear memory.
        auto module = module_calling_log({0x7f}, {1});
        assert(runtime.load_module_bytes(module.data(), module.size()));
        assert(!runtime.call_function("on_request"));
        assert(!logged);
        assert(runtime.last_error().find("outside linear memory") != std::string::npos);
    }

    // A guest string larger than the host-string limit is rejected before it is
    // materialised, so a plugin cannot hand its whole memory to the host.
    {
        js::WasmInterpreter runtime(8 * 1024 * 1024, std::chrono::milliseconds{50});
        bool logged = false;
        js::PluginHostFunctions host;
        host.log_info = [&logged](const std::string&) { logged = true; };
        runtime.set_host_functions(host);
        // ptr = 0, len = 0xFFFFFFFF.
        auto module = module_calling_log({0}, {0x7f});
        assert(runtime.load_module_bytes(module.data(), module.size()));
        assert(!runtime.call_function("on_request"));
        assert(!logged);
        assert(runtime.last_error().find("limit") != std::string::npos);
    }

    // Padded LEB128 is valid WebAssembly; unused bits and length are still checked.
    {
        js::WasmInterpreter runtime;
        // i32.const 0 written as 0x80 0x00 (two bytes instead of one).
        auto module = module_with_function({0x41, 0x80, 0x00, 0x0b});
        assert(runtime.load_module_bytes(module.data(), module.size()));
        assert(runtime.call_function("main") == 0);
    }
    {
        js::WasmInterpreter runtime;
        // Five-byte i32.const whose last byte is not a sign extension.
        auto module = module_with_function(
            {0x41, 0x80, 0x80, 0x80, 0x80, 0x1f, 0x0b});
        assert(!runtime.load_module_bytes(module.data(), module.size()));
        assert(!runtime.last_error().empty());
    }
    {
        js::WasmInterpreter runtime;
        // Type section count 1 encoded as 0x81 0x00.
        std::vector<uint8_t> module{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
        append_section(module, 1, {0x81, 0x00, 0x60, 0, 1, 0x7f});
        assert(runtime.load_module_bytes(module.data(), module.size()));
    }

    // The plugin list is shared between worker threads: reading it while a
    // plugin is loaded or unloaded must not be a data race (ThreadSanitizer).
    {
        auto module = module_with_status_import();
        const auto path = std::filesystem::temp_directory_path() /
                          "justserver-test-plugin-mt.wasm";
        {
            std::ofstream file(path, std::ios::binary);
            file.write(reinterpret_cast<const char*>(module.data()),
                       static_cast<std::streamsize>(module.size()));
        }
        js::PluginManager manager;
        // Bounded iteration counts keep the test fast under the sanitizers
        // while still interleaving readers with the loader.
        std::vector<std::thread> readers;
        for (int i = 0; i < 3; ++i) {
            readers.emplace_back([&manager] {
                js::HttpRequest request;
                request.method_str = "GET";
                request.uri = "/";
                js::HttpResponse response;
                for (int j = 0; j < 200; ++j) {
                    (void)manager.plugin_count();
                    (void)manager.has_plugins_for(js::PluginHook::ON_REQUEST);
                    (void)manager.list_plugins();
                    (void)manager.execute_hook(js::PluginHook::ON_REQUEST, request,
                                               response, "127.0.0.1");
                }
            });
        }
        for (int i = 0; i < 10; ++i) {
            assert(manager.load_plugin(path.string()));
            (void)manager.unload_plugin(path.stem().string());
        }
        for (auto& thread : readers) thread.join();
        std::filesystem::remove(path);
    }

    // Recursion into a function with a huge local count must be refused by the
    // execution budget before the frame is allocated: 100000 locals at a call
    // depth of 128 would otherwise be hundreds of megabytes of frames.
    {
        js::WasmInterpreter runtime(64 * 1024, std::chrono::milliseconds{500});
        auto module = module_with_recursive_locals(100000);
        assert(runtime.load_module_bytes(module.data(), module.size()));
        assert(!runtime.call_function("main"));
        const auto error = runtime.last_error();
        assert(error.find("budget") != std::string::npos ||
               error.find("frame stack") != std::string::npos);
    }

    // Opcodes the interpreter does not implement must be rejected while the
    // control-flow targets are computed: otherwise the scanner would decode
    // their immediates as opcodes and produce jumps into the middle of an
    // instruction.
    {
        js::WasmInterpreter runtime;
        auto module = module_with_function({0xfc, 0x08, 0x00, 0x00, 0x0b}); // memory.init
        assert(!runtime.load_module_bytes(module.data(), module.size()));
        assert(runtime.last_error().find("unsupported or malformed instruction") !=
               std::string::npos);
    }

    // Floating-point instructions and conversions.
    {
        const auto run = [](const std::vector<uint8_t>& code) {
            js::WasmInterpreter runtime;
            auto module = module_with_function(code);
            assert(runtime.load_module_bytes(module.data(), module.size()));
            return runtime.call_function("main");
        };
        // (1.5 + 2.25) * 4 = 15
        assert(run({0x43, 0, 0, 0xc0, 0x3f, 0x43, 0, 0, 0x10, 0x40, 0x92,
                    0x43, 0, 0, 0x80, 0x40, 0x94, 0xa8, 0x0b}) == 15);
        // f32.nearest rounds ties to even
        assert(run({0x43, 0, 0, 0x20, 0x40, 0x90, 0xa8, 0x0b}) == 2);
        // min(+0, -0) is -0
        assert(run({0x43, 0, 0, 0, 0, 0x43, 0, 0, 0, 0x80, 0x96, 0xbc, 0x0b}) ==
               std::numeric_limits<int32_t>::min());
        // Converting NaN traps, the saturating form gives zero
        assert(!run({0x43, 0, 0, 0xc0, 0x7f, 0xa8, 0x0b}));
        assert(run({0x43, 0, 0, 0xc0, 0x7f, 0xfc, 0x00, 0x0b}) == 0);
    }

    // Modules produced by a real compiler, not hand-written bytes.
    {
        js::WasmInterpreter runtime;
        js::PluginHostFunctions host;
        host.get_request_uri = [] { return std::string("/x"); };
        runtime.set_host_functions(host);
        assert(runtime.load_module_bytes(k_features_wasm, sizeof(k_features_wasm)));
        // Twice: the stack pointer global has to be restored after a call.
        assert(runtime.call_function("on_request") == 0);
        assert(runtime.call_function("on_request") == 0);
    }
    {
        const auto path = std::filesystem::temp_directory_path() /
                          "justserver-test-hooks.wasm";
        {
            std::ofstream file(path, std::ios::binary);
            file.write(reinterpret_cast<const char*>(k_hooks_wasm), sizeof(k_hooks_wasm));
        }
        js::PluginManager manager;
        assert(manager.load_plugin(path.string()));
        assert(manager.has_plugins_for(js::PluginHook::ON_AUTH));
        assert(manager.has_plugins_for(js::PluginHook::ON_ROUTE));
        assert(manager.has_plugins_for(js::PluginHook::ON_LOG));

        js::HttpRequest request;
        request.uri = "/public";
        request.headers["x-user"] = "client";
        js::HttpResponse response;
        assert(manager.execute_request_hooks(request, response, "127.0.0.1")
                   .continue_processing);
        // The client's spelling must not survive next to the plugin's value.
        assert(request.headers.size() == 1 && request.get_header("X-User") == "plugin");
        assert(response.headers.empty());

        request.uri = "/private";
        js::HttpResponse denied;
        const auto result = manager.execute_request_hooks(request, denied, "127.0.0.1");
        assert(!result.continue_processing && result.error.empty());
        assert(denied.status_code == 403 && denied.status_text == "Forbidden");

        const auto logged = manager.execute_hook(js::PluginHook::ON_LOG, request,
                                                 denied, "127.0.0.1");
        assert(logged.error.empty());
        std::filesystem::remove(path);
    }

    // Static data and globals must not carry over from one hook call to the next.
    {
        const auto dir = std::filesystem::temp_directory_path() / "justserver-test-state";
        std::filesystem::remove_all(dir);

        js::PluginManager::Config config;
        config.enabled = true;
        config.plugin_dir = dir.string();
        // A missing directory or a broken module must stop the start-up.
        assert(!js::PluginManager(config).load_plugins());
        std::filesystem::create_directory(dir);
        {
            std::ofstream file(dir / "broken.wasm", std::ios::binary);
            file << "not wasm";
        }
        assert(!js::PluginManager(config).load_plugins());
        std::filesystem::remove(dir / "broken.wasm");
        {
            std::ofstream file(dir / "state.wasm", std::ios::binary);
            file.write(reinterpret_cast<const char*>(k_state_wasm), sizeof(k_state_wasm));
        }
        config.instances_per_plugin = 1;
        js::PluginManager manager(config);
        assert(manager.load_plugins());
        js::HttpRequest request;
        js::HttpResponse response;
        for (int i = 0; i < 3; ++i) {
            assert(manager.execute_hook(js::PluginHook::ON_REQUEST, request, response,
                                        "127.0.0.1").continue_processing);
        }
        std::filesystem::remove_all(dir);
    }

    std::cout << "  [PASS] built-in WebAssembly interpreter\n";
}
