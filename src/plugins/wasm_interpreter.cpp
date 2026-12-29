#include "wasm_internal.hpp"
#include "core/logger.hpp"

#include <cstring>
#include <fstream>

namespace js {

WasmInterpreter::WasmInterpreter(size_t max_memory_bytes,
                                 std::chrono::milliseconds execution_timeout)
    : impl_(std::make_unique<Impl>(max_memory_bytes, execution_timeout)) {}

WasmInterpreter::~WasmInterpreter() = default;

bool WasmInterpreter::load_module(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        impl_->reset();
        impl_->fail("unable to open WebAssembly module: " + path);
        LOG_ERROR("WASM: " + impl_->error);
        return false;
    }
    file.seekg(0, std::ios::end);
    auto file_size = file.tellg();
    if (file_size < 0 || static_cast<uint64_t>(file_size) > MAX_MODULE_SIZE) {
        impl_->reset();
        impl_->fail("WebAssembly module exceeds the 64 MiB input limit");
        LOG_ERROR("WASM: " + impl_->error);
        return false;
    }
    file.seekg(0, std::ios::beg);
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(file)),
                               std::istreambuf_iterator<char>());
    if (!impl_->load(bytes)) {
        LOG_ERROR("WASM: failed to load " + path + ": " + impl_->error);
        return false;
    }
    impl_->module_name = path;
    return true;
}

bool WasmInterpreter::load_module_bytes(const uint8_t* data, size_t len) {
    if (data == nullptr && len != 0) {
        impl_->reset();
        impl_->fail("null WebAssembly input");
        return false;
    }
    if (!impl_->load(std::span<const uint8_t>(data, len))) {
        LOG_ERROR("WASM: failed to load module: " + impl_->error);
        return false;
    }
    return true;
}

std::optional<int32_t> WasmInterpreter::call_function(const std::string& name) {
    auto value = impl_->call_export(name);
    if (!value) return std::nullopt;
    if (value->type == ValueType::I32) return static_cast<int32_t>(value->as_i32());
    if (value->type == ValueType::I64) return static_cast<int32_t>(value->as_i64());
    impl_->fail("export result is not an integer");
    return std::nullopt;
}

void WasmInterpreter::set_host_functions(const PluginHostFunctions& funcs) {
    impl_->host = funcs;
}

void WasmInterpreter::reset_instance() {
    // assign() also undoes memory.grow. The table cannot change at run time.
    impl_->memory.assign(impl_->initial_memory.begin(), impl_->initial_memory.end());
    impl_->globals = impl_->initial_globals;
}

bool WasmInterpreter::write_memory(uint32_t offset, const void* data, size_t len) {
    if ((!data && len != 0) || !impl_->has_memory || !impl_->range(offset, len)) {
        impl_->fail("write_memory range is invalid");
        return false;
    }
    if (len != 0) std::memcpy(impl_->memory.data() + offset, data, len);
    impl_->error.clear();
    return true;
}

bool WasmInterpreter::read_memory(uint32_t offset, void* data, size_t len) {
    if ((!data && len != 0) || !impl_->has_memory || !impl_->range(offset, len)) {
        impl_->fail("read_memory range is invalid");
        return false;
    }
    if (len != 0) std::memcpy(data, impl_->memory.data() + offset, len);
    impl_->error.clear();
    return true;
}

PluginInfo WasmInterpreter::get_info() const {
    PluginInfo info;
    info.name = impl_->module_name;
    info.version = "wasm-mvp";
    info.description = "JustServer built-in WebAssembly interpreter";
    info.author = "JustServer";
    for (const auto& [name, value] : impl_->exports) {
        if (value.kind != 0) continue;
        if (name == "on_request") info.hooks.push_back(PluginHook::ON_REQUEST);
        else if (name == "on_response") info.hooks.push_back(PluginHook::ON_RESPONSE);
        else if (name == "on_route") info.hooks.push_back(PluginHook::ON_ROUTE);
        else if (name == "on_auth") info.hooks.push_back(PluginHook::ON_AUTH);
        else if (name == "on_log") info.hooks.push_back(PluginHook::ON_LOG);
    }
    return info;
}

std::string WasmInterpreter::last_error() const {
    return impl_->error;
}

} // namespace js
