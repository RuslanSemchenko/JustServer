#include "wasm_internal.hpp"

#include <array>
#include <cstring>

namespace js {
namespace {

std::optional<Value> call_host_callback(const PluginHostFunctions& host,
                                        const Import& import, const FunctionType& type,
                                        const std::vector<Value>& args,
                                        std::vector<uint8_t>& memory,
                                        std::string& error) {
    auto get_string = [&](uint32_t offset, uint32_t length) -> std::optional<std::string> {
        if (length > MAX_HOST_STRING) {
            error = "host import string exceeds the 1 MiB limit";
            return std::nullopt;
        }
        if (static_cast<size_t>(offset) > memory.size() ||
            static_cast<size_t>(length) > memory.size() - offset) {
            error = "host import string points outside linear memory";
            return std::nullopt;
        }
        return std::string(reinterpret_cast<const char*>(memory.data() + offset), length);
    };
    auto write_string = [&](const std::string& value, uint32_t offset,
                            uint32_t capacity) -> std::optional<Value> {
        size_t copied = std::min<size_t>(value.size(), capacity);
        if (static_cast<size_t>(offset) > memory.size() ||
            copied > memory.size() - offset) {
            error = "host import output points outside linear memory";
            return std::nullopt;
        }
        if (copied != 0) std::memcpy(memory.data() + offset, value.data(), copied);
        if (!type.results.empty()) return Value::i32(static_cast<uint32_t>(value.size()));
        return Value::i32(0);
    };
    auto i32arg = [&](size_t i) { return args[i].as_i32(); };
    auto check_args = [&](size_t count) {
        if (args.size() == count) return true;
        error = "incorrect host import signature: " + import.name;
        return false;
    };

    std::optional<std::string> string_result;
    if (import.name == "get_request_method" || import.name == "get_request_uri" ||
        import.name == "get_request_body" || import.name == "get_client_ip") {
        if (!check_args(2)) return std::nullopt;
        if (import.name == "get_request_method" && host.get_request_method)
            string_result = host.get_request_method();
        else if (import.name == "get_request_uri" && host.get_request_uri)
            string_result = host.get_request_uri();
        else if (import.name == "get_request_body" && host.get_request_body)
            string_result = host.get_request_body();
        else if (import.name == "get_client_ip" && host.get_client_ip)
            string_result = host.get_client_ip();
        return write_string(string_result.value_or(""), i32arg(0), i32arg(1));
    }
    if (import.name == "get_request_header") {
        if (!check_args(4)) return std::nullopt;
        auto key = get_string(i32arg(0), i32arg(1));
        if (!key) return std::nullopt;
        if (host.get_request_header) string_result = host.get_request_header(*key);
        return write_string(string_result.value_or(""), i32arg(2), i32arg(3));
    }
    if (import.name == "set_request_header" || import.name == "set_response_header" ||
        import.name == "kv_set") {
        if (!check_args(4)) return std::nullopt;
        auto key = get_string(i32arg(0), i32arg(1));
        auto value = get_string(i32arg(2), i32arg(3));
        if (!key || !value) return std::nullopt;
        if (import.name == "set_request_header" && host.set_request_header)
            host.set_request_header(*key, *value);
        else if (import.name == "set_response_header" && host.set_response_header)
            host.set_response_header(*key, *value);
        else if (import.name == "kv_set" && host.kv_set)
            host.kv_set(*key, *value);
        return type.results.empty() ? std::nullopt : std::optional<Value>(Value::i32(0));
    }
    if (import.name == "set_response_status") {
        if (!check_args(1)) return std::nullopt;
        if (host.set_response_status) host.set_response_status(static_cast<int32_t>(i32arg(0)));
        return type.results.empty() ? std::nullopt : std::optional<Value>(Value::i32(0));
    }
    if (import.name == "set_response_body" || import.name == "log_info" ||
        import.name == "log_error") {
        if (!check_args(2)) return std::nullopt;
        auto value = get_string(i32arg(0), i32arg(1));
        if (!value) return std::nullopt;
        if (import.name == "set_response_body" && host.set_response_body)
            host.set_response_body(*value);
        else if (import.name == "log_info" && host.log_info)
            host.log_info(*value);
        else if (import.name == "log_error" && host.log_error)
            host.log_error(*value);
        return type.results.empty() ? std::nullopt : std::optional<Value>(Value::i32(0));
    }
    if (import.name == "kv_get") {
        if (!check_args(4)) return std::nullopt;
        auto key = get_string(i32arg(0), i32arg(1));
        if (!key) return std::nullopt;
        auto value = host.kv_get ? host.kv_get(*key) : std::nullopt;
        if (!value) return type.results.empty() ? std::nullopt
                                                : std::optional<Value>(Value::i32(0));
        return write_string(*value, i32arg(2), i32arg(3));
    }

    error = "unimplemented host import: " + import.name;
    return std::nullopt;
}

} // namespace

bool WasmInterpreter::Impl::supported_host_import(std::string_view name) {
    static constexpr std::array names{
        std::string_view{"get_request_method"}, std::string_view{"get_request_uri"},
        std::string_view{"get_request_body"}, std::string_view{"get_client_ip"},
        std::string_view{"get_request_header"}, std::string_view{"set_request_header"},
        std::string_view{"set_response_status"}, std::string_view{"set_response_header"},
        std::string_view{"set_response_body"}, std::string_view{"log_info"},
        std::string_view{"log_error"}, std::string_view{"kv_get"},
        std::string_view{"kv_set"},
    };
    return std::find(names.begin(), names.end(), name) != names.end();
}

bool WasmInterpreter::Impl::valid_host_import_type(std::string_view name,
                                                   const FunctionType& type) {
    size_t parameter_count = 0;
    bool returns_length = false;
    if (name == "get_request_method" || name == "get_request_uri" ||
        name == "get_request_body" || name == "get_client_ip") {
        parameter_count = 2;
        returns_length = true;
    } else if (name == "get_request_header" || name == "kv_get") {
        parameter_count = 4;
        returns_length = true;
    } else if (name == "set_request_header" || name == "set_response_header" ||
               name == "kv_set") {
        parameter_count = 4;
    } else if (name == "set_response_status") {
        parameter_count = 1;
    } else {
        parameter_count = 2;
    }
    if (type.params.size() != parameter_count ||
        type.results.size() != static_cast<size_t>(returns_length)) {
        return false;
    }
    return std::all_of(type.params.begin(), type.params.end(),
                       [](ValueType value) { return value == ValueType::I32; }) &&
           (type.results.empty() || type.results[0] == ValueType::I32);
}

std::optional<Value> WasmInterpreter::Impl::invoke_host(const Import& import,
                                                        const FunctionType& type,
                                                        const std::vector<Value>& args) {
    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i].type != type.params[i]) {
            fail("host import argument type mismatch: " + import.name);
            return std::nullopt;
        }
    }
    std::string host_error;
    auto result = call_host_callback(host, import, type, args, memory, host_error);
    if (!host_error.empty()) {
        // Fail closed: a host call that reported an error must abort the
        // invocation even when the import itself returns nothing.
        fail(std::move(host_error));
        return std::nullopt;
    }
    if (result && !type.results.empty() &&
        (type.results.size() != 1 || result->type != type.results[0])) {
        fail("host import result type mismatch: " + import.name);
        return std::nullopt;
    }
    if (type.results.empty()) return Value::i32(0);
    return result;
}

} // namespace js
