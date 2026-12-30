// Runs the official WebAssembly core tests against the in-tree interpreter.
// Input is the line format written by run_spec_tests.py, one command per line.
// Features outside the supported subset are counted as skipped, never passed.

#include "../../src/plugins/wasm_internal.hpp"

#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <sstream>

namespace js {

struct WasmSpecAccess {
    static WasmInterpreter::Impl& impl(WasmInterpreter& runtime) { return *runtime.impl_; }
};

} // namespace js

namespace {

using js::Value;
using js::ValueType;

std::vector<uint8_t> read_file(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

// The executor reports these when a valid module uses what it does not implement.
bool unsupported(const std::string& error) {
    return error.contains("unsupported") ||
           error.contains("only function imports") ||
           error.contains("only active data") ||
           error.contains("at most one table") ||
           error.contains("multiple values");
}

// Text form of a value: type letter and the bits, or a NaN class.
bool matches(const Value& value, const std::string& expected) {
    const std::string body = expected.substr(expected.find(':') + 1);
    const std::string type = expected.substr(0, expected.find(':'));
    const bool wide = type == "i64" || type == "f64";
    const ValueType want = type == "i32" ? ValueType::I32 : type == "i64" ? ValueType::I64
                         : type == "f32" ? ValueType::F32 : ValueType::F64;
    if (value.type != want) return false;
    if (body.starts_with("nan")) {
        const uint64_t exponent = wide ? 0x7ff8000000000000ULL : 0x7fc00000ULL;
        return (value.bits & exponent) == exponent;
    }
    return value.bits == std::stoull(body);
}

Value parse(const std::string& text) {
    const std::string type = text.substr(0, text.find(':'));
    const uint64_t bits = std::stoull(text.substr(text.find(':') + 1));
    return {type == "i32" ? ValueType::I32 : type == "i64" ? ValueType::I64
            : type == "f32" ? ValueType::F32 : ValueType::F64, bits,};
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: wasm_spec_runner <commands>\n";
        return 2;
    }
    std::ifstream commands(argv[1]);
    std::map<std::string, size_t> counts;
    std::map<std::string, size_t> skip_reasons;
    std::unique_ptr<js::WasmInterpreter> runtime;
    std::string line;
    while (std::getline(commands, line)) {
        std::istringstream in(line);
        std::string kind;
        std::string where;
        in >> kind >> where;
        auto failed = [&](const std::string& why) {
            ++counts["fail"];
            std::cout << "FAIL " << where << ": " << why << '\n';
        };
        if (kind == "module" || kind == "invalid" || kind == "uninstantiable") {
            std::string path;
            in >> path;
            auto candidate = std::make_unique<js::WasmInterpreter>(
                64 * 1024 * 1024, std::chrono::seconds{10});
            auto& impl = js::WasmSpecAccess::impl(*candidate);
            const auto bytes = read_file(path);
            const bool loaded = impl.load(bytes);
            if (kind == "module") {
                runtime = loaded ? std::move(candidate) : nullptr;
                if (loaded) { ++counts["module loaded"];
                } else if (unsupported(impl.error)) {
                    ++counts["module skipped"];
                    ++skip_reasons[impl.error];
                } else { failed("valid module rejected: " + impl.error);
}
            } else if (!loaded) {
                ++counts["rejection pass"];
            } else {
                failed("invalid module was accepted");
            }
            continue;
        }
        // invoke / trap: name, argument count, arguments, result count, results.
        std::string name_hex;
        std::string token;
        size_t count = 0;
        in >> name_hex >> count;
        std::string name;
        for (size_t i = 1; i + 1 < name_hex.size(); i += 2) {
            name += static_cast<char>(std::stoi(name_hex.substr(i, 2), nullptr, 16));
        }
        std::vector<Value> args;
        for (size_t i = 0; i < count; ++i) { in >> token; args.push_back(parse(token)); }
        std::vector<std::string> expected;
        in >> count;
        for (size_t i = 0; i < count; ++i) { in >> token; expected.push_back(token); }
        if (!runtime) { ++counts["assertion skipped"]; continue; }
        auto& impl = js::WasmSpecAccess::impl(*runtime);
        const auto found = impl.exports.find(name);
        if (found == impl.exports.end() || found->second.kind != 0) {
            failed("export not found: " + name);
            continue;
        }
        size_t fuel = 100'000'000;
        impl.frame_values = 0;
        impl.error.clear();
        const auto result = impl.invoke(found->second.index, std::move(args), 0, fuel,
                                        std::chrono::steady_clock::now() + impl.timeout);
        if (!result && impl.error.contains("unsupported opcode")) {
            ++counts["assertion skipped"];
            ++skip_reasons[impl.error];
            if (kind == "action" || expected.empty()) runtime.reset();
        } else if (kind == "action") {
            if (!result) failed(name + " trapped: " + impl.error);
        } else if (kind == "trap") {
            if (result) failed(name + " did not trap");
            else ++counts["trap pass"];
        } else if (!result) {
            failed(name + " trapped: " + impl.error);
        } else if (result->size() != expected.size()) {
            failed(name + " returned a different number of values");
        } else {
            bool same = true;
            for (size_t i = 0; i < expected.size(); ++i) {
                same = same && matches((*result)[i], expected[i]);
            }
            if (same) ++counts["return pass"];
            else failed(name + " returned a wrong value");
        }
    }
    for (const auto& [reason, count] : skip_reasons) {
        std::cout << "skip " << count << "x " << reason << '\n';
    }
    for (const auto& [what, count] : counts) std::cout << what << ": " << count << '\n';
    return counts["fail"] == 0 ? 0 : 1;
}
