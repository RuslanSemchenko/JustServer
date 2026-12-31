// Differential fuzzer: the in-tree WebAssembly interpreter against Wasmtime.
//
//  1. Raw input bytes: whatever the in-tree loader accepts, Wasmtime must
//     consider valid too. The in-tree subset is smaller, so the reverse is not
//     required.
//  2. A well-typed program generated from the input: both runtimes must agree
//     on whether it traps and, if not, on the value it returns.
//
// Build with -DBUILD_FUZZ=ON -DWASMTIME_DIR=<unpacked wasmtime c-api>.

#include "plugins/wasm_interpreter.hpp"

#include <bit>
#include <limits>
#include <wasm.h>
#include <wasmtime.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;

constexpr uint8_t I32 = 0x7f;
constexpr uint8_t I64 = 0x7e;
constexpr uint32_t PARAMS_AND_I32_LOCALS = 3;

void put_u32(Bytes& out, uint32_t value) {
    do {
        uint8_t byte = value & 0x7f;
        value >>= 7;
        out.push_back(value != 0 ? byte | 0x80 : byte);
    } while (value != 0);
}

void put_signed(Bytes& out, int64_t value) {
    for (;;) {
        const uint8_t byte = value & 0x7f;
        value >>= 7;
        const bool done = (value == 0 && !(byte & 0x40)) || (value == -1 && (byte & 0x40));
        out.push_back(done ? byte : byte | 0x80);
        if (done) return;
    }
}

void put(Bytes& out, std::initializer_list<uint8_t> bytes) {
    out.insert(out.end(), bytes);
}

// Turns fuzzer bytes into instruction sequences. Every production leaves the
// operand stack as its name says, so the module is valid by construction.
class Generator {
public:
    Generator(const uint8_t* data, size_t size) : data_(data), size_(size) {}

    // Body with locals 0..2 (i32) and 3..4 (i64) that returns an i32.
    void function(Bytes& out, bool may_call) {
        may_call_ = may_call;
        for (int i = 0; i < 8 && pos_ < size_; ++i) statement(out, 0);
        expression(out, I32, 0);
        // Fold the locals, globals and some memory into the result.
        for (uint8_t local = 0; local < 3; ++local) {
            put(out, {0x20, local, 0x73});
        }
        for (uint8_t local = 3; local < 5; ++local) put(out, {0x20, local, 0xa7, 0x73});
        put(out, {0x23, 0, 0x73, 0x23, 1, 0xa7, 0x73});
        put(out, {0x41, 0, 0x28, 2, 0, 0x73, 0x41, 16, 0x28, 2, 0, 0x73, 0x0b});
    }

private:
    uint8_t next() { return pos_ < size_ ? data_[pos_++] : 0; }

    void constant(Bytes& out, uint8_t type) {
        static constexpr int64_t interesting[] = {
            0, 1, -1, 2, 7, 31, 32, 63, 64, 127, 128, 255, 65535, 65536,
            INT32_MAX, INT32_MIN, INT64_MAX, INT64_MIN};
        const uint8_t pick = next();
        int64_t value = interesting[pick % std::size(interesting)];
        if (pick & 0x80) {
            for (int i = 0; i < 8; ++i) value = static_cast<int64_t>(
                (static_cast<uint64_t>(value) << 8) | next());
        }
        if (type == I32) {
            out.push_back(0x41);
            put_signed(out, static_cast<int32_t>(value));
        } else {
            out.push_back(0x42);
            put_signed(out, value);
        }
    }

    // Mostly in bounds; now and then the raw value, to compare traps.
    void address(Bytes& out, int depth) {
        expression(out, I32, depth);
        if (next() % 8 != 0) {
            out.push_back(0x41);
            put_signed(out, 0xfff8);
            out.push_back(0x71);
        }
    }

    void float_constant(Bytes& out, bool wide) {
        static constexpr double values[] = {
            0.0, -0.0, 0.5, -0.5, 1.5, 2.5, -1.0, -2.5, 3.0e9, -3.0e9, 4294967295.0,
            4294967296.0, 2147483647.0, 2147483648.0, -2147483649.0, 9223372036854775807.0,
            18446744073709551615.0, -9223372036854777856.0, 1e300, -1e-300,
            std::numeric_limits<double>::infinity(), -std::numeric_limits<double>::infinity(),
            std::numeric_limits<double>::quiet_NaN()};
        const double value = values[next() % std::size(values)];
        uint64_t bits = wide ? std::bit_cast<uint64_t>(value)
                             : std::bit_cast<uint32_t>(static_cast<float>(value));
        out.push_back(wide ? 0x44 : 0x43);
        for (int i = 0; i < (wide ? 8 : 4); ++i, bits >>= 8) {
            out.push_back(static_cast<uint8_t>(bits));
        }
    }

    // A float of either width, built from integers so that the program stays
    // observable through its i32 result.
    void floating(Bytes& out, bool wide, int depth) {
        const uint8_t pick = depth > 5 || pos_ >= size_ || budget_-- <= 0 ? 0 : next() % 6;
        ++depth;
        switch (pick) {
            case 1: { // convert an integer
                const bool from_wide = next() % 2 != 0;
                expression(out, from_wide ? I64 : I32, depth);
                out.push_back((wide ? 0xb7 : 0xb2) + (from_wide ? 2 : 0) + next() % 2);
                return;
            }
            case 2: // unary: abs neg ceil floor trunc nearest sqrt
                floating(out, wide, depth);
                out.push_back((wide ? 0x99 : 0x8b) + next() % 7);
                return;
            case 3:
            case 4: // add sub mul div min max copysign
                if (next() % 3 == 0) { // special values: signed zeros, NaN, infinities
                    float_constant(out, wide);
                    float_constant(out, wide);
                } else {
                    floating(out, wide, depth);
                    floating(out, wide, depth);
                }
                out.push_back((wide ? 0xa0 : 0x92) + next() % 7);
                return;
            case 5: // demote / promote
                floating(out, !wide, depth);
                out.push_back(wide ? 0xbb : 0xb6);
                return;
            default: // any bit pattern, plus the values rounding rules care about
                if (next() % 2) float_constant(out, wide);
                else {
                    constant(out, wide ? I64 : I32);
                    out.push_back(wide ? 0xbf : 0xbe);
                }
                return;
        }
    }

    // An integer of the given type obtained from floats.
    void from_floating(Bytes& out, uint8_t type, int depth) {
        const bool wide = type == I64;
        const bool source_wide = next() % 2 != 0;
        floating(out, source_wide, depth);
        switch (next() % 4) {
            case 0: // reinterpret needs a float of the same width
                if (wide == source_wide) {
                    out.push_back(wide ? 0xbd : 0xbc);
                    return;
                }
                if (source_wide) { // the sign and exponent live in the high half
                    put(out, {0xbd, 0x42, 32, 0x88, 0xa7});
                    return;
                }
                break;
            case 1: // compare
                floating(out, source_wide, depth);
                out.push_back((source_wide ? 0x61 : 0x5b) + next() % 6);
                if (wide) out.push_back(0xad);
                return;
            case 2: // trapping truncation
                out.push_back((wide ? 0xae : 0xa8) + (source_wide ? 2 : 0) + next() % 2);
                return;
            default: break;
        }
        // saturating truncation
        put(out, {0xfc, static_cast<uint8_t>((wide ? 4 : 0) + (source_wide ? 2 : 0) + next() % 2)});
    }

    uint8_t local_of(uint8_t type) {
        return type == I32 ? next() % PARAMS_AND_I32_LOCALS
                           : PARAMS_AND_I32_LOCALS + next() % 2;
    }

    void expression(Bytes& out, uint8_t type, int depth) {
        if (depth > 5 || pos_ >= size_ || budget_-- <= 0) return constant(out, type);
        const bool wide = type == I64;
        ++depth;
        switch (next() % 18) {
            case 16:
            case 17: return from_floating(out, type, depth);
            case 0: return constant(out, type);
            case 1: put(out, {0x20, local_of(type)}); return;
            case 2: put(out, {0x23, static_cast<uint8_t>(wide)}); return;
            case 3: { // binary arithmetic
                expression(out, type, depth);
                expression(out, type, depth);
                out.push_back((wide ? 0x7c : 0x6a) + next() % 15);
                return;
            }
            case 4: { // unary
                expression(out, type, depth);
                const uint8_t pick = next() % (wide ? 6 : 5);
                if (pick < 3) out.push_back((wide ? 0x79 : 0x67) + pick);
                else out.push_back((wide ? 0xc2 : 0xc0) + (pick - 3) % (wide ? 3 : 2));
                return;
            }
            case 5: { // comparisons and conversions
                const uint8_t operand = next() % 2 ? I64 : I32;
                if (!wide) {
                    expression(out, operand, depth);
                    if (next() % 4 == 0) {
                        out.push_back(operand == I64 ? 0x50 : 0x45);
                    } else {
                        expression(out, operand, depth);
                        out.push_back((operand == I64 ? 0x51 : 0x46) + next() % 10);
                    }
                } else {
                    expression(out, I32, depth);
                    out.push_back(next() % 2 ? 0xac : 0xad);
                }
                return;
            }
            case 6:
                expression(out, type, depth);
                expression(out, type, depth);
                expression(out, I32, depth);
                out.push_back(0x1b); // select
                return;
            case 7: { // load
                address(out, depth);
                static constexpr uint8_t narrow32[] = {0x28, 0x2c, 0x2d, 0x2e, 0x2f};
                static constexpr uint8_t narrow64[] = {0x29, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35};
                out.push_back(wide ? narrow64[next() % 7] : narrow32[next() % 5]);
                put(out, {0, static_cast<uint8_t>(next() % 16)});
                return;
            }
            case 8: // block left early with a value
                put(out, {0x02, type});
                expression(out, type, depth);
                expression(out, I32, depth);
                put(out, {0x0d, 0, 0x1a});
                statement(out, depth);
                expression(out, type, depth);
                out.push_back(0x0b);
                return;
            case 9:
                expression(out, I32, depth);
                put(out, {0x04, type});
                expression(out, type, depth);
                out.push_back(0x05);
                expression(out, type, depth);
                out.push_back(0x0b);
                return;
            case 10:
                expression(out, type, depth);
                put(out, {0x22, local_of(type)}); // local.tee
                return;
            case 11: // br_table out of nested blocks
                put(out, {0x02, type, 0x02, type, 0x02, type});
                expression(out, type, depth);
                expression(out, I32, depth);
                put(out, {0x0e, 3, 0, 1, 2, 0, 0x0b});
                put(out, {0x1a});
                expression(out, type, depth);
                out.push_back(0x0b);
                expression(out, type, depth);
                put(out, {static_cast<uint8_t>(wide ? 0x85 : 0x73), 0x0b});
                return;
            case 12: // direct or indirect call of a helper
                if (may_call_ && !wide) {
                    expression(out, I32, depth);
                    expression(out, I32, depth);
                    if (next() % 2) {
                        put(out, {0x10, static_cast<uint8_t>(1 + next() % 2)});
                    } else {
                        expression(out, I32, depth);
                        if (next() % 8 != 0) put(out, {0x41, 1, 0x71});
                        put(out, {0x11, 1, 0});
                    }
                    return;
                }
                return constant(out, type);
            case 13:
                if (!wide) { put(out, {0x3f, 0}); return; }
                return constant(out, type);
            case 14:
                if (!wide) { // memory.grow by a small amount
                    put(out, {0x41, static_cast<uint8_t>(next() % 3), 0x40, 0});
                    return;
                }
                return constant(out, type);
            default:
                expression(out, type, depth);
                out.push_back(0x0f); // return, only meaningful for i32 results
                if (wide) out.back() = 0x01;
                return;
        }
    }

    void statement(Bytes& out, int depth) {
        if (depth > 4 || pos_ >= size_ || budget_-- <= 0) return;
        ++depth;
        const uint8_t type = next() % 2 ? I64 : I32;
        switch (next() % 8) {
            case 0:
                expression(out, type, depth);
                put(out, {0x21, local_of(type)});
                return;
            case 1:
                expression(out, type, depth);
                put(out, {0x24, static_cast<uint8_t>(type == I64)});
                return;
            case 2: { // store
                address(out, depth);
                expression(out, type, depth);
                static constexpr uint8_t narrow32[] = {0x36, 0x3a, 0x3b};
                static constexpr uint8_t narrow64[] = {0x37, 0x3c, 0x3d, 0x3e};
                out.push_back(type == I64 ? narrow64[next() % 4] : narrow32[next() % 3]);
                put(out, {0, static_cast<uint8_t>(next() % 16)});
                return;
            }
            case 3: // memory.copy / memory.fill of a short range
                address(out, depth);
                address(out, depth);
                put(out, {0x41, static_cast<uint8_t>(next() % 64)});
                if (next() % 2) put(out, {0xfc, 10, 0, 0});
                else put(out, {0xfc, 11, 0});
                return;
            case 4: // bounded loop counting down in local 2
                if (in_loop_) return;
                in_loop_ = true;
                put(out, {0x41, static_cast<uint8_t>(next() % 5), 0x21, 2, 0x03, 0x40});
                // The body must leave the counter alone, so it only touches a global.
                put(out, {0x23, 0});
                constant(out, I32);
                out.push_back(0x6a + next() % 3);
                put(out, {0x24, 0});
                put(out, {0x20, 2, 0x41, 1, 0x6b, 0x22, 2, 0x41, 0, 0x4a, 0x0d, 0, 0x0b});
                in_loop_ = false;
                return;
            case 5:
                expression(out, I32, depth);
                put(out, {0x04, 0x40});
                statement(out, depth);
                out.push_back(0x05);
                statement(out, depth);
                out.push_back(0x0b);
                return;
            case 6:
                expression(out, type, depth);
                out.push_back(0x1a);
                return;
            default:
                expression(out, I32, depth);
                put(out, {0x04, 0x40});
                if (next() % 4 == 0) out.push_back(0x00); // unreachable
                out.push_back(0x0b);
                return;
        }
    }

    const uint8_t* data_;
    size_t size_;
    size_t pos_ = 0;
    int budget_ = 400;
    bool may_call_ = true;
    bool in_loop_ = false;
};

void section(Bytes& module, uint8_t id, const Bytes& payload) {
    module.push_back(id);
    put_u32(module, static_cast<uint32_t>(payload.size()));
    module.insert(module.end(), payload.begin(), payload.end());
}

// main: () -> i32; two helpers (i32, i32) -> i32, also reachable via the table.
Bytes generate(const uint8_t* data, size_t size) {
    Generator generator(data, size);
    Bytes module{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
    section(module, 1, {2, 0x60, 0, 1, I32, 0x60, 2, I32, I32, 1, I32});
    section(module, 3, {3, 0, 1, 1});
    section(module, 4, {1, 0x70, 0, 2});
    section(module, 5, {1, 1, 1, 4});
    section(module, 6, {2, I32, 1, 0x41, 5, 0x0b, I64, 1, 0x42, 9, 0x0b});
    section(module, 7, {1, 4, 'm', 'a', 'i', 'n', 0, 0});
    section(module, 9, {1, 0, 0x41, 0, 0x0b, 2, 1, 2});

    Bytes code{3};
    for (int i = 0; i < 3; ++i) {
        // The helpers' two parameters take the place of two i32 locals.
        Bytes body = i == 0 ? Bytes{2, 3, I32, 2, I64} : Bytes{2, 1, I32, 2, I64};
        generator.function(body, i == 0);
        put_u32(code, static_cast<uint32_t>(body.size()));
        code.insert(code.end(), body.begin(), body.end());
    }
    section(module, 10, code);
    return module;
}

wasm_engine_t* engine() {
    // Which NaN an operation returns is left open by the specification; make
    // the reference pick the canonical one, as this interpreter does.
    static wasm_engine_t* instance = [] {
        wasm_config_t* config = wasm_config_new();
        wasmtime_config_cranelift_nan_canonicalization_set(config, true);
        return wasm_engine_new_with_config(config);
    }();
    return instance;
}

bool wasmtime_accepts(const uint8_t* data, size_t size) {
    wasmtime_error_t* error = wasmtime_module_validate(engine(), data, size);
    if (error == nullptr) return true;
    wasmtime_error_delete(error);
    return false;
}

struct Outcome {
    bool trapped = true;
    int32_t value = 0;
};

Outcome run_wasmtime(const Bytes& bytes) {
    Outcome outcome;
    wasmtime_module_t* module = nullptr;
    if (wasmtime_error_t* error =
            wasmtime_module_new(engine(), bytes.data(), bytes.size(), &module)) {
        wasmtime_error_delete(error);
        std::fputs("generator produced an invalid module\n", stderr);
        std::abort();
    }
    wasmtime_store_t* store = wasmtime_store_new(engine(), nullptr, nullptr);
    wasmtime_context_t* context = wasmtime_store_context(store);
    wasmtime_instance_t instance;
    wasm_trap_t* trap = nullptr;
    wasmtime_error_t* error =
        wasmtime_instance_new(context, module, nullptr, 0, &instance, &trap);
    wasmtime_extern_t main_function;
    if (!error && !trap &&
        wasmtime_instance_export_get(context, &instance, "main", 4, &main_function)) {
        wasmtime_val_t result;
        error = wasmtime_func_call(context, &main_function.of.func, nullptr, 0, &result, 1,
                                   &trap);
        if (!error && !trap) outcome = {false, result.of.i32};
    }
    if (error) wasmtime_error_delete(error);
    if (trap) wasm_trap_delete(trap);
    wasmtime_store_delete(store);
    wasmtime_module_delete(module);
    return outcome;
}

[[noreturn]] void report(const char* what, const Bytes& module, const std::string& detail) {
    std::fprintf(stderr, "DIFFERENCE: %s %s\nmodule:", what, detail.c_str());
    for (const uint8_t byte : module) std::fprintf(stderr, " %02x", byte);
    std::fputc('\n', stderr);
    std::abort();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > 16 * 1024) return 0;

    {
        js::WasmInterpreter runtime(4 * 65536);
        if (runtime.load_module_bytes(data, size) && !wasmtime_accepts(data, size)) {
            report("accepted a module Wasmtime rejects", Bytes(data, data + size), "");
        }
    }

    const Bytes module = generate(data, size);
    js::WasmInterpreter runtime(4 * 65536, std::chrono::seconds{5});
    if (!runtime.load_module_bytes(module.data(), module.size())) {
        report("rejected a valid module", module, runtime.last_error());
    }
    const auto ours = runtime.call_function("main");
    // Running out of the instruction budget is this server's policy.
    if (!ours && (runtime.last_error().find("budget") != std::string::npos ||
                  runtime.last_error().find("frame stack") != std::string::npos)) {
        return 0;
    }
    const Outcome reference = run_wasmtime(module);
    if (ours.has_value() == reference.trapped) {
        report("only one side trapped", module, ours ? "" : runtime.last_error());
    }
    if (ours && *ours != reference.value) {
        report("different results", module,
               std::to_string(*ours) + " != " + std::to_string(reference.value));
    }
    return 0;
}
