#include "wasm_internal.hpp"

#include <cmath>
#include <cstring>
#include <utility>

namespace js {

std::optional<Value> WasmInterpreter::Impl::call_export(std::string_view name) {
    error.clear();
    if (!module_loaded) {
        fail("no WebAssembly module is loaded");
        return std::nullopt;
    }
    auto it = exports.find(std::string(name));
    if (it == exports.end() || it->second.kind != 0) {
        fail("function export not found: " + std::string(name));
        return std::nullopt;
    }
    const auto index = it->second.index;
    if (index >= imports.size() + function_types.size()) {
        fail("invalid function export index");
        return std::nullopt;
    }
    size_t fuel = 1'000'000;
    frame_values = 0;
    ticks = 0;
    auto deadline = std::chrono::steady_clock::now() + timeout;
    auto result = invoke(index, {}, 0, fuel, deadline);
    if (!result) {
        if (error.empty()) fail("function invocation failed");
        return std::nullopt;
    }
    // Plugin hooks yield a single status value; an export returning several
    // values has no defined meaning for the host, so it fails closed.
    if (result->size() > 1) {
        fail("function export returns multiple values");
        return std::nullopt;
    }
    if (result->empty()) return Value::i32(0);
    return result->front();
}

std::optional<std::vector<Value>> WasmInterpreter::Impl::invoke(
    uint32_t function_index, std::vector<Value> args, size_t depth, size_t& fuel,
    std::chrono::steady_clock::time_point deadline) {
    if (depth >= MAX_CALL_DEPTH) {
        fail("maximum WebAssembly call depth exceeded");
        return std::nullopt;
    }
    if (function_index < imports.size()) {
        const auto& import = imports[function_index];
        const auto& import_type = types[import.type_index];
        auto value = invoke_host(import, import_type, args);
        if (!value) {
            if (import_type.results.empty() && error.empty()) return std::vector<Value>{};
            return std::nullopt;
        }
        if (import_type.results.empty()) return std::vector<Value>{};
        if (import_type.results.size() != 1 || value->type != import_type.results[0]) {
            fail("host function returned an unexpected result");
            return std::nullopt;
        }
        return std::vector<Value>{*value};
    }
    size_t body_index = function_index - imports.size();
    if (body_index >= bodies.size()) {
        fail("call references an invalid function");
        return std::nullopt;
    }
    const auto& type = types[function_types[body_index]];
    if (args.size() != type.params.size()) {
        fail("function called with wrong number of arguments");
        return std::nullopt;
    }
    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i].type != type.params[i]) {
            fail("function called with wrong argument type");
            return std::nullopt;
        }
    }
    // Setting up a frame is proportional to its local count, so the cost is
    // charged -- and both budgets are checked -- *before* anything is
    // allocated. Otherwise deep recursion into a function with many locals is
    // a cheap way to allocate memory the budget never accounts for.
    const size_t frame_cost = args.size() + bodies[body_index].locals.size();
    if (frame_cost > fuel) {
        fail("WebAssembly execution budget exhausted");
        return std::nullopt;
    }
    if (frame_cost > MAX_FRAME_STACK_VALUES - frame_values) {
        fail("WebAssembly frame stack memory limit exceeded");
        return std::nullopt;
    }
    fuel -= frame_cost;
    frame_values += frame_cost;

    auto locals = std::move(args);
    locals.reserve(frame_cost);
    for (ValueType local_type : bodies[body_index].locals) {
        locals.push_back({local_type, 0});
    }
    auto result = execute(bodies[body_index], type, std::move(locals), depth, fuel, deadline);
    frame_values -= frame_cost;
    return result;
}

std::optional<std::vector<Value>> WasmInterpreter::Impl::execute(
    const FunctionBody& body, const FunctionType& type, std::vector<Value> locals,
    size_t depth, size_t& fuel, std::chrono::steady_clock::time_point deadline) {
    Reader code(body.code);
    std::vector<Value> stack;
    struct Control {
        uint8_t kind;
        size_t start;
        size_t end;
        size_t alternate;
        size_t height;
        std::span<const ValueType> params;
        std::span<const ValueType> results;
    };
    std::vector<Control> controls;

    // Precomputed at load time; never recomputed per call.
    const std::vector<size_t>& matching = body.matching;
    const std::vector<size_t>& alternate = body.alternate;
    if (matching.size() != body.code.size() || alternate.size() != body.code.size()) {
        fail("missing control-flow information for function body");
        return std::nullopt;
    }

    auto pop = [&](ValueType expected, Value& output) {
        if (stack.empty() || stack.back().type != expected) {
            fail("operand stack underflow or type mismatch");
            return false;
        }
        output = stack.back();
        stack.pop_back();
        return true;
    };
    auto push = [&](Value value) {
        if (stack.size() >= MAX_VALUE_STACK) {
            fail("operand stack limit exceeded");
            return false;
        }
        stack.push_back(value);
        return true;
    };
    auto read_u32 = [&](uint32_t& value) { return code.u32(value); };
    // True when the top of the stack holds exactly the given types, all of
    // them above `floor` (values below a block's height are not its own).
    auto top_matches = [&](std::span<const ValueType> want, size_t floor) {
        if (stack.size() < floor || stack.size() - floor < want.size()) return false;
        const size_t base = stack.size() - want.size();
        for (size_t i = 0; i < want.size(); ++i) {
            if (stack[base + i].type != want[i]) return false;
        }
        return true;
    };
    // Keeps the top `want` values and drops everything between them and
    // `height`, as a branch to a label does.
    auto unwind = [&](size_t height, std::span<const ValueType> want) {
        if (!top_matches(want, height)) {
            fail("operand stack underflow or type mismatch");
            return false;
        }
        const auto keep = static_cast<std::ptrdiff_t>(want.size());
        stack.erase(stack.begin() + static_cast<std::ptrdiff_t>(height),
                    stack.end() - keep);
        return true;
    };
    // Leaving a block by falling through its end (or else) must leave exactly
    // its results above its height.
    auto finish = [&](const Control& control) {
        if (stack.size() != control.height + control.results.size() ||
            !top_matches(control.results, control.height)) {
            fail("block results do not match its type");
            return false;
        }
        return true;
    };
    auto branch = [&](uint32_t depth_value) -> std::optional<int> {
        if (depth_value >= controls.size()) {
            fail("branch depth is out of range");
            return std::nullopt;
        }
        size_t target_index = controls.size() - 1 - depth_value;
        Control target = controls[target_index];
        // A branch to a loop jumps to the loop header, whose label takes the
        // block parameters and not the block results.
        if (!unwind(target.height, target.kind == 0x03 ? target.params : target.results))
            return std::nullopt;
        if (target.kind == 0xff) return 2;
        if (target.kind == 0x03) {
            controls.resize(target_index + 1);
            code = Reader(body.code, target.start);
            return 1;
        }
        controls.resize(target_index);
        code = Reader(body.code, target.end + 1);
        return 1;
    };

    controls.push_back({0xff, 0, body.code.size() - 1, body.code.size() - 1,
                        0, {}, type.results,});
    auto function_results = [&] -> std::optional<std::vector<Value>> {
        if (stack.size() != type.results.size() || !top_matches(type.results, 0)) {
            fail("function results do not match its type");
            return std::nullopt;
        }
        return std::move(stack);
    };

    while (!code.empty()) {
        // Reading the clock costs far more than a typical instruction. Host
        // calls and bulk memory operations check it separately.
        if (fuel == 0 || ((++ticks & 1023u) == 0 &&
                          std::chrono::steady_clock::now() > deadline)) {
            fail("WebAssembly execution budget exceeded");
            return std::nullopt;
        }
        --fuel;
        size_t opcode_position = code.position();
        uint8_t opcode = 0;
        if (!code.byte(opcode)) break;
        uint32_t immediate = 0;
        int64_t signed_immediate = 0;
        Value a;
        Value b;
        switch (opcode) {
            case 0x00:
                fail("WebAssembly unreachable instruction executed");
                return std::nullopt;
            case 0x01:
                break;
            case 0x02: case 0x03: case 0x04: {
                BlockType block_type;
                if (!read_block_type(code, types, block_type)) {
                    fail("truncated or invalid block type");
                    return std::nullopt;
                }
                bool condition = true;
                if (opcode == 0x04) {
                    if (!pop(ValueType::I32, a)) return std::nullopt;
                    condition = a.as_i32() != 0;
                }
                if (!top_matches(block_type.params, controls.back().height)) {
                    fail("block parameters do not match the operand stack");
                    return std::nullopt;
                }
                const size_t height = stack.size() - block_type.params.size();
                size_t end = matching[opcode_position];
                size_t alt = alternate[opcode_position];
                if (end >= body.code.size()) {
                    fail("invalid block structure");
                    return std::nullopt;
                }
                if (opcode == 0x04 && !condition) {
                    if (alt != body.code.size()) {
                        controls.push_back({opcode, code.position(), end, alt,
                                            height, block_type.params, block_type.results,});
                        code = Reader(body.code, alt + 1);
                    } else {
                        code = Reader(body.code, end + 1);
                    }
                } else {
                    controls.push_back({opcode, code.position(), end, alt, height,
                                        block_type.params, block_type.results,});
                }
                break;
            }
            case 0x05: {
                if (controls.empty() || controls.back().kind != 0x04 ||
                    controls.back().alternate != opcode_position) {
                    fail("unexpected else");
                    return std::nullopt;
                }
                auto control = controls.back();
                controls.pop_back();
                if (!finish(control)) return std::nullopt;
                code = Reader(body.code, control.end + 1);
                break;
            }
            case 0x0b: {
                if (controls.empty()) {
                    fail("unexpected end");
                    return std::nullopt;
                }
                auto control = controls.back();
                controls.pop_back();
                if (control.kind == 0xff) return function_results();
                if (!finish(control)) return std::nullopt;
                break;
            }
            case 0x0c: case 0x0d: {
                if (!read_u32(immediate)) {
                    fail("truncated branch depth");
                    return std::nullopt;
                }
                if (opcode == 0x0d) {
                    if (!pop(ValueType::I32, a)) return std::nullopt;
                    if (a.as_i32() == 0) break;
                }
                auto status = branch(immediate);
                if (!status) return std::nullopt;
                if (*status == 2) return function_results();
                break;
            }
            case 0x0e: {
                uint32_t count = 0;
                if (!code.u32(count) || count > MAX_FUNCTIONS) {
                    fail("invalid br_table");
                    return std::nullopt;
                }
                // Reading and materialising the table is proportional to the
                // label count, so it has to cost fuel accordingly.
                fuel -= std::min<size_t>(fuel, count);
                std::vector<uint32_t> labels(count + 1);
                for (auto& label : labels) {
                    if (!code.u32(label)) {
                        fail("truncated br_table");
                        return std::nullopt;
                    }
                }
                if (!pop(ValueType::I32, a)) return std::nullopt;
                uint32_t index = a.as_i32();
                auto status = branch(labels[index < count ? index : count]);
                if (!status) return std::nullopt;
                if (*status == 2) return function_results();
                break;
            }
            case 0x0f:
                // return unwinds every enclosing block of the frame.
                if (!unwind(0, type.results)) return std::nullopt;
                return function_results();
            case 0x10: case 0x11: {
                uint32_t index = 0;
                if (opcode == 0x10) {
                    if (!code.u32(index) || index >= imports.size() + function_types.size()) {
                        fail("call references invalid function");
                        return std::nullopt;
                    }
                } else {
                    uint32_t type_index = 0;
                    uint32_t table_index = 0;
                    if (!code.u32(type_index) || type_index >= types.size() ||
                        !code.u32(table_index) || table_index != 0 || !has_table) {
                        fail("invalid call_indirect");
                        return std::nullopt;
                    }
                    if (!pop(ValueType::I32, a)) return std::nullopt;
                    const size_t slot = a.as_i32();
                    const std::optional<uint32_t> target =
                        slot < table.size() ? table[slot] : std::nullopt;
                    if (!target.has_value()) {
                        fail("call_indirect to an empty or out-of-range table slot");
                        return std::nullopt;
                    }
                    index = *target;
                    const auto& actual = types[index < imports.size()
                        ? imports[index].type_index : function_types[index - imports.size()]];
                    if (actual.params != types[type_index].params ||
                        actual.results != types[type_index].results) {
                        fail("call_indirect signature mismatch");
                        return std::nullopt;
                    }
                }
                const auto& called_type = types[index < imports.size()
                    ? imports[index].type_index : function_types[index - imports.size()]];
                std::vector<Value> args(called_type.params.size());
                for (size_t i = args.size(); i > 0; --i) {
                    if (!pop(called_type.params[i - 1], args[i - 1])) return std::nullopt;
                }
                auto results = invoke(index, std::move(args), depth + 1, fuel, deadline);
                if (!results) return std::nullopt;
                if (index < imports.size() && std::chrono::steady_clock::now() > deadline) {
                    fail("WebAssembly execution budget exceeded");
                    return std::nullopt;
                }
                if (results->size() != called_type.results.size()) {
                    fail("call returned an unexpected number of results");
                    return std::nullopt;
                }
                for (const auto& value : *results) {
                    if (!push(value)) return std::nullopt;
                }
                break;
            }
            case 0x1a:
                if (stack.empty()) {
                    fail("drop on empty operand stack");
                    return std::nullopt;
                }
                stack.pop_back();
                break;
            case 0x1b: {
                if (!pop(ValueType::I32, a) || stack.size() < 2) {
                    if (error.empty()) fail("select operand stack underflow");
                    return std::nullopt;
                }
                b = stack.back(); stack.pop_back();
                Value c = stack.back(); stack.pop_back();
                if (b.type != c.type) {
                    fail("select operands have different types");
                    return std::nullopt;
                }
                if (!push(a.as_i32() != 0 ? c : b)) return std::nullopt;
                break;
            }
            case 0x20: case 0x21: case 0x22: {
                if (!code.u32(immediate) || immediate >= locals.size()) {
                    fail("local index out of range");
                    return std::nullopt;
                }
                if (opcode == 0x20) {
                    if (!push(locals[immediate])) return std::nullopt;
                } else {
                    if (stack.empty() || stack.back().type != locals[immediate].type) {
                        fail("local assignment type mismatch");
                        return std::nullopt;
                    }
                    locals[immediate] = stack.back();
                    if (opcode == 0x21) stack.pop_back();
                }
                break;
            }
            case 0x23: case 0x24: {
                if (!code.u32(immediate) || immediate >= globals.size()) {
                    fail("global index out of range");
                    return std::nullopt;
                }
                Global& global = globals[immediate];
                if (opcode == 0x23) {
                    if (!push(global.value)) return std::nullopt;
                } else {
                    if (!global.is_mutable || !pop(global.value.type, a)) {
                        fail("invalid global assignment");
                        return std::nullopt;
                    }
                    global.value = a;
                }
                break;
            }
            case 0x28: case 0x29: case 0x2a: case 0x2b:
            case 0x2c: case 0x2d:
            case 0x2e: case 0x2f: case 0x30: case 0x31:
            case 0x32: case 0x33: case 0x34: case 0x35: {
                uint32_t alignment = 0;
                uint32_t offset = 0;
                if (!code.u32(alignment) || !code.u32(offset) ||
                    !pop(ValueType::I32, a)) {
                    fail("invalid memory load");
                    return std::nullopt;
                }
                uint64_t address64 = static_cast<uint64_t>(a.as_i32()) + offset;
                size_t width = (opcode == 0x28 || opcode == 0x2a) ? 4 :
                               (opcode == 0x29 || opcode == 0x2b) ? 8 :
                               (opcode == 0x2c || opcode == 0x2d) ? 1 :
                               (opcode == 0x2e || opcode == 0x2f) ? 2 :
                               (opcode == 0x30 || opcode == 0x31) ? 1 :
                               (opcode == 0x32 || opcode == 0x33) ? 2 : 4;
                if (address64 > std::numeric_limits<uint32_t>::max() ||
                    !has_memory || !range(static_cast<uint32_t>(address64), width)) {
                    fail("out-of-bounds memory load");
                    return std::nullopt;
                }
                uint64_t raw = 0;
                std::memcpy(&raw, memory.data() + static_cast<size_t>(address64), width);
                if (opcode == 0x28) {
                    if (!push(Value::i32(static_cast<uint32_t>(raw)))) return std::nullopt;
                } else if (opcode == 0x29) {
                    if (!push(Value::i64(raw))) return std::nullopt;
                } else if (opcode == 0x2a) {
                    if (!push(Value{ValueType::F32, static_cast<uint32_t>(raw)}))
                        return std::nullopt;
                } else if (opcode == 0x2b) {
                    if (!push(Value{ValueType::F64, raw})) return std::nullopt;
                } else if (opcode == 0x2c || opcode == 0x2d) {
                    uint8_t value = static_cast<uint8_t>(raw);
                    uint32_t result = opcode == 0x2c
                        ? static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(value)))
                        : value;
                    if (!push(Value::i32(result))) return std::nullopt;
                } else if (opcode == 0x2e || opcode == 0x2f) {
                    uint16_t value = static_cast<uint16_t>(raw);
                    uint32_t result = opcode == 0x2e
                        ? static_cast<uint32_t>(static_cast<int32_t>(static_cast<int16_t>(value)))
                        : value;
                    if (!push(Value::i32(result))) return std::nullopt;
                } else if (opcode == 0x30 || opcode == 0x31) {
                    uint8_t value = static_cast<uint8_t>(raw);
                    uint64_t result = opcode == 0x30
                        ? static_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(value)))
                        : value;
                    if (!push(Value::i64(result))) return std::nullopt;
                } else if (opcode == 0x32 || opcode == 0x33) {
                    uint16_t value = static_cast<uint16_t>(raw);
                    uint64_t result = opcode == 0x32
                        ? static_cast<uint64_t>(static_cast<int64_t>(static_cast<int16_t>(value)))
                        : value;
                    if (!push(Value::i64(result))) return std::nullopt;
                } else { // 0x34 or 0x35
                    uint32_t value = static_cast<uint32_t>(raw);
                    uint64_t result = opcode == 0x34
                        ? static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(value)))
                        : value;
                    if (!push(Value::i64(result))) return std::nullopt;
                }
                break;
            }
            case 0x36: case 0x37: case 0x38: case 0x39:
            case 0x3a: case 0x3b: case 0x3c: case 0x3d: case 0x3e: {
                uint32_t alignment = 0;
                uint32_t offset = 0;
                if (!code.u32(alignment) || !code.u32(offset)) {
                    fail("invalid memory store immediate");
                    return std::nullopt;
                }
                ValueType value_type = opcode == 0x37 || opcode >= 0x3c
                    ? ValueType::I64 : opcode == 0x38 ? ValueType::F32
                    : opcode == 0x39 ? ValueType::F64 : ValueType::I32;
                if (!pop(value_type, b) || !pop(ValueType::I32, a)) return std::nullopt;
                uint64_t address64 = static_cast<uint64_t>(a.as_i32()) + offset;
                size_t width = opcode == 0x36 || opcode == 0x38 ? 4 :
                               opcode == 0x37 || opcode == 0x39 ? 8 :
                               opcode == 0x3a || opcode == 0x3c ? 1 :
                               opcode == 0x3b || opcode == 0x3d ? 2 : 4;
                if (address64 > std::numeric_limits<uint32_t>::max() ||
                    !has_memory || !range(static_cast<uint32_t>(address64), width)) {
                    fail("out-of-bounds memory store");
                    return std::nullopt;
                }
                uint64_t raw = b.bits;
                std::memcpy(memory.data() + static_cast<size_t>(address64), &raw, width);
                break;
            }
            case 0x3f: {
                if (!code.zero() || !has_memory) {
                    fail("memory.size requires memory zero");
                    return std::nullopt;
                }
                if (!push(Value::i32(static_cast<uint32_t>(memory.size() / WASM_PAGE_SIZE))))
                    return std::nullopt;
                break;
            }
            case 0x40: {
                if (!code.zero() || !pop(ValueType::I32, a) || !has_memory) {
                    fail("invalid memory.grow");
                    return std::nullopt;
                }
                uint32_t old_pages = static_cast<uint32_t>(memory.size() / WASM_PAGE_SIZE);
                uint32_t grow_pages = a.as_i32();
                if (old_pages > memory_max_pages || grow_pages > memory_max_pages - old_pages) {
                    if (!push(Value::i32(UINT32_MAX))) return std::nullopt;
                } else {
                    try {
                        memory.resize((static_cast<size_t>(old_pages) + grow_pages) * WASM_PAGE_SIZE);
                        if (!push(Value::i32(old_pages))) return std::nullopt;
                    } catch (const std::bad_alloc&) {
                        if (!push(Value::i32(UINT32_MAX))) return std::nullopt;
                    }
                }
                break;
            }
            case 0x41:
                if (!code.s64(signed_immediate, 5) ||
                    !push(Value::i32(static_cast<uint32_t>(signed_immediate)))) {
                    fail("invalid i32.const");
                    return std::nullopt;
                }
                break;
            case 0x42:
                if (!code.s64(signed_immediate, 10) ||
                    !push(Value::i64(static_cast<uint64_t>(signed_immediate)))) {
                    fail("invalid i64.const");
                    return std::nullopt;
                }
                break;
            case 0x43: {
                std::span<const uint8_t> raw;
                if (!code.bytes(4, raw)) {
                    fail("invalid f32.const");
                    return std::nullopt;
                }
                uint32_t bits = 0;
                std::memcpy(&bits, raw.data(), 4);
                if (!push(Value{ValueType::F32, bits})) return std::nullopt;
                break;
            }
            case 0x44: {
                std::span<const uint8_t> raw;
                if (!code.bytes(8, raw)) {
                    fail("invalid f64.const");
                    return std::nullopt;
                }
                uint64_t bits = 0;
                std::memcpy(&bits, raw.data(), 8);
                if (!push(Value{ValueType::F64, bits})) return std::nullopt;
                break;
            }
            case 0x45: case 0x46: case 0x47: case 0x48: case 0x49:
            case 0x4a: case 0x4b: case 0x4c: case 0x4d: case 0x4e:
            case 0x4f: {
                if (!pop(ValueType::I32, b)) return std::nullopt;
                bool result = false;
                if (opcode == 0x45) {
                    result = b.as_i32() == 0;
                } else {
                    if (!pop(ValueType::I32, a)) return std::nullopt;
                    switch (opcode) {
                        case 0x46: result = a.as_i32() == b.as_i32(); break;
                        case 0x47: result = a.as_i32() != b.as_i32(); break;
                        case 0x48: result = static_cast<int32_t>(a.as_i32()) < static_cast<int32_t>(b.as_i32()); break;
                        case 0x49: result = a.as_i32() < b.as_i32(); break;
                        case 0x4a: result = static_cast<int32_t>(a.as_i32()) > static_cast<int32_t>(b.as_i32()); break;
                        case 0x4b: result = a.as_i32() > b.as_i32(); break;
                        case 0x4c: result = static_cast<int32_t>(a.as_i32()) <= static_cast<int32_t>(b.as_i32()); break;
                        case 0x4d: result = a.as_i32() <= b.as_i32(); break;
                        case 0x4e: result = static_cast<int32_t>(a.as_i32()) >= static_cast<int32_t>(b.as_i32()); break;
                        case 0x4f: result = a.as_i32() >= b.as_i32(); break;
                        default: fail("unexpected i32 comparison opcode"); return std::nullopt;
                    }
                }
                if (!push(Value::i32(result ? 1u : 0u))) return std::nullopt;
                break;
            }
            case 0x50: case 0x51: case 0x52: case 0x53: case 0x54:
            case 0x55: case 0x56: case 0x57: case 0x58: case 0x59:
            case 0x5a: {
                if (!pop(ValueType::I64, b)) return std::nullopt;
                bool result = false;
                if (opcode == 0x50) {
                    result = b.as_i64() == 0;
                } else {
                    if (!pop(ValueType::I64, a)) return std::nullopt;
                    switch (opcode) {
                        case 0x51: result = a.as_i64() == b.as_i64(); break;
                        case 0x52: result = a.as_i64() != b.as_i64(); break;
                        case 0x53: result = static_cast<int64_t>(a.as_i64()) < static_cast<int64_t>(b.as_i64()); break;
                        case 0x54: result = a.as_i64() < b.as_i64(); break;
                        case 0x55: result = static_cast<int64_t>(a.as_i64()) > static_cast<int64_t>(b.as_i64()); break;
                        case 0x56: result = a.as_i64() > b.as_i64(); break;
                        case 0x57: result = static_cast<int64_t>(a.as_i64()) <= static_cast<int64_t>(b.as_i64()); break;
                        case 0x58: result = a.as_i64() <= b.as_i64(); break;
                        case 0x59: result = static_cast<int64_t>(a.as_i64()) >= static_cast<int64_t>(b.as_i64()); break;
                        case 0x5a: result = a.as_i64() >= b.as_i64(); break;
                        default: fail("unexpected i64 comparison opcode"); return std::nullopt;
                    }
                }
                if (!push(Value::i32(result ? 1u : 0u))) return std::nullopt;
                break;
            }
            case 0x67: case 0x68: case 0x69: {
                if (!pop(ValueType::I32, a)) return std::nullopt;
                uint32_t result = opcode == 0x67 ? std::countl_zero(a.as_i32())
                    : opcode == 0x68 ? std::countr_zero(a.as_i32())
                                     : std::popcount(a.as_i32());
                if (!push(Value::i32(result))) return std::nullopt;
                break;
            }
            case 0x6a: case 0x6b: case 0x6c: case 0x6d: case 0x6e:
            case 0x6f: case 0x70:
            case 0x71: case 0x72: case 0x73: case 0x74: case 0x75:
            case 0x76: case 0x77: case 0x78: {
                if (!pop(ValueType::I32, b) || !pop(ValueType::I32, a)) return std::nullopt;
                uint32_t x = a.as_i32();
                uint32_t y = b.as_i32();
                uint32_t result = 0;
                switch (opcode) {
                    case 0x6a: result = x + y; break;
                    case 0x6b: result = x - y; break;
                    case 0x6c: result = x * y; break;
                    case 0x6d:
                        if (static_cast<int32_t>(y) == 0 ||
                            (x == 0x80000000u && y == UINT32_MAX)) {
                            fail("invalid i32.div_s");
                            return std::nullopt;
                        }
                        result = static_cast<uint32_t>(static_cast<int32_t>(x) / static_cast<int32_t>(y)); break;
                    case 0x6e:
                        if (y == 0) { fail("division by zero"); return std::nullopt; }
                        result = x / y; break;
                    case 0x6f:
                        if (static_cast<int32_t>(y) == 0) {
                            fail("remainder by zero"); return std::nullopt;
                        }
                        result = x == 0x80000000u && y == UINT32_MAX
                            ? 0u : static_cast<uint32_t>(static_cast<int32_t>(x) %
                                                         static_cast<int32_t>(y));
                        break;
                    case 0x70:
                        if (y == 0) { fail("remainder by zero"); return std::nullopt; }
                        result = x % y; break;
                    case 0x71: result = x & y; break;
                    case 0x72: result = x | y; break;
                    case 0x73: result = x ^ y; break;
                    case 0x74: result = x << (y & 31); break;
                    case 0x75: result = static_cast<uint32_t>(static_cast<int32_t>(x) >> (y & 31)); break;
                    case 0x76: result = x >> (y & 31); break;
                    case 0x77: result = std::rotl(x, static_cast<int>(y & 31)); break;
                    case 0x78: result = std::rotr(x, static_cast<int>(y & 31)); break;
                    default: fail("unexpected i32 arithmetic opcode"); return std::nullopt;
                }
                if (!push(Value::i32(result))) return std::nullopt;
                break;
            }
            case 0x79: case 0x7a: case 0x7b: {
                if (!pop(ValueType::I64, a)) return std::nullopt;
                uint64_t value = a.as_i64();
                uint64_t result = opcode == 0x79 ? std::countl_zero(value)
                    : opcode == 0x7a ? std::countr_zero(value)
                                     : std::popcount(value);
                if (!push(Value::i64(result))) return std::nullopt;
                break;
            }
            case 0x7c: case 0x7d: case 0x7e: case 0x7f: case 0x80:
            case 0x81: case 0x82:
            case 0x83: case 0x84: case 0x85: case 0x86: case 0x87:
            case 0x88: case 0x89: case 0x8a: {
                if (!pop(ValueType::I64, b) || !pop(ValueType::I64, a)) return std::nullopt;
                uint64_t x = a.as_i64();
                uint64_t y = b.as_i64();
                uint64_t result = 0;
                switch (opcode) {
                    case 0x7c: result = x + y; break;
                    case 0x7d: result = x - y; break;
                    case 0x7e: result = x * y; break;
                    case 0x7f:
                        if (static_cast<int64_t>(y) == 0 ||
                            (x == (uint64_t{1} << 63) && y == UINT64_MAX)) {
                            fail("invalid i64.div_s"); return std::nullopt;
                        }
                        result = static_cast<uint64_t>(static_cast<int64_t>(x) / static_cast<int64_t>(y)); break;
                    case 0x80:
                        if (y == 0) { fail("division by zero"); return std::nullopt; }
                        result = x / y; break;
                    case 0x81:
                        if (static_cast<int64_t>(y) == 0) {
                            fail("remainder by zero"); return std::nullopt;
                        }
                        result = x == (uint64_t{1} << 63) && y == UINT64_MAX
                            ? 0 : static_cast<uint64_t>(static_cast<int64_t>(x) %
                                                        static_cast<int64_t>(y));
                        break;
                    case 0x82:
                        if (y == 0) { fail("remainder by zero"); return std::nullopt; }
                        result = x % y; break;
                    case 0x83: result = x & y; break;
                    case 0x84: result = x | y; break;
                    case 0x85: result = x ^ y; break;
                    case 0x86: result = x << (y & 63); break;
                    case 0x87: result = static_cast<uint64_t>(static_cast<int64_t>(x) >> (y & 63)); break;
                    case 0x88: result = x >> (y & 63); break;
                    case 0x89: result = std::rotl(x, static_cast<int>(y & 63)); break;
                    case 0x8a: result = std::rotr(x, static_cast<int>(y & 63)); break;
                    default: fail("unexpected i64 arithmetic opcode"); return std::nullopt;
                }
                if (!push(Value::i64(result))) return std::nullopt;
                break;
            }
            case 0xa7:
                if (!pop(ValueType::I64, a) || !push(Value::i32(static_cast<uint32_t>(a.as_i64()))))
                    return std::nullopt;
                break;
            case 0xac:
                if (!pop(ValueType::I32, a) ||
                    !push(Value::i64(static_cast<uint64_t>(static_cast<int64_t>(
                        static_cast<int32_t>(a.as_i32())))))) return std::nullopt;
                break;
            case 0xad:
                if (!pop(ValueType::I32, a) || !push(Value::i64(a.as_i32()))) return std::nullopt;
                break;
            case 0xc0: case 0xc1: {
                if (!pop(ValueType::I32, a)) return std::nullopt;
                const int32_t value = opcode == 0xc0
                    ? static_cast<int8_t>(a.as_i32()) : static_cast<int16_t>(a.as_i32());
                if (!push(Value::i32(static_cast<uint32_t>(value)))) return std::nullopt;
                break;
            }
            case 0xc2: case 0xc3: case 0xc4: {
                if (!pop(ValueType::I64, a)) return std::nullopt;
                const int64_t value = opcode == 0xc2 ? static_cast<int8_t>(a.as_i64())
                    : opcode == 0xc3 ? static_cast<int16_t>(a.as_i64())
                                     : static_cast<int32_t>(a.as_i64());
                if (!push(Value::i64(static_cast<uint64_t>(value)))) return std::nullopt;
                break;
            }
            case 0xfc: {
                uint32_t operation = 0;
                uint8_t memory_index = 0;
                Value destination;
                Value source;
                Value length;
                if (!code.u32(operation)) {
                    fail("invalid bulk memory operation");
                    return std::nullopt;
                }
                if (operation <= 7) {
                    const ValueType from = (operation & 2u) ? ValueType::F64 : ValueType::F32;
                    if (!pop(from, a) || !push(saturating_truncation(operation, a)))
                        return std::nullopt;
                    break;
                }
                if ((operation != 10 && operation != 11) ||
                    !code.byte(memory_index) || memory_index != 0 ||
                    (operation == 10 && (!code.byte(memory_index) || memory_index != 0)) ||
                    !has_memory || !pop(ValueType::I32, length) ||
                    !pop(ValueType::I32, source) || !pop(ValueType::I32, destination)) {
                    fail("invalid bulk memory operation");
                    return std::nullopt;
                }
                const size_t size = length.as_i32();
                if (!range(destination.as_i32(), size) ||
                    (operation == 10 && !range(source.as_i32(), size))) {
                    fail("out-of-bounds bulk memory operation");
                    return std::nullopt;
                }
                // One unit of fuel per 64 bytes moved.
                if (size / 64 > fuel) {
                    fail("WebAssembly execution budget exhausted");
                    return std::nullopt;
                }
                fuel -= size / 64;
                if (size != 0 && operation == 10) {
                    std::memmove(memory.data() + destination.as_i32(),
                                 memory.data() + source.as_i32(), size);
                } else if (size != 0) {
                    std::memset(memory.data() + destination.as_i32(),
                                static_cast<int>(source.as_i32() & 0xff), size);
                }
                if (std::chrono::steady_clock::now() > deadline) {
                    fail("WebAssembly execution budget exceeded");
                    return std::nullopt;
                }
                break;
            }
            default:
                if (const auto shape = float_shape(opcode)) {
                    if (shape->binary && !pop(shape->operand, b)) return std::nullopt;
                    if (!pop(shape->operand, a)) return std::nullopt;
                    const auto result = float_operation(opcode, a, b);
                    if (!result) {
                        fail("invalid conversion to integer");
                        return std::nullopt;
                    }
                    if (!push(*result)) return std::nullopt;
                    break;
                }
                {
                    static constexpr char kHex[] = "0123456789abcdef";
                    const std::string hex = {kHex[opcode >> 4], kHex[opcode & 0x0f]};
                    fail("unsupported opcode 0x" + hex);
                }
                return std::nullopt;
        }
    }
    fail("function exited without end opcode");
    return std::nullopt;
}

} // namespace js
