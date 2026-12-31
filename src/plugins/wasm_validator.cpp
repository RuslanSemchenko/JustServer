// Static type checking of function bodies, after the algorithm in the appendix
// of the WebAssembly specification. A module that passes cannot underflow the
// operand stack, mix up value types or name a missing local, global or function
// at run time. Numeric instructions of the MVP that the executor does not
// implement are type-checked here and still trap when executed.

#include "wasm_internal.hpp"

#include <cstdint>
#include <optional>
#include <ranges>
#include <utility>

namespace js {
namespace {

// An empty value is the "unknown" type of code after an unconditional branch.
using Operand = std::optional<ValueType>;
using Types = std::span<const ValueType>;

// Bounds the work a module can ask for: with multi-value types a two-byte
// instruction may name hundreds of operands.
constexpr size_t MAX_TYPE_CHECKS = size_t{1} << 26;

constexpr ValueType I32 = ValueType::I32;
constexpr ValueType I64 = ValueType::I64;
constexpr ValueType F32 = ValueType::F32;
constexpr ValueType F64 = ValueType::F64;

struct Signature {
    ValueType first;
    std::optional<ValueType> second;
    ValueType result;
};

// Signatures of the numeric instructions 0x45..0xc4.
std::optional<Signature> numeric_signature(uint8_t op) {
    const auto unary = [](ValueType in, ValueType out) { return Signature{in, {}, out}; };
    const auto binary = [](ValueType in, ValueType out) { return Signature{in, in, out}; };
    if (op == 0x45) return unary(I32, I32);
    if (op >= 0x46 && op <= 0x4f) return binary(I32, I32);
    if (op == 0x50) return unary(I64, I32);
    if (op >= 0x51 && op <= 0x5a) return binary(I64, I32);
    if (op >= 0x5b && op <= 0x60) return binary(F32, I32);
    if (op >= 0x61 && op <= 0x66) return binary(F64, I32);
    if (op >= 0x67 && op <= 0x69) return unary(I32, I32);
    if (op >= 0x6a && op <= 0x78) return binary(I32, I32);
    if (op >= 0x79 && op <= 0x7b) return unary(I64, I64);
    if (op >= 0x7c && op <= 0x8a) return binary(I64, I64);
    if (op >= 0x8b && op <= 0x91) return unary(F32, F32);
    if (op >= 0x92 && op <= 0x98) return binary(F32, F32);
    if (op >= 0x99 && op <= 0x9f) return unary(F64, F64);
    if (op >= 0xa0 && op <= 0xa6) return binary(F64, F64);
    switch (op) {
        case 0xa7: return unary(I64, I32);
        case 0xa8: case 0xa9: return unary(F32, I32);
        case 0xaa: case 0xab: return unary(F64, I32);
        case 0xac: case 0xad: return unary(I32, I64);
        case 0xae: case 0xaf: return unary(F32, I64);
        case 0xb0: case 0xb1: return unary(F64, I64);
        case 0xb2: case 0xb3: return unary(I32, F32);
        case 0xb4: case 0xb5: return unary(I64, F32);
        case 0xb6: return unary(F64, F32);
        case 0xb7: case 0xb8: return unary(I32, F64);
        case 0xb9: case 0xba: return unary(I64, F64);
        case 0xbb: return unary(F32, F64);
        case 0xbc: return unary(F32, I32);
        case 0xbd: return unary(F64, I64);
        case 0xbe: return unary(I32, F32);
        case 0xbf: return unary(I64, F64);
        case 0xc0: case 0xc1: return unary(I32, I32);
        case 0xc2: case 0xc3: case 0xc4: return unary(I64, I64);
        default: return std::nullopt;
    }
}

struct MemoryAccess {
    ValueType type;
    uint32_t natural_alignment; // log2 of the access width
};

// Loads 0x28..0x35 and stores 0x36..0x3e.
MemoryAccess memory_access(uint8_t op) {
    static constexpr MemoryAccess table[] = {
        {I32, 2}, {I64, 3}, {F32, 2}, {F64, 3}, {I32, 0}, {I32, 0}, {I32, 1}, {I32, 1},
        {I64, 0}, {I64, 0}, {I64, 1}, {I64, 1}, {I64, 2}, {I64, 2},
        {I32, 2}, {I64, 3}, {F32, 2}, {F64, 3}, {I32, 0}, {I32, 1},
        {I64, 0}, {I64, 1}, {I64, 2},};
    return table[op - 0x28];
}

} // namespace

class WasmInterpreter::Impl::Validator {
public:
    Validator(const WasmInterpreter::Impl& module, const FunctionType& type,
              const FunctionBody& body, size_t& checks)
        : module_(module), type_(type), body_(body), code_(body.code), checks_(checks) {}

    // Returns an empty string for a valid body.
    std::string run() {
        frames_.push_back({0xff, {}, type_.results, 0, false});
        while (error_.empty() && !frames_.empty()) {
            uint8_t op = 0;
            if (!code_.byte(op)) return "function body ends inside a block";
            instruction(op);
        }
        if (error_.empty() && !code_.empty()) return "instructions after function end";
        return error_;
    }

private:
    struct Frame {
        uint8_t opcode;
        Types params;
        Types results;
        size_t height;
        bool unreachable;
    };

    void reject(const char* message) {
        if (error_.empty()) error_ = message;
    }

    void push(Operand operand) {
        if (stack_.size() >= MAX_VALUE_STACK) {
            reject("operand stack limit exceeded");
            return;
        }
        stack_.push_back(operand);
    }

    void push_all(Types types) {
        for (size_t i = 0; i < types.size() && error_.empty(); ++i) push(types[i]);
    }

    Operand pop() {
        if (++checks_ > MAX_TYPE_CHECKS) reject("module is too expensive to validate");
        const Frame& frame = frames_.back();
        if (stack_.size() == frame.height) {
            if (!frame.unreachable) reject("operand stack underflow");
            return std::nullopt;
        }
        const Operand top = stack_.back();
        stack_.pop_back();
        return top;
    }

    Operand pop(ValueType expected) {
        const Operand actual = pop();
        if (actual.has_value() && *actual != expected) reject("operand type mismatch");
        return actual;
    }

    void pop_all(Types types) {
        for (size_t i = types.size(); i > 0 && error_.empty(); --i) pop(types[i - 1]);
    }

    void set_unreachable() {
        stack_.resize(frames_.back().height);
        frames_.back().unreachable = true;
    }

    uint32_t immediate() {
        uint32_t value = 0;
        if (!code_.u32(value)) reject("truncated immediate");
        return value;
    }

    // Types a branch to the given depth carries; a loop label takes its params.
    Types label(uint32_t depth) {
        if (depth >= frames_.size()) {
            reject("branch depth is out of range");
            return {};
        }
        const Frame& target = frames_[frames_.size() - 1 - depth];
        return target.opcode == 0x03 ? target.params : target.results;
    }

    // Closes the innermost block: exactly its results must be left.
    Frame end_frame() {
        const Frame frame = frames_.back();
        pop_all(frame.results);
        if (stack_.size() != frame.height) reject("block leaves extra values on the stack");
        frames_.pop_back();
        return frame;
    }

    void call(const FunctionType& callee) {
        pop_all(callee.params);
        push_all(callee.results);
    }

    void block(uint8_t op) {
        BlockType block_type;
        if (!read_block_type(code_, module_.types, block_type)) {
            reject("unsupported or malformed block type");
            return;
        }
        if (op == 0x04) pop(I32);
        pop_all(block_type.params);
        frames_.push_back({op, block_type.params, block_type.results, stack_.size(), false});
        push_all(block_type.params);
    }

    void instruction(uint8_t op) {
        switch (op) {
            case 0x00: set_unreachable(); return;
            case 0x01: return;
            case 0x02: case 0x03: case 0x04:  { block(op); return;
}
            case 0x05: {
                if (frames_.back().opcode != 0x04) {
                    reject("unexpected else");
                    return;
                }
                const Frame frame = end_frame();
                frames_.push_back({0x05, frame.params, frame.results, stack_.size(), false});
                push_all(frame.params);
                return;
            }
            case 0x0b: {
                const Frame frame = end_frame();
                // The missing else branch hands the params on as results.
                if (frame.opcode == 0x04 &&
                    !std::ranges::equal(frame.params, frame.results)) {
                    reject("if without else must have matching params and results");
                    return;
                }
                if (!frames_.empty()) push_all(frame.results);
                return;
            }
            case 0x0c:
                pop_all(label(immediate()));
                set_unreachable();
                return;
            case 0x0d: {
                const Types types = label(immediate());
                pop(I32);
                pop_all(types);
                push_all(types);
                return;
            }
            case 0x0e:  { branch_table(); return;
}
            case 0x0f:
                pop_all(type_.results);
                set_unreachable();
                return;
            case 0x10: {
                const uint32_t index = immediate();
                const size_t imported = module_.imports.size();
                if (index >= imported + module_.function_types.size()) {
                    reject("call references an invalid function");
                    return;
                }
                call(module_.types[index < imported
                    ? module_.imports[index].type_index
                    : module_.function_types[index - imported]]); return;
            }
            case 0x11: {
                const uint32_t type_index = immediate();
                const uint32_t table_index = immediate();
                if (type_index >= module_.types.size() || table_index != 0 ||
                    !module_.has_table) {
                    reject("invalid call_indirect");
                    return;
                }
                pop(I32);
                call(module_.types[type_index]);
                return;
            }
            case 0x1a: pop(); return;
            case 0x1b: {
                pop(I32);
                const Operand second = pop();
                const Operand first = pop();
                if (first.has_value() && second.has_value() && *first != *second) {
                    reject("select operands have different types");
                    return;
                }
                push(first.has_value() ? first : second);
                return;
            }
            case 0x20: case 0x21: case 0x22:  { local(op); return;
}
            case 0x23: case 0x24:  { global(op); return;
}
            case 0x3f:
                if (!code_.zero() || !module_.has_memory) {
                    reject("invalid memory.size");
                    return;
                }
                push(I32);
                return;
            case 0x40:
                if (!code_.zero() || !module_.has_memory) {
                    reject("invalid memory.grow");
                    return;
                }
                pop(I32);
                push(I32);
                return;
            case 0x41: case 0x42: {
                int64_t value = 0;
                if (!code_.s64(value, op == 0x41 ? 5 : 10)) {
                    reject("invalid constant");
                    return;
                }
                push(op == 0x41 ? I32 : I64);
                return;
            }
            case 0x43: case 0x44: {
                std::span<const uint8_t> raw;
                if (!code_.bytes(op == 0x43 ? 4 : 8, raw)) {
                    reject("invalid constant");
                    return;
                }
                push(op == 0x43 ? F32 : F64);
                return;
            }
            case 0xfc:  { bulk_memory(); return;
}
            default: break;
        }
        if (op >= 0x28 && op <= 0x3e) {
            load_or_store(op);
            return;
        }
        const auto signature = numeric_signature(op);
        if (!signature.has_value()) {
            reject("unsupported opcode");
            return;
        }
        if (signature->second.has_value()) pop(*signature->second);
        pop(signature->first);
        push(signature->result);
    }

    void branch_table() {
        const uint32_t count = immediate();
        if (count > MAX_FUNCTIONS) {
            reject("invalid br_table");
            return;
        }
        std::vector<uint32_t> labels(count + size_t{1});
        for (auto& target : labels) target = immediate();
        pop(I32);
        const Types fallback = label(labels.back());
        for (const uint32_t target : labels) {
            const Types types = label(target);
            if (!error_.empty()) return;
            if (types.size() != fallback.size()) {
                reject("br_table arity mismatch");
                return;
            }
            // Check against the stack and put back exactly what was there.
            std::vector<Operand> popped;
            popped.reserve(types.size());
            for (size_t i = types.size(); i > 0 && error_.empty(); --i) {
                popped.push_back(pop(types[i - 1]));
            }
            for (auto & it : std::views::reverse(popped)) push(it);
        }
        pop_all(fallback);
        set_unreachable();
    }

    void local(uint8_t op) {
        const uint32_t index = immediate();
        const size_t params = type_.params.size();
        if (index >= params + body_.locals.size()) {
            reject("local index out of range");
            return;
        }
        const ValueType type =
            index < params ? type_.params[index] : body_.locals[index - params];
        if (op != 0x20) pop(type);
        if (op != 0x21) push(type);
    }

    void global(uint8_t op) {
        const uint32_t index = immediate();
        if (index >= module_.globals.size()) {
            reject("global index out of range");
            return;
        }
        const Global& target = module_.globals[index];
        if (op == 0x23) {
            push(target.value.type);
            return;
        }
        if (!target.is_mutable) {
            reject("assignment to an immutable global");
            return;
        }
        pop(target.value.type);
    }

    void load_or_store(uint8_t op) {
        const uint32_t alignment = immediate();
        immediate(); // offset
        if (!module_.has_memory) {
            reject("memory access without a memory");
            return;
        }
        const MemoryAccess access = memory_access(op);
        if (alignment > access.natural_alignment) {
            reject("alignment is too large");
            return;
        }
        if (op <= 0x35) {
            pop(I32);
            push(access.type);
            return;
        }
        pop(access.type);
        pop(I32);
    }

    void bulk_memory() {
        const uint32_t operation = immediate();
        if (operation <= 7) { // iNN.trunc_sat_fMM
            pop((operation & 2u) != 0 ? ValueType::F64 : ValueType::F32);
            push(operation < 4 ? ValueType::I32 : ValueType::I64);
            return;
        }
        if (operation != 10 && operation != 11) {
            reject("unsupported opcode");
            return;
        }
        for (int i = 0; i < (operation == 10 ? 2 : 1); ++i) {
            uint8_t memory_index = 0;
            if (!code_.byte(memory_index) || memory_index != 0) {
                reject("invalid memory index");
                return;
            }
        }
        if (!module_.has_memory) {
            reject("memory access without a memory");
            return;
        }
        pop(I32);
        pop(I32);
        pop(I32);
    }

    const WasmInterpreter::Impl& module_;
    const FunctionType& type_;
    const FunctionBody& body_;
    Reader code_;
    size_t& checks_;
    std::vector<Operand> stack_;
    std::vector<Frame> frames_;
    std::string error_;
};

bool WasmInterpreter::Impl::validate() {
    size_t checks = 0;
    for (size_t i = 0; i < bodies.size(); ++i) {
        Validator validator(*this, types[function_types[i]], bodies[i], checks);
        const std::string problem = validator.run();
        if (!problem.empty()) {
            fail("invalid function " + std::to_string(imports.size() + i) + ": " + problem);
            return false;
        }
    }
    return true;
}

} // namespace js
