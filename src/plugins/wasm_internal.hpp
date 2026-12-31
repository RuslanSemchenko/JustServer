#pragma once

// Internal definitions shared by the WebAssembly interpreter translation
// units (wasm_decoder.cpp, wasm_exec.cpp, wasm_host.cpp,
// wasm_interpreter.cpp). This header is not part of the public API.

#include "plugins/wasm_interpreter.hpp"

#include <algorithm>
#include <bit>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace js {

constexpr uint32_t WASM_PAGE_SIZE = 65536;
constexpr uint32_t MAX_WASM32_PAGES = 65536;
constexpr uint32_t MAX_FUNCTIONS = 10000;
constexpr uint32_t MAX_LOCALS = 100000;
constexpr uint32_t MAX_TABLE_ELEMENTS = 65536;
constexpr uint32_t MAX_TYPE_VALUES = 100000;
constexpr size_t MAX_CONTROL_DEPTH = 1024;
constexpr size_t MAX_MODULE_SIZE = 64 * 1024 * 1024;
constexpr size_t MAX_VALUE_STACK = 65536;
constexpr size_t MAX_CALL_DEPTH = 128;
// Upper bound on the result count of a single function type (multi-value).
// Block types reuse function types, so this also bounds block arities.
constexpr uint32_t MAX_FUNCTION_RESULTS = 1024;
// Cumulative budget for the local slots of every live call frame. A function
// may declare up to MAX_LOCALS locals and recursion may nest MAX_CALL_DEPTH
// deep, so without a shared quota a tiny module could force hundreds of
// megabytes of frame allocations.
constexpr size_t MAX_FRAME_STACK_VALUES = 1u << 20;
// Upper bound on a single string handed from the guest to a host function.
// Without it a plugin could pass its whole linear memory (up to the configured
// limit) into a header value, a response body or the key-value store.
constexpr uint32_t MAX_HOST_STRING = 1 * 1024 * 1024;

enum class ValueType : uint8_t { I32 = 0x7f, I64 = 0x7e, F32 = 0x7d, F64 = 0x7c };

struct Value {
    ValueType type = ValueType::I32;
    uint64_t bits = 0;

    static Value i32(uint32_t value) { return {ValueType::I32, value}; }
    static Value i64(uint64_t value) { return {ValueType::I64, value}; }
    static Value f32(float value) { return {ValueType::F32, std::bit_cast<uint32_t>(value)}; }
    static Value f64(double value) { return {ValueType::F64, std::bit_cast<uint64_t>(value)}; }
    uint32_t as_i32() const { return static_cast<uint32_t>(bits); }
    uint64_t as_i64() const { return bits; }
    float as_f32() const { return std::bit_cast<float>(static_cast<uint32_t>(bits)); }
    double as_f64() const { return std::bit_cast<double>(bits); }
};

// Floating-point and conversion instructions; see wasm_numeric.cpp.
struct NumericShape {
    ValueType operand;
    bool binary;
};
std::optional<NumericShape> float_shape(uint8_t opcode);
// `b` is ignored by unary instructions. Empty means the instruction traps.
std::optional<Value> float_operation(uint8_t opcode, const Value& a, const Value& b);
// The 0xfc 0..7 family, which clamps instead of trapping.
Value saturating_truncation(uint32_t operation, const Value& value);

struct FunctionType {
    std::vector<ValueType> params;
    std::vector<ValueType> results;
};

struct Import {
    std::string module;
    std::string name;
    uint32_t type_index = 0;
};

struct FunctionBody {
    std::vector<ValueType> locals;
    std::vector<uint8_t> code;
    // Control-flow targets, computed once when the module is parsed: for every
    // block/loop/if offset they hold the matching end and the else branch.
    // Recomputing them per call would allocate 16 bytes per code byte on every
    // invocation (and on every recursion level).
    std::vector<size_t> matching;
    std::vector<size_t> alternate;
};

struct Global {
    Value value;
    bool is_mutable = false;
};

struct Export {
    uint8_t kind = 0;
    uint32_t index = 0;
};

// Rejects overlong forms, surrogates and code points above U+10FFFF.
inline bool valid_utf8(std::span<const uint8_t> text) {
    for (size_t i = 0; i < text.size();) {
        const uint8_t first = text[i];
        const size_t length = first < 0x80 ? 1 : (first & 0xe0) == 0xc0 ? 2
                            : (first & 0xf0) == 0xe0 ? 3 : (first & 0xf8) == 0xf0 ? 4 : 0;
        if (length == 0 || length > text.size() - i) return false;
        uint32_t point = length == 1 ? first : first & (0x7fu >> length);
        for (size_t j = 1; j < length; ++j) {
            if ((text[i + j] & 0xc0) != 0x80) return false;
            point = (point << 6) | (text[i + j] & 0x3fu);
        }
        static constexpr uint32_t smallest[] = {0, 0x80, 0x800, 0x10000};
        if (point < smallest[length - 1] || point > 0x10ffff ||
            (point >= 0xd800 && point <= 0xdfff)) {
            return false;
        }
        i += length;
    }
    return true;
}

class Reader {
public:
    explicit Reader(std::span<const uint8_t> bytes, size_t position = 0)
        : bytes_(bytes), pos_(std::min(position, bytes.size())) {}

    bool empty() const { return pos_ == bytes_.size(); }
    size_t remaining() const { return bytes_.size() - pos_; }
    size_t position() const { return pos_; }

    // A reserved byte: exactly one zero byte, not a padded integer.
    bool zero() {
        uint8_t value = 0;
        return byte(value) && value == 0;
    }

    bool byte(uint8_t& value) {
        if (pos_ >= bytes_.size()) return false;
        value = bytes_[pos_++];
        return true;
    }

    bool bytes(size_t count, std::span<const uint8_t>& value) {
        if (count > remaining()) return false;
        value = bytes_.subspan(pos_, count);
        pos_ += count;
        return true;
    }

    // Unsigned LEB128, limited to 32 bits. Padded forms such as 0x80 0x00 are
    // valid WebAssembly (wasm-ld emits them for relocations) as long as they
    // stay within 5 bytes and the unused bits of the last byte are zero.
    bool u32(uint32_t& value) {
        uint64_t result = 0;
        for (unsigned i = 0; i < 5; ++i) {
            const unsigned shift = i * 7;
            uint8_t part = 0;
            if (!byte(part)) return false;
            if (shift == 28 && (part & 0xf0) != 0) return false;
            result |= static_cast<uint64_t>(part & 0x7f) << shift;
            if ((part & 0x80) == 0) {
                value = static_cast<uint32_t>(result);
                return true;
            }
        }
        return false;
    }

    // Signed LEB128. max_bytes selects the target width (5 bytes => 32 bit,
    // 10 bytes => 64 bit). Padded forms are allowed; a final byte whose spare
    // bits are not a sign extension of the value is rejected.
    bool s64(int64_t& value, unsigned max_bytes = 10) {
        return signed_leb(value, max_bytes, max_bytes >= 10 ? 64u : max_bytes * 7 - 3);
    }

    // Signed 33-bit LEB128 as used by block types.
    bool s33(int64_t& value) { return signed_leb(value, 5, 33); }

    bool string(std::string& value) {
        uint32_t length = 0;
        std::span<const uint8_t> data;
        if (!u32(length) || !bytes(length, data)) return false;
        value.assign(reinterpret_cast<const char*>(data.data()), data.size());
        return valid_utf8(data);
    }

private:
    bool signed_leb(int64_t& value, unsigned max_bytes, unsigned bits) {
        uint64_t result = 0;
        unsigned shift = 0;
        uint8_t part = 0;
        for (unsigned i = 0; i < max_bytes; ++i) {
            if (!byte(part)) return false;
            if (shift < 64) result |= static_cast<uint64_t>(part & 0x7f) << shift;
            shift += 7;
            if ((part & 0x80) == 0) {
                if (i + 1 == max_bytes) {
                    // Last byte of the fixed width: every bit above the value
                    // must repeat its sign bit.
                    const unsigned used = bits - (shift - 7);
                    const uint8_t spare = static_cast<uint8_t>(0x7f & ~((1u << used) - 1u));
                    const uint8_t sign = static_cast<uint8_t>(
                        (part & (1u << (used - 1))) ? spare : 0);
                    if ((part & spare) != sign) return false;
                }
                if (shift < 64 && (part & 0x40)) result |= (~uint64_t{0}) << shift;
                value = std::bit_cast<int64_t>(result);
                return true;
            }
        }
        return false;
    }
    std::span<const uint8_t> bytes_;
    size_t pos_ = 0;
};

// Signature of a block/loop/if: either empty (0x40), a single result value
// type, or a function type index (multi-value), whose params are taken from
// the operand stack on entry.
struct BlockType {
    std::span<const ValueType> params;
    std::span<const ValueType> results;
};

inline bool read_block_type(Reader& reader, const std::vector<FunctionType>& types,
                            BlockType& out) {
    static constexpr ValueType singles[] = {ValueType::I32, ValueType::I64,
                                            ValueType::F32, ValueType::F64,};
    int64_t raw = 0;
    const size_t start = reader.position();
    if (!reader.s33(raw)) return false;
    // 0x40 and the value types are single bytes, not padded integers.
    if (raw < 0 && reader.position() - start != 1) return false;
    if (raw == -64) { // 0x40: empty
        out = {};
        return true;
    }
    if (raw >= -4 && raw <= -1) { // 0x7f..0x7c: single value type
        out = {{}, std::span<const ValueType>(&singles[-raw - 1], 1)};
        return true;
    }
    if (raw < 0 || static_cast<uint64_t>(raw) >= types.size()) return false;
    const auto& type = types[static_cast<size_t>(raw)];
    out = {type.params, type.results};
    return true;
}

struct WasmInterpreter::Impl {
    size_t max_memory_bytes;
    std::chrono::milliseconds timeout;
    std::vector<FunctionType> types;
    std::vector<Import> imports;
    std::vector<uint32_t> function_types;
    std::vector<FunctionBody> bodies;
    std::vector<Global> globals;
    std::vector<uint8_t> initial_memory;
    std::vector<Global> initial_globals;
    // The single funcref table; an empty slot is a null reference.
    std::vector<std::optional<uint32_t>> table;
    bool has_table = false;
    // Instructions executed, used to read the clock only now and then.
    uint32_t ticks = 0;
    std::unordered_map<std::string, Export> exports;
    std::vector<uint8_t> memory;
    uint32_t memory_max_pages = 0;
    bool has_memory = false;
    bool module_loaded = false;
    // Local slots currently held by the live call frames of one invocation.
    size_t frame_values = 0;
    PluginHostFunctions host;
    std::string error;
    std::string module_name = "wasm-module";

    explicit Impl(size_t max_bytes, std::chrono::milliseconds max_time)
        : max_memory_bytes(std::max<size_t>(WASM_PAGE_SIZE, max_bytes)),
          timeout(std::max(std::chrono::milliseconds{1}, max_time)) {}

    void fail(std::string message) { error = std::move(message); }

    void reset() {
        types.clear();
        imports.clear();
        function_types.clear();
        bodies.clear();
        globals.clear();
        initial_memory.clear();
        initial_globals.clear();
        table.clear();
        has_table = false;
        exports.clear();
        memory.clear();
        has_memory = false;
        module_loaded = false;
        memory_max_pages = static_cast<uint32_t>(
            std::min<size_t>(max_memory_bytes / WASM_PAGE_SIZE,
                            MAX_WASM32_PAGES));
        module_name = "wasm-module";
        error.clear();
    }

    bool load(std::span<const uint8_t> bytes);
    // Type-checks every function body; see wasm_validator.cpp.
    bool validate();
    class Validator;

    static bool supported_host_import(std::string_view name);

    static bool valid_host_import_type(std::string_view name, const FunctionType& type);

    bool range(uint32_t offset, size_t length) const {
        return static_cast<size_t>(offset) <= memory.size() &&
               length <= memory.size() - static_cast<size_t>(offset);
    }

    std::optional<std::vector<Value>> invoke(uint32_t function_index, std::vector<Value> args,
                                size_t depth, size_t& fuel,
                                std::chrono::steady_clock::time_point deadline);

    std::optional<Value> invoke_host(const Import& import, const FunctionType& type,
                                     const std::vector<Value>& args);

    std::optional<std::vector<Value>> execute(const FunctionBody& body, const FunctionType& type,
                                 std::vector<Value> locals, size_t depth, size_t& fuel,
                                 std::chrono::steady_clock::time_point deadline);

    std::optional<Value> call_export(std::string_view name);
};

} // namespace js
