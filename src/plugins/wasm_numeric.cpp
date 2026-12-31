// Floating-point instructions and the conversions between number types
// (WebAssembly core specification, "Numerics"). Relies on IEC 60559 float and
// double with the default rounding mode; do not build with -ffast-math.

#include "wasm_internal.hpp"

#include <cmath>
#include <concepts>
#include <limits>

namespace js {
namespace {

static_assert(std::numeric_limits<float>::is_iec559 &&
              std::numeric_limits<double>::is_iec559);

// Arithmetic may return any NaN; the canonical one keeps results reproducible.
template <std::floating_point F>
Value arithmetic(F value) {
    if (std::isnan(value)) value = std::numeric_limits<F>::quiet_NaN();
    if constexpr (std::same_as<F, float>) return Value::f32(value);
    else return Value::f64(value);
}

// min and max differ from std::fmin/fmax: a NaN operand wins, and -0 < +0.
template <std::floating_point F>
Value minimum(F x, F y, uint64_t x_bits, uint64_t y_bits, ValueType type) {
    if (std::isnan(x) || std::isnan(y)) return arithmetic(std::numeric_limits<F>::quiet_NaN());
    if (x < y) return {type, x_bits};
    if (y < x) return {type, y_bits};
    return {type, x_bits | y_bits}; // equal: only the signs of zeros can differ
}

template <std::floating_point F>
Value maximum(F x, F y, uint64_t x_bits, uint64_t y_bits, ValueType type) {
    if (std::isnan(x) || std::isnan(y)) return arithmetic(std::numeric_limits<F>::quiet_NaN());
    if (x > y) return {type, x_bits};
    if (y > x) return {type, y_bits};
    return {type, x_bits & y_bits};
}

// Truncation toward zero; empty when the value does not fit in Int (or is NaN).
template <std::integral Int>
std::optional<Int> truncate(double value) {
    constexpr int bits = std::numeric_limits<Int>::digits;
    const double limit = std::ldexp(1.0, bits); // first value above the range
    const double low = std::is_signed_v<Int> ? -limit : 0.0;
    const double whole = std::trunc(value);
    // NaN fails every comparison, so test for it separately from the range
    if (std::isnan(whole) || whole < low || whole >= limit) return std::nullopt;
    return static_cast<Int>(whole);
}

template <std::integral Int>
Int saturate(double value) {
    if (std::isnan(value)) return 0;
    if (const auto exact = truncate<Int>(value)) return *exact;
    return value < 0 ? std::numeric_limits<Int>::min() : std::numeric_limits<Int>::max();
}

template <std::integral Int>
Value integer(Int value) {
    if constexpr (sizeof(Int) == 4) return Value::i32(static_cast<uint32_t>(value));
    else return Value::i64(static_cast<uint64_t>(value));
}

template <std::integral Int>
std::optional<Value> trapping(double value) {
    const auto result = truncate<Int>(value);
    if (!result) return std::nullopt;
    return integer(*result);
}

template <std::floating_point F>
Value compare(uint8_t relation, F x, F y) {
    bool result = false;
    switch (relation) {
        case 0: result = x == y; break;
        case 1: result = x != y; break;
        case 2: result = x < y; break;
        case 3: result = x > y; break;
        case 4: result = x <= y; break;
        default: result = x >= y; break;
    }
    return Value::i32(result ? 1u : 0u);
}

// The operations are numbered the same way for f32 (from 0x8b) and f64 (from
// 0x99): abs neg ceil floor trunc nearest sqrt | add sub mul div min max
// copysign.
template <std::floating_point F>
Value float_arithmetic(uint8_t operation, const Value& a, const Value& b) {
    constexpr uint64_t sign = uint64_t{1} << (sizeof(F) * 8 - 1);
    const ValueType type = a.type;
    F x{};
    F y{};
    if constexpr (std::same_as<F, float>) {
        x = a.as_f32();
        y = b.as_f32();
    } else {
        x = a.as_f64();
        y = b.as_f64();
    }
    switch (operation) {
        // Sign operations act on the bits and keep NaN payloads.
        case 0: return {type, a.bits & ~sign};
        case 1: return {type, a.bits ^ sign};
        case 2: return arithmetic(std::ceil(x));
        case 3: return arithmetic(std::floor(x));
        case 4: return arithmetic(std::trunc(x));
        case 5: return arithmetic(std::nearbyint(x)); // ties to even
        case 6: return arithmetic(std::sqrt(x));
        case 7: return arithmetic(x + y);
        case 8: return arithmetic(x - y);
        case 9: return arithmetic(x * y);
        case 10: return arithmetic(x / y);
        case 11: return minimum(x, y, a.bits, b.bits, type);
        case 12: return maximum(x, y, a.bits, b.bits, type);
        default: return {type, (a.bits & ~sign) | (b.bits & sign)};
    }
}

} // namespace

std::optional<NumericShape> float_shape(uint8_t opcode) {
    using enum ValueType;
    if (opcode >= 0x5b && opcode <= 0x60) return NumericShape{F32, true};
    if (opcode >= 0x61 && opcode <= 0x66) return NumericShape{F64, true};
    if (opcode >= 0x8b && opcode <= 0x91) return NumericShape{F32, false};
    if (opcode >= 0x92 && opcode <= 0x98) return NumericShape{F32, true};
    if (opcode >= 0x99 && opcode <= 0x9f) return NumericShape{F64, false};
    if (opcode >= 0xa0 && opcode <= 0xa6) return NumericShape{F64, true};
    switch (opcode) {
        case 0xa8: case 0xa9: case 0xae: case 0xaf: case 0xbb: case 0xbc:
            return NumericShape{F32, false};
        case 0xaa: case 0xab: case 0xb0: case 0xb1: case 0xb6: case 0xbd:
            return NumericShape{F64, false};
        case 0xb2: case 0xb3: case 0xb7: case 0xb8: case 0xbe:
            return NumericShape{I32, false};
        case 0xb4: case 0xb5: case 0xb9: case 0xba: case 0xbf:
            return NumericShape{I64, false};
        default: return std::nullopt;
    }
}

std::optional<Value> float_operation(uint8_t opcode, const Value& a, const Value& b) {
    if (opcode >= 0x5b && opcode <= 0x60) return compare(opcode - 0x5b, a.as_f32(), b.as_f32());
    if (opcode >= 0x61 && opcode <= 0x66) return compare(opcode - 0x61, a.as_f64(), b.as_f64());
    if (opcode >= 0x8b && opcode <= 0x98) return float_arithmetic<float>(opcode - 0x8b, a, b);
    if (opcode >= 0x99 && opcode <= 0xa6) return float_arithmetic<double>(opcode - 0x99, a, b);

    const auto signed32 = static_cast<int32_t>(a.as_i32());
    const auto signed64 = static_cast<int64_t>(a.as_i64());
    switch (opcode) {
        case 0xa8: return trapping<int32_t>(a.as_f32());
        case 0xa9: return trapping<uint32_t>(a.as_f32());
        case 0xaa: return trapping<int32_t>(a.as_f64());
        case 0xab: return trapping<uint32_t>(a.as_f64());
        case 0xae: return trapping<int64_t>(a.as_f32());
        case 0xaf: return trapping<uint64_t>(a.as_f32());
        case 0xb0: return trapping<int64_t>(a.as_f64());
        case 0xb1: return trapping<uint64_t>(a.as_f64());
        case 0xb2: return Value::f32(static_cast<float>(signed32));
        case 0xb3: return Value::f32(static_cast<float>(a.as_i32()));
        case 0xb4: return Value::f32(static_cast<float>(signed64));
        case 0xb5: return Value::f32(static_cast<float>(a.as_i64()));
        case 0xb6: return arithmetic(static_cast<float>(a.as_f64()));
        case 0xb7: return Value::f64(static_cast<double>(signed32));
        case 0xb8: return Value::f64(static_cast<double>(a.as_i32()));
        case 0xb9: return Value::f64(static_cast<double>(signed64));
        case 0xba: return Value::f64(static_cast<double>(a.as_i64()));
        case 0xbb: return arithmetic(static_cast<double>(a.as_f32()));
        // Reinterpretations keep the bits and change only the type.
        case 0xbc: return Value{ValueType::I32, a.bits};
        case 0xbd: return Value{ValueType::I64, a.bits};
        case 0xbe: return Value{ValueType::F32, a.bits};
        case 0xbf: return Value{ValueType::F64, a.bits};
        default: return std::nullopt;
    }
}

Value saturating_truncation(uint32_t operation, const Value& value) {
    // 0..7: {i32, i64} x from {f32, f64} x {signed, unsigned}
    const double x = (operation & 2u) ? value.as_f64() : value.as_f32();
    const bool is_unsigned = (operation & 1u) != 0;
    if (operation < 4) {
        return is_unsigned ? integer(saturate<uint32_t>(x)) : integer(saturate<int32_t>(x));
    }
    return is_unsigned ? integer(saturate<uint64_t>(x)) : integer(saturate<int64_t>(x));
}

} // namespace js
