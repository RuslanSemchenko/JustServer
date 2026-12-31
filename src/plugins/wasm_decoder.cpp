#include "wasm_internal.hpp"

#include <algorithm>
#include <new>
#include <utility>

namespace js {
namespace {

bool read_value_type(Reader& reader, ValueType& type) {
    uint8_t raw = 0;
    if (!reader.byte(raw)) return false;
    switch (raw) {
        case 0x7f: type = ValueType::I32; return true;
        case 0x7e: type = ValueType::I64; return true;
        case 0x7d: type = ValueType::F32; return true;
        case 0x7c: type = ValueType::F64; return true;
        default: return false;
    }
}

bool read_limits(Reader& reader, uint32_t& minimum, uint32_t& maximum, bool& has_maximum) {
    uint8_t flags = 0;
    if (!reader.byte(flags) || flags > 1 || !reader.u32(minimum)) return false;
    has_maximum = (flags & 1) != 0;
    maximum = std::numeric_limits<uint32_t>::max();
    return !has_maximum || (reader.u32(maximum) && maximum >= minimum);
}

bool skip_instruction_immediate(Reader& reader, uint8_t opcode) {
    uint32_t ignored = 0;
    int64_t signed_ignored = 0;
    switch (opcode) {
        case 0x0c: case 0x0d: case 0x10:
        case 0x20: case 0x21: case 0x22:
        case 0x23: case 0x24:
            return reader.u32(ignored);
        case 0x3f: case 0x40:
            return reader.zero();
        case 0x0e: {
            uint32_t count = 0;
            if (!reader.u32(count) || count > MAX_FUNCTIONS) return false;
            for (uint32_t i = 0; i <= count; ++i) {
                if (!reader.u32(ignored)) return false;
            }
            return true;
        }
        case 0x11: // call_indirect (typeidx, tableidx)
        case 0x28: case 0x29: case 0x2a: case 0x2b:
        case 0x2c: case 0x2d: case 0x2e: case 0x2f:
        case 0x30: case 0x31: case 0x32: case 0x33:
        case 0x34: case 0x35:
        case 0x36: case 0x37: case 0x38: case 0x39:
        case 0x3a: case 0x3b: case 0x3c: case 0x3d: case 0x3e:
            if (!reader.u32(ignored)) return false;
            return reader.u32(ignored);
        case 0x41: case 0x42:
            return reader.s64(signed_ignored, opcode == 0x41 ? 5 : 10);
        case 0x43: {
            std::span<const uint8_t> bytes;
            return reader.bytes(4, bytes);
        }
        case 0x44: {
            std::span<const uint8_t> bytes;
            return reader.bytes(8, bytes);
        }
        // Opcodes without an immediate that the interpreter implements.
        case 0x00: case 0x01: case 0x0f: case 0x1a: case 0x1b:
        case 0xa7: case 0xac: case 0xad:
        case 0xc0: case 0xc1: case 0xc2: case 0xc3: case 0xc4:
            return true;
        case 0xfc: { // saturating truncation (0..7), memory.copy (10), memory.fill (11)
            if (!reader.u32(ignored)) return false;
            if (ignored <= 7) return true;
            if (ignored != 10 && ignored != 11) return false;
            uint8_t memory_index = 0;
            const int count = ignored == 10 ? 2 : 1;
            for (int i = 0; i < count; ++i) {
                if (!reader.byte(memory_index) || memory_index != 0) return false;
            }
            return true;
        }
        default:
            // Numeric opcodes 0x45..0xbf carry no immediate either. Everything
            // else (reference types, the 0xfc prefix, table opcodes, ...) is
            // unknown here: accepting it would make the scanner resynchronise
            // in the middle of an instruction and produce bogus jump targets,
            // so the module is rejected instead.
            return opcode >= 0x45 && opcode <= 0xbf;
    }
}

bool find_control_targets(const std::vector<uint8_t>& code,
                          std::vector<size_t>& matching,
                          std::vector<size_t>& alternate,
                          const std::vector<FunctionType>& types,
                          std::string& error) {
    matching.assign(code.size(), code.size());
    alternate.assign(code.size(), code.size());
    Reader reader(code);
    std::vector<size_t> controls;
    std::vector<bool> has_else;
    std::vector<BlockType> signatures;
    while (!reader.empty()) {
        size_t at = reader.position();
        uint8_t opcode = 0;
        if (!reader.byte(opcode)) return false;
        if (opcode == 0x02 || opcode == 0x03 || opcode == 0x04) {
            BlockType block_type;
            if (!read_block_type(reader, types, block_type)) {
                error = "unsupported or malformed block type";
                return false;
            }
            controls.push_back(at);
            signatures.push_back(block_type);
            if (controls.size() > MAX_CONTROL_DEPTH) {
                error = "maximum structured-control depth exceeded";
                return false;
            }
            has_else.push_back(false);
        } else if (opcode == 0x05) {
            if (controls.empty() || has_else.back()) {
                error = "unexpected else opcode";
                return false;
            }
            has_else.back() = true;
            alternate[controls.back()] = at;
        } else if (opcode == 0x0b) {
            if (controls.empty()) {
                if (!reader.empty()) {
                    error = "instructions after function end";
                    return false;
                }
                matching[at] = at;
                continue;
            }
            auto start = controls.back();
            // An if without else passes its params through as the results
            // of the implicit empty else branch, so both must match.
            if (code[start] == 0x04 && !has_else.back() &&
                !std::equal(signatures.back().params.begin(), signatures.back().params.end(),
                            signatures.back().results.begin(),
                            signatures.back().results.end())) {
                error = "if without else must have matching params and results";
                return false;
            }
            controls.pop_back();
            has_else.pop_back();
            signatures.pop_back();
            matching[start] = at;
            if (alternate[start] != code.size()) matching[alternate[start]] = at;
        } else if (!skip_instruction_immediate(reader, opcode)) {
            error = "unsupported or malformed instruction";
            return false;
        }
    }
    if (!controls.empty()) {
        error = "unterminated control block";
        return false;
    }
    return true;
}
} // namespace

bool WasmInterpreter::Impl::load(std::span<const uint8_t> bytes) {
    reset();
    if (bytes.size() > MAX_MODULE_SIZE) {
        fail("WebAssembly module exceeds the 64 MiB input limit");
        return false;
    }
    if (bytes.size() < 8 || bytes[0] != 0x00 || bytes[1] != 0x61 ||
        bytes[2] != 0x73 || bytes[3] != 0x6d ||
        bytes[4] != 0x01 || bytes[5] != 0x00 ||
        bytes[6] != 0x00 || bytes[7] != 0x00) {
        fail("invalid WebAssembly magic or unsupported version");
        return false;
    }

    Reader reader(bytes.subspan(8));
    uint8_t previous_section = 0;
    std::optional<uint32_t> data_count;
    uint32_t data_segments = 0;
    while (!reader.empty()) {
        uint8_t section_id = 0;
        uint32_t section_size = 0;
        std::span<const uint8_t> payload;
        if (!reader.byte(section_id) || !reader.u32(section_size) ||
            !reader.bytes(section_size, payload)) {
            fail("truncated section header or payload");
            return false;
        }
        if (section_id == 0) {
            Reader custom(payload);
            std::string name;
            if (!custom.string(name)) {
                fail("malformed custom section name");
                return false;
            }
            continue;
        }
        // The data count section (12) sits between element (9) and code (10).
        const uint8_t rank = section_id == 12 ? 19
                             : static_cast<uint8_t>(section_id * 2);
        if (section_id > 12 || rank <= previous_section) {
            fail("invalid, duplicate, or unsupported section ordering");
            return false;
        }
        previous_section = rank;
        Reader section(payload);
        uint32_t count = 0;
        switch (section_id) {
            case 1: {
                if (!section.u32(count) || count > MAX_FUNCTIONS) {
                    fail("invalid type section size");
                    return false;
                }
                uint64_t total_values = 0;
                for (uint32_t i = 0; i < count; ++i) {
                    uint8_t form = 0;
                    uint32_t n = 0;
                    FunctionType type;
                    if (!section.byte(form) || form != 0x60 ||
                        !section.u32(n) || n > MAX_TYPE_VALUES ||
                        total_values + n > MAX_TYPE_VALUES) {
                        fail("invalid function type");
                        return false;
                    }
                    for (uint32_t j = 0; j < n; ++j) {
                        ValueType value_type;
                        if (!read_value_type(section, value_type)) {
                            fail("unsupported parameter type");
                            return false;
                        }
                        type.params.push_back(value_type);
                    }
                    total_values += n;
                    if (!section.u32(n) || n > MAX_FUNCTION_RESULTS) {
                        fail("function type exceeds the result count limit");
                        return false;
                    }
                    total_values += n;
                    if (total_values > MAX_TYPE_VALUES) {
                        fail("type section exceeds the value count limit");
                        return false;
                    }
                    for (uint32_t j = 0; j < n; ++j) {
                        ValueType value_type;
                        if (!read_value_type(section, value_type)) {
                            fail("unsupported result type");
                            return false;
                        }
                        type.results.push_back(value_type);
                    }
                    types.push_back(std::move(type));
                }
                break;
            }
            case 2:
                if (!section.u32(count) || count > MAX_FUNCTIONS) {
                    fail("invalid import section size");
                    return false;
                }
                for (uint32_t i = 0; i < count; ++i) {
                    Import import;
                    uint8_t kind = 0;
                    if (!section.string(import.module) || !section.string(import.name) ||
                        !section.byte(kind) || kind != 0 ||
                        !section.u32(import.type_index) || import.type_index >= types.size()) {
                        fail("only function imports with valid types are supported");
                        return false;
                    }
                    if ((import.module != "env" && import.module != "justserver") ||
                        !supported_host_import(import.name)) {
                        fail("unsupported host import: " + import.module + "." + import.name);
                        return false;
                    }
                    if (!valid_host_import_type(import.name, types[import.type_index])) {
                        fail("invalid function signature for host import: " + import.name);
                        return false;
                    }
                    imports.push_back(std::move(import));
                }
                break;
            case 3:
                if (!section.u32(count) || count > MAX_FUNCTIONS) {
                    fail("invalid function section size");
                    return false;
                }
                for (uint32_t i = 0; i < count; ++i) {
                    uint32_t type_index = 0;
                    if (!section.u32(type_index) || type_index >= types.size()) {
                        fail("function references an invalid type");
                        return false;
                    }
                    function_types.push_back(type_index);
                }
                break;
            case 4: {
                uint8_t element_type = 0;
                uint32_t minimum = 0;
                uint32_t maximum = 0;
                bool has_maximum = false;
                if (!section.u32(count) || count > 1) {
                    fail("at most one table is supported");
                    return false;
                }
                if (count == 1) {
                    if (!section.byte(element_type) || element_type != 0x70 ||
                        !read_limits(section, minimum, maximum, has_maximum) ||
                        minimum > MAX_TABLE_ELEMENTS) {
                        fail("invalid or too large table");
                        return false;
                    }
                    has_table = true;
                    table.resize(minimum);
                }
                break;
            }
            case 6:
                if (!section.u32(count) || count > MAX_FUNCTIONS) {
                    fail("invalid global section size");
                    return false;
                }
                for (uint32_t i = 0; i < count; ++i) {
                    Global global;
                    uint8_t mutability = 0;
                    uint8_t opcode = 0;
                    uint8_t end = 0;
                    int64_t constant = 0;
                    std::span<const uint8_t> raw;
                    if (!read_value_type(section, global.value.type)) {
                        fail("unsupported global type");
                        return false;
                    }
                    if (!section.byte(mutability) || mutability > 1 ||
                        !section.byte(opcode)) {
                        fail("invalid global");
                        return false;
                    }
                    bool ok = false;
                    switch (global.value.type) {
                        case ValueType::I32:
                            ok = opcode == 0x41 && section.s64(constant, 5);
                            global.value.bits = static_cast<uint32_t>(constant);
                            break;
                        case ValueType::I64:
                            ok = opcode == 0x42 && section.s64(constant, 10);
                            global.value.bits = static_cast<uint64_t>(constant);
                            break;
                        case ValueType::F32:
                        case ValueType::F64: {
                            const bool wide = global.value.type == ValueType::F64;
                            ok = opcode == (wide ? 0x44 : 0x43) &&
                                 section.bytes(wide ? 8 : 4, raw);
                            for (size_t b = 0; ok && b < raw.size(); ++b) {
                                global.value.bits |= static_cast<uint64_t>(raw[b]) << (8 * b);
                            }
                            break;
                        }
                    }
                    if (!ok || !section.byte(end) || end != 0x0b) {
                        fail("unsupported global initializer");
                        return false;
                    }
                    global.is_mutable = mutability == 1;
                    globals.push_back(global);
                }
                break;
            case 9:
                if (!section.u32(count) || count > MAX_FUNCTIONS) {
                    fail("invalid element section size");
                    return false;
                }
                for (uint32_t i = 0; i < count; ++i) {
                    uint32_t mode = 0;
                    uint32_t length = 0;
                    uint8_t opcode = 0;
                    uint8_t end = 0;
                    int64_t offset = 0;
                    if (!section.u32(mode)) {
                        fail("truncated element segment");
                        return false;
                    }
                    if (mode != 0) {
                        fail("unsupported element segment kind");
                        return false;
                    }
                    if (!has_table ||
                        !section.byte(opcode) || opcode != 0x41 ||
                        !section.s64(offset, 5) || offset < 0 ||
                        !section.byte(end) || end != 0x0b || !section.u32(length) ||
                        static_cast<uint64_t>(offset) + length > table.size()) {
                        fail("invalid or out-of-bounds element segment");
                        return false;
                    }
                    for (uint32_t j = 0; j < length; ++j) {
                        uint32_t function = 0;
                        if (!section.u32(function) ||
                            function >= imports.size() + function_types.size()) {
                            fail("element references an invalid function");
                            return false;
                        }
                        table[static_cast<size_t>(offset) + j] = function;
                    }
                }
                break;
            case 12:
                if (!section.u32(count)) {
                    fail("invalid data count section");
                    return false;
                }
                data_count = count;
                break;
            case 5: {
                if (!section.u32(count) || count > 1) {
                    fail("at most one linear memory is supported");
                    return false;
                }
                if (count == 1) {
                    uint32_t minimum = 0;
                    uint32_t maximum = 0;
                    bool has_maximum = false;
                    if (!read_limits(section, minimum, maximum, has_maximum) ||
                        minimum > memory_max_pages ||
                        (has_maximum && maximum > MAX_WASM32_PAGES)) {
                        fail("linear memory exceeds configured limit or has invalid bounds");
                        return false;
                    }
                    has_memory = true;
                    if (has_maximum) memory_max_pages = std::min(maximum, memory_max_pages);
                    try {
                        memory.resize(static_cast<size_t>(minimum) * WASM_PAGE_SIZE);
                    } catch (const std::bad_alloc&) {
                        fail("failed to allocate the requested linear memory");
                        return false;
                    }
                }
                break;
            }
            case 7:
                if (!section.u32(count) || count > MAX_FUNCTIONS) {
                    fail("invalid export section size");
                    return false;
                }
                for (uint32_t i = 0; i < count; ++i) {
                    std::string name;
                    Export value;
                    if (!section.string(name) || !section.byte(value.kind) ||
                        !section.u32(value.index) || !exports.emplace(name, value).second) {
                        fail("invalid or duplicate export");
                        return false;
                    }
                }
                break;
            case 10: {
                if (!section.u32(count) || count != function_types.size()) {
                    fail("code/function section size mismatch");
                    return false;
                }
                uint64_t total_locals = 0;
                for (uint32_t i = 0; i < count; ++i) {
                    uint32_t body_size = 0;
                    std::span<const uint8_t> raw_body;
                    if (!section.u32(body_size) || !section.bytes(body_size, raw_body)) {
                        fail("truncated function body");
                        return false;
                    }
                    Reader body_reader(raw_body);
                    uint32_t local_groups = 0;
                    FunctionBody body;
                    if (!body_reader.u32(local_groups) || local_groups > MAX_LOCALS) {
                        fail("invalid local declarations");
                        return false;
                    }
                    for (uint32_t group = 0; group < local_groups; ++group) {
                        uint32_t local_count = 0;
                        ValueType type;
                        if (!body_reader.u32(local_count) ||
                            body.locals.size() + local_count > MAX_LOCALS ||
                            total_locals + local_count > MAX_TYPE_VALUES ||
                            !read_value_type(body_reader, type)) {
                            fail("invalid local declaration");
                            return false;
                        }
                        body.locals.insert(body.locals.end(), local_count, type);
                        total_locals += local_count;
                    }
                    std::span<const uint8_t> code;
                    if (!body_reader.bytes(body_reader.remaining(), code) || code.empty() ||
                        code.back() != 0x0b) {
                        fail("function body lacks end opcode");
                        return false;
                    }
                    body.code.assign(code.begin(), code.end());
                    if (!find_control_targets(body.code, body.matching,
                                              body.alternate, types, error)) {
                        return false;
                    }
                    bodies.push_back(std::move(body));
                }
                break;
            }
            case 11:
                if (!section.u32(count) || count > MAX_FUNCTIONS) {
                    fail("invalid data section size");
                    return false;
                }
                data_segments = count;
                for (uint32_t i = 0; i < count; ++i) {
                    uint32_t mode = 0;
                    if (!section.u32(mode) || mode != 0 || !has_memory) {
                        fail("only active data segments for memory zero are supported");
                        return false;
                    }
                    uint8_t opcode = 0;
                    int64_t offset = 0;
                    uint32_t length = 0;
                    std::span<const uint8_t> data;
                    if (!section.byte(opcode) || opcode != 0x41 ||
                        !section.s64(offset, 5) || offset < 0 ||
                        !section.byte(opcode) || opcode != 0x0b ||
                        !section.u32(length) || !section.bytes(length, data) ||
                        static_cast<uint64_t>(offset) + length > memory.size()) {
                        fail("invalid or out-of-bounds data segment");
                        return false;
                    }
                    std::ranges::copy(data,
                              memory.begin() + static_cast<decltype(memory)::difference_type>(offset));
                }
                break;
            default:
                fail("module uses an unsupported WebAssembly section");
                return false;
        }
        if (!section.empty()) {
            fail("trailing bytes in section");
            return false;
        }
    }

    if (data_count.has_value() && *data_count != data_segments) {
        fail("data count and data section disagree");
        return false;
    }
    if (bodies.size() != function_types.size()) {
        fail("module is missing function bodies");
        return false;
    }
    for (const auto& [name, exp] : exports) {
        if ((exp.kind == 0 && exp.index >= imports.size() + function_types.size()) ||
            (exp.kind == 2 && (!has_memory || exp.index != 0)) ||
            (exp.kind == 1 && (!has_table || exp.index != 0)) ||
            (exp.kind == 3 && exp.index >= globals.size()) ||
            exp.kind > 3) {
            fail("export references an unsupported or invalid item: " + name);
            return false;
        }
    }
    if (!validate()) return false;
    initial_memory = memory;
    initial_globals = globals;
    module_loaded = true;
    return true;
}

} // namespace js
