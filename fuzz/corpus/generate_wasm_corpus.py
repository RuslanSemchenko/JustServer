#!/usr/bin/env python3
"""Generate the libFuzzer seed corpus for fuzz_wasm.

The interpreter only reaches its interesting code paths once a module passes
the header and section checks, so the fuzzer needs structurally valid seeds to
start from. Every module below is written by hand (no toolchain dependency).

Usage: python3 fuzz/corpus/generate_wasm_corpus.py [output_dir]
Default output dir: fuzz/corpus/wasm
"""

import os
import sys

MAGIC = b"\x00asm"
VERSION = b"\x01\x00\x00\x00"


def leb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def sleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        done = (value == 0 and not byte & 0x40) or (value == -1 and byte & 0x40)
        out.append(byte if done else byte | 0x80)
        if done:
            return bytes(out)


def vec(items) -> bytes:
    return leb(len(items)) + b"".join(items)


def section(sid: int, payload: bytes) -> bytes:
    return bytes([sid]) + leb(len(payload)) + payload


def name(text: str) -> bytes:
    raw = text.encode()
    return leb(len(raw)) + raw


def module(*sections: bytes) -> bytes:
    return MAGIC + VERSION + b"".join(sections)


# Section ids
TYPE, IMPORT, FUNC, TABLE, MEMORY, GLOBAL, EXPORT, START, ELEM, CODE, DATA = (
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11
)

I32, I64, F32, F64 = 0x7F, 0x7E, 0x7D, 0x7C
END = b"\x0B"

# () -> i32
TYPE_VOID_I32 = b"\x60\x00\x01" + bytes([I32])
# (i32, i32) -> ()
TYPE_I32I32_VOID = b"\x60\x02" + bytes([I32, I32]) + b"\x00"


def body(code: bytes, locals_decl: bytes = b"\x00") -> bytes:
    inner = locals_decl + code + END
    return leb(len(inner)) + inner


def seeds():
    out = {}

    # 1. Header only: the smallest module the loader must accept or reject
    #    without touching uninitialised state.
    out["empty.wasm"] = module()

    # 2. Single exported hook returning a constant.
    out["const.wasm"] = module(
        section(TYPE, vec([TYPE_VOID_I32])),
        section(FUNC, vec([leb(0)])),
        section(EXPORT, vec([name("on_request") + b"\x00" + leb(0)])),
        section(CODE, vec([body(b"\x41" + sleb(42))])),
    )

    # 3. Memory + data segment + i32.load/i32.store: linear memory bounds.
    out["memory.wasm"] = module(
        section(TYPE, vec([TYPE_VOID_I32])),
        section(FUNC, vec([leb(0)])),
        section(MEMORY, vec([b"\x00" + leb(1)])),
        section(EXPORT, vec([
            name("memory") + b"\x02" + leb(0),
            name("on_request") + b"\x00" + leb(0),
        ])),
        section(CODE, vec([body(
            b"\x41" + sleb(0) +            # i32.const 0
            b"\x41" + sleb(0x41424344) +   # i32.const value
            b"\x36\x02" + leb(0) +         # i32.store align=2 offset=0
            b"\x41" + sleb(0) +            # i32.const 0
            b"\x28\x02" + leb(0)           # i32.load align=2 offset=0
        )])),
        section(DATA, vec([b"\x00" + b"\x41" + sleb(0) + END + leb(4) + b"seed"])),
    )

    # 4. Load with a huge static offset: must be rejected, not wrapped.
    out["memory_offset_overflow.wasm"] = module(
        section(TYPE, vec([TYPE_VOID_I32])),
        section(FUNC, vec([leb(0)])),
        section(MEMORY, vec([b"\x00" + leb(1)])),
        section(EXPORT, vec([name("on_request") + b"\x00" + leb(0)])),
        section(CODE, vec([body(
            b"\x41" + sleb(-1) +                 # i32.const 0xFFFFFFFF
            b"\x28\x02" + leb(0xFFFFFFF0)        # i32.load with giant offset
        )])),
    )

    # 5. Trap arithmetic: div by zero, INT_MIN / -1, oversized shift.
    out["arith_traps.wasm"] = module(
        section(TYPE, vec([TYPE_VOID_I32])),
        section(FUNC, vec([leb(0)])),
        section(EXPORT, vec([name("on_request") + b"\x00" + leb(0)])),
        section(CODE, vec([body(
            b"\x41" + sleb(-2147483648) +
            b"\x41" + sleb(-1) +
            b"\x6D" +                            # i32.div_s
            b"\x41" + sleb(255) +
            b"\x74" +                            # i32.shl (shift >= 32 pattern)
            b"\x41" + sleb(0) +
            b"\x6E"                              # i32.div_u by zero
        )])),
    )

    # 6. Float -> int conversion of NaN / out-of-range (classic UB source).
    out["float_convert.wasm"] = module(
        section(TYPE, vec([TYPE_VOID_I32])),
        section(FUNC, vec([leb(0)])),
        section(EXPORT, vec([name("on_request") + b"\x00" + leb(0)])),
        section(CODE, vec([body(
            b"\x44" + b"\x00\x00\x00\x00\x00\x00\xF8\x7F" +  # f64.const NaN
            b"\xAA" +                                        # i32.trunc_f64_s
            b"\x43" + b"\x00\x00\x80\x7F" +                  # f32.const +inf
            b"\xA8" +                                        # i32.trunc_f32_s
            b"\x6A"                                          # i32.add
        )])),
    )

    # 7. Infinite loop: the execution timeout must stop it.
    out["infinite_loop.wasm"] = module(
        section(TYPE, vec([TYPE_VOID_I32])),
        section(FUNC, vec([leb(0)])),
        section(EXPORT, vec([name("on_request") + b"\x00" + leb(0)])),
        section(CODE, vec([body(
            b"\x03\x40" +        # loop (void)
            b"\x0C" + leb(0) +   # br 0
            END +
            b"\x41" + sleb(0)
        )])),
    )

    # 8. Unbounded recursion: call-depth limit.
    out["recursion.wasm"] = module(
        section(TYPE, vec([TYPE_VOID_I32])),
        section(FUNC, vec([leb(0)])),
        section(EXPORT, vec([name("on_request") + b"\x00" + leb(0)])),
        section(CODE, vec([body(b"\x10" + leb(0))])),
    )

    # 9. Host import + call: the guest -> host boundary with a string that
    #    points into linear memory.
    out["host_import.wasm"] = module(
        section(TYPE, vec([TYPE_VOID_I32, TYPE_I32I32_VOID])),
        section(IMPORT, vec([
            name("env") + name("log_info") + b"\x00" + leb(1),
        ])),
        section(FUNC, vec([leb(0)])),
        section(MEMORY, vec([b"\x00" + leb(1)])),
        section(EXPORT, vec([name("on_request") + b"\x00" + leb(1)])),
        section(CODE, vec([body(
            b"\x41" + sleb(0) +         # ptr
            b"\x41" + sleb(4) +         # len
            b"\x10" + leb(0) +          # call log_info
            b"\x41" + sleb(0)
        )])),
        section(DATA, vec([b"\x00" + b"\x41" + sleb(0) + END + leb(4) + b"seed"])),
    )

    # 10. Host import asked to read a huge string: the host-string limit and
    #     the fail-closed error path.
    out["host_import_huge.wasm"] = module(
        section(TYPE, vec([TYPE_VOID_I32, TYPE_I32I32_VOID])),
        section(IMPORT, vec([
            name("env") + name("set_response_body") + b"\x00" + leb(1),
        ])),
        section(FUNC, vec([leb(0)])),
        section(MEMORY, vec([b"\x00" + leb(1)])),
        section(EXPORT, vec([name("on_request") + b"\x00" + leb(1)])),
        section(CODE, vec([body(
            b"\x41" + sleb(0) +
            b"\x41" + sleb(-1) +        # len = 0xFFFFFFFF
            b"\x10" + leb(0) +
            b"\x41" + sleb(0)
        )])),
    )

    # 11. br_table with a selector far beyond the label count.
    out["brtable.wasm"] = module(
        section(TYPE, vec([TYPE_VOID_I32])),
        section(FUNC, vec([leb(0)])),
        section(EXPORT, vec([name("on_request") + b"\x00" + leb(0)])),
        section(CODE, vec([body(
            b"\x02\x40" +                       # block (void)
            b"\x41" + sleb(0x7FFFFFFF) +        # i32.const selector
            b"\x0E" + vec([leb(0)]) + leb(0) +  # br_table [0] default 0
            END +
            b"\x41" + sleb(0)
        )])),
    )

    # 12. Oversized memory request: must be capped by max_memory_bytes.
    out["memory_grow.wasm"] = module(
        section(TYPE, vec([TYPE_VOID_I32])),
        section(FUNC, vec([leb(0)])),
        section(MEMORY, vec([b"\x00" + leb(1)])),
        section(EXPORT, vec([name("on_request") + b"\x00" + leb(0)])),
        section(CODE, vec([body(
            b"\x41" + sleb(65535) +   # i32.const pages
            b"\x40\x00"               # memory.grow
        )])),
    )

    # 13. Section with a length larger than the module: truncation handling.
    out["truncated_section.wasm"] = MAGIC + VERSION + bytes([TYPE]) + leb(0xFFFF) + b"\x01"

    # 14. Declared vector count far larger than the available bytes.
    out["huge_vec_count.wasm"] = module(
        section(TYPE, leb(0xFFFFFFF) + b"\x60\x00\x00"),
    )

    return out


def main() -> int:
    out_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "wasm")
    os.makedirs(out_dir, exist_ok=True)
    for filename, payload in seeds().items():
        with open(os.path.join(out_dir, filename), "wb") as handle:
            handle.write(payload)
    print(f"wrote {len(seeds())} seeds to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
