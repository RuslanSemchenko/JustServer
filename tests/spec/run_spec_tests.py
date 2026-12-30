#!/usr/bin/env python3
"""Convert the official .wast tests with wast2json (wabt) and run them.

usage: run_spec_tests.py <spec/test/core> <path to wasm_spec_runner>
"""
import json
import pathlib
import subprocess
import sys
import tempfile


def value(item):
    bits = item["value"]
    if bits.startswith("nan"):
        return f'{item["type"]}:{bits}'
    return f'{item["type"]}:{int(bits)}'


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    source, runner = pathlib.Path(sys.argv[1]), sys.argv[2]
    scalar = {"i32", "i64", "f32", "f64"}
    with tempfile.TemporaryDirectory() as work:
        lines, unconverted = [], []
        for wast in sorted(source.glob("*.wast")):
            out = pathlib.Path(work) / (wast.stem + ".json")
            if subprocess.run(["wast2json", str(wast), "-o", str(out)],
                              capture_output=True).returncode:
                unconverted.append(wast.name)
                continue
            named = False
            for command in json.loads(out.read_text())["commands"]:
                kind = command["type"]
                where = f'{wast.name}:{command["line"]}'
                if kind == "module":
                    named = False
                    lines.append(f'module {where} {work}/{command["filename"]}')
                elif kind in ("assert_invalid", "assert_malformed",
                              "assert_uninstantiable"):
                    if command.get("module_type", "binary") == "binary":
                        word = "uninstantiable" if "uninst" in kind else "invalid"
                        lines.append(f'{word} {where} {work}/{command["filename"]}')
                elif kind in ("assert_return", "assert_trap", "assert_exhaustion",
                              "action"):
                    action = command["action"]
                    expected = [] if kind != "assert_return" else command["expected"]
                    values = action.get("args", []) + expected
                    # Calls into an earlier, named module and reference or
                    # vector values are outside what the runner models.
                    if (action["type"] != "invoke" or "module" in action or named
                            or any(v["type"] not in scalar for v in values)):
                        continue
                    trap = kind in ("assert_trap", "assert_exhaustion")
                    name = "x" + action["field"].encode().hex()
                    args = [value(v) for v in action["args"]]
                    results = [value(v) for v in expected]
                    word = "trap" if trap else "invoke"
                    if kind == "action":
                        word = "action"  # only the side effect matters
                    lines.append(" ".join(
                        [word, where, name, str(len(args)),
                         *args, str(len(results)), *results]))
                elif kind == "register":
                    named = True
        script = pathlib.Path(work) / "commands.txt"
        script.write_text("\n".join(lines) + "\n")
        status = subprocess.run([runner, str(script)]).returncode
    print(f"files wast2json could not convert: {len(unconverted)} {unconverted}")
    sys.exit(status)


if __name__ == "__main__":
    main()
