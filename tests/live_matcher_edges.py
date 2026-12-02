"""Replay current Python matcher edges in standalone Rust.

Run from the root with an interpreter that can import the built extension:
    .venv/bin/python tests/live_matcher_edges.py [NATIVE_TEST ...]

The original differential tests run with Python dispatch forced; their
explicit Rust probes still run. The standalone tests then compare current
Python outcomes on the same input keys, with no extension linked into them.
"""

import argparse
import ast
from functools import lru_cache
import inspect
import os
from pathlib import Path
import subprocess
import tempfile

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = {
    "native_matcher_edges": "matcher-edges.txt",
    "native_matcher_extended": "matcher-edges-extended.txt",
}
REFERENCE_OVERRIDES = {
    "test_frame_word_const_edges": "disasm.frame_word_const_py",
    "test_real_const_triple_edges": "disasm._real_const_triple_py",
}


def mixed_arg_kind_controls(capture, bound):
    """Recheck the fixture's kinds-only misses with matching return widths."""
    arguments = bound.arguments
    insns = arguments["insns"]
    # The original test uses six bytes for both misses. Matching the return
    # widths isolates the all-chain/all-plain rejection from the arity check.
    width = {8: 4, 3: 2}.get(len(insns))
    if width is not None and arguments["index"] == 0 and list(arguments["ret_bytes"].values()) == [6]:
        target, = arguments["ret_bytes"]
        amended = dict(arguments, ret_bytes={target: width})
        capture(**amended)


@lru_cache(maxsize=None)
def source_tests(module):
    tree = ast.parse((ROOT / "tests" / f"{module}.py").read_text())
    return {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}


def reference(module, test):
    if test in REFERENCE_OVERRIDES:
        return REFERENCE_OVERRIDES[test].split(".")
    refs = {
        (node.func.value.id, node.func.attr)
        for node in ast.walk(source_tests(module)[test])
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id in ("disasm", "_unit_mod", "_reconstruct_mod")
    }
    if len(refs) != 1:
        raise ValueError(f"{module}::{test}: ambiguous Python reference: {sorted(refs)}")
    return refs.pop()


def fixture_groups(filename):
    data = (ROOT / "tests" / "fixtures" / filename).read_text()
    for group in data.split("\n@")[1:]:
        header, windows = group.split("\n", 1)
        name, count = header.split()
        yield name, int(count), windows.rstrip("\n")


def encode(value):
    kind = type(value)
    if value is None:
        return "null"
    if kind is bool:
        return str(value).lower()
    if kind is int:
        return str(value)
    if kind is str:
        return f"s{len(value.encode('utf-8'))}:{value}"
    if kind is bytes:
        return "b:" + value.hex()
    if kind is tuple:
        return "(" + ",".join(map(encode, value)) + ")"
    if kind is list:
        return "[" + ",".join(map(encode, value)) + "]"
    raise TypeError(f"cannot encode matcher result {kind}")


def row(insn):
    far = "-" if insn.far_call is None else ":".join(map(str, insn.far_call))
    return "\t".join(map(str, (
        insn.addr, insn.raw.hex(), insn.mnemonic, insn.op_str,
        str(insn.reloc).lower(), "-" if insn.branch_target is None else insn.branch_target,
        far, insn.id,
    )))


def field(name, value):
    if value is None:
        return "" if name == "declined" else "-"
    if type(value) is bool:
        return str(value).lower()
    if type(value) in (str, int):
        return str(value)
    if type(value) is set:
        return " ".join(map(str, sorted(value)))
    if type(value) is dict:
        entries = []
        for key, item in sorted(value.items()):
            if isinstance(item, dict):
                entries.extend(f"{key}:{offset}:{symbol}" for offset, symbol in sorted(item.items()))
            elif isinstance(item, tuple):
                segment, unit = item
                entries.append(f"{key}:{segment}:{unit}")
            else:
                entries.append(f"{key}:{getattr(item, 'name', item)}")
        return " ".join(entries)
    raise TypeError(f"cannot encode matcher argument {name}: {type(value)}")


def call_key(arguments, single):
    args = iter(arguments.items())
    _, first = next(args)
    if single:
        window, pos = (row(first),), 0
    else:
        window = tuple(map(row, first))
        _, pos = next(args)
    fields = [field(k, v) for k, v in args]
    return window, str(pos), "|".join(fields) if fields else "-"


class Recorder:
    def __init__(self, names):
        self.names = names
        self.calls = {}
        self.single = set()
        self.passed = set()

    @pytest.hookimpl(wrapper=True)
    def pytest_pyfunc_call(self, pyfuncitem):
        module = pyfuncitem.module
        name = self.names[module.__name__, pyfuncitem.name]
        source, attr = reference(module.__name__, pyfuncitem.name)
        source = getattr(module, source)
        original = getattr(source, attr)
        signature = inspect.signature(original)
        calls = self.calls[name] = {}
        active = False

        def capture(*args, **kwargs):
            nonlocal active
            if active:
                return original(*args, **kwargs)
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            single = isinstance(next(iter(bound.arguments.values())), module.disasm.Insn)
            if single:
                self.single.add(name)
            key = call_key(bound.arguments, single)
            active = True
            try:
                result = original(*args, **kwargs)
            except (IndexError, OverflowError, ValueError) as err:
                record(key, ("raises", type(err).__name__))
                raise
            finally:
                active = False
            # The native val_store adapter exposes the destination and length.
            value = (result[0], len(result[1])) if name == "val_store_edges" and result is not None else result
            fresh = key not in calls
            record(key, ("ok", encode(value)))
            if fresh and name == "m1_str_mixed_arg_call_edges":
                mixed_arg_kind_controls(capture, bound)
            return result

        def record(key, result):
            assert calls.setdefault(key, result) == result, (name, key, result)

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(source, attr, capture)
            return (yield)

    def pytest_runtest_logreport(self, report):
        if report.when == "call" and report.passed and not hasattr(report, "wasxfail"):
            self.passed.add(report.nodeid)


def live_group(name, count, windows, calls, single):
    output = [f"@{name} {count}"]
    seen = set()
    checked = 0
    raises = {}
    for window in windows.removeprefix("%").split("\n%"):
        length, *rows = window.split("\n")
        insns = tuple(rows[:int(length)])
        output.extend((f"%{length}", *insns))
        for line in rows[int(length):]:
            pos, config, static = line.split("\t", 2)
            key = ((insns[int(pos)],), "0", config) if single else (insns, pos, config)
            if key not in calls:
                raise ValueError(f"{name}: no live Python outcome for {key!r}")
            kind, value = calls[key]
            if kind == "raises":
                if static != "panic" and not static.startswith("panic: "):
                    raise ValueError(f"{name}: Python unexpectedly raised {value} for {key!r}")
                raises[value] = raises.get(value, 0) + 1
                value = static
            elif static == "panic" or static.startswith("panic: "):
                raise ValueError(f"{name}: Python no longer raises for {key!r}")
            if any(c in value for c in "\t\r\n"):
                raise ValueError(f"{name}: result is not a single fixture field: {value!r}")
            output.append(f"{pos}\t{config}\t{value}")
            seen.add(key)
            checked += 1
    if extra := calls.keys() - seen:
        raise ValueError(f"{name}: {len(extra)} live inputs missing from fixture; example: {next(iter(extra))!r}")
    if checked != count:
        raise ValueError(f"{name}: expected {count} inputs, got {checked}")
    detail = f", exception/panic pairs {raises}" if raises else ""
    print(f"{name}: {count} input keys{detail}", flush=True)
    return "\n".join(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="list available native test names")
    parser.add_argument("cases", nargs="*", help="native test names (default: all)")
    args = parser.parse_args()
    groups = {
        name: (target, count, windows)
        for target, fixture in FIXTURES.items()
        for name, count, windows in fixture_groups(fixture)
    }
    if args.list:
        print("\n".join(groups))
        return
    selected = args.cases or list(groups)
    unknown = set(selected) - groups.keys()
    if unknown:
        parser.error(f"unknown native tests: {', '.join(sorted(unknown))}")
    names = {
        ("test_accel_m1" if name.startswith("m1_") else "test_s1a_lib",
         "test_" + name.removeprefix("m1_")): name
        for name in selected
    }
    nodes = [f"tests/{module}.py::{test}" for module, test in names]
    recorder = Recorder(names)
    # Set before the reference modules are imported; keep direct probes available.
    os.environ["TPDECOMP_RUST"] = "0"
    result = pytest.main(["-v", "-m", "", *nodes], plugins=[recorder])
    if result:
        raise SystemExit(result)
    if missing := set(nodes) - recorder.passed:
        raise SystemExit(f"Python original tests did not pass: {', '.join(sorted(missing))}")
    live = {}
    errors = []
    for name in dict.fromkeys(selected):
        try:
            live[name] = live_group(name, *groups[name][1:], recorder.calls[name], name in recorder.single)
        except ValueError as err:
            errors.append(str(err))
    if errors:
        raise SystemExit("\n".join(errors))
    scratch = ROOT / "build" / "tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="live-matcher-edges-", dir=scratch) as work:
        for target in FIXTURES:
            cases = [name for name in dict.fromkeys(selected) if groups[name][0] == target]
            if not cases:
                continue
            path = Path(work) / f"{target}.txt"
            path.write_text("# Live Python outcomes\n" + "\n".join(
                live[name] for name in cases
            ) + "\n")
            result = subprocess.run(
                ["cargo", "test", "--no-default-features", "--test", target, "--", "--exact", *cases],
                cwd=ROOT, env=dict(os.environ, TPDECOMP_LIVE_MATCHER_EDGES=str(path)),
                stdout=subprocess.PIPE, text=True, timeout=120,
            )
            print(result.stdout, end="", flush=True)
            result.check_returncode()
            if f"test result: ok. {len(cases)} passed;" not in result.stdout:
                raise SystemExit(f"{target}: standalone replay did not pass all {len(cases)} cases")


if __name__ == "__main__":
    main()
