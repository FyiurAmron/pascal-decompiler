"""Compare current S1b pytest calls with a standalone native replay.

Run from the root with an interpreter that can import the built extension:
    python tests/live_s1b_parity.py [CASE ...]

The original pytest assertions check the Python reference against the
extension. The native runner independently checks the same calls, outputs
and ordered state, without importing Python or the extension.
"""

import importlib
import os
from dataclasses import fields, is_dataclass
from pathlib import Path
import subprocess
import sys
import tempfile

import pytest

ROOT = Path(__file__).resolve().parents[1]
SINKS = ("frame_ws", "param_temps", "chain_temps", "vrelax",
         "vsink", "i_minus", "allow_for")
ROWS = ("len_if_hand_commit", "vsink_shapes", "lockstep_pilots",
        "ptr_empty_dead_shape", "bool_call_if_crossing_declines",
        "random_index_commits", "lockstep_commits_hand")
BRIDGE_ONLY = ("ctx_convert", "found_roundtrip")


def encode(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return f"s{len(value.encode('utf-8'))}:{value}"
    if isinstance(value, bytes):
        return f"b:{value.hex()}"
    if isinstance(value, tuple):
        return "(" + ",".join(map(encode, value)) + ")"
    if isinstance(value, list):
        return "[" + ",".join(map(encode, value)) + "]"
    if isinstance(value, dict):
        return encode(list(value.items()))
    if isinstance(value, (set, frozenset)):
        return "[" + ",".join(sorted(map(encode, value))) + "]"
    raise TypeError(type(value))


def freeze(value):
    from tpdecomp.unit_reconstruct import RecordLayout

    if isinstance(value, RecordLayout):
        count, stride, layout = value
        return count, stride, value.lo, layout
    if is_dataclass(value):
        return tuple(freeze(getattr(value, field.name)) for field in fields(value))
    if isinstance(value, tuple):
        return tuple(map(freeze, value))
    if isinstance(value, list):
        return list(map(freeze, value))
    if isinstance(value, dict):
        return [(freeze(key), freeze(val)) for key, val in value.items()]
    if isinstance(value, set):
        return value.copy()
    return value


def sinks(ctx):
    return tuple(getattr(ctx, key) for key in SINKS)


def instruction(row):
    addr, raw, mnemonic, operands, reloc, branch, far, opcode = row
    return "\t".join(map(str, (
        addr, raw.hex(), mnemonic, operands, str(reloc).lower(),
        "-" if branch is None else branch,
        "-" if far is None else ":".join(map(str, far)), opcode,
    )))


class Capture:
    def __init__(self, bridge, rows, nested):
        self.bridge = bridge
        self.rows = rows
        self.nested = nested
        self.reconstruct = importlib.import_module("tpdecomp.reconstruct")
        self.contexts = {}
        self.streams = {}
        self.cases = {}

    def setup(self, identity, raw_rows, ctx, soft):
        context = encode([(f.name, freeze(getattr(ctx, f.name))) for f in fields(ctx)])
        instructions = "\n".join(map(instruction, raw_rows))
        return (identity, self.contexts.setdefault(context, len(self.contexts)),
                self.streams.setdefault(instructions, len(self.streams)),
                sorted(self.reconstruct.STANDARD_FILES), soft)

    def write(self, path):
        with path.open("w", encoding="utf-8") as output:
            output.write("# Live S1b parity inputs and oracle outcomes\n")
            for kind, entries in (("ctx", self.contexts), ("insns", self.streams)):
                for value, index in entries.items():
                    output.write(f"@{kind} {index}\n{value}\n")
            for name, calls in self.cases.items():
                output.write(f"@test {name} {len(calls)}\n")
                output.write("\n".join(calls) + "\n")

    def pytest_pyfunc_call(self, pyfuncitem):
        name = pyfuncitem.name.removeprefix("test_")
        if name in BRIDGE_ONLY:
            # The foreign conversion contracts are exercised by pytest itself.
            return None

        calls = []
        sessions = 0
        captures = {}
        engines = []
        engine_factory = self.bridge.LockstepEngine
        span_shapes = self.bridge.span_shapes
        capture_factory = self.rows._capture_fn
        nested_both = self.nested._nest_both
        span_session = span_reference = None

        def setup(raw_rows, ctx, soft):
            nonlocal sessions
            result = self.setup(sessions, raw_rows, ctx, soft)
            sessions += 1
            return result

        def record(method, session, before, args, expected):
            packed = [encode(encode(freeze(value)).encode("utf-8"))
                      for value in (before, args, expected)]
            calls.append("\t".join((method, encode(session), *packed)))

        def capture_factory_wrapper():
            capture = capture_factory()

            def wrap(insns, ctx, soft):
                result = capture(insns, ctx, soft)
                verdicts = {}

                def observe(row, attempt):
                    def run(pos):
                        verdict = attempt(pos)
                        verdicts[row, pos] = verdict
                        return verdict

                    return run

                result["table"] = [
                    (row, observe(row, attempt) if row in self.rows.PORTED else attempt)
                    for row, attempt in result["table"]
                ]
                captures[id(ctx)] = (result, verdicts)
                return result

            return wrap

        def state(found, consumed, ctx):
            return freeze((found, sorted(consumed), sinks(ctx)))

        class Engine:
            def __init__(self, raw_rows, ctx, soft):
                self.inner = engine_factory(raw_rows, ctx, soft)
                self.ctx = ctx
                self.session = setup(raw_rows, ctx, soft)
                self.before = None
                self.reference = None
                self.steps = []
                self.verdicts = []
                engines.append(self)

            def sync(self, found, consumed, ctx):
                assert not self.steps
                self.before = state(found, consumed, ctx)
                self.inner.sync(found, consumed, ctx)

            def step(self, row, pos):
                verdict = self.inner.step(row, pos)
                self.steps.append((row, pos))
                self.verdicts.append(captures[id(self.ctx)][1].pop((row, pos)))
                return verdict

            def sinks(self):
                result = self.inner.sinks()
                if name == "vsink_shapes":
                    record("entry_votes", self.session, None, (), self.ctx.vsink)
                else:
                    self.flush_rows()
                return result

            def flush_rows(self):
                if self.steps:
                    ref, verdicts = captures[id(self.ctx)]
                    expected = state(ref["found"], ref["consumed"], self.ctx)
                    record("row_steps", self.session, self.before, self.steps,
                           (self.verdicts, *expected))
                    self.steps.clear()
                    self.verdicts.clear()
                    verdicts.clear()
                    self.before = None

            def __getattr__(self, method):
                original = getattr(self.inner, method)
                if not method.startswith("nest_"):
                    return original

                def call(*args):
                    error = None
                    try:
                        result = original(*args)
                    except (IndexError, ValueError, TypeError) as exc:
                        error = exc
                        result = ("raises", type(exc).__name__)
                    expected = self.reference
                    if expected is None:
                        # Explicit bridge assertions and helpers with custom
                        # return normalization are checked by the pytest case.
                        expected = (result, self.inner.found(), self.inner.consumed(),
                                    (*self.inner.sinks(), self.ctx.allow_for))
                    record(method, self.session, self.before, args, expected)
                    self.before = self.reference = None
                    if error is not None:
                        raise error
                    return result

                return call

        def both(engine, live, found, consumed, py_fn, rs_name, args, where, rs_args=None):
            def reference(*arguments):
                result = py_fn(*arguments)
                engine.reference = (result, *state(found, consumed, live))
                return result

            return nested_both(engine, live, found, consumed, reference,
                               rs_name, args, where, rs_args)

        def full_span(insns, ctx, soft):
            nonlocal span_session
            span_session = setup(self.rows._rows_of(insns), ctx, soft)
            return span_shapes(insns, ctx, soft)

        with pytest.MonkeyPatch.context() as patch:
            if name in ROWS and name != "vsink_shapes":
                patch.setattr(self.rows, "_capture_fn", capture_factory_wrapper)
            patch.setattr(self.nested, "_nest_both", both)
            patch.setattr(self.bridge, "LockstepEngine", Engine)
            if name == "span_shapes_ledger":
                flip = pyfuncitem.module
                same_shapes, same_ctx = flip._same_shapes, flip._same_ctx

                def check_shapes(actual, expected, where):
                    nonlocal span_reference
                    same_shapes(actual, expected, where)
                    span_reference = expected

                def check_ctx(actual, expected, where):
                    same_ctx(actual, expected, where)
                    record("full_span", span_session, None, (),
                           (span_reference, sinks(expected)))

                patch.setattr(flip, "_same_shapes", check_shapes)
                patch.setattr(flip, "_same_ctx", check_ctx)
                patch.setattr(self.bridge, "span_shapes", full_span)
            pyfuncitem.obj()
        for engine in engines:
            engine.flush_rows()
        assert calls, name
        self.cases[name] = calls
        return True


def main():
    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT))
    os.environ["TPDECOMP_RUST"] = "0"
    import test_s1b_nest as nested
    import test_s1b_rows as rows
    from tpdecomp import _accel

    if _accel._rust is None or not hasattr(_accel._rust, "LockstepEngine"):
        raise SystemExit("Build the Python extension with LockstepEngine first.")
    cases = {name.removeprefix("test_"): "tests/test_s1b_nest.py"
             for name in vars(nested) if name.startswith("test_nest_")}
    cases["span_shapes_ledger"] = "tests/test_s1b_flip.py"
    cases.update(dict.fromkeys((*ROWS, *BRIDGE_ONLY), "tests/test_s1b_rows.py"))
    selected = sys.argv[1:] or list(cases)
    if unknown := set(selected) - cases.keys():
        raise SystemExit(f"Unknown S1b cases: {', '.join(sorted(unknown))}")
    selections = [f"{cases[name]}::test_{name}" for name in selected]
    capture = Capture(_accel._rust, rows, nested)
    status = pytest.main(["-v", "-m", "", "-o", "addopts=", *selections], plugins=[capture])
    if status:
        return status
    expected = set(selected) - set(BRIDGE_ONLY)
    assert set(capture.cases) == expected
    if not expected:
        return 0

    temporary = ROOT / "build" / "tmp"
    temporary.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="live-s1b-", dir=temporary) as work:
        cases = Path(work) / "cases.txt"
        capture.write(cases)
        print(f"Comparing {len(capture.cases)} live cases with standalone Rust", flush=True)
        return subprocess.run(
            ["cargo", "test", "--no-default-features", "--lib",
             "s1b_nest::native_nested_helpers::live_nested_and_rows",
             "--", "--ignored", "--exact", "--nocapture"],
            env={**os.environ, "TPDECOMP_LIVE_S1B_CASES": str(cases)},
            timeout=180, check=False,
        ).returncode


if __name__ == "__main__":
    sys.exit(main())
