"""Compare shape, operand and long-expression test calls with standalone Rust.

Run from the root with an interpreter that can import the built extension:
    python tests/live_shape_parity.py
"""

import os
from pathlib import Path
import sys

import pytest

from live_matcher_edges import encode
from native_alignment import run_native_case


CASES = {
    "native_shape_matchers": {
        "call_with_args_edges": ("call_with_args",),
        "push_pop_acc_edges": ("push_acc", "pop_arg"),
        "bp_operands_edges": ("bp_operands",),
        "walk_stop_edges": ("walk_stop",),
        "data_symbol_text_edges": ("probe_data_symbol_text",),
        "read_frame_array_call_edges": ("read_frame_array_call",),
        "read_local_call_edges": ("read_local_call",),
        "check_then_body_battery": ("check_then_body",),
        "read_local_wrappers_edges": ("readln_local_call", "read_str_local_call"),
        "check_then_else_body_battery": ("check_then_else_body",),
        "sweep_table_uses_edges": ("sweep_table_uses",),
        "sweep_table_bounds_edges": ("sweep_table_bounds",),
        "sweep_byte_uses_edges": ("sweep_byte_uses",),
        "computed_value_battery": ("computed_value",),
        "long_expr_chain_edges": ("long_expr_chain",),
    },
    "native_operand_batteries": {
        "value_operand_battery": ("value_operand",),
        "self_op_cell_battery": ("self_op_cell",),
    },
    "native_longexpr": {
        "longexpr_funccall_edges": ("longexpr_funccall",),
    },
}


class ProbeInput:
    def __init__(self, value, data):
        self.value = value
        self.data = data


def instruction_row(row):
    addr, raw, mnemonic, operands, reloc, target, far, insn_id = row
    columns = (
        addr, raw.hex(), mnemonic, operands, str(reloc).lower(),
        "-" if target is None else target,
        "-" if far is None else ":".join(map(str, far)), insn_id,
    )
    return "\t".join(map(str, columns))


def wire_argument(value):
    if isinstance(value, ProbeInput):
        return value.data
    if type(value) is bytes:
        return list(value)
    if type(value) in (list, tuple, set):
        return [wire_argument(item) for item in value]
    if type(value) is dict:
        return {key: wire_argument(item) for key, item in value.items()}
    if hasattr(value, "name"):
        return value.name
    return value


class Capture:
    def __init__(self, cases):
        self.cases = cases
        self.records = {}
        self.passed = set()

    @pytest.hookimpl(wrapper=True)
    def pytest_pyfunc_call(self, pyfuncitem):
        module = pyfuncitem.module
        extension = module._accel._rust
        probes = self.cases[pyfuncitem.nodeid]
        records = self.records[pyfuncitem.nodeid] = []
        seen = set()

        class Extension:
            def SpanView(self, rows, key):
                return ProbeInput(extension.SpanView(rows, key),
                                  [instruction_row(row) for row in rows])

            def ProbeCtx(self, helpers, starts, rets, helpers_id, starts_id,
                         ret_id, cross, cross_id):
                value = extension.ProbeCtx(helpers, starts, rets, helpers_id,
                                           starts_id, ret_id, cross, cross_id)
                return ProbeInput(value, wire_argument((helpers, starts, rets, cross)))

            def __getattr__(self, name):
                probe = getattr(extension, name)
                if name not in probes:
                    return probe

                def call(*args):
                    seen.add(name)
                    native_args = [arg.value if isinstance(arg, ProbeInput) else arg
                                   for arg in args]
                    inputs = [wire_argument(arg) for arg in args]
                    record = {"probe": name, "args": inputs}
                    try:
                        result = probe(*native_args)
                    except BaseException as err:
                        if name == "longexpr_funccall" and type(err).__name__ == "PanicException":
                            records.append(dict(record, panic=str(err)))
                        raise
                    if name == "sweep_table_bounds":
                        expected = "[" + ",".join(sorted(map(encode, result.items()))) + "]"
                    else:
                        expected = encode(result)
                    records.append(dict(record, expected=expected))
                    return result

                return call

        # The original tests independently compare each probe result with the
        # pure Python result or an explicit literal (and separately test raises).
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(module._accel, "_rust", Extension())
            result = yield
        assert seen == set(probes), (pyfuncitem.nodeid, seen, probes)
        return result

    def pytest_runtest_logreport(self, report):
        if report.when == "call" and report.passed and not hasattr(report, "wasxfail"):
            self.passed.add(report.nodeid)


def nodeid(case):
    module = "test_accel_m1" if case == "call_with_args_edges" else "test_s1a_lib"
    return f"tests/{module}.py::test_{case}"


def main():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    cases = {nodeid(case): probes for suite in CASES.values()
             for case, probes in suite.items()}
    capture = Capture(cases)
    os.environ["TPDECOMP_RUST"] = "0"
    status = pytest.main(["-v", "-m", "", "-o", "addopts=", *cases], plugins=[capture])
    if status:
        raise SystemExit(status)
    assert capture.passed == cases.keys(), sorted(cases.keys() - capture.passed)
    for target, suite in CASES.items():
        records = {case: capture.records[nodeid(case)] for case in suite}
        run_native_case(target, "live_shape_parity", records)
        for case, calls in records.items():
            print(f"{target}::{case}: {len(calls)} calls matched")


if __name__ == "__main__":
    main()
