#!/usr/bin/env python3
"""Run the S2-S6 live parity checks from an extension-enabled Python."""

import argparse
import os
from pathlib import Path
import sys

import pytest


ROOT = Path(__file__).resolve().parents[2]
NODES = {
    "s2": (
        "sweep_val_word_depths", "sweep_frame_chars", "sweep_frame_files",
        "sweep_frame_untyped", "sweep_frame_caps", "sweep_string_op_depths",
        "sweep_frame_bufs", "sweep_frame_arrays", "sweep_bundle_ledger",
        "sweep_callarg_strings",
    ),
    "s3": ("recorded_pops_matches_driver", "unit_caller_shapes_ledger"),
    "s4": (
        "s4_data_byte_exhaustive", "s4_db_split_corpus", "s4_cond_extra_corpus",
        "s4_pascal_label_name_targets", "split_bundle_ledger",
        "s4_line_cost_corpus",
    ),
    "s5": ("var_bundle_ledger", "s5_var_layout_harvested", "s5_var_layout_fuzz"),
    "s6": ("s6_buffers_match", "s6_digiwarr_buffers_match", "s6_has_pfx_twin"),
}


class RequirePass:
    def __init__(self):
        self.passed = set()

    def pytest_runtest_logreport(self, report):
        if report.when == "call" and report.passed and not hasattr(report, "wasxfail"):
            self.passed.add(report.nodeid)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", choices=NODES, action="append",
                        help="run a selected stage (repeatable; default: all stages)")
    stages = list(dict.fromkeys(parser.parse_args().stage or NODES))
    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT))
    sys.path.insert(0, str(ROOT / "tests"))
    (ROOT / "build" / "tmp").mkdir(parents=True, exist_ok=True)
    nodes = [
        f"tests/test_{suite}.py::test_{name}"
        for suite in stages
        for name in NODES[suite]
    ]
    required = RequirePass()
    result = pytest.main(["-v", "-x", "-m", "", "--native-alignment", *nodes],
                         plugins=[required])
    if result:
        return result
    missing = set(nodes) - required.passed
    if missing:
        raise SystemExit("Required live comparisons did not pass; build the "
                         "Python extension:\n" + "\n".join(sorted(missing)))

    return result


if __name__ == "__main__":
    sys.exit(main())
