"""Probe wrapped pool literals pooling one record (W1).

A 30-byte art run escapes past the 127-column source limit as a
single-line pool statement (TPC Error 11); W1: the same record
wrapped across lines at juxtaposed-element boundaries (see
_pool_statement_lines) pools byte-identically, on both toolchains.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/wraplit_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import _pool_statement_lines

ART = (b"\xae\xaf\xaf\xaf\xaf\xaf\xb0\xad\xae\xaf\xaf\xaf\xaf\xaf\xb0\xad"
       b"\xae\xaf\xaf\xaf\xaf\xb0\xad\xae\xaf\xaf\xaf\xaf\xaf\xb0")


def program(lines):
    body = "\n".join(lines)
    return f"program W1;\nbegin\n{body}\nend.\n"


if __name__ == "__main__":
    wrapped = _pool_statement_lines(ART, None)
    assert wrapped is not None and len(wrapped) > 1, wrapped
    assert all(len(line) <= 120 for line in wrapped), wrapped
    for version in ("7.01", "7.0"):
        out = dosbox.compile_all(version, {"W1": program(wrapped)})
        if "W1.EXE" not in out:
            print(version, "FAILED:",
                  out.get("W1.LOG", b"").decode("latin1").splitlines()[:3])
            sys.exit(1)
        image = bytes(parse_mz(out["W1.EXE"]).image)
        want = bytes([len(ART)]) + ART
        assert image.count(want) == 1, (version, image.count(want))
    print("W1-PROBE-OK")
