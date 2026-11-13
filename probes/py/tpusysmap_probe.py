"""Probe System entry indexes behind Pascal calls (7.01, 7.0).

TPU relocs name System targets by entry index, but System's own
0x56/0x57 records carry no entry link; the map comes from
compiling real calls and reading which entry each binds. Each
case calls one System routine from a Pascal body; the report
is the bound entry index per call site.

Cases: SE-HALT, SE-RESET, SE-REWRITE (entry per call),
SE-RUNERR (RunError binds entry 2), SE-RUNERR-BIG (40000
compiles: formal is Word), SE-RUNERR-NEG (must fail: -1
is Error 76), SE-IOCH ($I+ Reset: proc entry plus check
entry), SE-IODEF (default directives: must match SE-IOCH
code bytes, proving $I+ default).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/tpusysmap_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.tpu import parse_tpu


def mkbody(calls):
    return ("unit SEU;\ninterface\nprocedure Q;\nimplementation\n"
            "procedure Q;\nvar F: Text;\nbegin\n  " +
            ";\n  ".join(calls) + ";\nend;\nend.\n")


CASES = {
    "SEHALT": mkbody(["Halt(1)"]),
    "SERESET": mkbody(["Reset(F)"]),
    "SEREWR": mkbody(["Rewrite(F)"]),
    "SERUNERR": mkbody(["RunError(209)"]),
    "SERUNBIG": mkbody(["RunError(40000)"]),
    "SEIOCH": mkbody(["{$I+} Reset(F)"]),
    "SEIODEF": mkbody(["Reset(F)"]),
}

MUSTFAIL = {
    "SERUNNEG": mkbody(["RunError(-1)"]),
}

EXPECTED = {
    "SEHALT": [3, 52],
    "SERESET": [50, 52, 70],
    "SEREWR": [50, 52, 71],
    "SERUNERR": [2, 52],
    "SERUNBIG": [2, 52],
    "SEIOCH": [50, 52, 70],
}

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=600)
    for uname in CASES:
        assert uname + ".TPU" in out, (version, uname,
                                       out.get(uname + ".LOG", b"")[-300:])
    good = out
    out = dosbox.compile_all(version, MUSTFAIL, timeout=600)
    assert "SERUNNEG.TPU" not in out, version
    assert b"Error 76" in out.get("SERUNNEG.LOG", b""), version
    print(version, "SERUNNEG rejected (Error 76: formal is Word)")
    out = good
    for uname, want in EXPECTED.items():
        t = parse_tpu(out[uname + ".TPU"])
        ents = sorted({r.rblock // 8 for b in t.blocks for r in b.relocs
                       if r.ref == "pointer" and r.target == "code"
                       and r.unit_num == 0})
        assert ents == want, (version, uname, ents)
        print(version, uname, "system entries:", ents)
    a = parse_tpu(out["SEIOCH.TPU"])
    b = parse_tpu(out["SEIODEF.TPU"])
    assert [x.code for x in a.blocks] == [x.code for x in b.blocks], version
    print(version, "default-$I matches explicit-$I+")
print("tpusysmap: OK")
