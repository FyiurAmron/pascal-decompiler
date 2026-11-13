"""Probe $D- implementation-symbol stripping (7.01, 7.0).

OVERLAY's impl const block carries bytes but no 0x51
records; either $D- strips implementation-only symbols or
the data is anonymous OBJ LEDATA. The same unit compiled
$D- vs $D+ decides: identical code with stripped vs kept
impl proc/var/const records proves stripping, which lets
stripped consts rebuild from invented checksum-free names.

Cases: STCM ($D-), STCP ($D+), each with an impl typed
const, var, and proc, all referenced.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/tpustrip_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.tpu import _hash_objects, parse_tpu

IMPL = ("unit %s;\ninterface\nprocedure Q;\nimplementation\n"
        "const TC: Word = 5;\nvar VV: Word;\n"
        "procedure H;\nbegin\nend;\n"
        "procedure Q;\nbegin\nVV := TC; H;\nend;\nend.\n")
CASES = {
    "STCM": "{$D-}\n" + IMPL % "STCM",
    "STCP": IMPL % "STCP",
}

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=600)
    for uname in CASES:
        assert uname + ".TPU" in out, (version, uname,
                                       out.get(uname + ".LOG", b"")[-300:])
    syms = {}
    for uname in CASES:
        blob = out[uname + ".TPU"]
        t = parse_tpu(blob)
        syms[uname] = (sorted((ty, n) for _, ty, n, _ in
                              _hash_objects(blob, t.hdr["full_hash"]
                                            or t.hdr["hashtable"])),
                        [x.code for x in t.blocks])
    m, p = syms["STCM"], syms["STCP"]
    assert not [n for _, n in m[0] if n in ("TC", "VV", "H")], \
        (version, m[0])
    assert sorted(n for _, n in p[0] if n in ("TC", "VV", "H")) == \
        ["H", "TC", "VV"], (version, p[0])
    assert m[1] == p[1], version
    print(version, "$D- strips impl TC/VV/H, $D+ keeps, code identical")
print("tpustrip: OK")
