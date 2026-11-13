"""Probe the TPU header overlay/8087 flag word (7.01, 7.0).

DOS.TPU carries word 2 at file offset 0x2e while every other
stock and probe TPU reads 0 there (MATH.TPU reads 1); the
word sits past the parsed header, alone among zeros. Cases
compile one trivial unit under each suspect directive plus
an $N+ Extended-math unit, and read the word back.

Cases: NXB (base $D-), NXO ($O+), NXF ($N+ Extended math).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/tpuoflag_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox

BODY = "unit %s;\ninterface\nprocedure Q;\nimplementation\nprocedure Q;\nbegin\nend;\nend.\n"
FBODY = ("unit %s;\ninterface\nvar X, Y: Extended;\nprocedure Q;\n"
         "implementation\nprocedure Q;\nbegin\nX := Y * 2.0;\nend;\n"
         "end.\n")
CASES = {
    "NXB": "{$D-}\n" + BODY % "NXB",
    "NXO": "{$D-}{$O+}\n" + BODY % "NXO",
    "NXF": "{$D-}{$N+}\n" + FBODY % "NXF",
}

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=600)
    for uname in CASES:
        assert uname + ".TPU" in out, (version, uname,
                                       out.get(uname + ".LOG", b"")[-300:])
    words = {u: int.from_bytes(out[u + ".TPU"][0x2e:0x30], "little")
             for u in CASES}
    assert words["NXB"] == 0, (version, words)
    assert words["NXO"] == 2, (version, words)
    assert words["NXF"] == 1, (version, words)
    print(version, "w[2e]: base=0 O+=2 8087-code=1")
print("tpuoflag: OK")
