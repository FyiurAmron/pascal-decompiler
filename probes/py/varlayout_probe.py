"""Probe 7.01 unit data layout: packed record vs plain vars (var-block step).

The shared data model must tile identically however it is
spelled; absolute bases follow link order in the shared
segment (the bundle gate proves those bytes), but the
relative layout - what the spelling controls - must match.
This links both shapes (packed record plus Globals vs plain
vars) into a program and proves the first/last-member
`Ofs()` deltas agree post-link through MAP publics.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/varlayout_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.mapfile import parse_map
from tpdecomp.disasm import disassemble
from tpdecomp.omf import make_binary_object

MODEL_FIELDS = """  G0052: Integer;
  F0064: Integer;
  G0066: Word;
  G01D6: Word;
"""

UNITS = {
    "PUVR": ("unit PUVR;\ninterface\n"
             "type TGlobalData = packed record\n"
             + MODEL_FIELDS + "end;\nvar Globals: TGlobalData;\n"
             "var W: Word;\n"
             "procedure Q; far;\nprocedure R; far;\n"
             "implementation\n"
             "procedure Q;\nbegin\n  W := Ofs(Globals.G0052);\nend;\n"
             "procedure R;\nbegin\n  W := Ofs(Globals.G01D6);\nend;\n"
             "end.\n"),
    "PUVP": ("unit PUVP;\ninterface\nprocedure Q; far;\nprocedure R; far;\n"
             "implementation\nvar\n" + MODEL_FIELDS + "  W: Word;\n"
             "procedure Q;\nbegin\n  W := Ofs(G0052);\nend;\n"
             "procedure R;\nbegin\n  W := Ofs(G01D6);\nend;\n"
             "end.\n"),
    "PP": ("program PP;\nuses PUVR, PUVP;\nbegin\n"
           "  PUVR.Q;\n  PUVR.R;\n  PUVP.Q;\n  PUVP.R;\nend.\n"),
}


out = dosbox.compile_all("7.01", UNITS, objects={
    "DUMMY.OBJ": make_binary_object(b"\x90", "DUMMY"),
}, timeout=600)
if out.get("PP.EXE") is None:
    log = out.get("PP.LOG", b"").decode("latin1", "replace")
    print("REJECTED", [line.strip() for line in log.splitlines()
                       if "Error" in line][:2] or log[-300:])
    raise SystemExit(1)
exe = out["PP.EXE"]
mz = parse_mz(exe)
segments = parse_map(out["PP.MAP"].decode("latin1")).segments
publics = parse_map(out["PP.MAP"].decode("latin1")).publics
got = {}
for u in ("PUVR", "PUVP"):
    seg = next(s for s, n in segments.items() if n == u)
    for (s, o), n in sorted(publics.items()):
        if s == seg and n in ("Q", "R"):
            code = bytes(mz.image[s * 16 + o:s * 16 + o + 24])
            insns = list(disassemble(code, 0, set()))
            movs = [i.text for i in insns
                    if i.mnemonic == "mov" and ", 0x" in i.text]
            got[(u, n)] = int(movs[0].split("0x")[1], 16)
for key, value in got.items():
    print(key, hex(value))
assert got[("PUVR", "R")] - got[("PUVR", "Q")] == \
    got[("PUVP", "R")] - got[("PUVP", "Q")] == 6
print("VARLAYOUT-PROBE-OK")
