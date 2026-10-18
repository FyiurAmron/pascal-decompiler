"""Probe (TODO item 4): promote helper shapes to Pascal constructs.

Compiles candidate Pascal for four catalogued helpers and compares
the call-site instruction SHAPES with BOMBKI's (helper offsets move
per program, shapes must not). Also runs the shape catalog over
each probe EXE's own System segment: a hit at a different offset
proves the fingerprint travels across System link sets.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse

C1 = """program CC1;
var G1: string;
    GW: Word;
begin
  Insert('JA', G1, 255);
  GW := 1;
end.
"""

C2A = """program CC2A;
var T: Text;
begin
  Assign(T, 'pliki.tpu');
  Reset(T);
end.
"""

C2B = """program CC2B;
var T: Text;
begin
  Assign(T, 'pliki.tpu');
  Rewrite(T);
end.
"""

C3 = """program CC3;
var T: Text;
begin
  Assign(T, 'x');
  Rewrite(T);
  Writeln(T, 'ALL RIGHT !!! GRA ZAPISANA! ;)');
end.
"""

C4 = """program CC4;
var G1: string;
    GW: Word;
begin
  if G1 = 'HELLO' then GW := 1;
end.
"""

CASES = {"CC1": C1, "CC2A": C2A, "CC2B": C2B, "CC3": C3, "CC4": C4}


def system_base(exe):
    mz = parse_mz(exe)
    _, split, _, _, _ = analyse(exe)
    segs = set()
    for i in split.body:
        if i.far_call is not None:
            segs.add(i.far_call[0])
    base = max(segs) * 16 if segs else None
    return mz, base


out = dosbox.compile_all("7.01", CASES, timeout=900)
for name in CASES:
    exe = out.get(name + ".EXE")
    if exe is None:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        err = next((l.strip() for l in log.splitlines() if "Error" in l),
                   "(no Error line)")
        print(f"{name}: REJECTED  {err}")
        continue
    Path(f"build/tmp/{name}.EXE").write_bytes(exe)
    mz, base = system_base(exe)
    print(f"=== {name}: ip={mz.ip:#x} sysbase={base:#x}" if base else f"=== {name}")
    _, split, _, _, relocs = analyse(exe)
    for i in split.body[:40]:
        if i.mnemonic in ("lcall", "call") and i.far_call:
            print(f"  body {i.addr:#06x} {i.raw.hex():12s} -> "
                  f"{i.far_call[0]:#06x}:{i.far_call[1]:#06x}")
    if base is not None:
        found = shape_offsets(mz.image[base:base + 0x1000])
        print("  catalog hits:",
              ", ".join(f"{s.name}+{a:#x}" for a, s in sorted(found.items())))
