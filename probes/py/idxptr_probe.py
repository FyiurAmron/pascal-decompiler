"""Indexed pointer-table field stores against TPC 7.0/7.01.

Hypothesis: `T[I]^.S := ''` and `T[I]^.B := 0` compile to a
scaled index load (`mov di,[addr]` or `mov di,[bp-2]`), two
`shl di,1` for a four-byte pointer table, `les di,[di+base]`,
then one byte store - `mov byte es:[di+1],0` for the string
length at field 1 and `mov byte es:[di],0` for the byte field,
with no displacement byte in the second form. The zero-
displacement spelling is the shape the plain ptr_store row
cannot see.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/idxptr_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import main_segment, parse_mz

GLOBAL = """program IDXG;
type R = record B: Byte; S: string[20]; end;
     PR = ^R;
var T: array[0..3] of PR; I: Word;
begin
  T[I]^.S := '';
  T[I]^.B := 0;
end.
"""

LOCAL = """program IDXL;
type R = record B: Byte; S: string[20]; end;
     PR = ^R;
var T: array[0..3] of PR;
procedure P;
var I: Word;
begin
  T[I]^.S := '';
  T[I]^.B := 0;
end;
begin
  P;
end.
"""


def _chains(exe):
    """[(index form, store displacement, store length)] in order."""
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    insns = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    out = []
    for pos, ins in enumerate(insns):
        if ins.raw[:2] == b"\x8b\x3e" and len(ins.raw) == 4:
            form = "global"
        elif ins.raw[:2] == b"\x8b\x7e" and len(ins.raw) == 3:
            form = "local"
        else:
            continue
        if pos + 4 >= len(insns):
            continue
        shl1, shl2, les, store = insns[pos + 1:pos + 5]
        if shl1.raw != b"\xd1\xe7" or shl2.raw != b"\xd1\xe7" \
                or les.raw[:2] != b"\xc4\xbd" or len(les.raw) != 4:
            continue
        if store.raw[:2] != b"\x26\xc6":
            continue
        if store.raw[2] == 0x45 and len(store.raw) == 5:
            disp, length = store.raw[3], 5
        elif store.raw[2] == 0x05 and len(store.raw) == 4:
            disp, length = 0, 4
        else:
            continue
        out.append((form, disp, length))
    return out


def _run(version, source, form):
    out = dosbox.compile_all(version, {"IDXP": source}, timeout=600)
    exe = out.get("IDXP.EXE")
    if exe is None:
        log = out.get("IDXP.LOG", b"").decode("latin1", "replace")
        print(version, form, "REJECTED", log[-400:])
        return False
    chains = _chains(exe)
    want = [(form, 1, 5), (form, 0, 4)]
    print(f"{version} {form}: {chains}")
    return chains == want


if __name__ == "__main__":
    good = True
    for name in ("7.0", "7.01"):
        good = _run(name, GLOBAL, "global") and good
        good = _run(name, LOCAL, "local") and good
    print("IDXPTR-PROBE-OK" if good else "IDXPTR-PROBE-FAILED")
    raise SystemExit(0 if good else 1)
