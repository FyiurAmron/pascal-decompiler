"""Method addresses in a typed constant (BU of A7 while its callers are BASM).

The method tables of BU are a typed constant today. With the object types
declared, the constant names the methods instead of plain procedures.

MPTR: a unit declares TO1/TO2 as in `corpus/synthetic/units/BU.PAS` and a
typed constant that copies both method tables with `@TO1.Show`, `@TO1.Done`
and `@TO2.Show`; the main block only calls `TO1.Init` from BASM. Does it
compile, and are the constant's bytes and relocations those of the tables
that MAIN (`probes/py/objunit_probe.py`) links?
Print the head of the data segment and its relocated words for 7.0 and 7.01.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import parse_mz

OT = """unit OT; interface type TO1=object X:Integer;
constructor Init(A:Integer); procedure Show; virtual; destructor Done; virtual; end;
TO2=object(TO1) procedure Show; virtual; end;
const Tables: record
  S1, N1, D1, R1: Word; Show1, Done1: Pointer;
  S2, N2, D2, R2: Word; Show2, Done2: Pointer;
end = (S1: 4; N1: $FFFC; D1: 0; R1: 0; Show1: @TO1.Show; Done1: @TO1.Done;
       S2: 4; N2: $FFFC; D2: 0; R2: 0; Show2: @TO2.Show; Done2: @TO1.Done);
implementation constructor TO1.Init; begin X:=A end;
procedure TO1.Show; begin WriteLn(X) end; destructor TO1.Done; begin end;
procedure TO2.Show; begin inherited Show; WriteLn('o2',X) end;
end.
"""

MPTR = """program MPTR; uses OT; var O: array[0..1] of Word;
begin
  asm
    mov ax, 4
    push ax
    mov ax, offset Tables + 16
    push ax
    mov di, offset O
    push ds
    push di
    call TO1.Init
  end;
end.
"""


def main():
    cases = {"OT": OT, "MPTR": MPTR}
    for version in ("7.0", "7.01"):
        outputs = emu.compile_all(version, cases, timeout=100)
        if "MPTR.EXE" not in outputs:
            for name in cases:
                print(version, name, outputs.get(name + ".LOG", b"").decode("latin1")[-300:].strip())
            continue
        mz = parse_mz(outputs["MPTR.EXE"])
        word = lambda at: int.from_bytes(mz.image[at:at + 2], "little")
        data = 16 * max(word(16 * segment + offset) for segment, offset in mz.relocs)
        sites = sorted(16 * segment + offset - data for segment, offset in mz.relocs
                       if 16 * segment + offset >= data)
        print(version, "MPTR", bytes(mz.image[data:data + 0x24]).hex(" "), "relocated", [hex(s) for s in sites])


if __name__ == "__main__":
    main()
