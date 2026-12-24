"""Objects declared in a unit and used from a program (A7 shapes).

OU: the unit `BU` of `corpus/synthetic/units/BU.PAS`, reduced to its
objects: TO1 with a constructor, a virtual method and a virtual
destructor, TO2 = object(TO1) overriding the method with `inherited`.
MAIN: the A7 statements `O.Init(4); O.Show; New(P, Init(2)); P^.Show;
Dispose(P, Done)` as Pascal.
BCALL: the same statements in BASM, calling the methods as
`TO1.Init` and loading the VMT offsets as `offset TO2`/`offset TO1`.
BTYPE: `mov ax, TYPE TO2` (instance size) next to `offset TO2`.
Print the code of each EXE and the head of its data segment.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz

OU = """unit OU; interface type TO1=object X:Integer;
constructor Init(A:Integer); procedure Show; virtual; destructor Done; virtual; end;
TO2=object(TO1) procedure Show; virtual; end;
implementation constructor TO1.Init; begin X:=A end;
procedure TO1.Show; begin WriteLn(X) end; destructor TO1.Done; begin end;
procedure TO2.Show; begin inherited Show; WriteLn('o2',X) end;
end.
"""

MAIN = """program MAIN; uses OU; var O:TO2; P:^TO1;
begin O.Init(4); O.Show; New(P,Init(2)); P^.Show; Dispose(P,Done) end.
"""

BCALL = """program BCALL; uses OU; var O:TO2; P:^TO1;
begin
  asm
    mov ax, 4
    push ax
    mov ax, offset TO2
    push ax
    mov di, offset O
    push ds
    push di
    call TO1.Init
    mov di, offset O
    push ds
    push di
    mov di, word ptr [di + 2]
    call dword ptr [di + 8]
    mov ax, 2
    push ax
    mov ax, offset TO1
    push ax
    xor ax, ax
    push ax
    push ax
    call TO1.Init
    mov word ptr [P], ax
    mov word ptr [P + 2], dx
  end;
end.
"""

BTYPE = """program BTYPE; uses OU; var O:TO2;
begin O.Init(1); asm mov ax, TYPE TO2; mov bx, offset TO2 end end.
"""


def main():
    cases = {"OU": OU, "MAIN": MAIN, "BCALL": BCALL, "BTYPE": BTYPE}
    for version in ("7.0", "7.01"):
        outputs = emu.compile_all(version, cases, timeout=100)
        for name in cases:
            if name == "OU":
                print(version, name, "TPU" if "OU.TPU" in outputs else outputs.get("OU.LOG", b"").decode("latin1")[-200:])
                continue
            if name + ".EXE" not in outputs:
                print(version, name, outputs[name + ".LOG"].decode("latin1")[-200:].strip())
                continue
            if len(sys.argv) > 1:
                (Path(sys.argv[1]) / f"{name}{version.replace('.', '')}.EXE").write_bytes(outputs[name + ".EXE"])
            mz = parse_mz(outputs[name + ".EXE"])
            lo, hi = main_segment(mz)
            print(version, name, hi - lo, bytes(mz.image[lo:hi]).hex(" "))


if __name__ == "__main__":
    main()
