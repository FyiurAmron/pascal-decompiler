"""Objects declared in a unit and used from a program (A7 shapes).

OU: the unit `BU` of `corpus/synthetic/units/BU.PAS`, reduced to its
objects: TO1 with a constructor, a virtual method and a virtual
destructor, TO2 = object(TO1) overriding the method with `inherited`.
MAIN: the A7 statements `O.Init(4); O.Show; New(P, Init(2)); P^.Show;
Dispose(P, Done)` as Pascal.
BCALL: the same statements in BASM, calling the methods as
`TO1.Init` and loading the VMT offsets as `offset TO2`/`offset TO1`.
BTYPE: `mov ax, TYPE TO2` (instance size) next to `offset TO2`.
OA/MAINA: OU with the method bodies in BASM, linked by MAIN's statements;
the EXE should equal MAIN's when TPC writes the same method frames.
DEADC/DEADT: the BASM statements of BCALL, with a dead constructor call
or a dead TypeOf; does either keep the method tables linked?
Print the code of each EXE, the offsets of its method tables and the size
of its data segment.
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

OA = """unit OA; interface type TO1=object X:Integer;
constructor Init(A:Integer); procedure Show; virtual; destructor Done; virtual; end;
TO2=object(TO1) procedure Show; virtual; end;
implementation
constructor TO1.Init(A:Integer); begin asm mov ax, word ptr [bp + 0Ch]; les di, [bp + 6]
  mov word ptr es:[di], ax end end;
procedure TO1.Show; begin WriteLn(X) end;
destructor TO1.Done; begin end;
procedure TO2.Show; begin inherited Show; WriteLn('o2',X) end;
end.
"""

MAINA = MAIN.replace("program MAIN; uses OU;", "program MAINA; uses OA;")

DEADC = BCALL.replace("program BCALL;", "program DEADC;").replace(
    "begin\n  asm", "begin\n  if False then O.Init(4);\n  asm")

DEADT = BCALL.replace("program BCALL;", "program DEADT;").replace(
    "begin\n  asm", "begin\n  if False then Pointer(Ptr(0, 0)^) := TypeOf(TO2);\n  asm")


def method_tables(mz):
    word = lambda at: int.from_bytes(mz.image[at:at + 2], "little")
    data = 16 * max(word(16 * segment + offset) for segment, offset in mz.relocs)
    head = bytes(mz.image[data:data + 0x80])
    return [hex(at) for at in range(0, len(head) - 8, 2) if head[at:at + 8] == bytes.fromhex("0400fcff00000000")]


def main():
    cases = {"OU": OU, "OA": OA, "MAIN": MAIN, "MAINA": MAINA, "BCALL": BCALL, "BTYPE": BTYPE,
             "DEADC": DEADC, "DEADT": DEADT}
    for version in ("7.0", "7.01"):
        outputs = emu.compile_all(version, cases, timeout=100)
        for name in cases:
            if name in ("OU", "OA"):
                unit = outputs.get(name + ".TPU")
                print(version, name, "TPU" if unit else outputs.get(name + ".LOG", b"").decode("latin1")[-200:])
                continue
            if name + ".EXE" not in outputs:
                print(version, name, outputs[name + ".LOG"].decode("latin1")[-200:].strip())
                continue
            if len(sys.argv) > 1:
                (Path(sys.argv[1]) / f"{name}{version.replace('.', '')}.EXE").write_bytes(outputs[name + ".EXE"])
            mz = parse_mz(outputs[name + ".EXE"])
            lo, hi = main_segment(mz)
            print(version, name, hi - lo, "tables", method_tables(mz), "image", len(mz.image),
                  bytes(mz.image[lo:hi]).hex(" "))
        if "MAIN.EXE" in outputs and "MAINA.EXE" in outputs:
            print(version, "MAINA == MAIN:", outputs["MAIN.EXE"] == outputs["MAINA.EXE"])


if __name__ == "__main__":
    main()
