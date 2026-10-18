"""TPC codegen: goto-to-end vs Exit vs nested if, in procs and the
main program.

Continues exit_probe: the direct `jcc EXIT` is the nested if's
lowering (XP2/XP3) and `if cond then Exit` is the two-jump form
(XP1/XP3X). Here:

YG1: label L; if A = 0 then goto L; B := 1; L:
YG2: label L; if A <> 0 then goto L; B := 2; L:
YN2: if A <> 0 then begin B := 3 end          (nested, for contrast)
XE1: label L; if A = 0 then goto L; B := 4; L: ; B := 5;
     (the join mid-procedure, not the end)
XM1: main: if A = 0 then Exit; B := 6;
XM2: main: if A = 0 then Halt; B := 7;
XM3: main: if A = 0 then Halt(1); B := 8;
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

SRC = """program YG;
var A, B: Integer;
{$S-}
procedure YG1;
label L;
begin
  if A = 0 then goto L;
  B := 1;
L:
end;
{$S-}
procedure YG2;
label L;
begin
  if A <> 0 then goto L;
  B := 2;
L:
end;
{$S-}
procedure YN2;
begin
  if A <> 0 then begin
    B := 3;
  end;
end;
{$S-}
procedure XE1;
label L;
begin
  if A = 0 then goto L;
  B := 4;
L:
  B := 5;
end;
{ main-program forms in a second program? keep in one: }
begin
  A := 0; B := 0;
  YG1; YG2; YN2; XE1;
  if A = 0 then Exit;
  B := 6;
end.
"""

SRC2 = """program XM;
var A, B: Integer;
begin
  A := 0; B := 0;
  if A = 0 then Exit;
  B := 6;
end.
"""

SRC3 = """program XM2;
var A, B: Integer;
begin
  A := 0; B := 0;
  if A = 0 then Halt;
  B := 7;
end.
"""


def show(ver, name, text, upto=0x200):
    out = dosbox.compile_make(ver, {name: text}, name, timeout=600)
    if name + ".EXE" not in out:
        print(ver, name, "REJECTED",
              out.get(name + ".LOG", b"")[-300:].decode("latin1", "replace"))
        return
    mz = parse_mz(out[name + ".EXE"])
    lo = mz.cs * 16
    code = mz.image[lo:lo + 0x4000]
    print("== %s %s" % (ver, name))
    for i in disassemble(code, 0, set()):
        if i.addr < upto:
            print("   %04X %-16s %s" % (i.addr, i.raw.hex(" "), i.text))


if __name__ == "__main__":
    for ver in sys.argv[1:] or ["7.01", "7.0"]:
        show(ver, "YG", SRC)
        show(ver, "XM", SRC2)
        show(ver, "XM2", SRC3)
