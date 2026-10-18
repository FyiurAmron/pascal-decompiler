"""TPC codegen for `Exit` and end-of-procedure ifs.

Hypothesis: `if cond then Exit;` folds into a direct conditional
jump to the procedure's generated exit, so a nested if whose join
is the procedure end (`if cond then begin <body> end;`) has a
byte-identical early-exit spelling (`if not cond then Exit;`).
Also reads whether `$S-` no-locals procedures get a frame (the
renderer's pieces emit their original frame as BASM).

XP1: if A = 0 then Exit; B := 1;      (no locals, $S-)
XP2: if A <> 0 then begin B := 2 end  (nested, join = the end)
XP3: if A = 0 then begin B := 3 end   (nested, negative join)
XP3X: if A <> 0 then Exit; B := 3;    (XP3's early-exit spelling)
XP4: if A = 0 then Exit;              (Exit as the last statement)
XP5: Exit; B := 5;                    (unconditional Exit first)
"""
import sys
import re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

SRC = """program XP;
var A, B: Integer;
{$S-}
procedure XP1;
begin
  if A = 0 then Exit;
  B := 1;
end;
{$S-}
procedure XP2;
begin
  if A <> 0 then begin
    B := 2;
  end;
end;
{$S-}
procedure XP3;
begin
  if A = 0 then begin
    B := 3;
  end;
end;
{$S-}
procedure XP3X;
begin
  if A <> 0 then Exit;
  B := 3;
end;
{$S-}
procedure XP4;
begin
  if A = 0 then Exit;
end;
{$S-}
procedure XP5;
begin
  Exit;
  B := 5;
end;
begin
  A := 1; B := 0;
  XP1; XP2; XP3; XP3X; XP4; XP5;
end.
"""


def main(versions):
    for ver in versions:
        out = dosbox.compile_make(ver, {"XP": SRC}, "XP", timeout=600)
        if "XP.EXE" not in out:
            print(ver, "REJECTED",
                  out.get("XP.LOG", b"")[-300:].decode("latin1", "replace"))
            continue
        mz = parse_mz(out["XP.EXE"])
        lo = mz.cs * 16
        code = mz.image[lo:lo + 0x4000]
        prologs = [m.start() for m in re.finditer(b"\x55\x89\xe5", code)]
        insns = disassemble(code, 0, set())
        names = ["XP1(exit-first)", "XP2(nested-neg)", "XP3(nested-pos)",
                 "XP3X(exit-first)", "XP4(exit-last)", "XP5(exit-middle)",
                 "main"]
        for k, p in enumerate(prologs):
            q = prologs[k + 1] if k + 1 < len(prologs) else p + 0x80
            label = names[k] if k < len(names) else "?"
            print("== %s %s at %04X" % (ver, label, p))
            for i in insns:
                if p <= i.addr < q:
                    print("   %04X %-16s %s" % (i.addr, i.raw.hex(" "),
                                                i.text))


if __name__ == "__main__":
    main(sys.argv[1:] or ["7.01", "7.0"])
