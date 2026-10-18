"""Probe TPC 7.01 lowerings needed for TPD0F5D jumps (far procedures).

Shapes under test (all FAR, LongInt/Word globals like the game units):
 P1 longlt0:   `if L < 0 then W := 1;` (redundant cmp-lo/jae or jl/jge only?)
 P2 longgtimm: `if L > $C7 then W := 1;` (jg/jl/jbe shorts + inline body?)
 P3 longltneg: `if L < -10 then W := 1;` (jl/jg/ja shorts?)
 P4 longeq0:   `if L = 0 then W := 1;` (mov/or/jne?)
 P5 longne0g:  `if L <> 0 then goto LE;` (mov/or/je+3/jmp?)
 P6 gotoloop:  repeat/until-far vs explicit goto-loop byte identity
 P7 thresh:    near-goto transfer encoding vs distance (EB<->E9 boundary)
 P8 endlabel:  trailing `LE: end;` legality (goto_probe proved main path;
               re-pinned here inside a unit-style far proc for reference)

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/jump_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp.dosbox import compile_all
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

PAD = "\n".join(f"  W2 := W2 + {100 + i};" for i in range(40))

SRC = """program JPRB;
var
  L1: LongInt;
  W1, W2: Word;
procedure P1; far;
begin
  if L1 < 0 then W2 := 1;
end;
procedure P2; far;
begin
  if L1 > $C7 then W2 := 1;
end;
procedure P3; far;
begin
  if L1 < -10 then W2 := 1;
end;
procedure P4; far;
begin
  if L1 = 0 then W2 := 1;
end;
procedure P5; far;
label LE;
begin
  if L1 <> 0 then goto LE;
  W2 := 2;
LE:
end;
procedure P6a; far;
begin
  repeat
    W2 := W2 + 1;
  until W2 <> 13;
end;
procedure P6b; far;
label LT;
begin
LT:
  W2 := W2 + 1;
  if W2 = 13 then goto LT;
end;
procedure P7; far;
label LE;
begin
  if W1 = 5 then goto LE;
__PAD__
LE:
end;
begin
  P1;
  P2;
  P3;
  P4;
  P5;
  P6a;
  P6b;
  P7;
end.
""".replace("__PAD__", PAD)


def show(name, code, base):
    print(f"===== {name} =====")
    for i in disassemble(code, base, set()):
        print(f"  {i.addr:04X}: {i.raw.hex():<14} {i.text}")


if __name__ == "__main__":
    out = compile_all("7.01", {"JPRB": SRC}, timeout=180)
    exe = out.get("JPRB.EXE")
    assert exe is not None, f"build failed: {list(out)}"
    open("build/tmp/jump_probe.exe", "wb").write(exe)
    mz = parse_mz(exe)
    img = bytes(mz.image)
    # locate far procedures by their frame footprint is overkill;
    # dump the main code segment body and eyeball each shape instead.
    segs = sorted(set((r >> 4) for r in mz.reloc_linear()))
    print(f"image {len(img)}B reloc-segs {[hex(s) for s in segs][:6]}")
    # main segment = CS of entry; find via MZ cs field
    base = mz.cs * 16
    show("entry-seg-head", img[base:base + 0x60], 0)
