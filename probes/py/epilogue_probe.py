"""Probe TPC 7.01 procedure prologue/epilogue codegen facts.

P1: begin...end with explicit `pop bp` as its whole body ($S-).
P2: begin...end with a Word local ($S-).
P3: begin...end with a Word local (default $S+).
Reads the exact emitted bytes of each prologue and epilogue.
"""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

SRC = """program EP;
procedure P1;
begin
  asm
    mov ax, 2
  end;
  asm
    pop bp
  end;
end;
procedure P2;
var W: Word;
begin
  W := 3;
end;
procedure P3;
var W: Word;
begin
  W := 4;
end;
begin
  P1; P2; P3;
end.
"""
# P1 under $S-, P2 under $S-, P3 under $S+: split into units? directives are
# transitions - put $S- before P1/P2 and $S+ before P3 in one program.
SRC = SRC.replace("procedure P2;", "{$S-}procedure P2;").replace(
    "procedure P3;", "{$S+}procedure P3;")
out = dosbox.compile_make("7.01", {"EP": SRC}, "EP", timeout=600)
if "EP.EXE" not in out:
    print("REJECTED", out.get("EP.LOG", b"")[-500:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["EP.EXE"])
img = mz.image
lo = mz.cs * 16
code = img[lo:lo + 0x2000]
prologs = [m.start() for m in re.finditer(b"\x55\x89\xe5", code)]
insns = disassemble(code, 0, set())
names = ["P1(explicit-pop,$S-)", "P2(word-local,$S-)", "P3(word-local,$S+)", "main"]
for k, p in enumerate(prologs):
    q = prologs[k+1] if k+1 < len(prologs) else p + 0x60
    print(f"=== {names[k]} at {p:04X}")
    for i in insns:
        if p <= i.addr < q:
            print(f"    {i.addr:04X}: {i.raw.hex():<14} {i.text}")
