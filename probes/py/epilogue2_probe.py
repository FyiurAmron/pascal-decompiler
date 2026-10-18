import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

SRC = """program EP;
var G: Word;
{$S+}
procedure P4;
begin
  G := 1;
  asm
    pop bp
  end;
end;
procedure P5;
begin
  asm
    pop bp
  end;
  G := 1;
end;
begin
  P4; P5;
end.
"""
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
names = ["P4(stmt+pop)", "P5(pop+stmt)", "main"]
for k, p in enumerate(prologs):
    q = prologs[k+1] if k+1 < len(prologs) else p + 0x60
    print(f"=== {names[k]} at {p:04X}")
    for i in insns:
        if p <= i.addr < q:
            print(f"    {i.addr:04X}: {i.raw.hex():<14} {i.text}")
