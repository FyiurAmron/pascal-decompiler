import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

from _local_layout_src import SRC
out = dosbox.compile_make("7.01", {"LP": SRC}, "LP", timeout=600)
if "LP.EXE" not in out:
    print("REJECTED", out.get("LP.LOG", b"")[-500:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["LP.EXE"])
img = mz.image
lo = mz.cs * 16
code = img[lo:lo + 0x3000]
prologs = [m.start() for m in re.finditer(b"\x55\x89\xe5", code)]
insns = disassemble(code, 0, set())
names = ["P1(B)", "P2(W)", "P3(B,W)", "P4(W,B)", "P5(B1,B2)", "P6(S[10])", "P7(A[1..3] of S[5])", "main"]
for k, p in enumerate(prologs):
    q = prologs[k+1] if k+1 < len(prologs) else p + 0x300
    print(f"=== {names[k]} at {p:04X} (size byte={code[p+4] if code[p+3]==0xB8 else 0})")
    for i in insns:
        if p <= i.addr < q and ("[bp" in i.text or "lea" in i.text or i.mnemonic in ("ret", "retf")):
            print(f"    {i.addr:04X}: {i.text}")
