"""Probe TPC 7.01 global short-string layout: dump main body."""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

from _shortstr_src import SRC

open("build/tmp/ss_src_check.pas", "w").write(SRC)
out = dosbox.compile_make("7.01", {"SS": SRC}, "SS", timeout=600)
if "SS.EXE" not in out:
    print("REJECTED", out.get("SS.LOG", b"")[-400:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["SS.EXE"])
img = mz.image
print("cs:", hex(mz.cs), "imglen:", hex(len(img)))
lo = mz.cs * 16
code = img[lo:]
# program end: find Halt (CD 20 after mov ah,4C?) or justtake last 300 bytes of code seg
# code seg end: next segment or data; approximate: search backwards for main body:
# main calls System init then body; body has our assigns. scan for C7 06 (mov w,imm)
hits = [(m.start(), int.from_bytes(m.group(1), "little"))
        for m in re.finditer(b"\xc7\x06(..)", code)]
print("mov-word-imm sites:", [(f"{a:04X}", f"{v:04X}") for a, v in hits])
# StrEqual far calls: 9A + B5B-ish? find all 9A calls in last 2KB of code
import re
print("all 9A calls:")
for m in re.finditer(b"\x9a(..)\x06\x00", code):
    print(f"    cs+{m.start():04X}: seg=1B? off={int.from_bytes(m.group(1), 'little'):04X} raw={m.group(0).hex()}")
print("55 89 e5 prologues:", [f"{m.start():04X}" for m in re.finditer(b"\x55\x89\xe5", code)][:20])
