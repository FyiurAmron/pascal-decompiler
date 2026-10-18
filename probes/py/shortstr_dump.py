"""Dump SS main body."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

from _shortstr_src import SRC
out = dosbox.compile_make("7.01", {"SS": SRC}, "SS", timeout=600)
mz = parse_mz(out["SS.EXE"])
img = mz.image
lo = mz.cs * 16
code = img[lo:]
insns = disassemble(code, 0, set())
for i in insns:
    if i.addr < 0x70:
        print(f"    {i.addr:04X}: {i.raw.hex():<12} {i.text}")
