import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz
from _vsec_src import SRC
out = dosbox.compile_make("7.01", {"VS": SRC}, "VS", timeout=600)
if "VS.EXE" not in out:
    print("REJECTED", out.get("VS.LOG", b"")[-600:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["VS.EXE"])
img = mz.image
lo = mz.cs * 16
code = img[lo:]
for m in re.finditer(re.escape(b"\xbf") + b"(..)" + re.escape(b"\x1e\x57"), code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x1000:
        print(f"    movdi cs+{m.start():04X}: di=0x{v:04X}")
for m in re.finditer(re.escape(b"\xc7\x06") + b"(..)", code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x1000:
        print(f"    movw cs+{m.start():04X}: [{v:04X}]")
for m in re.finditer(re.escape(b"\xc6\x06") + b"(..)(.)", code):
    v = int.from_bytes(m.group(1), "little")
    val = m.group(2)[0]
    if v < 0x1000:
        print(f"    movb [{v:04X}] := {val}")
