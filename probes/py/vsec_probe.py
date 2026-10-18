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
print("mov-di-ds sites:")
for m in re.finditer(b"\xbf(..)\x1e\x57", code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x1000:
        print(f"    cs+{m.start():04X}: di=0x{v:04X}")
print("byte stores C6 06:")
for m in re.finditer(b"\xc6\x06(..)", code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x1000:
        print(f"    cs+{m.start():04X}: [{v:04X}]")
