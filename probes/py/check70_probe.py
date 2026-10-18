import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz
from _local_layout_src import SRC
for ver in ("7.0", "7.01"):
    out = dosbox.compile_make(ver, {"LP": SRC}, "LP", timeout=600)
    if "LP.EXE" not in out:
        print(ver, "REJECTED", out.get("LP.LOG", b"")[-200:].decode("latin1", "replace"))
        continue
    mz = parse_mz(out["LP.EXE"])
    img = mz.image
    lo = mz.cs * 16
    code = img[lo:lo + 0x3000]
    import re
    prologs = [m.start() for m in re.finditer(b"\x55\x89\xe5", code)]
    print(f"{ver}: {len(prologs)} prologues, P1: {code[prologs[0]:prologs[0]+14].hex(' ')}")
