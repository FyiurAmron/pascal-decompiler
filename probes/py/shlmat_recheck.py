"""Recompile SHLMAT under 7.0 and 7.01, dump the linked shift-helper bodies."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
sys.path.insert(0, ".")
from tests.probes import SHLMAT_SRC
for ver in ("7.0", "7.01"):
    out = dosbox.compile_all(ver, {"SHLMAT": SHLMAT_SRC}, timeout=600)
    exe = out.get("SHLMAT.EXE")
    if exe is None:
        print(ver, "REJECTED", out.get("SHLMAT.LOG", b"")[:200])
        continue
    tag = "70" if ver == "7.0" else "701"
    Path(f"build/tmp/SHLMAT_{tag}.EXE").write_bytes(exe)
    print(ver, len(exe), "bytes written")
print("SHLMAT-RECHECK-OK")
