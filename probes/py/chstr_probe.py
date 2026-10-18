"""Probe: stock identity of the char-to-string core (OTCHLAN 0xB86).

`S := C` (string from char/byte) should compile through a
frameless core taking (far dest, byte) and storing [1][byte]
with `retf 2`. Fingerprint it by homology (masked windows
only if stock differs), never by guess; zero-spurious-hits
gate each entry.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
PROG = """program CHSTR;
var s: string; c: Char; b: Byte;
begin
  c := 'a'; s := c;
  b := 66; s := Chr(b);
end.
"""
out = dosbox.compile_all("7.01", {"CHSTR": PROG}, timeout=600)
for k in ("CHSTR.EXE",):
    if out.get(k):
        Path(f"build/tmp/{k}").write_bytes(out[k])
        print(k, "saved", len(out[k]))
    else:
        print(k, "MISSING", out.get("CHSTR.LOG", b"")[-200:])
