"""Backward var edge probe: BUNIT (uses AUNIT) sits EARLIER than AUNIT
in the main's uses clause, so BUNIT's data block links before AUNIT's,
while BUNIT's code names AUNIT's var qualified. Probes: does TPC
accept the edge, and do the addresses come out (M@50, VB@52, VA@54)?
"""
import sys, re
from pathlib import Path
sys.path.insert(0, ".")
from tpdecomp.dosbox import compile_make

work = Path("/tmp/opencode/bvep")
work.mkdir(parents=True, exist_ok=True)
work = work / str(abs(hash(str(work))) % 1000)
work.mkdir(exist_ok=True)
(work / "AUNIT.PAS").write_text(
"""unit AUNIT;
interface
var VA: Word;
implementation
begin
  VA := 0;
end.
""".replace("\n", "\r\n"))
(work / "BUNIT.PAS").write_text(
"""unit BUNIT;
interface
uses AUNIT;
var VB: Word;
implementation
begin
  VB := AUNIT.VA + 1;
end.
""".replace("\n", "\r\n"))
(work / "PROBE.PAS").write_text(
"""program Probe;
uses AUNIT, BUNIT;
var M: Word;
begin
  M := 1;
  VA := M;
  VB := M;
end.
""".replace("\n", "\r\n"))
out = compile_make("7.01", {p.stem: p.read_text() for p in work.glob("*.PAS")},
                   "PROBE")
log = out.get("PROBE.LOG", b"")
print("LOG:", log.decode("latin1", "ignore")[:600] if log else "built")
mp = (out["PROBE.MAP"] if "PROBE.MAP" in out else None)
if mp:
    text = mp.decode("latin1")
    val = text.find("Publics by Value")
    names = {}
    for m in re.finditer(r"^\s*([0-9A-F]{4}):([0-9A-F]{4})\s+(\S+)",
                         text[val:], re.M):
        seg, off, name = int(m[1], 16), int(m[2], 16), m[3]
        if name in ("M", "VA", "VB", "Input", "Output"):
            names[name] = (seg, off)
    print({k: (f"{v[0]:04X}", f"{v[1]:04X}") for k, v in sorted(names.items())})
    # BUNIT's code must read A.VA at [0x0054]: scan the image's code for
    # `03 06 54 00` (add ax,[54]) or a mov ax,[54].
    img = out["PROBE.EXE"]
    print("exe has [54] op:", img.count(b"\x06\x06\x54\x00") if isinstance(img, bytes) else img, ...)
