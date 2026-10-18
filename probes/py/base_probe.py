"""Probe TPC 7.01 data-segment base rule (0x50 vs 0x52)."""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

CASES = {
    # name: source; first decl is W0: Word, its store reveals the base
    "declonly": """program T;
var F: Text;
    W0: Word;
begin
  W0 := 1;
end.
""",
    "rewrite": """program T;
var F: Text;
    W0: Word;
begin
  Rewrite(F);
  W0 := 1;
  Close(F);
end.
""",
    "writeln": """program T;
var W0: Word;
begin
  WriteLn('x');
  W0 := 1;
end.
""",
    "basmcall": """program T;
var F: Text;
    W0: Word;
begin
  asm
    mov di, 0
    push ds
    push di
  end;
  W0 := 1;
end.
""",
}
for name, src in CASES.items():
    out = dosbox.compile_make("7.01", {"T": src}, "T", timeout=600)
    if "T.EXE" not in out:
        print(name, "REJECTED",
              out.get("T.LOG", b"")[-200:].decode("latin1", "replace"))
        continue
    mz = parse_mz(out["T.EXE"])
    img = mz.image
    lo = mz.cs * 16
    code = img[lo:]
    hits = [(m.start(), int.from_bytes(m.group(1), "little"))
            for m in re.finditer(b"\xc7\x06(..)\x01\x00", code)
            if int.from_bytes(m.group(1), "little") < 0x400]
    print(name, "W0 stores:", [(f"{a:04X}", f"{v:04X}") for a, v in hits])
