"""Probe which file statements flip TPC 7.01 data base to 0x52."""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

CASES = {
    "write": """program T;
var F: Text;
    W0: Word;
begin
  Assign(F, 'a');
  Rewrite(F);
  Write(F, 'x');
  W0 := 1;
  Close(F);
end.
""",
    "read": """program T;
var F: Text;
    W0: Word;
begin
  Assign(F, 'a');
  Reset(F);
  Read(F, W0);
  Close(F);
end.
""",
    "append": """program T;
var F: Text;
    W0: Word;
begin
  Assign(F, 'a');
  Append(F);
  W0 := 1;
  Close(F);
end.
""",
    "erase": """program T;
var F: Text;
    W0: Word;
begin
  Assign(F, 'a');
  Rewrite(F);
  Close(F);
  Erase(F);
  W0 := 1;
end.
""",
    "rename": """program T;
var F: Text;
    W0: Word;
begin
  Assign(F, 'a');
  Rename(F, 'b');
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
