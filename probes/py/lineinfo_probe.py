"""Probe TPC $D+ line-info table format (LINEINFO).

Compiles tiny units with controlled line layouts and dumps each
TPU's raw line section (line_count..sym_size). Cases isolate one
layout feature each: baseline (one statement per line), packed
(three statements one line), wrapped (one statement two lines),
blanks, comments, two procs. Derives the table encoding by
controlled variation; MONSTRA then verifies the decode against
its known 53-line source.

Run: python3 probes/py/lineinfo_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.tpu import parse_tpu

HDR = "unit ULI;\ninterface\nvar A, B, C: Integer;\nprocedure P;\nimplementation\n"
BASE = HDR + """procedure P;
begin
  A := 1;
  B := 2;
  C := 3;
end;
begin
end.
"""
PACKED = HDR + """procedure P;
begin
  A := 1; B := 2; C := 3;
end;
begin
end.
"""
WRAPPED = HDR + """procedure P;
begin
  if (A = 1) and
    (B = 2) then
    C := 3;
end;
begin
end.
"""
BLANKS = HDR + """procedure P;
begin
  A := 1;

  B := 2;


  C := 3;
end;
begin
end.
"""
COMMENTS = HDR + """procedure P;
begin
  A := 1;
  { one }
  B := 2;
  { two
    lines }
  C := 3;
end;
begin
end.
"""
TWOPROC = HDR + """procedure P;
begin
  A := 1;
end;
procedure Q;
begin
  B := 2;
end;
begin
  P;
end.
"""


def dump(tag, src):
    print(f"===== {tag} ({len(src.splitlines())} src lines) =====")
    for n, line in enumerate(src.splitlines(), 1):
        print(f"  {n:>3}: {line}")
    out = dosbox.compile_all("7.01", {"ULI": src})
    assert "ULI.TPU" in out, out.get("ULI.LOG", b"")[:300]
    raw = out["ULI.TPU"]
    t = parse_tpu(raw)
    h = t.hdr
    sec = raw[h["line_count"]:h["sym_size"]]
    print(f"  count+table {len(sec)} bytes: {sec.hex(' ')}")
    for b in t.blocks:
        print(f"  code block {b.index}: {len(b.code)} bytes")


if __name__ == "__main__":
    for tag, src in (("BASE", BASE), ("PACKED", PACKED),
                     ("WRAPPED", WRAPPED), ("BLANKS", BLANKS),
                     ("COMMENTS", COMMENTS), ("TWOPROC", TWOPROC)):
        dump(tag, src)
    print("LINEINFO-PROBE-OK")
