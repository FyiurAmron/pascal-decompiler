"""Probe: explicit `far` directive + params on a private procedure."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
UNIT = """unit FARU2;
interface
procedure P0;
implementation
procedure PPriv(x: Word); far;
begin x := x; end;
procedure P0;
begin PPriv(1); end;
end.
"""
PROG = """program FARFR2;
uses FARU2;
begin
  P0;
end.
"""
out = dosbox.compile_all("7.01", {"FARU2": UNIT, "FARFR2": PROG}, timeout=600)
for k in ("FARU2.TPU", "FARFR2.EXE"):
    if out.get(k):
        Path(f"build/tmp/{k}").write_bytes(out[k])
        print(k, "saved", len(out[k]))
    else:
        print(k, "MISSING")
