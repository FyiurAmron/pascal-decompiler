"""Probe: TPC 7.01 far-procedure frame/epilogue regeneration."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
UNIT = """unit FARU;
interface
procedure P0;
procedure P1(x: Word);
procedure P2(x: Word; s: string);
implementation
procedure P1(x: Word);
begin x := x; end;
procedure P0;
begin end;
procedure P2(x: Word; s: string);
var v: Word;
begin v := x; end;
end.
"""
PROG = """program FARFR;
uses FARU;
begin
  P0; P1(1); P2(2, 's');
end.
"""
out = dosbox.compile_all("7.01", {"FARU": UNIT, "FARFR": PROG}, timeout=600)
for k in ("FARU.TPU", "FARFR.EXE"):
    if out.get(k):
        Path(f"build/tmp/{k}").write_bytes(out[k])
        print(k, "saved", len(out[k]))
    else:
        print(k, "MISSING", out.get(k.replace("TPU", "LOG").replace("EXE", "LOG"), b"")[-200:])
