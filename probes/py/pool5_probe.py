"""Probe: do all of 5 WriteLn literals pool in one procedure (TPC 7.01)?"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
SRC = """program POOL5;
var F: Text;
procedure P;
begin
  WriteLn(F, 'Powoli sie rozjasnia.');
  WriteLn(F, 'Zaczyna switac.');
  WriteLn(F, 'Nastaje noc.');
  WriteLn(F, 'Slonce jest coraz nizej.');
  WriteLn(F, 'Zaczyna sie zmierzchac.');
end;
begin
  Assign(F, 'x.txt');
  Rewrite(F);
  P;
  Close(F);
end.
"""
out = dosbox.compile_all("7.01", {"POOL5": SRC}, timeout=600)
exe = out.get("POOL5.EXE")
if exe is None:
    print("REJECTED", out.get("POOL5.LOG", b"")[-200:])
else:
    for pat in (b"Powoli", b"Zaczyna switac", b"Nastaje noc", b"Slonce", b"zmierzchac"):
        print(pat, "pooled" if pat in exe else "MISSING")
