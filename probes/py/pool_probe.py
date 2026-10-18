"""Probe 7.01 string-literal pooling granularity.

The body WriteLn conversion needs the segment budget: TPC hoists a
pool copy per literal, but how many copies for N uses across M
procedures? This compiles three procedures sharing one literal plus
a procedure-private literal and counts the copies.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/pool_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment

POOL = """program POOL;
procedure P1;
begin
  WriteLn('SHAREDLIT');
end;
procedure P2;
begin
  WriteLn('SHAREDLIT');
  WriteLn('PRIVATELIT');
end;
begin
  WriteLn('SHAREDLIT');
  P1;
  P2;
end.
"""

out = dosbox.compile_all("7.01", {"POOL": POOL}, timeout=600)
exe = out.get("POOL.EXE")
if exe is None:
    log = out.get("POOL.LOG", b"").decode("latin1", "replace")
    print("REJECTED", [line.strip() for line in log.splitlines()
                       if "Error" in line][:2] or log[-300:])
    raise SystemExit(1)
mz = parse_mz(exe)
lo, hi = main_segment(mz)
code = bytes(mz.image[lo:hi])
for lit in (b"\x09SHAREDLIT", b"\x0aPRIVATELIT"):
    at, out_at = 0, []
    while True:
        at = code.find(lit, at)
        if at < 0:
            break
        out_at.append(at)
        at += 1
    print(f"{lit[1:].decode()}: {len(out_at)} copies at "
          f"{[hex(a) for a in out_at]}")
print("POOL done")
