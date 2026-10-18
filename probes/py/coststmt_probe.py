"""Calibrate TPC 7.01 per-statement cost at scale (metric step).

Small-scale probes put a minimal assignment at ~12 units, but the
model must hold for thousand-statement bodies: N `I := 1;`
bisected to the largest linking count tests whether statement
cost stays linear at scale or amortizes down.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/coststmt_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox


def prog(n):
    lines = ["program COSTSTMT;", "var I: Integer;", "begin"]
    lines += ["  I := 1;"] * n
    lines += ["end."]
    return "\n".join(lines) + "\n"


def compiles(n):
    out = dosbox.compile_all("7.01", {"COSTSTMT": prog(n)}, timeout=600)
    return "COSTSTMT.EXE" in out


grid = [500, 1500, 3000, 6000]
lo, hi = 1, None
prev = None
for n in grid:
    ok = compiles(n)
    print(f"  n={n}: {'OK' if ok else 'FAIL'}", flush=True)
    if ok:
        best = n
    else:
        hi, lo = n, prev or 1
        break
    prev = n
else:
    print("all compile; no bound")
    raise SystemExit(0)
while lo + 1 < hi:
    mid = (lo + hi) // 2
    if compiles(mid):
        lo = mid
    else:
        hi = mid
print(f"COSTSTMT RESULT max: {lo}, first fail: {hi}", flush=True)
