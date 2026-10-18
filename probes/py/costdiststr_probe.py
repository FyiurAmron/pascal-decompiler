"""Calibrate distinct-literal string-if cost (metric step).

COSTSTRIF measured ~38.2 per `if S = 'AA' then;` with one shared
literal, but merged body compares against ~189 distinct literals.
N distinct-literal compares bisected gives the per-unit rate the
model must charge merged string-if headers. If distinct matches
shared, the pool is free and 38.2 rules; if higher, each new
literal adds pool cost.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/costdiststr_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox


def prog(n):
    lines = ["program COSTDS;", "var S: string;", "begin"]
    lines += ["  S := 'x';"]
    lines += ["  if S = 'X%03d' then;" % k for k in range(n)]
    lines += ["end."]
    return "\n".join(lines) + "\n"


def compiles(n):
    out = dosbox.compile_all("7.01", {"COSTDS": prog(n)}, timeout=600)
    return "COSTDS.EXE" in out


grid = [200, 800, 2000, 4000]
lo, hi = 1, None
prev = None
for n in grid:
    ok = compiles(n)
    print("  n=%d: %s" % (n, "OK" if ok else "FAIL"), flush=True)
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
print("COSTDISTSTR RESULT max: %d, first fail: %d" % (lo, hi), flush=True)
