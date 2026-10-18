"""Does TPC charge long db lines superlinearly (Error124)?

Probes COSTDB validated 8B and 24B lines at bytes + 1.5, but body
pools run to ~120 columns (~30 items). N 30-item db lines
bisected: threshold near bytes-implied value means linear
(weighing the hypothesis dead); far below means per-item cost.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/costdb30_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox


def prog(n):
    items = ", ".join("$%02X" % (k % 256) for k in range(22))
    lines = ["program COSTDB30;", "begin", "  asm"]
    lines += ["    db %s" % items] * n
    lines += ["  end;", "end."]
    return "\n".join(lines) + "\n"


def compiles(n):
    out = dosbox.compile_all("7.01", {"COSTDB30": prog(n)}, timeout=600)
    return "COSTDB30.EXE" in out


grid = [200, 800, 2000, 4000]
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
print(f"COSTDB30 RESULT max: {lo}, first fail: {hi}", flush=True)
