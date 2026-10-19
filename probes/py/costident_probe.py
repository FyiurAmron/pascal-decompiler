"""Does TPC charge identifier length in Error124 (metric step)?

Emitted names grow when a unit qualifies a foreign owner, and the
synthetic cells add four hex digits. N assigns through a 3-char vs a
30-char variable name, bisected: equal thresholds mean names are
free; earlier failure at long names means per-char cost (and a
renaming lever for fitting).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/costident_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox


def prog(n, var):
    lines = [f"program COSTID;", f"var {var}: Integer;", "begin"]
    lines += [f"  {var} := 1;"] * n
    lines += ["end."]
    return "\n".join(lines) + "\n"


def maxn(var, name):
    def compiles(n):
        out = dosbox.compile_all("7.01", {name: prog(n, var)}, timeout=600)
        return name + ".EXE" in out
    grid = [200, 800, 2000, 4000]
    lo, hi = 1, None
    prev = None
    for n in grid:
        ok = compiles(n)
        print(f"  {name} len={len(var)} n={n}: {'OK' if ok else 'FAIL'}",
              flush=True)
        if ok:
            best = n
        else:
            hi, lo = n, prev or 1
            break
        prev = n
    else:
        print(f"  {name}: all compile; no bound")
        return None
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if compiles(mid):
            lo = mid
        else:
            hi = mid
    print(f"  {name} RESULT max: {lo}, first fail: {hi}", flush=True)
    return lo


rs = maxn("I", "COSTS")
rl = maxn("A12345678901234567890123456789", "COSTL")
print(f"COSTIDENT done: short->{rs}, long->{rl}")
