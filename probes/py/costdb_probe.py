"""Calibrate TPC 7.01 Error124 cost of db lines (metric step).

Same two-point design as the asm-line probe: N db lines of B
bytes each (B=8 vs B=64), bisecting N to the largest linking
count. Separates per-db-line from per-byte cost; the model
currently charges bytes + 1.5 extrapolated from statements.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/costdb_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox


def prog(n, per):
    items = ", ".join(f"${k % 256:02X}" for k in range(per))
    lines = ["program COSTDB;", "begin", "  asm"]
    lines += [f"    db {items}"] * n
    lines += ["  end;", "end."]
    return "\n".join(lines) + "\n"


def maxn(per, name):
    def compiles(n):
        out = dosbox.compile_all("7.01", {name: prog(n, per)}, timeout=600)
        return name + ".EXE" in out
    grid = [200, 1000, 4000, 12000]
    lo, hi = 1, None
    prev = None
    for n in grid:
        ok = compiles(n)
        print(f"  {name} per={per} n={n}: {'OK' if ok else 'FAIL'}", flush=True)
        if ok:
            best = n
        else:
            hi, lo = n, prev or 1
            break
        prev = n
    else:
        print(f"  {name}: all compile to {grid[-1]}; no bound")
        return None
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if compiles(mid):
            lo = mid
        else:
            hi = mid
    print(f"  {name} RESULT max: {lo}, first fail: {hi}", flush=True)
    return lo


r8 = maxn(8, "COSTC")
r24 = maxn(24, "COSTD")
print(f"COSTDB done: 8B->{r8}, 24B->{r24}")
