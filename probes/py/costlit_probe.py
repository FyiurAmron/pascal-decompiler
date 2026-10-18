"""Does TPC charge string-literal source bytes in Error124?

Two thresholds with identical emitted bytes but different literal
sizes: N `S := '<k chars>'` for k=5 vs k=50. Equal thresholds mean
literals are free (kill the hypothesis); earlier failure at k=50
means per-char cost (measure it).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/costlit_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox


def prog(n, lit):
    lines = ["program COSTLIT;", "var S: string;", "begin"]
    lines += ["  S := '%s';" % lit] * n
    lines += ["end."]
    return "\n".join(lines) + "\n"


def maxn(lit, name):
    def compiles(n):
        out = dosbox.compile_all("7.01", {name: prog(n, lit)}, timeout=600)
        return name + ".EXE" in out
    grid = [200, 800, 2000, 4000]
    lo, hi = 1, None
    prev = None
    for n in grid:
        ok = compiles(n)
        print(f"  {name} len={len(lit)} n={n}: {'OK' if ok else 'FAIL'}",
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


r5 = maxn("ABCDE", "COSTL5")
r50 = maxn("A" * 50, "COSTL50")
print(f"COSTLIT done: 5ch->{r5}, 50ch->{r50}")
