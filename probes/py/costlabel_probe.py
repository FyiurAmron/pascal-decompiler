"""Calibrate asm label-definition cost (metric step).

`@Lnn: nop` sequences (labels defined, never jumped to) vs plain
`nop`: the threshold difference isolates per-label-def cost.
Model charges 1.5 + 1.5 per def; a higher true cost over ~372
body labels explains hundreds of missing units.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/costlabel_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox


def prog(n, labeled):
    lines = ["program COSTLB2;", "begin", "  asm"]
    for k in range(n):
        if labeled:
            lines.append(f"    @L{k}:")
        lines.append("    nop")
    lines += ["  end;", "end."]
    return "\n".join(lines) + "\n"


def maxn(labeled, name):
    def compiles(n):
        out = dosbox.compile_all("7.01", {name: prog(n, labeled)}, timeout=600)
        return name + ".EXE" in out
    grid = [1000, 4000, 12000, 30000]
    lo, hi = 1, None
    prev = None
    for n in grid:
        ok = compiles(n)
        print(f"  {name} labeled={labeled} n={n}: {'OK' if ok else 'FAIL'}",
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


rp = maxn(False, "COSTP")
rl = maxn(True, "COSTL")
print(f"COSTLABEL done: plain->{rp}, labeled->{rl}")
