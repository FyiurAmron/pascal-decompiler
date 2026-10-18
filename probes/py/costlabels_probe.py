"""Calibrate label+jump pairs and var-var assigns (metric step).

Two remaining uncalibrated terms in the merged body (~344 asm
label defs, ~46 var-var statements): N repetitions bisected to
the largest linking count. Asm labels need a jump each to be
well-formed (`@Lnn: nop` + short back-jump); var-var is plain
`I := J;`. Compares against the model's per-unit charges.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/costlabels_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox


def prog_label(n):
    lines = ["program COSTLB;", "begin", "  asm"]
    for k in range(n):
        lines += [f"    @L{k}:", "    nop", f"    jmp @L{k}"]
    lines += ["  end;", "end."]
    return "\n".join(lines) + "\n"


def prog_varvar(n):
    lines = ["program COSTVV;", "var I, J: Integer;", "begin"]
    lines += ["  I := J;"] * n
    lines += ["end."]
    return "\n".join(lines) + "\n"


def maxn(mk, name):
    def compiles(n):
        out = dosbox.compile_all("7.01", {name: mk(n)}, timeout=600)
        return name + ".EXE" in out
    grid = [200, 800, 2000, 4000]
    lo, hi = 1, None
    prev = None
    for n in grid:
        ok = compiles(n)
        print(f"  {name} n={n}: {'OK' if ok else 'FAIL'}", flush=True)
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


rl = maxn(lambda n: prog_label(n), "COSTLB")
rv = maxn(lambda n: prog_varvar(n), "COSTVV")
print(f"COSTLABELS done: labeljump->{rl}, varvar->{rv}")
