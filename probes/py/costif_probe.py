"""Calibrate conditional-header cost: empty vs single-statement bodies.

IF124-style programs never recorded a per-if number, and merged
has ~400 conditionals whose headers the model charges as generic
statements. N `if I = k then;` (empty body: pure header cost)
and N `if I = k then I := k + 1;` (header plus known assign)
bisected to thresholds; the pair separates header from body.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/costif_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox


def prog_empty(n):
    lines = ["program CIF;", "var I: Integer;", "begin"]
    lines += ["  if I = %d then;" % k for k in range(n)]
    lines += ["end."]
    return "\n".join(lines) + "\n"


def prog_single(n):
    lines = ["program CIF;", "var I: Integer;", "begin"]
    lines += ["  if I = %d then I := %d;" % (k, k + 1) for k in range(n)]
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


re_ = maxn(lambda n: prog_empty(n), "CIFE")
rs = maxn(lambda n: prog_single(n), "CIFS")
print(f"COSTIF done: empty->{re_}, single->{rs}")
