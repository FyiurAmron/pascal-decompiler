"""Calibrate TPC 7.01 WriteLn statement Error-124 metric.

The generic statement model (bytes + 1.5 + _STMT_EXTRA=5.0)
fits the pre-entry parts (far from the cap) but the body
parts ride the cap, so any per-statement error surfaces as
Error 124 there. Bisect the statement count where a program
stops compiling, for a known baseline (`I := 1;`, 12.05
units) and for WriteLn of two literal widths, identical and
distinct literals (pools dedup per part, so identical and
distinct thresholds diverge iff pooled bytes meter).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/wlcost_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox


def prog_assign(n):
    lines = ["program WLCOST;", "var", "  I: Integer;", "begin"]
    lines += ["  I := 1;"] * n
    lines += ["end."]
    return "\n".join(lines) + "\n"


def prog_wl(n, width, distinct):
    lines = ["program WLCOST;", "begin"]
    if distinct:
        lines += [f"  WriteLn('{'X' * width}{i:04d}');"
                  for i in range(n)]
    else:
        lines += [f"  WriteLn('{'X' * width}');"] * n
    lines += ["end."]
    return "\n".join(lines) + "\n"


def compiles(src):
    out = dosbox.compile_all("7.01", {"WLCOST": src}, timeout=900)
    return "WLCOST.EXE" in out


def max_count(prog_fn, lo=1, hi=4000):
    # find an upper bound
    while compiles(prog_fn(hi)):
        lo = hi
        hi *= 2
        if hi > 20000:
            return None
    # bisect
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if compiles(prog_fn(mid)):
            lo = mid
        else:
            hi = mid
    return lo


CAP = 32759.0
COST_ASSIGN = 12.05

n_assign = max_count(prog_assign)
print(f"assign max: {n_assign}", flush=True)
overhead = CAP - n_assign * COST_ASSIGN
print(f"derived overhead: {overhead:.2f}", flush=True)

for width in (1, 10, 30, 54):
    n_same = max_count(lambda n: prog_wl(n, width, False))
    n_dist = max_count(lambda n: prog_wl(n, width, True))
    if n_same is None or n_dist is None:
        print(f"width {width}: unbounded", flush=True)
        continue
    cost_same = (CAP - overhead) / n_same
    cost_dist = (CAP - overhead) / n_dist
    print(f"width {width}: same max={n_same} "
          f"cost={cost_same:.2f} extra={cost_same - width - 1.5:.2f} | "
          f"distinct max={n_dist} cost={cost_dist:.2f} "
          f"extra={cost_dist - width - 1.5:.2f}", flush=True)
