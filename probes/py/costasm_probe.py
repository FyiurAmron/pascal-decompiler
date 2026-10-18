"""Calibrate TPC 7.01 Error124 cost of plain asm lines (metric step).

The model charges every line bytes + 1.5, but that per-line term
was measured on Pascal statements, never isolated for plain asm
lines - extrapolated. Two sizes separate per-line from per-byte:
1-byte `nop` vs 3-byte `mov ax, ax`, N copies in one asm block,
bisecting N to the largest linking count. cost = a + b*bytes
solves from the pair.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/costasm_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox


def prog(n, body):
    lines = ["program COSTASM;", "begin", "  asm"]
    lines += ["    %s" % body] * n
    lines += ["  end;", "end."]
    return "\n".join(lines) + "\n"


def maxn(body, name, grid):
    def compiles(n):
        out = dosbox.compile_all("7.01", {name: prog(n, body)}, timeout=600)
        return name + ".EXE" in out
    lo, hi, best = grid[0], None, grid[0]
    prev = None
    for n in grid:
        ok = compiles(n)
        print(f"  {name} n={n}: {'OK' if ok else 'FAIL'}", flush=True)
        if ok:
            best = n
        else:
            hi, lo = n, prev or grid[0]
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


r1 = maxn("nop", "COSTA", [12000, 24000, 48000])
print(f"COSTASM done: 1B->{r1} (3B known: 9349)")
