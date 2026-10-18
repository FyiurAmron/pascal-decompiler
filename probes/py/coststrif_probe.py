"""Calibrate string-conditional header cost (metric step).

Numeric `if I = k then;` meters ~21.5 (probe COSTIF), but merged
body headers are mostly string compares over a helper call. N
`if S = 'lit' then;` bisected gives the string-header rate the
model must charge `if `-prefixed lines.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/coststrif_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox


def prog(n):
    lines = ["program COSTSI;", "var S: string;", "begin"]
    lines += ["  S := 'x';"]
    lines += ["  if S = 'AA' then;"] * n
    lines += ["end."]
    return "\n".join(lines) + "\n"


def compiles(n):
    out = dosbox.compile_all("7.01", {"COSTSI": prog(n)}, timeout=600)
    return "COSTSI.EXE" in out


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
print(f"COSTSTRIF RESULT max: {lo}, first fail: {hi}", flush=True)
