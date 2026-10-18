"""Probe 7.01 Error124 cost of bare compound statements (control-flow step 5).

IF124B wraps every statement in its own begin/end (no ifs, no
labels, no jumps) to isolate any per-block close-time overhead
from per-if costs.
"""
import sys
sys.path.insert(0, "tests")
import dosbox

def prog(n):
    lines = ["program IF124B;", "var I: Integer;", "begin"]
    for k in range(n):
        lines.append("  begin")
        lines.append(f"    I := {k};")
        lines.append("  end;")
    lines.append("end.")
    return "\n".join(lines) + "\n"

if __name__ == "__main__":
    def compiles(n):
        out = dosbox.compile_all("7.01", {"IF124B": prog(n)})
        return "IF124B.EXE" in out
    grid = [200, 500, 1000, 2000]
    lo, hi = 1, None
    for n in grid:
        ok = compiles(n)
        print(f"  n={n}: {'OK' if ok else 'FAIL'}", flush=True)
        if ok:
            lo = n
        else:
            hi = n
            break
    else:
        print("all compile")
        raise SystemExit(0)
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if compiles(mid):
            lo = mid
        else:
            hi = mid
    print(f"RESULT max: {lo}, first fail: {hi}")
