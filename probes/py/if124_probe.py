"""Probe 7.01 Error124 close-time cost of if-structure (control-flow step 3).

IF124 nests/sequences n ifs with small bodies over one integer;
find the largest compiling n to bound the per-if close-time
overhead the splitter must reserve.
"""
import sys
sys.path.insert(0, "tests")
import dosbox

def prog(n):
    lines = ["program IF124;", "var I: Integer;", "begin"]
    for k in range(n):
        lines.append(f"  if I = {k} then")
        lines.append("  begin")
        lines.append(f"    I := {k + 1};")
        lines.append("  end;")
    lines.append("end.")
    return "\n".join(lines) + "\n"

if __name__ == "__main__":
    lo, hi, best = 1, 4000, 1
    # exponential search for the failing count (one compile per step is
    # slow; bracket first with a coarse grid, then bisect)
    def compiles(n):
        out = dosbox.compile_all("7.01", {"IF124": prog(n)})
        return "IF124.EXE" in out
    grid = [50, 200, 500, 1000, 2000, 4000]
    prev = None
    for n in grid:
        ok = compiles(n)
        print(f"  n={n}: {'OK' if ok else 'FAIL'}", flush=True)
        if ok:
            best = n
        else:
            hi = n
            lo = prev or 1
            break
        prev = n
    else:
        print("all compile; no bound found")
        raise SystemExit(0)
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if compiles(mid):
            lo = mid
        else:
            hi = mid
    print(f"RESULT max compiling ifs: {lo}, first failing: {hi}")
