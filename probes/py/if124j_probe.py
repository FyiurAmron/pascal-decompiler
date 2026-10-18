"""Probe 7.01 Error124 with labels+jumps inside ifs (control-flow step 4).

IF124 (bare sequential ifs) matches the model (~40/if). Real code
mixes labels and forward/backward jumps; IF124J puts a forward
conditional jump plus a label in every if body to see whether the
capacity per if drops (which would explain body parts failing at
model-32700).
"""
import sys
sys.path.insert(0, "tests")
import dosbox

def prog(n):
    names = [f"L{k}" for k in range(n + 1)]
    decl = ["label"]
    for i in range(0, len(names), 8):
        chunk = names[i:i + 8]
        decl.append("  " + ", ".join(chunk) + (
            "," if i + 8 < len(names) else ";"))
    lines = ["program IF124J;"] + decl + ["var I: Integer;", "begin"]
    for k in range(n):
        lines.append(f"  if I = {k} then")
        lines.append("  begin")
        lines.append(f"    I := {k + 1};")
        lines.append(f"    if I = 9999 then goto L{k};")
        lines.append(f"  L{k + 1}:")
        lines.append("  end;")
    lines.append("L0:")
    lines.append("end.")
    return "\n".join(lines) + "\n"

if __name__ == "__main__":
    def compiles(n):
        out = dosbox.compile_all("7.01", {"IF124J": prog(n)})
        return "IF124J.EXE" in out
    grid = [50, 100, 200, 400]
    prev = None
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
