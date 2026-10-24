"""Calibrate Pascal label definitions and `jmp near ptr` uses (Error 124).

Hypothesis: the statement-size model undercharges a procedure-scoped
Pascal label (its `label` declaration entry, its definition, and the
`jmp near ptr L` that targets it), so a body that meters under the
cap still fails with Error 124 once near-ptr jumps are converted.
Each shape is repeated N times and N is bisected to the largest count
that links with TPC 7.01; the per-repetition cost is then
32760 / N (compare the plain `asm nop end;` control).

Cases: BASE (`asm nop end;`), DEF (`Lk: asm nop end;` with the label
declared), USE (DEF plus a backward `asm jmp near ptr Lk end;` after
each), FWD (a forward `asm jmp near ptr Lk end;` before each `Lk:
asm nop end;`, the shape the decompiler emits for converted guards).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/costplabel_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox


def prog_base(n):
    lines = ["program COSTPB;", "begin"]
    lines += ["  asm nop end;"] * n
    lines += ["end."]
    return "\n".join(lines) + "\n"


def _labels(n):
    names = [f"L{k}" for k in range(n)]
    out = ["label"]
    for pos, name in enumerate(names):
        piece = name + (";" if pos == n - 1 else ",")
        if len(out[-1]) + 1 + len(piece) > 100:
            out.append("  " + piece)
        else:
            out[-1] += " " + piece
    return out


def prog_def(n):
    lines = ["program COSTPD;"] + _labels(n) + ["begin"]
    for k in range(n):
        lines.append(f"  L{k}: asm nop end;")
    lines += ["end."]
    return "\n".join(lines) + "\n"


def prog_use(n):
    lines = ["program COSTPU;"] + _labels(n) + ["begin"]
    for k in range(n):
        lines.append(f"  L{k}: asm nop end;")
        lines.append(f"  asm jmp near ptr L{k} end;")
    lines += ["end."]
    return "\n".join(lines) + "\n"


def prog_fwd(n):
    lines = ["program COSTPF;"] + _labels(n) + ["begin"]
    for k in range(n):
        lines.append(f"  asm jmp near ptr L{k} end;")
        lines.append(f"  L{k}: asm nop end;")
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
        if not ok:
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


if __name__ == "__main__":
    rb = None if "--skip-base" in sys.argv else maxn(prog_base, "COSTPB")
    rd = maxn(prog_def, "COSTPD")
    ru = maxn(prog_use, "COSTPU")
    rf = maxn(prog_fwd, "COSTPF")
    print(f"COSTPLABEL done: base->{rb}, def->{rd}, use->{ru}, fwd->{rf}")
