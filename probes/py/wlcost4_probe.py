"""Validate the write-statement cost model on more shapes.

The model extra = 5.54 + 7.51*n_str + 8.94*n_long +
5.01*n_char was fit on five shapes. This probe measures
the remaining shapes (0-arg, 1-long, 1-char, 2-str,
2-long) to confirm the model predicts them.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/wlcost4_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox

CAP = 32759.0
COST_ASSIGN = 12.05

PROGS = {
    "WriteLn()": ("  WriteLn;\n", False),
    "WriteLn(str)": ("  WriteLn('X%04d');\n", False),
    "WriteLn(str,str)": ("  WriteLn('X%04d', 'Y%04d');\n", False),
    "WriteLn(long)": ("  WriteLn(G);\n", True),
    "WriteLn(long,long)": ("  WriteLn(G, G);\n", True),
    "WriteLn(char)": ("  WriteLn('ab');\n", False),
    "WriteLn(str,long)": ("  WriteLn('X%04d', G);\n", True),
    "WriteLn(str,long,str)": ("  WriteLn('X%04d', G, 'Y%04d');\n",
                              False),
    "WriteLn(str,long,char)": ("  WriteLn('X%04d', G, '>');\n",
                               True),
    "Write(long,str,long,char)": ("  Write(G, 'X%04d', G, '>');\n",
                                  True),
}


def prog(name, n):
    tpl, needs_g = PROGS[name]
    head = "program WLCOST;\n"
    if needs_g:
        head += "var\n  G: Integer;\n"
    head += "begin\n"
    if "%04d" in tpl:
        if tpl.count("%04d") == 2:
            body = "".join(tpl % (i, i) for i in range(n))
        else:
            body = "".join(tpl % i for i in range(n))
    else:
        body = tpl * n
    return head + body + "end.\n"


def compiles(name, n):
    out = dosbox.compile_all("7.01", {"WLCOST": prog(name, n)},
                             timeout=900)
    return "WLCOST.EXE" in out


def max_count(name, lo=1, hi=2000):
    while compiles(name, hi):
        lo = hi
        hi *= 2
        if hi > 20000:
            return None
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if compiles(name, mid):
            lo = mid
        else:
            hi = mid
    return lo


def compiles_assign(n):
    src = ("program WLCOST;\nvar\n  I: Integer;\nbegin\n"
           + "".join("  I := 1;\n" for _ in range(n)) + "end.\n")
    out = dosbox.compile_all("7.01", {"WLCOST": src}, timeout=900)
    return "WLCOST.EXE" in out


lo, hi = 1, 2000
while compiles_assign(hi):
    lo = hi
    hi *= 2
while lo + 1 < hi:
    mid = (lo + hi) // 2
    if compiles_assign(mid):
        lo = mid
    else:
        hi = mid
n_assign = lo
base = CAP - n_assign * COST_ASSIGN
print(f"assign max: {n_assign}  base: {base:.2f}", flush=True)

SHAPES = {
    # name: (bytes, n_str, n_long, n_char)
    "WriteLn()": (15, 0, 0, 0),
    "WriteLn(str)": (28, 1, 0, 0),
    "WriteLn(str,str)": (45, 2, 0, 0),
    "WriteLn(long)": (29, 0, 1, 0),
    "WriteLn(long,long)": (48, 0, 2, 0),
    "WriteLn(char)": (18, 0, 0, 1),
    "WriteLn(str,long)": (42, 1, 1, 0),
    "WriteLn(str,long,str)": (55, 2, 1, 0),
    "WriteLn(str,long,char)": (53, 1, 1, 1),
    "Write(long,str,long,char)": (67, 1, 2, 1),
}

for name, (nbytes, ns, nl, nc) in SHAPES.items():
    n = max_count(name)
    if n is None:
        print(f"{name}: unbounded", flush=True)
        continue
    cost = (CAP - base) / n
    extra = cost - nbytes - 1.5
    model = 5.54 + 7.51 * ns + 8.94 * nl + 5.01 * nc
    print(f"  {name}: max={n} cost={cost:.2f} "
          f"extra={extra:.2f} model={model:.2f} "
          f"diff={extra - model:+.2f}", flush=True)
