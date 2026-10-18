"""Calibrate the Write/WriteLn Error-124 metric per shape, implicit form.

The game's writes all use the standard files, so the rebuild
renders them implicitly (see _file_argument). Every shape is
measured in the implicit form and disassembled to confirm it
reproduces the game's code shape (the mixed Write takes
long,str,long,char - probe W5).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/wlcost3_probe.py
"""
import sys
sys.path.insert(0, "tests")
sys.path.insert(0, ".")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CAP = 32759.0
COST_ASSIGN = 12.05

PROGS = {
    "WriteLn(str)": ("  WriteLn('X%04d');\n", False),
    "Write(str)": ("  Write('X%04d');\n", False),
    "Write(long,str,long,char)": ("  Write(G, 'X%04d', G, '>');\n", True),
    "WriteLn(str,long)": ("  WriteLn('X%04d', G);\n", True),
    "WriteLn(long,str)": ("  WriteLn(G, 'X%04d');\n", True),
    "WriteLn(str,long,str)": ("  WriteLn('X%04d', G, 'Y%04d');\n", True),
    "WriteLn(str,long,char)": ("  WriteLn('X%04d', G, '>');\n", True),
}


def prog(name, n):
    tpl, needs_g = PROGS[name]
    head = "program WLCOST;\n"
    if needs_g:
        head += "var\n  G: Integer;\n"
    head += "begin\n"
    if tpl.count("%04d") == 2:
        body = "".join(tpl % (i, i) for i in range(n))
    else:
        body = "".join(tpl % i for i in range(n))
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


def shape_of(name):
    """Full instruction stream of the first statement."""
    out = dosbox.compile_all("7.01", {"WLCOST": prog(name, 1)},
                             timeout=900)
    exe = out.get("WLCOST.EXE")
    if exe is None:
        return "?"
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    code = bytes(mz.image[lo:hi])
    insns = disassemble(code, 0, set())
    start = None
    for k, ins in enumerate(insns):
        if ins.mnemonic == "mov" and ins.raw[:1] == b"\xbf":
            start = k
            break
    if start is None:
        return "?"
    seq = []
    ncalls = 0
    for ins in insns[start:start + 45]:
        if ins.mnemonic == "lcall":
            ncalls += 1
            seq.append("lc")
        else:
            seq.append(ins.raw.hex())
        if ncalls >= 6:
            break
    return " ".join(seq)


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
overhead = CAP - n_assign * COST_ASSIGN
print(f"assign max: {n_assign}  overhead: {overhead:.2f}", flush=True)

print("shapes:", flush=True)
for name in PROGS:
    print(f"  {name}: {shape_of(name)}", flush=True)

print("costs:", flush=True)
for name in PROGS:
    n = max_count(name)
    if n is None:
        print(f"  {name}: unbounded", flush=True)
        continue
    cost = (CAP - overhead) / n
    print(f"  {name}: max={n} cost={cost:.2f}", flush=True)
