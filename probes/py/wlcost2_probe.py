"""Calibrate the Write statement Error-124 metric per shape.

The 1-arg WriteLn meters at 42.55 (28 code bytes + 1.5 +
13.05 extra). This probe checks whether the 13.05 extra is
constant across shapes with different far-call counts (the
mixed Write has 6 far calls, a 1-string Write 2), and
verifies each probe program emits the game's exact shape.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/wlcost2_probe.py
"""
import sys
sys.path.insert(0, "tests")
sys.path.insert(0, ".")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CAP = 32759.0
COST_ASSIGN = 12.05


def prog_assign(n):
    return ("program WLCOST;\nvar\n  I: Integer;\nbegin\n"
            + "".join("  I := 1;\n" for _ in range(n))
            + "end.\n")


def prog_wl(n):
    return ("program WLCOST;\nbegin\n"
            + "".join("  WriteLn('X%04d');\n" % i
                      for i in range(n))
            + "end.\n")


def prog_mixed(n):
    return ("program WLCOST;\nvar\n  G: Integer;\nbegin\n"
            + "".join("  Write(Output, 'X%04d', G, '>');\n" % i
                      for i in range(n))
            + "end.\n")


def prog_str_write(n):
    return ("program WLCOST;\nbegin\n"
            + "".join("  Write(Output, 'X%04d');\n" % i
                      for i in range(n))
            + "end.\n")


def prog_strlongstr_wl(n):
    return ("program WLCOST;\nvar\n  G: Integer;\nbegin\n"
            + "".join("  WriteLn(Output, 'X%04d', G, 'Y%04d');\n"
                      % (i, i)
                      for i in range(n))
            + "end.\n")


def compiles(src):
    out = dosbox.compile_all("7.01", {"WLCOST": src}, timeout=900)
    return "WLCOST.EXE" in out


def max_count(prog_fn, lo=1, hi=2000):
    while compiles(prog_fn(hi)):
        lo = hi
        hi *= 2
        if hi > 20000:
            return None
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if compiles(prog_fn(mid)):
            lo = mid
        else:
            hi = mid
    return lo


def shape_of(src):
    """Disassemble the probe's main segment, return the instruction
    bytes of its first statement (past the startup call)."""
    out = dosbox.compile_all("7.01", {"WLCOST": src}, timeout=900)
    exe = out.get("WLCOST.EXE")
    if exe is None:
        return None
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    code = bytes(mz.image[lo:hi])
    # find the first `mov di, imm` (the file setup) after the
    # startup far call
    insns = disassemble(code, 0, set())
    start = None
    for k, ins in enumerate(insns):
        if ins.mnemonic == "mov" and ins.raw[:1] == b"\xbf":
            start = k
            break
    if start is None:
        return "?"
    seq = []
    for ins in insns[start:start + 40]:
        if ins.mnemonic == "lcall":
            seq.append("lcall")
        else:
            seq.append(ins.raw.hex())
        if ins.mnemonic == "lcall" and len(seq) > 3:
            # stop after a few calls
            if sum(1 for s in seq if s == "lcall") >= 3:
                break
    return " ".join(seq)


n_assign = max_count(prog_assign)
overhead = CAP - n_assign * COST_ASSIGN
print(f"assign max: {n_assign}  overhead: {overhead:.2f}", flush=True)

for name, fn in (("WriteLn(str)", prog_wl),
                 ("Write(str,long,str,char)", prog_mixed),
                 ("Write(str)", prog_str_write),
                 ("WriteLn(str,long,str)", prog_strlongstr_wl)):
    n = max_count(fn)
    if n is None:
        print(f"{name}: unbounded", flush=True)
        continue
    cost = (CAP - overhead) / n
    print(f"{name}: max={n} cost={cost:.2f}", flush=True)

print("\nshapes (first statement):", flush=True)
for name, fn in (("WriteLn(str)", prog_wl),
                 ("Write(str,long,str,char)", prog_mixed),
                 ("Write(str)", prog_str_write),
                 ("WriteLn(str,long,str)", prog_strlongstr_wl)):
    src = fn(2)
    print(f"  {name}: {shape_of(src)}", flush=True)
