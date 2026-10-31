"""Call-result str_eq operands (vision_streqcallres.md).

N1 is the vision as-written: unit, interface string function
F (hence far, called push-cs + near-call, retf 2),
`if L84 = F(A2)` with a sized local - the bare thread
reproduces shape-identical to the game sites. N2 pins far as
a non-axis (byte-identical to N1). N3 reverses the compare
(second operand pushed after the call, still no assignback).
N4 uses a value string local (bare too). K1 remakes the old
callcmp probe's own program case under 7.01 and 7.0: bare at
the compare under both, refuting its dead-end verdict. A bare
thread is a near call immediately followed by the str_eq far
call.

Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/callres_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import main_segment, parse_mz
from tpdecomp.tpu import parse_tpu

FUN_NEAR = ("function F(X: Word): string;\n"
            "var T: string;\n"
            "begin\n"
            "  Str(X, T);\n"
            "  F := T;\n"
            "end;\n")

FUN_FAR = ("function F(X: Word): string;\n"
           "var T: string;\n"
           "begin\n"
           "  Str(X, T);\n"
           "  F := T;\n"
           "end;\n")


def unit(name, iface, fun, var, init, cond):
    return ("unit %s;\n"
            "interface\n"
            "%s\n"
            "procedure P(A2: Word; var A3: Byte);\n"
            "implementation\n"
            "%s\n"
            "procedure P(A2: Word; var A3: Byte);\n"
            "var %s;\n"
            "begin\n"
            "  %s;\n"
            "  %s\n"
            "end;\n"
            "end.\n") % (name, iface, fun, var, init, cond)


IFACE_NEAR = "function F(X: Word): string;"
IFACE_FAR = "function F(X: Word): string; far;"

CASES = {
    "N1": unit("N1", IFACE_NEAR, FUN_NEAR, "L84: string[80]",
               "L84 := ''", "if L84 = F(A2) then A3 := 1;"),
    "N2": unit("N2", IFACE_FAR, FUN_FAR, "L84: string[80]",
               "L84 := ''", "if L84 = F(A2) then A3 := 1;"),
    "N3": unit("N3", IFACE_NEAR, FUN_NEAR, "L84: string[80]",
               "L84 := ''", "if F(A2) = L84 then A3 := 1;"),
    "N4": unit("N4", IFACE_NEAR, FUN_NEAR, "S: string",
               "S := ''", "if S = F(A2) then A3 := 1;"),
}


def scan(code):
    ins = list(disassemble(bytes(code), 0, set()))
    bare, split, rets = 0, 0, []
    for n, insn in enumerate(ins):
        if insn.mnemonic in ("ret", "retf") and insn.raw[:1] in (b"\xc2",
                                                                 b"\xca"):
            rets.append(int.from_bytes(insn.raw[1:3], "little"))
        if insn.mnemonic != "call" or insn.far_call is not None:
            continue
        if n + 1 >= len(ins):
            continue
        nxt = ins[n + 1]
        if nxt.mnemonic == "lcall" and nxt.far_call is not None:
            bare += 1
            continue
        window = ins[n + 1:n + 9]
        if any(i.mnemonic == "lcall" for i in window):
            split += 1
    return ins, bare, split, rets


PROG = ("program K1;\n"
        "function F(X: Word): string; far;\n"
        "var T: string;\n"
        "begin\n"
        "  Str(X, T);\n"
        "  F := T;\n"
        "end;\n"
        "procedure P(X: Word); far;\n"
        "var S: string;\n"
        "begin\n"
        "  S := 'a';\n"
        "  if S = F(X) then S := 'b';\n"
        "end;\n"
        "begin\n"
        "  P(3);\n"
        "end.\n")


def show_exe(tag, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    ins, bare, split, rets = scan(bytes(mz.image[lo:hi]))
    print("%s main: bare=%d split=%d rets=%s" % (tag, bare, split, rets))
    for n, insn in enumerate(ins):
        if insn.mnemonic != "call" or insn.far_call is not None:
            continue
        window = ins[n + 1:n + 9]
        if not any(i.mnemonic == "lcall" for i in window[:1]) \
                and not any(i.mnemonic == "lcall" for i in window):
            continue
        for i in ins[max(0, n - 6):n + 4]:
            print("   %04x %-28s %s" % (i.addr, i.raw.hex(" "), i.text))
        print("   --")


def main():
    out = dosbox.compile_all("7.01", CASES, timeout=600)
    rc = 0
    for name in sorted(CASES):
        key = name + ".TPU"
        if key not in out:
            print(name, "COMPILE-FAILED")
            print(out.get(name + ".LOG", b"").decode("latin1", "replace"))
            rc = 1
            continue
        for b, block in enumerate(parse_tpu(out[key]).blocks):
            ins, bare, split, rets = scan(block.code)
            print("%s block%d: len=%d bare=%d split=%d rets=%s"
                  % (name, b, len(block.code), bare, split, rets))
            for i in ins:
                print("   %04x %-28s %s" % (i.addr, i.raw.hex(" "),
                                            i.text))
    for ver in ("7.01", "7.0"):
        prog = dosbox.compile_all(ver, {"K1": PROG}, timeout=600)
        if "K1.EXE" not in prog:
            print("K1-%s COMPILE-FAILED" % ver)
            print(prog.get("K1.LOG", b"").decode("latin1", "replace"))
            rc = 1
            continue
        show_exe("K1-" + ver, prog["K1.EXE"])
    return rc


if __name__ == "__main__":
    sys.exit(main())
