"""Threaded Copy through a named local (TP 7.01).

Context: OTCHLAN PREFIX_04 659/717 twins pool the Copy operand
through one frame slot across two sites (vision_threadednamed):
T1-T25 spell the operand as an expression temp, which TPC frees
at ';' and reopens (4 live temps); a named local keeps its slot
for the whole procedure (2 temps), matching the game pool.
Cases (LS: local string; A: local array[1..14] of string[8]):
  N1  LS := Copy(A[I],3,Len); GT[GI].F := GT[GI].F + LS, twice
  N2  N1 with plain GA[GI] acc (control: field vs array)
  N3  N1 with two different local strings (reopen control)
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/threadednamed_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets

TEMPLATE = """program %s;
%s
begin
  %s
end.
"""

PREFIX = """type TRec = record F0000: string[70]; end;
var GA: array[1..5] of string[70]; GI: Byte;
var GT: array[1..5] of TRec;
procedure P;
var A: array[1..14] of string[8]; I: Byte;
var LS, LS2: string;
begin
  %s
end;
"""

MAIN = "P;"

CASES = {
    "N1": ("LS := Copy(A[I], 3, Length(A[I]));\n"
           "  GT[GI].F0000 := GT[GI].F0000 + LS;\n"
           "  LS := Copy(A[I], 2, Length(A[I]));\n"
           "  GT[GI].F0000 := GT[GI].F0000 + LS;"),
    "N2": ("LS := Copy(A[I], 3, Length(A[I]));\n"
           "  GA[GI] := GA[GI] + LS;\n"
           "  LS := Copy(A[I], 2, Length(A[I]));\n"
           "  GA[GI] := GA[GI] + LS;"),
    "N3": ("LS := Copy(A[I], 3, Length(A[I]));\n"
           "  GT[GI].F0000 := GT[GI].F0000 + LS;\n"
           "  LS2 := Copy(A[I], 2, Length(A[I]));\n"
           "  GT[GI].F0000 := GT[GI].F0000 + LS2;"),
}


def show(name, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    body = list(disassemble(seg, 0, set()))
    for n, ins in enumerate(body):
        if ins.raw == b"\x55" and n + 3 < len(body) \
                and body[n + 1].raw == b"\x89\xe5" \
                and body[n + 2].raw[:1] == b"\xb8":
            print(name, "frame",
                  int.from_bytes(body[n + 2].raw[1:3], "little"))
    for ins in body:
        if ins.mnemonic == "lea" and "bp - 0x" in (ins.op_str or ""):
            print(name, hex(ins.addr), "lea", ins.op_str)
    print(name, "------")


if __name__ == "__main__":
    srcs = {}
    for name, stmt in CASES.items():
        srcs[name] = TEMPLATE % (name, PREFIX % stmt, MAIN)
    out = dosbox.compile_all("7.01", srcs)
    good = True
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            lines = log.splitlines()
            print(name, "FAILED:", lines[-3:] if lines else "?")
            good = False
            continue
        show(name, out[name + ".EXE"])
    sys.exit(0 if good else 1)
