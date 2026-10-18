"""Discrimination battery for the BP7.0 toolchain (tools/tp70).

StackCheck offset, shift-helper form, mov evaluator shape,
range/overflow helpers - the same probes that fingerprinted
the stock toolchain, run against 7.0 bits.
"""
import os
import sys

sys.path.insert(0, ".")
sys.path.insert(0, "tests")
os.environ["TP70_DIR"] = "tools/tp70"
import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import _verified_code, analyse

print("compiler:", dosbox.compiler_dir("7.0"))
srcs = {
    "GSCK": ("program GSCK;\nprocedure P(a: Integer);\nvar x, y: Integer;\n"
             "begin\n  x := a + 1;\n  y := x * 2;\n  if y > 100 then x := y;\nend;\n"
             "begin\n  P(5);\nend.\n"),
    "GSHF": ("program GSHF;\nvar L, R: LongInt;\nbegin\n  L := $12345678;\n"
             "  R := L shl 17;\n  R := L shr 17;\nend.\n"),
    "GMOV": ("program GMOV;\nvar T: Text; B: ShortInt; W2: Word;\nbegin\n"
             "  Assign(T, '');\n  Rewrite(T);\n"
             "  writeln(T, 'A fairly long literal string here', $2DF - W2 + B, 'tail');\n"
             "  Close(T);\nend.\n"),
    "GRNG": ("program GRNG;\n{$R+}{$Q+}\nvar B: Byte; S: ShortInt; I: Integer; W: Word;\n"
             "begin\n  I := 128; B := I;\n  I := 128; S := I;\n  B := B + 1;\n"
             "  W := 65535; I := W;\nend.\n"),
}
out = dosbox.compile_all("7.0", srcs, timeout=600)
for name in srcs:
    exe = out.get(name + ".EXE")
    if exe is None:
        print(name, "FAILED")
        continue
    mz = parse_mz(exe)
    art, split, sys_seg, _, relocs = analyse(exe)
    code = _verified_code(split, relocs)
    calls = sorted({i.far_call[1] for i in code
                    if i.far_call is not None and i.far_call[0] == sys_seg})
    print(f"== {name} sys={sys_seg:#x}: sys-calls:",
          [f"{o:04X}" for o in calls])
    if name in ("GSHF", "GMOV"):
        for i in code:
            if i.raw.hex() in ("8bd0", "89c2", "03c2", "01d0", "8bc8", "8bda") \
                    or i.text in ("cwde", "cdq"):
                print(f"   {i.addr:04x} {i.raw.hex():10s} {i.text}")
