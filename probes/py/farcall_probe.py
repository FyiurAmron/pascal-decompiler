"""Probe 7.01 Pascal far-call lowering, cross-unit and same-unit.

Main calls a used unit's procedures two ways: Pascal `P;`
vs inline `call Q`. If both emit the identical far transfer
(`9A` + exact offset + segment fixup), main's asm unit-entry
calls could spell Pascal (stage 9); else they stay bytes.

The second measurement covers a unit procedure calling
another far procedure of the same unit. TPC lowers it to the
manual far-call idiom `push cs; call rel16` (four bytes, a
near relocation) rather than `9A`, which is why a BASM copy
of that site keeps the bytes exact but leaves the callee
unreferenced - TPC's linker then drops the procedure (game
0D57's P4D1E, reached from 0D57:2800).
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.tpu import parse_tpu
from tpdecomp.disasm import disassemble

UNIT = ("unit UU;\ninterface\nprocedure P;\nprocedure Q;\n"
        "implementation\nprocedure P;\nbegin\nend;\n"
        "procedure Q;\nbegin\nend;\nbegin\nend.\n")
MAIN = ("program M;\nuses UU;\nbegin\n  P;\n  asm\n    call Q\n  end;\nend.\n")

out = dosbox.compile_all("7.01", {"UU": UNIT, "M": MAIN}, timeout=600)
exe = out.get("M.EXE")
if exe is None:
    print("REJECTED", out.get("M.LOG", b"").decode("latin1", "replace")[-400:])
    raise SystemExit(1)
Path("build/tmp/FARCALL.EXE").write_bytes(exe)
img = parse_mz(exe).image
for ins in disassemble(img, 0, set()):
    if ins.mnemonic in ("call", "lcall") and ins.far_call is not None:
        print(f"  @{ins.addr:04X} {ins.raw.hex(' '):16s} {ins.text}")

UNIT2 = ("unit SS;\ninterface\nprocedure Caller(X: Word);\n"
         "procedure Callee(X: Word);\n"
         "implementation\nprocedure Callee(X: Word);\n"
         "begin X := X + 1; end;\n"
         "procedure Caller(X: Word);\n"
         "begin Callee(X); end;\nend.\n")
MAIN2 = "program M2;\nuses SS;\nbegin\nCaller(1);\nend.\n"
out2 = dosbox.compile_all("7.01", {"SS": UNIT2, "M2": MAIN2}, timeout=600)
tpu = out2.get("SS.TPU")
if tpu is None:
    print("REJECTED", out2.get("SS.LOG", b"").decode("latin1", "replace")[-400:])
    raise SystemExit(1)
Path("build/tmp/SAMESEG.TPU").write_bytes(tpu)
unit = parse_tpu(tpu)
for proc in unit.procs:
    block = unit.block_of(proc)
    if block is None:
        continue
    print(f"  {proc.name:8s} {block.code.hex(' ')}")
print("FARCALL-PROBE-OK")
