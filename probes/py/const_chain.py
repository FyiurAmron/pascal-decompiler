"""Can a procedure-level const be kept
(interleaved) via a const-to-const reference
without generating assignment code?"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
from tests.dosbox import compile_all

PROBES = {
    # const referencing another const, both
    # otherwise unused
    "N6": ("program T;\n{$S-}\n"
           "procedure P;\n"
           "const s = 'AAAA';\n"
           "const t = s;\n"
           "begin\n"
           "  asm\n"
           "    nop\n"
           "  end;\n"
           "end;\n"
           "begin\n  P;\nend.\n"),
    # const used only in a dead assignment
    # (x assigned but never read)
    "N7": ("program T;\n{$S-}\n"
           "procedure P;\n"
           "const s = 'AAAA';\n"
           "var x: string;\n"
           "begin\n"
           "  x := s;\n"
           "  asm\n"
           "    nop\n"
           "  end;\n"
           "end;\n"
           "begin\n  P;\nend.\n"),
    # const used in a typed const array
    "N8": ("program T;\n{$S-}\n"
           "procedure P;\n"
           "const s = 'AAAA';\n"
           "var x: array[0..0] of string;\n"
           "begin\n"
           "  x[0] := s;\n"
           "  asm\n"
           "    nop\n"
           "  end;\n"
           "end;\n"
           "begin\n  P;\nend.\n"),
}

out = compile_all("7.0", PROBES, timeout=600)
for name, _ in PROBES.items():
    print(f"===== {name} =====")
    if f"{name}.EXE" not in out:
        print("  COMPILE FAILED")
        continue
    mz = parse_mz(out[f"{name}.EXE"])
    cs = mz.image
    print(f"  entry IP={mz.ip:04X}h")
    insns = disassemble(cs[:mz.ip], 0, mz.reloc_linear())
    print(f"  pre-entry ({len(insns)} insns):")
    for i in insns:
        print(f"    {i.addr:04X}h: {i.text}")
