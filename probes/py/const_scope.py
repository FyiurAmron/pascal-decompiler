"""Where does a procedure-level const land,
and does an unused one survive?  If an unused
procedure-level const is placed before the
procedure (interleaved) without generating
assignment code, the interleaved layout
becomes reachable without decompilation."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
from tests.dosbox import compile_all

PROBES = {
    # procedure-level const, UNUSED
    "N2": ("program T;\n{$S-}\n"
           "procedure P;\n"
           "const s = 'AAAA';\n"
           "begin\n"
           "  asm\n"
           "    nop\n"
           "  end;\n"
           "end;\n"
           "begin\n  P;\nend.\n"),
    # procedure-level const, USED
    "N3": ("program T;\n{$S-}\n"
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
    # two procedure-level consts, both unused
    "N4": ("program T;\n{$S-}\n"
           "procedure P;\n"
           "const s1 = 'AAAA'; s2 = 'BBBB';\n"
           "begin\n"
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
