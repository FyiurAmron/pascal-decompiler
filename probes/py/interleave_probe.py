"""Does TPC place a string constant right before the
procedure that uses it (interleaved), or all at
offset 0?  This decides whether the pre-entry's
interleaved string-run/code-gap layout is
reproducible."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
from tests.dosbox import compile_all

PROBES = {
    # string literals inside two procedures
    "I1": ("program T;\n"
           "procedure P1;\nvar x: string;\n"
           "begin\n  x := 'AAAA';\nend;\n"
           "procedure P2;\nvar x: string;\n"
           "begin\n  x := 'BBBB';\nend;\n"
           "begin\n  P1; P2;\nend.\n"),
    # const section, used by two procedures
    "I2": ("program T;\n"
           "const a = 'AAAA'; b = 'BBBB';\n"
           "procedure P1;\nvar x: string;\n"
           "begin\n  x := a;\nend;\n"
           "procedure P2;\nvar x: string;\n"
           "begin\n  x := b;\nend;\n"
           "begin\n  P1; P2;\nend.\n"),
    # const used by P1 only, literal in P2 only
    "I3": ("program T;\n"
           "const a = 'CCCC';\n"
           "procedure P1;\nvar x: string;\n"
           "begin\n  x := a;\nend;\n"
           "procedure P2;\nvar x: string;\n"
           "begin\n  x := 'DDDD';\nend;\n"
           "begin\n  P1; P2;\nend.\n"),
}

out = compile_all("7.0", PROBES, timeout=600)
for name, _ in PROBES.items():
    print(f"===== {name} =====")
    if f"{name}.EXE" not in out:
        print("  COMPILE FAILED")
        continue
    mz = parse_mz(out[f"{name}.EXE"])
    cs = mz.image
    print(f"  entry IP={mz.ip:04X}h, image {len(cs)} B")
    insns = disassemble(cs[:mz.ip], 0, mz.reloc_linear())
    print(f"  pre-entry: {len(insns)} instructions")
    for i in insns:
        print(f"    {i.addr:04X}h: {i.text}")
