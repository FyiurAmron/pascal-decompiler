"""Can asm-block procedures carry interleaved
string constants?  Test: a procedure whose asm
block contains db string data - does TPC place
the db data before the procedure (like a string
literal) or inside it (after the frame)?"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
from tests.dosbox import compile_all

PROBES = {
    # asm block with db string data, plus a
    # Pascal string literal for comparison
    "N1": ("program T;\n{$S-}\n"
           "procedure P;\n"
           "var x: string;\n"
           "begin\n"
           "  x := 'LIT';\n"
           "  asm\n"
           "    db 04h, 'D', 'A', 'T', 'A'\n"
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
