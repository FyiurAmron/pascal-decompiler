"""TPC 7.0 code-segment layout experiments.

Compiles small probe programs and reports where TPC
places string constants, procedures, and the main
block in the code segment, plus the glue bytes each
procedure carries.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

from tpdecomp.mz import parse_mz  # noqa: E402
from tpdecomp.disasm import disassemble  # noqa: E402
from tests.dosbox import compile_all  # noqa: E402

PROBES = {
    "P1": (  # string constants, used
        "program T;\n"
        "const s1 = 'hello'; s2 = 'world!';\n"
        "var x: string;\n"
        "begin\n"
        "  x := s1 + s2;\n"
        "end.\n"),
    "P2": (  # procedure with an asm block
        "program T;\n"
        "procedure P;\n"
        "begin\n"
        "  asm\n"
        "    mov ax, 1234h\n"
        "    mov bx, 5678h\n"
        "  end;\n"
        "end;\n"
        "begin\n"
        "  P;\n"
        "end.\n"),
    "P3": (  # same, stack check off
        "program T;\n"
        "{$S-}\n"
        "procedure P;\n"
        "begin\n"
        "  asm\n"
        "    mov ax, 1234h\n"
        "  end;\n"
        "end;\n"
        "begin\n"
        "  P;\n"
        "end.\n"),
    "P4": (  # main-block asm only, no procedures
        "program T;\n"
        "begin\n"
        "  asm\n"
        "    mov ax, 1234h\n"
        "    mov bx, 5678h\n"
        "  end;\n"
        "end.\n"),
    "P5": (  # two procedures plus main-block asm
        "program T;\n"
        "procedure P1;\n"
        "begin\n"
        "  asm\n"
        "    mov ax, 1111h\n"
        "  end;\n"
        "end;\n"
        "procedure P2;\n"
        "begin\n"
        "  asm\n"
        "    mov ax, 2222h\n"
        "  end;\n"
        "end;\n"
        "begin\n"
        "  asm\n"
        "    mov ax, 3333h\n"
        "  end;\n"
        "end.\n"),
}

out = compile_all("7.0", {n: t for n, t in PROBES.items()},
                  timeout=600)

for name in PROBES:
    print(f"===== {name} =====")
    if f"{name}.EXE" not in out:
        print("  COMPILE FAILED")
        continue
    mz = parse_mz(out[f"{name}.EXE"])
    print(f"  image {len(mz.image)} bytes, "
          f"entry CS={mz.cs} IP={mz.ip:04X}h, "
          f"relocs {len(mz.relocs)}")
    seg = mz.image
    insns = disassemble(seg[:mz.ip], 0, mz.reloc_linear())
    print(f"  --- {len(insns)} instructions before the "
          f"entry point ---")
    for i in insns:
        print(f"    {i.addr:04X}h: {i.text}")
    print(f"  --- main block at {mz.ip:04X}h ---")
    insns = disassemble(seg[mz.ip:mz.ip + 48], mz.ip,
                        mz.reloc_linear())
    for i in insns[:14]:
        print(f"    {i.addr:04X}h: {i.text}")
