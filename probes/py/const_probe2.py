"""Can separate usage keep string constants distinct,
and does scoped {$S+} restore the main-block check?"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
from tests.dosbox import compile_all

PROBES = {
    # separate assignments: constants kept distinct?
    "M1": ("program T;\n"
           "const a = 'AAAA'; b = 'BBBB'; c = 'CCCC';\n"
           "var x: string;\n"
           "begin\n  x := a; x := b; x := c;\nend.\n"),
    # separate usage with #xx escapes
    "M2": ("program T;\n"
           "const a = #2#65#66; b = #1#31#32;\n"
           "var x: string;\n"
           "begin\n  x := a; x := b;\nend.\n"),
    # scoped: {$S-} for procedures, {$S+} before main
    "M3": ("program T;\n{$S-}\n"
           "procedure P;\nbegin\n  asm\n    mov ax, 1234h\n  end;\nend;\n"
           "{$S+}\n"
           "begin\n  P;\nend.\n"),
    # long constant (120 chars) then short, separate use
    "M4": ("program T;\n"
           "const a = '" + "Y" * 120 + "';\n"
           "const b = 'Z';\n"
           "var x: string;\n"
           "begin\n  x := a; x := b;\nend.\n"),
}

out = compile_all("7.0", PROBES, timeout=600)
for name, _ in PROBES.items():
    print(f"===== {name} =====")
    if f"{name}.EXE" not in out:
        print("  COMPILE FAILED")
        continue
    mz = parse_mz(out[f"{name}.EXE"])
    cs = mz.image
    print(f"  image {len(cs)} bytes, entry CS={mz.cs} IP={mz.ip:04X}h")
    pre = cs[:mz.ip]
    print(f"  pre-entry ({len(pre)} bytes):")
    for off in range(0, len(pre), 16):
        chunk = pre[off:off + 16]
        hexs = " ".join(f"{b:02X}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"    {off:04X}h: {hexs:<48s} {asc}")
    # disassemble the main block head
    insns = disassemble(cs[mz.ip:mz.ip + 40], mz.ip,
                        mz.reloc_linear())
    print("  main block head:")
    for i in insns[:8]:
        print(f"    {i.addr:04X}h: {i.text}")
