"""Probe Turbo Pascal segment-constant codegen (7.01 and 7.0).

DIGIWARR TPD174C contains loader-fixed `mov ax, imm16` words with no
far call: the original data-segment and code-segment paragraphs. The
link-safety gate rejects them as plain constants. This checks the
hypothesized regeneration spelling: `seg SYMBOL` for a known symbol
in the same segment must emit the same B8 opcode plus a relocation
fixup, so the linked paragraph can move.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/segload_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz

SRC = {
    "SGDP": ("var W: Word;\n"
             "procedure LOAD; assembler;\nasm\n"
             "  mov ax, seg W\n"
             "  mov ds, ax\nend;\n"
             "begin\n  LOAD;\nend.\n"),
    "SGCP": ("procedure LOAD; assembler;\nasm\n"
             "  mov ax, seg LOAD\n"
             "  mov es, ax\nend;\n"
             "begin\n  LOAD;\nend.\n"),
}

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, SRC, timeout=300, objects={})
    for name, kind in (("SGDP", "data"), ("SGCP", "code")):
        exe = name + ".EXE"
        assert out.get(exe) is not None, out.get(name + ".LOG", b"")[-2000:]
        mz = parse_mz(out[exe])
        code = bytes(mz.image[mz.cs * 16:mz.ss * 16])
        relocs = {offset for para, offset in mz.relocs if para == mz.cs}
        found = [i for i in disassemble(code, 0, relocs)
                 if i.raw[:1] == b"\xB8" and i.reloc]
        assert len(found) == 1, [(hex(i.addr), i.text) for i in found]
        value = int.from_bytes(found[0].raw[1:3], "little")
        target = max(mz.reloc_targets())
        if kind == "code":
            assert value == mz.cs, (hex(value), hex(mz.cs))
        else:
            assert value == target, (hex(value), hex(target))
            assert target != mz.cs, (hex(target), hex(mz.cs))
        print(version, name, kind, hex(found[0].addr), hex(value))
print("SEGLOAD-PROBE-OK")
