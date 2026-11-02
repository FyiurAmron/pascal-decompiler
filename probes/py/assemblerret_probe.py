"""Probe Turbo Pascal assembler routine codegen (7.01 and 7.0).

DIGIWARR TPD174C begins with two pushf/popf blocks that decode
as coherent near-called code, but contain no framed-procedure
prologue. This checks the assembler spelling that can carry
them: an `assembler` body without an explicit `ret` must form
one code block closed by the RET TPC appends, immediately
followed by the next procedure's prologue. The explicit-`ret`
twin proves the source must drop that byte: TPC keeps it and
appends a second RET.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/assemblerret_probe.py
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mapfile import parse_map
from tpdecomp.mz import parse_mz

SRC = {
    "ARU": ("unit ARU;\ninterface\nprocedure AFTER; far;\n"
             "implementation\nvar W: Word;\n"
             "procedure NOFRAME; assembler;\nasm\n"
             "  pushf\n  push ax\n  push bx\n  push cx\n  push dx\n"
             "  push si\n  push di\n  push ds\n  push es\n"
             "  mov ax, W\n  inc ax\n  mov W, ax\n"
             "  pop es\n  pop ds\n  pop di\n  pop si\n"
             "  pop dx\n  pop cx\n  pop bx\n  pop ax\n  popf\nend;\n"
             "procedure EXPLICIT; assembler;\nasm\n"
             "  pushf\n  push ax\n  push bx\n  push cx\n  push dx\n"
             "  push si\n  push di\n  push ds\n  push es\n"
             "  mov ax, W\n  inc ax\n  mov W, ax\n"
             "  pop es\n  pop ds\n  pop di\n  pop si\n"
             "  pop dx\n  pop cx\n  pop bx\n  pop ax\n  popf\n  ret\nend;\n"
             "procedure AFTER;\nbegin\n  NOFRAME;\n  EXPLICIT;\n"
             "  W := W + 2;\nend;\nend.\n"),
    "ARP": ("program ARP;\nuses ARU;\nbegin\n  AFTER;\nend.\n"),
}

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, SRC, timeout=300, objects={})
    assert out.get("ARP.EXE") is not None, out.get("ARP.LOG", b"")[-400:]
    assert out.get("ARP.MAP") is not None, sorted(out)
    text = out["ARP.MAP"].decode("latin1")
    link_map = parse_map(text)
    assert "AFTER" in set(link_map.publics.values())
    unit_id = next(para for para, name in link_map.segments.items()
                   if name == "ARU")
    unit = re.search(
        r"^\s*([0-9A-F]+)H\s+[0-9A-F]+H\s+[0-9A-F]+H\s+ARU\s+CODE\s*$",
        text, re.M | re.I)
    assert unit is not None, text[-400:]
    base = int(unit.group(1), 16)
    assert base % 16 == 0, text[-400:]
    unit_para = base // 16

    def public(name):
        found = re.search(
            r"^\s*%04X:([0-9A-F]{4})\s+%s\s*$" % (unit_id, name),
            text, re.M | re.I)
        assert found is not None, text[-800:]
        return int(found.group(1), 16)

    after = public("AFTER")
    mz = parse_mz(out["ARP.EXE"])
    image = bytes(mz.image)
    size = next((end - start) * 16 for start, end
                in mz.relocation_segment_ranges() if start == unit_para)
    code = image[unit_para * 16:unit_para * 16 + size]
    relocs = {offset for para, offset in mz.relocs if para == unit_para}
    insns = disassemble(code, 0, relocs)
    noframe = code.find(b"\x9c\x50\x53", 0, after)
    explicit = code.find(b"\x9c\x50\x53", noframe + 1, after)
    assert 0 <= noframe < explicit < after, (noframe, explicit, after)
    segment = [i for i in insns if noframe <= i.addr < after + 32]
    assert [i.text for i in segment[:22]] == [
        "pushf", "push ax", "push bx", "push cx", "push dx",
        "push si", "push di", "push ds", "push es",
        "mov ax, word ptr [0x50]", "inc ax",
        "mov word ptr [0x50], ax", "pop es", "pop ds",
        "pop di", "pop si", "pop dx", "pop cx", "pop bx",
        "pop ax", "popf", "ret"]
    ret = next(i for i in segment
               if i.addr >= noframe and i.mnemonic == "ret")
    assert ret.addr + 1 == explicit, (noframe, ret.addr, explicit)
    assert code[ret.addr] == 0xC3
    explicit_tail = [i for i in segment
                     if explicit <= i.addr < explicit + 32]
    assert [i.text for i in explicit_tail[:23]] == [
        "pushf", "push ax", "push bx", "push cx", "push dx",
        "push si", "push di", "push ds", "push es",
        "mov ax, word ptr [0x50]", "inc ax",
        "mov word ptr [0x50], ax", "pop es", "pop ds",
        "pop di", "pop si", "pop dx", "pop cx", "pop bx",
        "pop ax", "popf", "ret", "ret"]
    rets = [i for i in explicit_tail if i.mnemonic == "ret"]
    assert len(rets) >= 2, [i.text for i in explicit_tail]
    assert rets[0].addr + 1 == rets[1].addr, (
        explicit, rets[0].addr, rets[1].addr)
    assert code[rets[0].addr] == 0xC3
    assert code[rets[1].addr] == 0xC3
    assert rets[1].addr + 1 == after, (explicit, rets[1].addr, after)
    print(version, "assembler block", hex(noframe), "auto ret",
          hex(ret.addr), "explicit ret", hex(rets[1].addr),
          "next prologue", hex(after))
print("ASSEMBLERRET-PROBE-OK")
