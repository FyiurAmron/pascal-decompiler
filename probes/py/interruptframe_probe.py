"""Probe Turbo Pascal interrupt-handler codegen (7.01 and 7.0).

DIGIWARR TPD174C places an interrupt-style routine ending in
`iret` immediately before the far-called P28B0 entry. The
current span locator only closes spans at near/far `ret`
forms, so the handler and P28B0 merge into one span and the
P28B0 entry blocks conversion of the whole unit. This probe
checks TPC's own shape: an `interrupt` procedure with an
all-`asm` body must form a separate code block closed by
`iret`, immediately followed by the next procedure's
prologue. The prologue also reloads DS from a relocated
segment word right after `mov bp, sp`, with and without
global references in the body (HANDLER2).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/interruptframe_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
import re
from tpdecomp.disasm import disassemble
from tpdecomp.mapfile import parse_map
from tpdecomp.mz import parse_mz

SRC = {
    "IIU": ("unit IIU;\n{$G+}{$S-}\ninterface\n"
             "procedure HANDLER; interrupt;\nprocedure AFTER; far;\n"
             "procedure HANDLER2; interrupt;\n"
             "implementation\nvar W: Word;\n"
             "procedure HANDLER;\nbegin\n"
             "  asm\n    mov ax, W\n    inc ax\n    mov W, ax\n  end;\nend;\n"
             "procedure AFTER;\nbegin\n  W := W + 2;\nend;\n"
             "procedure HANDLER2;\nbegin\n"
             "  asm\n    mov ax, 1\n    mov cx, ax\n  end;\nend;\n"
             "end.\n"),
    "IIP": ("program IIP;\n{$G+}{$S-}\nuses IIU;\nvar P, Q: Pointer;\n"
             "begin\n  P := @HANDLER;\n  AFTER;\n  Q := @HANDLER2;\nend.\n"),
}

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, SRC, timeout=300, objects={})
    assert out.get("IIP.EXE") is not None, out.get("IIP.LOG", b"")[-400:]
    assert out.get("IIP.MAP") is not None, sorted(out)
    text = out["IIP.MAP"].decode("latin1")
    link_map = parse_map(text)
    unit_id = next(para for para, name in link_map.segments.items()
                   if name == "IIU")
    unit = re.search(
        r"^\s*([0-9A-F]+)H\s+[0-9A-F]+H\s+[0-9A-F]+H\s+IIU\s+CODE\s*$",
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

    handler = public("HANDLER")
    after = public("AFTER")
    assert after > handler, (handler, after)
    mz = parse_mz(out["IIP.EXE"])
    image = bytes(mz.image)
    size = next((end - start) * 16 for start, end
                in mz.relocation_segment_ranges() if start == unit_para)
    code = image[unit_para * 16:unit_para * 16 + size]
    relocs = {offset for para, offset in mz.relocs if para == unit_para}
    insns = disassemble(code, 0, relocs)
    segment = [i for i in insns if handler <= i.addr < after + 32]
    assert [i.text for i in segment[:10]] == [
        "push ax", "push bx", "push cx", "push dx", "push si",
        "push di", "push ds", "push es", "push bp", "mov bp, sp"]
    iret = next(i for i in segment
                if i.addr >= handler and i.mnemonic == "iret")
    assert iret.addr + 1 == after, (handler, iret.addr, after)
    index = segment.index(iret)
    assert [i.text for i in segment[index - 9:index + 1]] == [
        "leave", "pop es", "pop ds", "pop di", "pop si",
        "pop dx", "pop cx", "pop bx", "pop ax", "iret"]
    load, loadds = segment[10], segment[11]
    assert load.mnemonic == "mov" and load.raw[:1] == b"\xb8" \
        and len(load.raw) == 3 and load.reloc, \
        [i.text for i in segment[:13]]
    assert loadds.text == "mov ds, ax" and not loadds.reloc, \
        [i.text for i in segment[:13]]
    handler2 = public("HANDLER2")
    seg2 = [i for i in insns if handler2 <= i.addr < handler2 + 32]
    assert [i.text for i in seg2[:10]] == [
        "push ax", "push bx", "push cx", "push dx", "push si",
        "push di", "push ds", "push es", "push bp", "mov bp, sp"]
    load2, loadds2 = seg2[10], seg2[11]
    assert load2.mnemonic == "mov" and load2.raw[:1] == b"\xb8" \
        and len(load2.raw) == 3 and load2.reloc, \
        [i.text for i in seg2[:13]]
    assert loadds2.text == "mov ds, ax" and not loadds2.reloc, \
        [i.text for i in seg2[:13]]
    print(version, "interrupt block", hex(handler), "iret", hex(iret.addr),
          "next prologue", hex(after))
print("INTERRUPTFRAME-PROBE-OK")
