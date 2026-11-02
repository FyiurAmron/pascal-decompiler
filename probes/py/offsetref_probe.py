"""Probe Turbo Pascal `offset` code references (7.01 and 7.0).

DIGIWARR TPD174C's init installs its interrupt handler with a
bare `mov di, 0x27F9`: a same-segment offset with no relocation
entry. Rendered numeric, TPC's smart linker cannot see the
reference and drops the handler plus its private chain. This
checks the hypothesized spelling: `mov di, offset PROC` must
emit the same BF word-immediate bytes with no fixup, so the
value links identically while the symbol keeps the procedure.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/offsetref_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mapfile import parse_map
from tpdecomp.mz import parse_mz

SRC = {
    "OFU": ("unit OFU;\ninterface\nprocedure USE;\n"
             "implementation\n"
             "procedure KEEP; assembler;\nasm\n  nop\nend;\n"
             "procedure USE;\nbegin\n"
             "  asm\n    mov di, offset KEEP\n    mov word ptr [50h], di\n"
             "  end;\nend;\n"
             "end.\n"),
    "OFP": ("program OFP;\nuses OFU;\nbegin\n  USE;\nend.\n"),
}

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, SRC, timeout=300, objects={})
    assert out.get("OFU.TPU") is not None, out.get("OFU.LOG", b"")[-2000:]
    assert out.get("OFP.EXE") is not None, out.get("OFP.LOG", b"")[-2000:]
    assert out.get("OFP.MAP") is not None
    mz = parse_mz(out["OFP.EXE"])
    link = parse_map(out["OFP.MAP"].decode("latin1"))
    paras = [para for para, name in link.segments.items()
             if name == "OFU"]
    assert len(paras) == 1, link.segments
    para = paras[0]
    uses = [off for (seg, off), name in link.publics.items()
            if seg == para and name == "USE"]
    assert len(uses) == 1, link.publics
    base = para * 16
    code = bytes(mz.image[base:base + 256])
    segrelocs = {offset for seg, offset in mz.relocs if seg == para}
    found = [i for i in disassemble(code, 0, segrelocs)
             if i.raw[:1] == b"\xBF"]
    assert found, [i.text for i in
                   disassemble(code, 0, segrelocs)]
    mov = found[0]
    assert mov.addr + 1 not in segrelocs, "offset took a fixup"
    value = int.from_bytes(mov.raw[1:3], "little")
    # KEEP is private (no MAP entry) and referenced only through
    # this `offset`: a linked `nop` at a non-USE offset proves the
    # reference kept it alive.
    assert value != uses[0], (hex(value), hex(uses[0]))
    body = disassemble(code, 0, segrelocs)
    keep = next(i for i in body
                if i.addr == value and i.raw[:1] == b"\x90")
    print(version, "offset", hex(mov.addr), "->", hex(value))
print("OFFSETREF-PROBE-OK")
