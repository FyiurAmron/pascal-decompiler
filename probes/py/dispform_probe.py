"""Probe TPC disp8/disp16 choice for small displacements (7.01 and 7.0).

A verbatim unit's BASM spells memory operands as text, and TPC
re-encodes them: the question is whether a small displacement
keeps its disp16 form or shortens to disp8, and whether any
text spelling keeps it wide. The modrm encoding is
G-orthogonal, so G- mains suffice. Cases (each line one memory
operand; controls carry wide displacements):

  DPMEM  push [di+D] for D in 5Ch, 05Ch, 92, 127, 128,
         -128, -129, 1234h.
  DMMOV  mov cx/cl,[di+D] and stores [di+D],ax/al at small
         and wide displacements.
  DMISC  lea/add/cmp/les/alu-imm/shift/div/xchg/test/mov-imm
         at small and wide displacements.
  DPALU  or/adc/sbb/and/sub/xor/add/cmp byte and word memory
         forms at small displacements, one wide control.
  DPMEM2 segreg/pop/inc/mov-imm/alu-imm8/shift/neg/div/xchg/
         test/lds at small displacements, one wide control.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/dispform_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz, main_segment

MEM_LINES = {
    # program -> [(source line, True disp8-expected / False disp16)].
    "DPMEM": [
        ("push word ptr [di + 5Ch]", True),
        ("push word ptr [di + 05Ch]", True),
        ("push word ptr [di + 92]", True),
        ("push word ptr [di + 127]", True),
        ("push word ptr [di + 128]", False),
        ("push word ptr [di - 128]", True),
        ("push word ptr [di - 129]", False),
        ("push word ptr [di + 1234h]", False),
    ],
    "DMMOV": [
        ("mov cx, word ptr [di - 4]", True),
        ("mov cx, word ptr [di + 92]", True),
        ("mov cl, byte ptr [di - 4]", True),
        ("mov word ptr [di + 5Ch], ax", True),
        ("mov byte ptr [di + 5Ch], al", True),
        ("mov cx, word ptr [di + 1234h]", False),
    ],
    "DMISC": [
        ("lea di, [di + 5Ch]", True),
        ("add word ptr [di + 5Ch], ax", True),
        ("cmp cx, word ptr [di - 4]", True),
        ("les di, [di + 5Ch]", True),
        ("add word ptr [di + 5Ch], 5", True),
        ("mov word ptr [di + 5Ch], 1234h", True),
        ("shl word ptr [di + 5Ch], 1", True),
        ("div word ptr [di + 5Ch]", True),
        ("xchg ax, word ptr [di + 5Ch]", True),
        ("test word ptr [di + 5Ch], ax", True),
        ("add word ptr [di + 1234h], ax", False),
    ],
    "DPALU": [
        ("or word ptr [di + 5Ch], ax", True),
        ("adc word ptr [di + 5Ch], ax", True),
        ("sbb word ptr [di + 5Ch], ax", True),
        ("and word ptr [di + 5Ch], ax", True),
        ("sub word ptr [di + 5Ch], ax", True),
        ("xor word ptr [di + 5Ch], ax", True),
        ("add byte ptr [di + 5Ch], al", True),
        ("add al, byte ptr [di + 5Ch]", True),
        ("cmp byte ptr [di + 5Ch], al", True),
        ("cmp al, byte ptr [di + 5Ch]", True),
        ("or word ptr [di + 1234h], ax", False),
    ],
    "DPMEM2": [
        ("mov word ptr [di + 5Ch], ds", True),
        ("mov ds, word ptr [di + 5Ch]", True),
        ("pop word ptr [di + 5Ch]", True),
        ("inc word ptr [di + 5Ch]", True),
        ("inc byte ptr [di + 5Ch]", True),
        ("mov byte ptr [di + 5Ch], 7", True),
        ("add byte ptr [di + 5Ch], 7", True),
        ("add word ptr [di + 5Ch], 1234h", True),
        ("rol word ptr [di + 5Ch], 1", True),
        ("rcl word ptr [di + 5Ch], cl", True),
        ("shr byte ptr [di + 5Ch], 1", True),
        ("neg word ptr [di + 5Ch]", True),
        ("div byte ptr [di + 5Ch]", True),
        ("xchg byte ptr [di + 5Ch], al", True),
        ("test al, byte ptr [di + 5Ch]", True),
        ("lds si, [di + 5Ch]", True),
        ("pop word ptr [di + 1234h]", False),
    ],
}


def program(name):
    lines = "\n".join(f"    {src}" for src, _ in MEM_LINES[name])
    return (f"program {name};\n{{$G-}}{{$S-}}\nbegin\n  asm\n{lines}\n"
            f"  end;\nend.\n")


CASES = {name: program(name) for name in MEM_LINES}

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=300)
    for name, wants in MEM_LINES.items():
        exe = out.get(name + ".EXE")
        assert exe is not None, (version, name,
                                 out.get(name + ".LOG", b"")[-500:])
        mz = parse_mz(exe)
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
        body = disassemble(seg[mz.ip:], mz.ip, relocs)
        mems = [i for i in body if "[" in i.op_str]
        # The prologue carries no memory operands and TPC keeps
        # BASM order, so the leading mem operands are the probe
        # lines; the sweep tail (zero padding decoded as code)
        # is cut off.
        assert len(mems) >= len(wants), \
            (version, name, [i.text for i in mems])
        mems = mems[:len(wants)]
        for ins, (src, narrow) in zip(mems, wants):
            # modrm follows any segment prefix (none here) for
            # these single-byte opcodes; mod 01 is disp8.
            mod = (ins.raw[1] >> 6) & 3
            if narrow:
                assert mod == 1, (version, name, src, ins.raw.hex(),
                                  ins.text)
            else:
                assert mod == 2, (version, name, src, ins.raw.hex(),
                                  ins.text)
        print(version, name, "disp ok")
print("DISPFORM-PROBE-OK")
