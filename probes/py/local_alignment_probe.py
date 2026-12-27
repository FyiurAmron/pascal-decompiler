"""Probe where TPC 7 places locals, to tell fillers from its own padding.

Hypothesis: a local of more than one byte starts at an even offset, a byte
takes the next free one, and the frame ends at an even size.

Every case prints the frame size and the offset of each stored local.
TPC 7.01 and 7.0.

Run: python3 probes/py/local_alignment_probe.py
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import emu
from tpdecomp.tpu import parse_tpu

SIZES = {"b": "Byte", "w": "Word", "l": "LongInt", "r": "Real", "s": "string[4]", "t": "string[3]",
         "a": "array[0..2] of Byte", "o": "array[0..0] of Byte", "p": "record A: Byte; B: Word end"}
CASES = ["b", "w", "bw", "bbw", "wb", "bwb", "wbb", "bl", "br", "bs", "bt", "sb", "sw", "aw", "ab", "ba", "aa",
         "bo", "ob", "oo", "ow", "pb", "bp", "pw", "sbw", "bsb", "tbw"]


def unit(name, case):
    fields = "".join(f"  V{n}: {SIZES[c]};\n" for n, c in enumerate(case))
    # Offsets show in `lea di, [bp - n]`.
    body = "".join(f"  Q(V{n});\n" for n in range(len(case)))
    return (f"unit {name};\ninterface\nprocedure P;\nimplementation\nprocedure Q(var X); near;\nbegin\nend;\n"
            f"procedure P;\nvar\n{fields}begin\n{body}end;\nend.\n")


if __name__ == "__main__":
    for version in ("7.01", "7.0"):
        out = emu.compile_all(version, {f"A{n:02d}": unit(f"A{n:02d}", c) for n, c in enumerate(CASES)})
        for n, case in enumerate(CASES):
            code = b"".join(block.code for block in parse_tpu(out[f"A{n:02d}.TPU"]).blocks)
            frame = re.search(rb"\x89\xe5(?:\xb8(..)|\x83\xec(.)|\x81\xec(..))", code[8:], re.S)
            size = int.from_bytes(next(filter(None, frame.groups())), "little") if frame else None
            places = [256 - m[1] if m[0] == 0x7E else 65536 - int.from_bytes(m[1:3], "little")
                      for m in re.findall(rb"\x8d(\x7e.|\xbe..)", code, re.S)]
            print(version, case, "frame", size, "at", places)
