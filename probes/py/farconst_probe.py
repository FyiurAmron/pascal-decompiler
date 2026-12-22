"""Can a typed constant hold the far address of a procedure?

`V` lays out a method table as a record constant and names it from
assembly. Print the head of the data segment and its relocations.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import parse_mz

CASES = {
    "V": """program Test;
procedure P; far;
begin end;
const
  Table: record
    B0: array[0..7] of Byte;
    P1: Pointer;
    B2: array[0..1] of Byte;
  end = (B0: (4, 0, 252, 255, 0, 0, 0, 0); P1: @P; B2: (1, 2));
begin asm mov ax, offset Table end end.
""",
}


def main():
    for version in ("7.0", "7.01"):
        outputs = emu.compile_all(version, CASES, timeout=60)
        for name in CASES:
            if name + ".EXE" not in outputs:
                print(version, name, outputs[name + ".LOG"].decode("latin1")[-300:])
                continue
            mz = parse_mz(outputs[name + ".EXE"])
            word = lambda at: int.from_bytes(mz.image[at:at + 2], "little")
            data = 16 * max(word(16 * segment + offset) for segment, offset in mz.relocs)
            sites = [16 * segment + offset - data for segment, offset in mz.relocs]
            print(version, name, bytes(mz.image[data:data + 20]).hex(" "), [site for site in sites if site >= 0])


if __name__ == "__main__":
    main()
