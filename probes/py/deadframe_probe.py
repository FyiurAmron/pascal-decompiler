"""Does a statement that TPC folds away still size the frame?

`Sn` nests n string temporaries in a dead statement of the main block.
Print the main block to compare the allocation and the teardown.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz


def nested(count):
    text = "string(Ptr(0,0)^)"
    value = text
    for _ in range(count):
        value = f"{text}+({value})"
    return f"if False then Write({value});"


def main():
    cases = {}
    for count in (1, 2, 3):
        for tag, switches in (("", ""), ("G", "{$G+}"), ("S", "{$S-}")):
            cases[f"S{count}{tag}"] = f"{switches}program Test;\nbegin {nested(count)} asm db 90h,91h,92h end end.\n"
    for version in ("7.0", "7.01"):
        outputs = emu.compile_all(version, cases, timeout=60)
        for name in cases:
            if name + ".EXE" not in outputs:
                print(version, name, outputs[name + ".LOG"].decode("latin1")[-200:])
                continue
            mz = parse_mz(outputs[name + ".EXE"])
            lo, hi = main_segment(mz)
            print(version, name, bytes(mz.image[lo:hi])[mz.ip:].hex(" "))


if __name__ == "__main__":
    main()
