"""FileSize, FilePos and Eof of untyped and typed files (unit CU of A8).

`Cnt := FileSize(F)` in `corpus/synthetic/units/CU.PAS` calls a System
routine that ends with `retf 4` after a shared core which reads the size
with DOS seeks. The cases print the far call of each statement and the
instructions after it, so the System entry and the store of the result
can be compared for every file type and destination size.

FS: FileSize(F) of an untyped file into an Integer.
FB: FileSize(F) of a `file of Byte` into an Integer.
FL: FileSize(F) of a `file of Byte` into a LongInt.
FP: FilePos(F) of a `file of Byte` into an Integer.
FE: `if Eof(F) then` of a `file of Byte`.
FR: Cnt := FileSize(F) as a function result, as in CU.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.disasm import disassemble
from tpdecomp.mz import main_segment, parse_mz

HEAD = "program T; var F: {kind}; I: Integer; L: LongInt;\n"
CASES = {
    "FS": HEAD.format(kind="file") + "begin Assign(F, 'a'); Reset(F, 1); I := FileSize(F) end.\n",
    "FB": HEAD.format(kind="file of Byte") + "begin Assign(F, 'a'); Reset(F); I := FileSize(F) end.\n",
    "FL": HEAD.format(kind="file of Byte") + "begin Assign(F, 'a'); Reset(F); L := FileSize(F) end.\n",
    "FP": HEAD.format(kind="file of Byte") + "begin Assign(F, 'a'); Reset(F); I := FilePos(F) end.\n",
    "FE": HEAD.format(kind="file of Byte") + "begin Assign(F, 'a'); Reset(F); if Eof(F) then I := 1 end.\n",
    "FR": ("program T; function Cnt(N: string): Integer; var F: file of Byte;\n"
           "begin Assign(F, N); Reset(F); Cnt := FileSize(F); Close(F) end;\n"
           "begin if Cnt('a') = 0 then end.\n"),
}


def main():
    for version in ("7.0", "7.01"):
        outputs = emu.compile_all(version, CASES, timeout=100)
        for name in CASES:
            if name + ".EXE" not in outputs:
                print(version, name, outputs[name + ".LOG"].decode("latin1")[-200:].strip())
                continue
            mz = parse_mz(outputs[name + ".EXE"])
            lo, hi = main_segment(mz)
            lines = [f"{insn.mnemonic} {insn.op_str}".strip() for insn in disassemble(bytes(mz.image[lo:hi]), 0, set())]
            calls = [" | ".join(lines[index:index + 3]) for index, line in enumerate(lines) if line.startswith("lcall")]
            print(version, name, " || ".join(calls))


if __name__ == "__main__":
    main()
