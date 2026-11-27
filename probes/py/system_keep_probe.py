"""Probe System block retention by coalescing code blocks in a TPU.

EMPTY is the control. KEEP compiles the identical source with System block 1
folded into the startup block. This tests whether TPC retains the extra code
through the TPU layout alone, without a new call or startup unit in the program.
"""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tpdecomp import emu, tpu
from tpdecomp.mz import parse_mz
from tpdecomp.stockunits import _mask_positions, extract_tpl_units, splice_unit_tpu
from tpdecomp.system_layout import coalesce_startup


def with_call_offsets_masked(code):
    """This probe's empty main calls System init, StackCheck and Halt."""
    masked = bytearray(code)
    for address in (0, 10, 18):
        assert code[address] == 0x9A
        masked[address + 1:address + 3] = bytes(2)
    return masked


def build(version, tpl):
    source = {"EMPTY": "program Empty; begin end.\n"}
    out = emu.compile_make(version, source, "EMPTY", timeout=25,
                           objects={"TURBO.TPL": tpl})
    assert "EMPTY.EXE" in out, out.get("EMPTY.LOG")
    mz = parse_mz(out["EMPTY.EXE"])
    system = int.from_bytes(mz.image[3:5], "little") * 16
    assert mz.image[0] == 0x9A
    return mz.image[:system], mz.image[system:]


def main():
    work = ROOT / "build" / "tmp"
    work.mkdir(parents=True, exist_ok=True)
    os.environ["TMPDIR"] = str(work)
    for version in ("7.0", "7.01"):
        library = (emu.compiler_dir(version) / "TURBO.TPL").read_bytes()
        stock = next(blob for name, _, blob in extract_tpl_units(library)
                     if name.lower() == "system")
        image = coalesce_startup(stock, {0, 1})
        patched = splice_unit_tpu(library, "System", image)
        assert patched is not None
        plain_main, plain_system = build(version, library)
        kept_main, kept_system = build(version, patched)
        assert with_call_offsets_masked(plain_main) == \
            with_call_offsets_masked(kept_main)
        unit = tpu.parse_tpu(stock)
        block = unit.blocks[1]
        start = unit.blocks[0].size
        mask = _mask_positions(block.code, [(r.offset, r.rtype)
                                            for r in block.relocs])

        def matches(segment):
            actual = segment[start:start + block.size]
            return len(actual) == block.size and all(
                pos in mask or a == b
                for pos, (a, b) in enumerate(zip(actual, block.code)))

        assert not matches(plain_system)
        assert matches(kept_system)
        print(version, "only main call offsets may change; block 1 at",
              hex(start))


if __name__ == "__main__":
    main()
