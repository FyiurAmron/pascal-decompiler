"""Microbenchmark: routed vs pure word_const_assign.

Times the `_accel` twin against the Python original over a
synthetic batch (hits and misses). Run from the repo root:

    .venv/bin/python bench/micro_word_const.py
"""
import sys
import timeit

sys.path.insert(0, ".")
from tpdecomp import _accel
from tpdecomp import disasm
from tpdecomp.disasm import Insn

BATCH = [
    Insn(addr=i, raw=bytes((0xC7, 0x06, i & 0xFF, 0x00,
                            (i * 7) & 0xFF, 0x00)),
         mnemonic="mov", op_str="", reloc=False)
    for i in range(0, 512, 2)
] + [
    Insn(addr=i, raw=bytes((0x89, 0x46, 0xFE)),
         mnemonic="mov", op_str="", reloc=False)
    for i in range(256)
]


def bench(fn, tag):
    best = min(timeit.repeat(
        lambda: [fn(ins) for ins in BATCH],
        number=20, repeat=7))
    print("%-12s %8.2f ms/batch (%d insns)" % (
        tag, best * 1000 / 20, len(BATCH)))


if __name__ == "__main__":
    if _accel._rust is None:
        print("Rust extension missing: run `maturin develop --release` first")
        raise SystemExit(1)
    import os
    assert os.environ.get("TPDECOMP_RUST", "1") != "0", \
        "run without TPDECOMP_RUST=0"
    bench(disasm.word_const_assign, "python")
    bench(_accel.word_const_assign, "rust-routed")
