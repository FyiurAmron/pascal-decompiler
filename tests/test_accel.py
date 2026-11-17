"""Differential tests for native accelerators (see docs/rust-porting-todo.md).

Each ported twin must agree with its Python original on every
input: a hand battery covering hits, misses, and edge shapes,
plus a sweep over real instruction bytes from all three game
binaries (even misdecoded bytes are valid differential inputs:
both sides see the same bytes). Tests needing the extension
skip when it is not built; the fallback path is always tested.
"""
import os

import pytest


from tpdecomp import _accel
from tpdecomp import disasm
from tpdecomp.disasm import Insn, disassemble
from tpdecomp.mz import parse_mz

NEEDS_RUST = pytest.mark.skipif(
    _accel._rust is None, reason="Rust extension not built")


def _insn(raw, mnemonic="mov", reloc=False):
    return Insn(addr=0, raw=bytes(raw), mnemonic=mnemonic,
                op_str="", reloc=reloc)


def test_word_const_assign_battery():
    """Hand-picked hit/miss/edge shapes agree (both modes)."""
    cases = [
        # (raw, mnemonic, reloc)
        (b"\xc7\x06\x50\x00\x05\x00", "mov", False),
        (b"\xc7\x06\x00\x00\x00\x00", "mov", False),
        (b"\xc7\x06\xff\xff\xff\xff", "mov", False),
        (b"\xc7\x06\x50\x00\x05\x00", "mov", True),
        (b"\xc7\x06\x50\x00\x05\x00", "add", False),
        (b"", "mov", False),
        (b"\xc7", "mov", False),
        (b"\xc7\x06\x50", "mov", False),
        (b"\xc7\x06\x50\x00\x05\x00\x90", "mov", False),
        (b"\xc6\x06\x50\x00\x05", "mov", False),
        (b"\x89\x46\xfe", "mov", False),
        (b"\x31\xc0", "xor", False),
    ]
    for raw, mnemonic, reloc in cases:
        ins = _insn(raw, mnemonic, reloc)
        assert _accel.word_const_assign(ins) == \
            disasm.word_const_assign(ins)


@NEEDS_RUST
def test_word_const_assign_corpus_sweep():
    """Every instruction byte window of all three games agrees."""
    blobs = []
    for path in ("corpus/BOMBKI/BOMBKI.EXE", "corpus/OTCHLAN.EXE",
                 "corpus/DIGIWARR.EXE"):
        with open(path, "rb") as handle:
            blobs.append(handle.read())
    checked = 0
    for data in blobs:
        image = bytes(parse_mz(data).image)
        for ins in disassemble(image, 0, set()):
            assert _accel.word_const_assign(ins) == \
                disasm.word_const_assign(ins)
            checked += 1
    assert checked > 10000


def test_accel_fallback_when_disabled(monkeypatch):
    """TPDECOMP_RUST=0 always takes the Python path."""
    monkeypatch.setenv("TPDECOMP_RUST", "0")
    assert _accel._enabled() is False
    ins = _insn(b"\xc7\x06\x50\x00\x05\x00")
    assert _accel.word_const_assign(ins) == (0x50, 5)


@NEEDS_RUST
def test_accel_enabled_by_default():
    """The Rust path is live unless explicitly disabled."""
    if os.environ.get("TPDECOMP_RUST", "1") == "0":
        pytest.skip("explicitly disabled")
    assert _accel._enabled() is True
