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


def test_word_const_assign_battery(native_alignment, monkeypatch):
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
    instructions = [_insn(raw, mnemonic, reloc) for raw, mnemonic, reloc in cases]
    expected = [disasm.word_const_assign(ins) for ins in instructions]
    for ins, want in zip(instructions, expected):
        assert _accel.word_const_assign(ins) == want
    if native_alignment is not None:
        assert _accel._rust is not None, "build the Python extension for shim parity"
        for enabled in (False, True):
            monkeypatch.setenv("TPDECOMP_RUST", str(int(enabled)))
            assert _accel._enabled() is enabled
            for ins, want in zip(instructions, expected):
                assert _accel.word_const_assign(ins) == want
        native_alignment("native_inputs", "word_const_assign_battery", [
            (list(ins.raw), ins.mnemonic, ins.id, ins.reloc, want)
            for ins, want in zip(instructions, expected)
        ])


def test_word_const_assign_corpus_sweep(native_alignment):
    """Every instruction byte window of all three games agrees."""
    if _accel._rust is None:
        if native_alignment is not None:
            pytest.fail("build the Python extension for shim parity")
        pytest.skip("Rust extension not built")
    blobs = []
    for path in ("corpus/BOMBKI/BOMBKI.EXE", "corpus/OTCHLAN.EXE",
                 "corpus/DIGIWARR.EXE"):
        with open(path, "rb") as handle:
            blobs.append(handle.read())
    checked = 0
    reference = []
    for data in blobs:
        image = bytes(parse_mz(data).image)
        decode = disassemble if native_alignment is None else disasm._disassemble_py
        rows = []
        for ins in decode(image, 0, set()):
            want = disasm.word_const_assign(ins)
            assert _accel.word_const_assign(ins) == want
            if native_alignment is not None:
                rows.append((ins.addr, list(ins.raw), ins.id, ins.reloc, want))
            checked += 1
        reference.append(rows)
    assert checked > 10000
    if native_alignment is not None:
        assert _accel._enabled(), "run corpus parity with TPDECOMP_RUST enabled"
        native_alignment("native_corpus", "word_const_assign_corpus_sweep", reference)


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
