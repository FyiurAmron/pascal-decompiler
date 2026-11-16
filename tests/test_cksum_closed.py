"""Closed checksum form pins (predictor + caret sites, no emulator)."""
import struct
import sys
sys.path.insert(0, "tests")

import pytest

from helpers import corpus_bytes
from tpdecomp import tpu_solver as S
from tpdecomp.tpu import (_hash_stream, _rol16, caret_sites, ChecksumDeclined,
                          CkScorer, predict_interface_ck)


def test_stream_vectors():
    assert _rol16(0) == 0
    assert _rol16(1) == 2
    assert _rol16(0x8000) == 1
    assert _hash_stream(b"") == 0
    assert _hash_stream(b"\x01\x00") == 1
    assert _hash_stream(b"\x01\x00\x02\x00") == 4
    assert _hash_stream(b"\x01\x00\xff") == 1
    assert _hash_stream(b"\xff\xff\x01\x00") == 0


def _tpl(unit):
    return corpus_bytes("TP70", "TURBO.TPL", unit + ".TPU")


def test_caret_sites_tpl_units():
    assert caret_sites(_tpl("DOS")) == [(1511, "TextBuf")]
    assert caret_sites(_tpl("CRT")) == []
    assert caret_sites(_tpl("OVERLAY")) == []
    assert caret_sites(_tpl("PRINTER")) == []


def _mins(unit):
    blob = _tpl(unit)
    return blob, dict((n.lower(), c) for n, c in S.tunable_vars(blob))


def test_predict_mins_pins():
    for unit, want in (("DOS", 0xaf17), ("CRT", 0x8195),
                       ("OVERLAY", 0x064a)):
        blob, sums = _mins(unit)
        assert predict_interface_ck(blob, sums) == want


def test_scorer_matches_scalar():
    import random
    blob = _tpl("DOS")
    tun = S.tunable_vars(blob)
    names = [n.lower() for n, _ in tun]
    mins = [c for _, c in tun]
    rng = random.Random(7)
    vecs = [[rng.randint(m, 8 * m) for m in mins] for _ in range(64)]
    got = CkScorer(blob, names).score(vecs)
    want = [predict_interface_ck(blob, dict(zip(names, v))) for v in vecs]
    assert got == want


def test_predict_declines():
    blob = _tpl("DOS")
    with pytest.raises(ChecksumDeclined):
        predict_interface_ck(blob, {})
    franken = bytearray(blob)
    struct.pack_into("<H", franken, 44, 1000)
    with pytest.raises(ChecksumDeclined):
        predict_interface_ck(bytes(franken), {})
    with pytest.raises(ChecksumDeclined):
        predict_interface_ck(b"junk" + bytes(200), {})
