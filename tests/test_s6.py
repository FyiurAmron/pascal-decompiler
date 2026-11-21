"""S6 thin Capstone glue: Rust disassembly twin differentials."""
import pytest

from helpers import game_data
from tpdecomp import _accel
from tpdecomp import disasm as D

pytestmark = pytest.mark.xdist_group("s6")

NEEDS_S6 = pytest.mark.skipif(
    _accel._rust is None or not hasattr(_accel._rust,
                                        "disassemble"),
    reason="S6 not built")

_BUFFERS = [
    # (code, base, relocs): empty, singletons, branches,
    # far forms, skipdata, reloc edges, odd bases.
    (b"", 0, frozenset()),
    (b"\x90", 0, frozenset()),
    (b"\xb8\x64\x00\x50\xe8\xfc\xff\x90\xc3", 0x100,
     frozenset()),
    (b"\xb8\x64\x00\x50\xe8\xfc\xff\x90\xc3", 0,
     frozenset({0, 1, 4, 8})),
    (b"\x9a\x00\x10\x00\x20", 0x10, frozenset()),
    (b"\xea\x00\x10\x00\x20", 0x10, frozenset()),
    (b"\xeb\xfe", 0, frozenset()),
    (b"\x74\x02\x90\x90", 0, frozenset()),
    (b"\xe2\xfd", 0, frozenset()),
    (b"\xe3\xfc", 0, frozenset()),
    (b"\xe9\x00\x00", 0x100, frozenset()),
    (b"\x90\xe8\x10", 0, frozenset()),
    (b"\xb8\x12", 0, frozenset()),
    (b"\x90\xd6\x90", 0, frozenset()),
    (b"\xf3\xa4", 0, frozenset()),
    (b"\x26\x8b\x06\x00\x10", 0, frozenset()),
    (b"\xb8\x64\x00\xc3", 0, frozenset({2})),
    (b"\xb8\x64\x00\xc3", 0, frozenset({1})),
]


@NEEDS_S6
def test_s6_buffers_match():
    for code, base, relocs in _BUFFERS:
        want = list(D._disassemble_py(code, base, relocs))
        got = _accel._rust.disassemble(code, base, relocs)
        assert list(got) == want, (code.hex(), base,
                                   sorted(relocs))


@NEEDS_S6
def test_s6_reloc_last_byte_excluded():
    # The reloc window covers raw[:-1]: a reloc on the last
    # byte of an instruction does not flag it.
    code, base = b"\xb8\x64\x00\xc3", 0
    flagged = _accel._rust.disassemble(
        code, base, frozenset({1}))
    assert flagged[0].reloc
    unflagged = _accel._rust.disassemble(
        code, base, frozenset({2}))
    assert not unflagged[0].reloc


@pytest.mark.extra
@NEEDS_S6
def test_s6_digiwarr_buffers_match(monkeypatch):
    # Every distinct buffer of a full DIGIWARR
    # reconstruction decodes identically on both sides.
    from tpdecomp.project import reconstruct_bundle
    compared = []
    orig = D.try_disassemble

    def comparing(code, base, relocs):
        routed, out = orig(code, base, relocs)
        assert routed
        want = D._disassemble_py(code, base, relocs)
        assert list(out) == list(want)
        compared.append(1)
        return routed, out

    monkeypatch.setattr(D, "try_disassemble", comparing)
    monkeypatch.delenv("TPDECOMP_RUST", raising=False)
    D._disassemble_cached.cache_clear()
    reconstruct_bundle(bytes(game_data("DIGIWARR.EXE")),
                       "DIGIWARR.EXE")
    assert len(compared) > 100
