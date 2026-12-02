"""S6 thin Capstone glue: Rust disassembly twin differentials."""
import pytest

from helpers import game_data
from native_corpus.oracle_rows import instruction_row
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
def test_s6_buffers_match(native_alignment):
    cases = []
    for code, base, relocs in _BUFFERS:
        want = list(D._disassemble_py(code, base, relocs))
        got = _accel._rust.disassemble(code, base, relocs)
        assert list(got) == want, (code.hex(), base,
                                   sorted(relocs))
        if native_alignment is not None:
            cases.append(_decode_oracle_case(code, base, relocs, want))
    if native_alignment is not None:
        native_alignment("native_inputs", "s6_buffers_match", cases)


def _decode_oracle_case(code, base, relocs, expected):
    return list(code), base, sorted(relocs), [instruction_row(ins) for ins in expected]


@NEEDS_S6
def test_s6_ids_match_known_values():
    # Spot values both sides must emit (the differential above
    # only proves they agree with each other, not the truth).
    from tpdecomp.mnemonic_ids import MNEMONIC_TO_ID
    assert MNEMONIC_TO_ID["mov"] == 460
    assert MNEMONIC_TO_ID["push"] == 609
    assert MNEMONIC_TO_ID["call"] == 62
    assert MNEMONIC_TO_ID["ret"] == 633
    assert MNEMONIC_TO_ID["nop"] == 510
    assert MNEMONIC_TO_ID["lss"] == 354
    assert MNEMONIC_TO_ID["seto"] == 670
    for dead in ("db", "cbw", "cwd", "pusha", "rep", "repne",
                 "retn", "lret", "iretd"):
        assert dead not in MNEMONIC_TO_ID


def test_s6_id_derivation():
    # Explicit ids win; omitted ids derive from the mnemonic;
    # unknown and never-emitted spellings stay 0.
    from tpdecomp.disasm import Insn
    assert Insn(0, b"\x90", "nop", "").id == 510
    assert Insn(0, b"\x90", "nop", "", id=7).id == 7
    assert Insn(0, b"\x00", "db", "00h").id == 0
    assert Insn(0, b"\x98", "cbw", "").id == 0
    assert Insn(0, b"\x90", "", "").id == 0


def test_s6_map_matches_live_capstone():
    # The table pins capstone 5.0.x 16-bit output; regenerate
    # over the corpus plus hand bytes and demand agreement
    # (catches binding upgrades that move spellings or ids).
    import glob
    from capstone import CS_ARCH_X86, CS_MODE_16, Cs
    from tpdecomp.mnemonic_ids import MNEMONIC_TO_ID
    md = Cs(CS_ARCH_X86, CS_MODE_16)
    md.skipdata = True
    seen = {}
    paths = sorted(glob.glob("corpus/BOMBKI/*") +
                   glob.glob("corpus/*.EXE"))
    assert paths
    for path in paths:
        try:
            code = open(path, "rb").read()
        except OSError:
            continue
        for ins in md.disasm(code, 0):
            if ins.id:
                seen.setdefault(ins.mnemonic, set()).add(ins.id)
    assert seen
    for mnemonic, ids in seen.items():
        assert len(ids) == 1, (mnemonic, ids)
        assert MNEMONIC_TO_ID.get(mnemonic) == next(iter(ids)), \
            mnemonic
    hand = {b"\x0f\xb2\x06\x00\x10": ("lss", 354),
            b"\x0f\x90\xc0": ("seto", 670)}
    for raw, (mnemonic, id) in hand.items():
        ins = next(md.disasm(raw, 0))
        assert (ins.mnemonic, ins.id) == (mnemonic, id)
        assert MNEMONIC_TO_ID[mnemonic] == id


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
def test_s6_digiwarr_buffers_match(monkeypatch, native_alignment):
    # Every distinct buffer of a full DIGIWARR
    # reconstruction decodes identically on both sides.
    from tpdecomp.project import reconstruct_bundle
    compared = []
    cases = []
    orig = D.try_disassemble

    def comparing(code, base, relocs):
        routed, out = orig(code, base, relocs)
        assert routed
        want = list(D._disassemble_py(code, base, relocs))
        assert list(out) == want
        if native_alignment is not None:
            cases.append(_decode_oracle_case(code, base, relocs, want))
        compared.append(1)
        return routed, out

    monkeypatch.setattr(D, "try_disassemble", comparing)
    monkeypatch.delenv("TPDECOMP_RUST", raising=False)
    if native_alignment is not None:
        # Keep each observed decoder call in the process that owns the oracle.
        monkeypatch.setenv("TPDECOMP_JOBS", "1")
    D._disassemble_cached.cache_clear()
    reconstruct_bundle(bytes(game_data("DIGIWARR.EXE")),
                       "DIGIWARR.EXE")
    assert len(compared) > 100
    if native_alignment is not None:
        native_alignment("native_capstone", "s6_digiwarr_buffers_match", cases)


def test_s6_has_pfx_walk():
    # Only leading prefix bytes count: order-swapped
    # prefixes still twin, but F0 inside modrm/imm/displacement
    # (ADD AL, F0h) must not fire.
    cases = [
        (b"\xf0\x01\x06\x00\x00", b"\xf0", True),
        (b"\x26\xf0\x01\x06\x00\x00", b"\xf0", True),
        (b"\x66\xf2\xc2\x00\x00", b"\xf2", True),
        (b"\x26\xf3\xa4", b"\xf2\xf3", True),
        (b"\xf3\xa4", b"\xf2\xf3", True),
        (b"\x26\xc3", b"\xf2", False),
        (b"\x04\xf0", b"\xf0", False),
        (b"\x05\x12\xf0", b"\xf0", False),
        (b"\xb8\x12\x34", b"\xf0\xf2\xf3", False),
        (b"", b"\xf0", False),
    ]
    for raw, want, hit in cases:
        assert D._has_pfx(raw, want) is hit, (raw.hex(), want.hex())


@NEEDS_S6
def test_s6_has_pfx_twin(native_alignment):
    # The Rust walker agrees on every probe vector.
    assert hasattr(_accel._rust, "has_pfx")
    vecs = [(bytes((a, b, c)), bytes((w,)))
            for a in (0xF0, 0xF2, 0xF3, 0x26, 0x04, 0x90)
            for b in (0xF0, 0x01, 0xA4)
            for c in (0x00, 0xF0)
            for w in (0xF0, 0xF2, 0xF3)]
    cases = []
    for raw, want in vecs:
        expected = D._has_pfx_py(raw, want)
        assert _accel._rust.has_pfx(raw, want) is expected, (raw.hex(), want.hex())
        if native_alignment is not None:
            cases.append((list(raw), list(want), expected))
    if native_alignment is not None:
        native_alignment("native_capstone", "s6_has_pfx_twin", cases)


@pytest.mark.extra
def test_s6_prefix_guard_table():
    # Live capstone re-probes the guard spec: every guarded
    # id twins under its prefix (same id, other spelling).
    # Fails loudly on drift.
    from capstone import CS_ARCH_X86, CS_MODE_16, Cs
    guarded = {
        8: b"\xf0", 6: b"\xf0", 715: b"\xf0", 652: b"\xf0",
        24: b"\xf0", 512: b"\xf0", 1503: b"\xf0", 230: b"\xf0",
        147: b"\xf0", 509: b"\xf0", 511: b"\xf0",
        1493: b"\xf0", 62: b"\xf2", 172: b"\xf2",
        255: b"\xf2", 254: b"\xf2", 257: b"\xf2", 256: b"\xf2",
        258: b"\xf2", 260: b"\xf2", 262: b"\xf2", 261: b"\xf2",
        264: b"\xf2", 263: b"\xf2", 265: b"\xf2", 266: b"\xf2",
        267: b"\xf2", 268: b"\xf2", 269: b"\xf2", 270: b"\xf2",
        272: b"\xf2", 351: b"\xf2", 633: b"\xf2\xf3",
        485: b"\xf2\xf3", 491: b"\xf2\xf3", 108: b"\xf2\xf3",
        112: b"\xf2\xf3", 708: b"\xf2\xf3", 711: b"\xf2\xf3",
        344: b"\xf2\xf3", 347: b"\xf2\xf3", 653: b"\xf2\xf3",
        656: b"\xf2\xf3", 233: b"\xf2\xf3", 237: b"\xf2\xf3",
        516: b"\xf2\xf3", 518: b"\xf2\xf3",
    }
    mem_rmw = {
        8: b"\x01\x06\x00\x00", 6: b"\x11\x06\x00\x00",
        715: b"\x29\x06\x00\x00", 652: b"\x19\x06\x00\x00",
        24: b"\x21\x06\x00\x00", 512: b"\x09\x06\x00\x00",
        1503: b"\x31\x06\x00\x00", 230: b"\xff\x06\x00\x00",
        147: b"\xfe\x0e\x00\x00", 509: b"\xf7\x1f",
        511: b"\xf7\x17", 1493: b"\x87\x06\x00\x00",
    }
    # Unchanged-or-invalid under every prefix: no guard.
    plain = {
        683: b"\xd3\x27", 686: b"\xd3\x2f", 635: b"\xd3\x07",
        460: b"\x89\x06\x00\x00", 609: b"\x52", 105: b"\x39\x06\x00\x00",
        585: b"\x5a", 332: b"\x8d\x09", 170: b"\x9a\x00\x00\x00\x00\x00",
        171: b"\xea\x00\x00\x00\x00", 348: b"\xe2\x00", 248: b"\xcf",
        143: b"\x98", 64: b"\x99", 148: b"\xf7\xf1",
        226: b"\xf6\x3e\x00\x00", 228: b"\x69\x0b\x00\x00",
    }
    md = Cs(CS_ARCH_X86, CS_MODE_16)
    md.skipdata = True
    sample = dict(mem_rmw)
    want = set(guarded) - set(sample)
    for path in ("corpus/BOMBKI/BOMBKI.EXE",
                 "corpus/DIGIWARR.EXE",
                 "corpus/OTCHLAN.EXE"):
        try:
            data = open(path, "rb").read()
        except OSError:
            continue
        for ins in md.disasm(bytes(data), 0):
            if ins.id in want and ins.id not in sample:
                sample[ins.id] = bytes(ins.bytes)
                want.discard(ins.id)
            if not want:
                break
        if not want:
            break
    assert not want, sorted(want)
    md2 = Cs(CS_ARCH_X86, CS_MODE_16)
    for ident, prefixes in sorted(guarded.items()):
        raw = sample[ident]
        base = list(md2.disasm(raw, 0))
        assert base and base[0].id == ident, (ident, raw.hex())
        for pfx in prefixes:
            got = list(md2.disasm(bytes((pfx,)) + raw, 0))
            assert got and got[0].id == ident \
                and got[0].mnemonic != base[0].mnemonic, \
                (ident, raw.hex(), pfx)
    for ident, raw in sorted(plain.items()):
        base = list(md2.disasm(raw, 0))
        assert base and base[0].id == ident, (ident, raw.hex())
        for pfx in (0xF0, 0xF2, 0xF3):
            got = list(md2.disasm(bytes((pfx,)) + raw, 0))
            if not got:
                continue
            assert got[0].id != ident \
                or got[0].mnemonic == base[0].mnemonic, \
                (ident, raw.hex(), pfx)
