"""No-emulator engine tests: fixtures plus binary-agnostic checks.

Covers checked-in compiler outputs in tests/fixtures/{tp70,tp55}
and engine mechanics over sample binaries.
"""

import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.xdist_group("common")

from samples import (PROGRAMS, UNITS)
from tpdecomp import (detect, reconstruct)
from tpdecomp.cli import main
from tpdecomp.detect import (detect_build, shift_helper_form, stackcheck_offset)
from tpdecomp.disasm import (Insn, basm, db_note, disassemble, les_ptr_load,
                             local_cmp_cond, ptr_byte_store, ptr_str_source,
                             word_const_assign, word_copy, writeln_call)
from tpdecomp.helpers import HelperShape
from tpdecomp.reconstruct import (_BlockedByFarGoto, _Line, _asm_groups, _chunk_bounds,
                                  _convert_cross_chunk, _direct_references,
                                  _group_metric, _pascal_string_runs, _pre_entry_items,
                                  _pre_entry_listing, _split_chunks, analyse,
                                  normalized_body)
from tpdecomp.tpu import (init_body_texts, parse_tpu, unit_body_texts)
from helpers import corpus, corpus_bytes, fx, game_data


VERS = [("tp70", "7.0"), ("tp55", "5.5")]


def _chain_body(extra=()):
    """Copy/append/assignback chain with a named temp (game 13ED:3694)."""
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    helpers = {0xA6A: HelperShape("str_copy", 8, False, ""),
               0xAE9: HelperShape("str_append", 8, False, ""),
               0xA84: HelperShape("str_insert", 8, False, "")}
    body = [Insn(0x300, bytes.fromhex("8dbe00fd"), "lea",
                 "di, [bp - 0x300]"),
            Insn(0x304, bytes.fromhex("16"), "push", "ss"),
            Insn(0x305, bytes.fromhex("57"), "push", "di"),
            Insn(0x306, bytes.fromhex("bf4200"), "mov", "di, 0x42"),
            Insn(0x309, bytes.fromhex("0e"), "push", "cs"),
            Insn(0x30A, bytes.fromhex("57"), "push", "di"),
            Insn(0x30B, bytes.fromhex("9a6a0aae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xA6A)),
            Insn(0x310, bytes.fromhex("8dbe00fe"), "lea",
                 "di, [bp - 0x200]"),
            Insn(0x314, bytes.fromhex("16"), "push", "ss"),
            Insn(0x315, bytes.fromhex("57"), "push", "di"),
            Insn(0x316, bytes.fromhex("9ae90aae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xAE9)),
            Insn(0x31B, bytes.fromhex("8dbe00fe"), "lea",
                 "di, [bp - 0x200]"),
            Insn(0x31F, bytes.fromhex("16"), "push", "ss"),
            Insn(0x320, bytes.fromhex("57"), "push", "di"),
            Insn(0x321, bytes.fromhex("b8ff00"), "mov", "ax, 0xff"),
            Insn(0x324, bytes.fromhex("50"), "push", "ax"),
            Insn(0x325, bytes.fromhex("9a840aae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xA84))]
    body = body + list(extra)
    end = body[-1].addr + len(body[-1].raw)
    return helpers, body, end


def _param_shapes_ctx(slots, spans=(0x100,), entries=None):
    """Minimal span context with recovered parameter slots."""
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _SpanCtx
    return _SpanCtx(
        {}, {}, "", {}, (), (), spans,
        {-1: dict(entries or {})}, {-1: dict(entries or {})},
        {}, None, -1, 0x100, 0x200, {}, {},
        {0x100: tuple(slots)}, tuple(slots))


def _indexed_ptr_ctx(frame_locals=None):
    """Context for a carved pointer table over G3048."""
    from tpdecomp.unit_reconstruct import _SpanCtx
    if frame_locals is None:
        frame_locals = {2: ("L2", "word")}
    return _SpanCtx(
        {}, {0x3048: ("G3048", "table")}, "", {}, (), (), (0x2FC,),
        {}, {}, {}, 0x1BAE, -1, 0x2FC, 0x320,
        frame_locals=frame_locals,
        table_layouts={0x3048: (101, 4, "pointer", None)},
        pointer_layouts={0x3048: {0: ("string", 255),
                                  9: ("string", 255)}})


def _indexed_ptr_body(store):
    from tpdecomp.disasm import Insn
    return [Insn(0x2FC, bytes.fromhex("8b7efe"), "mov",
                 "di, word ptr [bp - 2]"),
            Insn(0x2FF, bytes.fromhex("d1e7"), "shl", "di, 1"),
            Insn(0x301, bytes.fromhex("d1e7"), "shl", "di, 1"),
            Insn(0x303, bytes.fromhex("c4bd4830"), "les",
                 "di, ptr [di + 0x3048]"),
            store]


def _word_table_ctx(frame_locals=None, slots=()):
    """Context for a plain word table over G3732."""
    from tpdecomp.unit_reconstruct import _SpanCtx
    if frame_locals is None:
        frame_locals = {257: ("L257", "byte"),
                        1538: ("L1538", "word"),
                        1540: ("L1540", "word")}
    return _SpanCtx(
        {}, {0x3732: ("G3732", "table")}, "", {}, (), (), (0x100,),
        {}, {}, {}, 0x1BAE, -1, 0x100, 0x130,
        frame_locals=frame_locals,
        table_layouts={0x3732: (31, 2, "integer", None)},
        slots=slots)


def _byte_table_ctx(frame_locals=None):
    """Context for a plain byte table over G37AD."""
    from tpdecomp.unit_reconstruct import _SpanCtx
    if frame_locals is None:
        frame_locals = {1: ("L1", "byte"),
                        2: ("L2", "word"),
                        1538: ("L1538", "word")}
    return _SpanCtx(
        {}, {0x37AD: ("G37AD", "table")}, "", {}, (), (), (0x100,),
        {}, {}, {}, 0x1BAE, -1, 0x100, 0x130,
        frame_locals=frame_locals,
        table_layouts={0x37AD: (61, 1, "byte", None)})


def _param_copy_body():
    """TPC's value-string copy prologue (probe V1 shape)."""
    from tpdecomp.disasm import Insn
    return [Insn(0x100, bytes.fromhex("8cd3"), "mov", "bx, ss"),
            Insn(0x102, bytes.fromhex("8ec3"), "mov", "es, bx"),
            Insn(0x104, bytes.fromhex("8cdb"), "mov", "bx, ds"),
            Insn(0x106, bytes.fromhex("fc"), "cld", ""),
            Insn(0x107, bytes.fromhex("8dbe00ff"), "lea",
                 "di, [bp - 0x100]"),
            Insn(0x10B, bytes.fromhex("c5760e"), "lds",
                 "si, ptr [bp + 0xe]"),
            Insn(0x10E, bytes.fromhex("ac"), "lodsb", ""),
            Insn(0x10F, bytes.fromhex("aa"), "stosb", ""),
            Insn(0x110, bytes.fromhex("91"), "xchg", "cx, ax"),
            Insn(0x111, bytes.fromhex("30ed"), "xor", "ch, ch"),
            Insn(0x113, bytes.fromhex("f3a4"), "rep movsb", ""),
            Insn(0x115, bytes.fromhex("8dbe00fe"), "lea",
                 "di, [bp - 0x200]"),
            Insn(0x119, bytes.fromhex("c5760a"), "lds",
                 "si, ptr [bp + 0xa]"),
            Insn(0x11C, bytes.fromhex("ac"), "lodsb", ""),
            Insn(0x11D, bytes.fromhex("aa"), "stosb", ""),
            Insn(0x11E, bytes.fromhex("91"), "xchg", "cx, ax"),
            Insn(0x11F, bytes.fromhex("30ed"), "xor", "ch, ch"),
            Insn(0x121, bytes.fromhex("f3a4"), "rep movsb", ""),
            Insn(0x123, bytes.fromhex("8edb"), "mov", "ds, bx"),
            Insn(0x125, bytes.fromhex("c3"), "ret", "")]


def _param_copy_ctx(body_start):
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _SpanCtx
    slots = (ParamSlot(offset=0x0E, size=2, is_var=False,
                        typename="string", capacity=None, is_link=False,
                        is_result=False),
             ParamSlot(offset=0x0A, size=2, is_var=False,
                       typename="string", capacity=None, is_link=False,
                       is_result=False))
    return _SpanCtx(
        {}, {}, "", {}, (), (), (body_start,), {}, {}, {}, 0x1BAE, -1,
        body_start, 0x120, slots=slots)


@pytest.mark.parametrize("sub,ver", VERS)
def test_detect_versions(sub, ver):
    a = detect(fx(sub, "EMPTY.EXE"))
    assert (a.kind, a.version, a.verified) == ("exe", ver, True)
    b = detect(fx(sub, "UNIT1.TPU"))
    assert (b.kind, b.version, b.verified) == ("tpu", ver, True)


def test_tpu_magics_differ():
    assert fx("tp70", "UNIT1.TPU")[:4] == b"TPUQ"
    assert fx("tp55", "UNIT1.TPU")[:4] == b"TPU6"


def test_detect_rejects_garbage_and_flags_unknown():
    with pytest.raises(ValueError):
        detect(b"hello world")
    assert detect(b"TPU9" + bytes(60)).version is None      # TP 6.0: out of scope
    assert detect(b"MZ" + bytes(60)).version is None


@pytest.mark.parametrize("sub,ver", VERS)
def test_empty_program_reduces_to_empty_main(sub, ver):
    text = reconstruct(fx(sub, "EMPTY.EXE"), "EMPTY.EXE")
    assert "program Empty;\nbegin\nend.\n" in text
    assert "WARNING" not in text


@pytest.mark.parametrize("sub,ver", VERS)
@pytest.mark.parametrize("name", [n for n, d in PROGRAMS.items() if d["body"] is not None])
def test_program_bodies_match_source(sub, ver, name):
    assert normalized_body(fx(sub, f"{name}.EXE")) == PROGRAMS[name]["body"]


@pytest.mark.parametrize("sub,ver", VERS)
def test_glue_recognised_for_every_program(sub, ver):
    for name in PROGRAMS:
        _, split, _, _, _ = analyse(fx(sub, f"{name}.EXE"))
        assert split.matched, name
        assert split.epilogue[-1].far_call is not None


@pytest.mark.parametrize("name", ["BOMBKI.EXE", "OTCHLAN.EXE"])
def test_large_program_startup_glue_is_recognised(name):
    data = game_data(name)
    _, split, _, _, _ = analyse(data)
    assert split.matched
    assert split.prologue[0].far_call[1] == 0
    assert [insn.text for insn in split.prologue[2:4]] == ["push bp", "mov bp, sp"]
    assert split.epilogue[-1].far_call is not None
    if name == "BOMBKI.EXE":
        assert len(split.prologue) == 6
        assert [insn.addr for insn in split.body[:3]] == \
            [0xB0E3, 0xB0E8, 0xB0EB]
        assert split.body[0].far_call == (0x1C71, 0xC79)
        assert split.body[1].branch_target == 0x16EF
        assert split.body[2].far_call == (0x1C0F, 0x31A)


def test_interrupt_shell_drops_regenerated_ds_reload():
    """An interrupt shell drops TPC's DS reload with the head.

    TPC regenerates `mov ax, seg ; mov ds, ax` right after
    `mov bp, sp` for every `interrupt` procedure (probe
    INTERRUPTFRAME, HANDLER2 has no global references), so
    the splitter drops a relocated data-paragraph load plus
    `mov ds, ax` there; anything else stays (an unrelocated
    or foreign-segment load, or a non-DS store, is real
    body code - game 174C P27F9 doubled the pair before).
    """
    from tpdecomp.unit_reconstruct import _split_interrupt_span_shell
    head = [(b"\x50", "push", "ax"), (b"\x53", "push", "bx"),
            (b"\x51", "push", "cx"), (b"\x52", "push", "dx"),
            (b"\x56", "push", "si"), (b"\x57", "push", "di"),
            (b"\x1e", "push", "ds"), (b"\x06", "push", "es"),
            (b"\x55", "push", "bp"), (b"\x89\xe5", "mov", "bp, sp")]
    tail = [(b"\xc9", "leave", ""), (b"\x07", "pop", "es"),
            (b"\x1f", "pop", "ds"), (b"\x5f", "pop", "di"),
            (b"\x5e", "pop", "si"), (b"\x5a", "pop", "dx"),
            (b"\x59", "pop", "cx"), (b"\x5b", "pop", "bx"),
            (b"\x58", "pop", "ax"), (b"\xcf", "iret", "")]
    body = [(b"\x90", "nop", "")]

    def build(pair):
        insns = []
        addr = 0
        for raw, mnemonic, op_str in head + pair + body + tail:
            insns.append(Insn(addr, raw, mnemonic, op_str))
            addr += len(raw)
        return insns, addr

    load = [(b"\xb8\x02\x1c", "mov", "ax, 0x1c02"),
            (b"\x8e\xd8", "mov", "ds, ax")]
    full, end = build(load)
    full[10].reloc = True
    kind, kept = _split_interrupt_span_shell(full, 0, end, 0x1C02)
    assert kind == "interrupt"
    assert [i.text for i in kept] == ["nop"]
    full, end = build(load)
    kind, kept = _split_interrupt_span_shell(full, 0, end, 0x1C02)
    assert [i.text for i in kept] == ["mov ax, 0x1c02", "mov ds, ax",
                                      "nop"]
    full, end = build(load)
    full[10].reloc = True
    kind, kept = _split_interrupt_span_shell(full, 0, end, 0x1C56)
    assert [i.text for i in kept] == ["mov ax, 0x1c02", "mov ds, ax",
                                      "nop"]
    other = [(b"\xb8\x02\x1c", "mov", "ax, 0x1c02"),
             (b"\x8e\xc0", "mov", "es, ax")]
    full, end = build(other)
    full[10].reloc = True
    kind, kept = _split_interrupt_span_shell(full, 0, end, 0x1C02)
    assert [i.text for i in kept] == ["mov ax, 0x1c02", "mov es, ax",
                                      "nop"]


def test_collect_ds_writes_sees_destinations_only():
    """Demoted-write ownership counts destination operands only.

    A demoted library owns the bytes it writes, so the filler
    drop unblocks there; reads (loads, compares, pushes),
    effective-address math, frame slots, and relocated
    operands prove nothing (game DosError at ds:0C828h).
    """
    from tpdecomp.reconstruct import _collect_ds_writes
    code = [
        Insn(0, b"\xa3\x28\xc8", "mov", "word ptr [0xc828], ax"),
        Insn(3, b"\x01\x06\x2a\xc9", "add", "word ptr [0xc92a], ax"),
        Insn(7, b"\xff\x06\x00\xcb", "inc", "word ptr [0xcb00]"),
        Insn(11, b"\x8f\x06\x02\xcb", "pop", "word ptr [0xcb02]"),
        Insn(15, b"\x8b\x06\x28\xc8", "mov", "ax, word ptr [0xc828]"),
        Insn(19, b"\x83\x3e\x28\xc8\x00", "cmp",
             "word ptr [0xc828], 0"),
        Insn(24, b"\xff\x36\x28\xc8", "push", "word ptr [0xc828]"),
        Insn(28, b"\x8d\x06\x28\xc8", "lea", "ax, [0xc828]"),
        Insn(32, b"\x89\x46\xfe", "mov", "word ptr ss:[bp - 2], ax"),
    ]
    assert _collect_ds_writes(code) == {0xC828, 0xC92A, 0xCB00,
                                        0xCB02}
    code[0].reloc = True
    assert _collect_ds_writes(code) == {0xC92A, 0xCB00, 0xCB02}


def test_offset_spelling_skips_byte_immediates():
    """A byte `mov` source never spells as `offset NAME`.

    The symbol is word-sized, so rewriting a byte immediate
    that merely equals a procedure start emits uncompilable
    BASM (Error 155): DIGIWARR 0176:6C0C stores the byte
    0x1E where a span starts at 0x001E. Word forms still
    rewrite, and other mnemonics stay numeric.
    """
    from tpdecomp.unit_reconstruct import _offset_const_symbol
    names = {0x001E: "P001E"}
    byte_store = Insn(0, bytes.fromhex("36c685aaef1e"), "mov",
                      "byte ptr ss:[di - 0x1056], 0x1e")
    assert _offset_const_symbol(byte_store, names) is None
    byte_reg = Insn(0, b"\xb0\x1e", "mov", "al, 0x1e")
    assert _offset_const_symbol(byte_reg, names) is None
    word_store = Insn(0, bytes.fromhex("36c785aaef1e00"), "mov",
                      "word ptr ss:[di - 0x1056], 0x1e")
    assert _offset_const_symbol(word_store, names).op_str == \
        "word ptr ss:[di - 0x1056], offset P001E"
    word_reg = Insn(0, b"\xb8\x1e\x00", "mov", "ax, 0x1e")
    assert _offset_const_symbol(word_reg, names).op_str == \
        "ax, offset P001E"
    add = Insn(0, b"\x83\xc0\x1e", "add", "ax, 0x1e")
    assert _offset_const_symbol(add, names) is None


def test_copy_widths_parse():
    """Copy parsers read all three widths off real bytes.

    byte_copy and dword_copy mirror word_copy (probe WC2);
    the dword shape has no artifact site, so decoding
    probe-shaped bytes pins it instead. The DIGIWARR
    render test above pins the rows end to end.
    """
    from tpdecomp.disasm import disassemble, byte_copy, dword_copy, \
        word_copy
    code = bytes.fromhex("A0 00 01 A2 02 01")
    got = byte_copy(disassemble(code, 0, set()), 0)
    assert got == (0x102, 0x100, 6), got
    code = bytes.fromhex("A1 00 01 8B 16 02 01 A3 04 01 89 16 06 01")
    got = dword_copy(disassemble(code, 0, set()), 0)
    assert got == (0x104, 0x100, 14), got
    code = bytes.fromhex("A1 00 01 8B 16 03 01 A3 04 01 89 16 06 01")
    assert dword_copy(disassemble(code, 0, set()), 0) is None
    code = bytes.fromhex("A0 00 01 A3 02 01")
    assert byte_copy(disassemble(code, 0, set()), 0) is None
    code = bytes.fromhex("A1 00 01 A3 02 01")
    assert word_copy(disassemble(code, 0, set()), 0) == \
        (0x102, 0x100, 6)


def test_tpu_repoint_init():
    """Entry 0 of an init-less TPU repoints at a named proc.

    The patch copies only the entry's (block, offset) pair -
    the record's leading four bytes are zero for init-less
    and genuine-section TPUs alike
    (probes/py/mintinit_probe.py). A TPU that already has an
    init block, an unknown proc name, and non-TPU bytes all
    decline.
    """
    from pathlib import Path
    from tpdecomp.tpu import parse_tpu, repoint_init
    raw = (Path(__file__).parent / "fixtures" / "tp70"
           / "UNIT2.TPU").read_bytes()
    tpu = parse_tpu(raw)
    assert tpu.entries[0].block is None
    target = next(p for p in tpu.procs if p.name == "B")
    patched = repoint_init(raw, "B")
    assert patched is not None and len(patched) == len(raw)
    again = parse_tpu(patched)
    assert again.entries[0].block == again.entries[target.entry].block
    assert again.entries[0].offset == again.entries[target.entry].offset
    assert repoint_init(raw, "Missing") is None
    assert repoint_init(patched, "B") is None
    assert repoint_init(b"not a tpu", "B") is None


def test_string_copy_at_needs_length_idiom():
    """A constant-count block copy is no value-string copy.

    TPC's value-string entry copy is length-driven (`lodsb`
    loads the length byte into the count); DIGIWARR
    0BB0:0464 instead copies a full 300h buffer under a
    constant count. Reading that as a value string made
    TPC regenerate a second (string) entry copy ahead of
    the span, growing it 23 bytes; the slot is a plain
    Pointer.
    """
    from tpdecomp.disasm import disassemble
    from tpdecomp.reconstruct import _string_copy_at, recover_params
    block = disassemble(
        bytes.fromhex("c57606b90003f3a4"), 0, set())
    assert _string_copy_at(block, 0, len(block)) is None
    stringy = disassemble(
        bytes.fromhex("c57606acaa91" "30edf3a4"), 0, set())
    assert _string_copy_at(stringy, 0, len(stringy)) == ("in", None)
    got, reason = recover_params(block, 4, True, [4], {}, {})
    assert got is not None, reason
    assert [(p.offset, p.size, p.is_var, p.typename) for p in got] == [
        (6, 4, False, "Pointer")]
    assert "pointer@6" in reason


def test_visible_file_io_text():
    """Live Read/Write transfers flip the ds:0050h/0052h base.

    Only a live transfer reserves TPC's two bytes
    (probes/py/database_probe.py): Assign, bare Text
    declarations, BASM-passed helper calls, and the dead
    `if False then Write(...)` literal-pooling idiom do not.
    """
    from tpdecomp.reconstruct import visible_file_io_text
    assert visible_file_io_text("begin\n  Write('x');\nend.\n")
    assert visible_file_io_text("begin\n  ReadLn;\nend.\n")
    assert not visible_file_io_text(
        "begin\n  if False then Write('x');\nend.\n")
    assert not visible_file_io_text(
        "begin\n  Assign(F, 'x');\n  Rewrite(F);\nend.\n")
    assert not visible_file_io_text(
        "begin\n  asm\n    call Write\n  end;\nend.\n")


def test_visible_file_io_counts_read_write_transfers():
    """Only Read/Write transfer statements reserve the pad bytes."""
    from tpdecomp.reconstruct import _Line, _visible_file_io
    # (G00C4 is a System.RandSeed view in the host unit, see
    # test_otchlan_host_aliases_the_system_randseed_cells.)
    assert not _visible_file_io([], [[_Line("  G01D6 := 11;", stmt=True)]])
    assert _visible_file_io([], [[_Line("  Writeln(T, S);", stmt=True)]])
    assert not _visible_file_io(
        [], [[_Line("  Assign(G2D3A, 'book.dat');", stmt=True)]])


def test_global_record_pad_item():
    """The ds:0050h pad declares storage without a name entry."""
    from tpdecomp.unit_reconstruct import _global_record
    got = _global_record(
        [("pad", 0x50, 2), ("word", 0x52, 2)], base=0x50)
    assert got is not None
    fields, names, size = got
    assert fields[0].startswith("  P0050: Word;")
    assert 0x50 not in names and names[0x52] == ("G0052", "word")
    assert size == 4


def test_global_record_skipped_standard_text_block():
    """A block owning only skipped standard Texts declares nothing.

    TPC links standard files itself, so their cells stay out of
    the record (see _undeclared_data) - but a unit whose whole
    block is one such cell (DIGIWARR 1A2A's lone C92Ah Text)
    must still convert instead of failing the block and
    forcing a host-lump retry. Names stay intact for
    implicit-file resolution; every other empty shape still
    fails closed.
    """
    from tpdecomp.unit_reconstruct import _global_record
    got = _global_record(
        [("text", 0xC92A, 256)], base=0xC92A,
        skip=frozenset({0xC92A}))
    assert got is not None
    fields, names, size = got
    assert fields == []
    assert names == {0xC92A: ("GC92A", "text")}
    assert size == 256
    assert _global_record(
        [("filler", 0xC92A, 256)], base=0xC92A,
        skip=frozenset(range(0xC92A, 0xCA2A))) is None
    assert _global_record(
        [("text", 0xC92A, 256), ("filler", 0xCA2A, 2)],
        base=0xC92A,
        skip=frozenset({0xC92A} | set(range(0xCA2A, 0xCA2C)))) is None


def test_str_const_assign_gplus_push():
    """`S := 'lit'` matches under the {$G+} maxlen push too.

    Under {$G+} the maxlen word rides `push imm` (6Ah/68h)
    instead of `mov ax, imm; push ax`
    (probes/py/gpluspush_probe.py SPA/SPB); the matcher
    must read capacity and byte length from either
    spelling, or every string capacity in a 286-codegen
    program is invisible to the var model.
    """
    from tpdecomp.disasm import str_const_assign
    from tpdecomp.helpers import HelperShape
    helpers = {0x458: HelperShape("str_insert", 6, True, "")}
    gplus = bytes.fromhex(
        "bf0000" "0e" "57" "bf5000" "1e" "57" "6a15" "9a58040400")
    gminus = bytes.fromhex(
        "bf0000" "0e" "57" "bf5000" "1e" "57" "b81500" "50" "9a58040400")
    got_plus = str_const_assign(disassemble(gplus, 0, {16}), 0, helpers)
    got_minus = str_const_assign(disassemble(gminus, 0, {17}), 0, helpers)
    assert got_plus == (0x50, 0, 21, 17)
    assert got_minus == (0x50, 0, 21, 19)


def test_element_refs_accept_inc_dec():
    """Inc/Dec on a string element are element accesses.

    `Inc(S[i])`/`Dec(S[i])` compile to inc/dec byte ptr
    (probes/py/streleminc_probe.py), the same byte forms a
    scalar Byte Inc uses. Inside an evidenced string claim
    they must count as element refs, or the claim shatters
    into scalar bytes (DIGIWARR string at ds:04C4h, its
    chars counted from unit code) and main/host disagree
    on the cell's shape.
    """
    from tpdecomp.reconstruct import _element_refs
    inc = disassemble(b"\xfe\x06\xd0\x04", 0, set())
    dec = disassemble(b"\xfe\x0e\xd0\x04", 0, set())
    assert _element_refs([inc]) == {0x4D0}
    assert _element_refs([dec]) == {0x4D0}


def test_global_record_plain_pointer():
    """A far-pointer cell with no field layout declares plainly.

    unit_var_evidence can mark a cell `pointer` from mere
    far-pointer use (DIGIWARR ds:03BCh) while
    sweep_pointer_fields evidences no pointee fields. The
    cell still tiles the var block as untyped `Pointer`
    (probes/py/ptrplain_probe.py: same 4 even-aligned
    bytes as a typed pointer); failing closed starved
    every DIGIWARR unit decode at the layouts gate.
    """
    from tpdecomp.unit_reconstruct import _global_record
    got = _global_record(
        [("word", 0x52, 2), ("pointer", 0x54, 4), ("word", 0x58, 2)],
        pointer_layouts={})
    assert got is not None
    fields, names, _ = got
    assert any("G0054: Pointer;" in line for line in fields)
    assert names[0x54] == ("G0054", "pointer")


def test_version_specific_glue_shapes():
    # 7.0 main has a stack check unless {$S-}; 5.5 main never has one but always `mov sp,bp`.
    p70 = analyse(fx("tp70", "ASM1.EXE"))[1]
    assert len(p70.prologue) == 5 and [i.text for i in p70.epilogue] == ["pop bp", "xor ax, ax", p70.epilogue[2].text]
    assert len(analyse(fx("tp70", "NOSC.EXE"))[1].prologue) == 3
    p55 = analyse(fx("tp55", "ASM1.EXE"))[1]
    assert len(p55.prologue) == 3
    assert [i.text for i in p55.epilogue[:3]] == ["mov sp, bp", "pop bp", "xor ax, ax"]


def test_dialects():
    assert "  asm\n" in reconstruct(fx("tp70", "ASM1.EXE"), "ASM1.EXE")
    t55 = reconstruct(fx("tp55", "ASM1.EXE"), "ASM1.EXE")
    assert "inline(" in t55 and "$B8/$01/$00" in t55 and "asm" not in t55.replace("Asm1", "")


@pytest.mark.parametrize("sub,ver", VERS)
def test_hello_keeps_only_user_visible_code(sub, ver):
    data = fx(sub, "HELLO.EXE")
    body = normalized_body(data)
    assert sum(t.startswith("lcall") for t in body) == 3          # Write(str), WriteLn, IOCheck
    assert "push bp" not in body and "pop bp" not in body
    text = reconstruct(data, "HELLO.EXE")
    if ver == "7.0":
        assert "WriteLn(G0152, 'Hi');" in text
    else:
        assert "inline(\n    $02/$48/$69" in text


def test_pre_entry_listing_formats_pascal_short_strings_and_keeps_other_bytes_hex():
    data = b"\x0bHELLO TH\x01RE\x0bIT'S A T\xe0ST\xff\x00"
    assert _pascal_string_runs(data) == [
        (0, [(0, b"HELLO TH\x01RE"), (12, b"IT'S A T\xe0ST")])]
    assert _pre_entry_listing(data) == [
        "{ possible Pascal short string at 0000h }",
        "    db 0Bh, 'HELLO TH', 01h, 'RE'",
        "{ Pascal short string at 000Ch }",
        "    db 0Bh, 'IT''S A T', 0E0h, 'ST'",
        "{ unclassified at 0018h..001Ah }",
        "    db 0FFh, 00h",
    ]


def test_pre_entry_listing_accepts_short_pascal_strings_in_a_table():
    data = b"\x01A" * 10
    assert _pascal_string_runs(data) == [
        (0, [(offset, b"A") for offset in range(0, len(data), 2)])]
    assert _pre_entry_listing(data)[1] == "    db 01h, 'A'"


def test_pascal_string_runs_admits_nulfree_anchored_tier2():
    """Anchored tier 2 admits high-byte and control payloads.

    Sub-threshold chains stay out unanchored (the table
    size rules), but a `push cs` anchor admits them
    whatever NUL-free bytes they hold: high-byte pairs
    and control bytes are legitimate literal content.
    """
    data = b"\x02\xa6\xa7\x02\xc6\xc7"
    assert _pascal_string_runs(data) == []
    assert _pascal_string_runs(data, anchored_starts={0}) == [
        (0, [(0, b"\xa6\xa7"), (3, b"\xc6\xc7")])]
    ctrls = b"\x99\x03\x01\x02\x03"
    assert _pascal_string_runs(ctrls) == []
    assert _pascal_string_runs(ctrls, anchored_starts={1}) == [
        (1, [(1, b"\x01\x02\x03")])]


def test_pascal_string_runs_admits_printable_chains_any_size():
    """Tier 1 admits printable chains without the size rule.

    Two adjacent printable records are VERY likely a
    string table whatever their byte count: `ABC`+`DEF`
    (8 bytes, under the 20-byte table rule) joins
    unanchored. The same shape in high bytes stays out
    unanchored (tier 2 needs an anchor there).
    """
    tier1 = b"\x03ABC\x03DEF"
    assert _pascal_string_runs(tier1) == [
        (0, [(0, b"ABC"), (4, b"DEF")])]
    tier2 = b"\x03\xa6\xa7\xa8\x03\xc6\xc7\xc8"
    assert _pascal_string_runs(tier2) == []
    assert _pascal_string_runs(tier2, anchored_starts={0}) == [
        (0, [(0, b"\xa6\xa7\xa8"), (4, b"\xc6\xc7\xc8")])]


def test_pre_entry_region_with_located_procedure_is_labeled_code():
    # push bp; mov bp,sp ... mov sp,bp; pop bp; ret. The epilogue
    # uses TPC's own `89 EC` encoding (probe FR: `mov sp, bp`
    # assembles as 89 EC, so the 8B direction needs db instead -
    # see test_noncanonical_direction_emits_data).
    data = b"\x55\x89\xE5" + b"\xB8\x01\x00\x50\x58" * 8 + b"\x89\xEC\x5D\xC3"
    assert _pascal_string_runs(data) == []
    lines = _pre_entry_listing(data)
    assert lines[0] == f"{{ code at 0000h..{len(data):04X}h }}"
    # emitted as instructions, not as a hex dump
    assert "    push bp" in lines
    assert "    mov bp, sp" in lines
    assert "    mov ax, 1" in lines
    assert "    ret" in lines
    assert not any(line.lstrip().startswith("db") for line in lines)


def test_pre_entry_code_jump_uses_label_for_in_range_target():
    # push bp; mov bp,sp; jmp +1 (over nop); pop bp; ret
    data = b"\x55\x89\xE5\xEB\x01\x90\x5D\xC3"
    lines = _pre_entry_listing(data)
    assert "    jmp @L0006" in lines
    assert "    @L0006:" in lines


def test_procedure_span_suppresses_inner_string_record():
    # A length-prefixed record inside a located span is a false
    # positive (e.g. a cmp immediate read as a length prefix): the
    # prologue-anchored span owns its bytes, so the listing keeps
    # one code region. The raw detector, without exclusions, still
    # finds the record - the preference lives in the listing.
    data = (b"\x55\x89\xE5"            # push bp; mov bp,sp
            + b"\xB8\x01\x00\x50\x58"   # code
            + b"\x0CINTERRUPTED!"       # length-prefixed record inside the procedure
            + b"\xB8\x02\x00\x50\x58"   # code after the record
            + b"\x8B\xE5\x5D\xC3")      # mov sp,bp; pop bp; ret
    runs = _pascal_string_runs(data)
    assert runs and runs[0][1][0] == (8, b"INTERRUPTED!")
    lines = _pre_entry_listing(data)
    assert lines[0] == "{ code at 0000h..001Eh }"
    assert not [line for line in lines if "short string" in line]


def test_prologue_without_epilogue_is_not_code():
    # The trace must reach pop bp; ret - a lone prologue proves nothing.
    data = b"\x55\x89\xE5" + b"\xB8\x01\x00\x50\x58" * 8
    lines = _pre_entry_listing(data)
    assert lines[0] == f"{{ unclassified at 0000h..{len(data):04X}h }}"


def test_pre_entry_region_without_code_evidence_is_unclassified():
    data = b"\x00" * 40
    lines = _pre_entry_listing(data)
    assert lines[0] == "{ unclassified at 0000h..0028h }"


def test_string_listing_emits_pascal_punctuation_literally():
    data = b"\x0cLEFT {RIGHT}\x05EXTRA\x04TAIL"
    listing = _pre_entry_listing(data)
    assert listing[1] == "    db 0Ch, 'LEFT {RIGHT}'"
    assert listing[3] == "    db 05h, 'EXTRA'"


def test_pascal_string_detection_allows_cp437_control_and_high_bytes():
    data = b"\x06A\x01\x1b\xe0{B"
    assert _pascal_string_runs(data) == [(0, [(0, b"A\x01\x1b\xe0{B")])]
    assert _pre_entry_listing(data)[1] == "    db 06h, 'A', 01h, 1Bh, 0E0h, '{B'"


def test_string_records_split_by_code_reference_and_content():
    clean = b"\x0bplain text!"          # 11 printable bytes
    assert _pre_entry_listing(clean)[0] == \
        "{ Pascal short string at 0000h }"
    listing = _pre_entry_items(clean, referenced={0})
    assert listing[0].text == \
        "{ code-referenced Pascal short string at 0000h }"
    # a direct code reference outranks a record body that
    # would otherwise only be a possible string
    short = b"\x01A"
    listing = _pre_entry_items(short, referenced={0})
    assert listing[0].text == \
        "{ code-referenced Pascal short string at 0000h }"


def test_possible_string_records_flagged_by_content():
    # length 01h cannot tell a string from data unless code
    # references it directly
    assert _pre_entry_listing(b"\x01A")[0] == \
        "{ possible Pascal short string at 0000h }"
    # a control (1-31) or 127 byte makes it unlikely, not impossible
    assert _pre_entry_listing(b"\x04ab\x01c")[0] == \
        "{ possible Pascal short string at 0000h }"
    assert _pre_entry_listing(b"\x04ab\x7fc")[0] == \
        "{ possible Pascal short string at 0000h }"
    # under 80% printable ASCII is also only possible; high
    # bytes alone keep the plain name at or above that share
    assert _pre_entry_listing(b"\x05ab\x80\x80\x80")[0] == \
        "{ possible Pascal short string at 0000h }"
    assert _pre_entry_listing(b"\x05abcd\x80")[0] == \
        "{ Pascal short string at 0000h }"


def test_direct_references_take_immediates_and_bare_memory_operands():
    raw = bytes.fromhex(
        "BF1000"     # mov di, 0x10
        "8D362000"   # lea si, [0x20]
        "A14200"     # mov ax, [0x42]
        "8B4730"     # mov ax, [bx + 0x30]  (displacement)
        "054000")    # add ax, 0x40
    assert _direct_references(disassemble(raw, 0, set())) == \
        {0x10, 0x20, 0x40, 0x42}


def test_asm2_labels_generated():
    t = reconstruct(fx("tp70", "ASM2.EXE"), "ASM2.EXE")
    assert "loop @L" in t and t.count("@L") >= 4 and "jmp @L" in t


@pytest.mark.parametrize("sub,ver", VERS)
@pytest.mark.parametrize("name", list(UNITS))
def test_unit_routines_match_source(sub, ver, name):
    data = fx(sub, f"{name}.TPU")
    low = lambda d: {k.lower(): [x.lower() for x in v] for k, v in d.items()}   # 5.5 upper-cases names
    want = UNITS[name]["procs"]
    if want is not None:
        assert low(unit_body_texts(data)) == low(want)
    assert init_body_texts(data) == UNITS[name]["init"]


@pytest.mark.parametrize("sub,ver", VERS)
def test_unit_symbols(sub, ver):
    t = parse_tpu(fx(sub, "UNIT4.TPU"))
    assert t.name.lower() == "unit4"                                   # 5.5: upper-cased in the file
    assert [(p.name.lower(), p.in_interface) for p in t.procs] == [("outer", True), ("inner", False)]
    assert [n.lower() for n in t.units.values()] == ["unit4"]         # unit list holds referenced units (here: itself)
    assert t.init_block() is not None and len(t.blocks) == 3          # Inner, Outer, init


@pytest.mark.parametrize("sub,ver", VERS)
def test_unit_constants_extracted(sub, ver):
    assert parse_tpu(fx(sub, "UNIT3.TPU")).consts == UNITS["UNIT3"]["consts"]


@pytest.mark.parametrize("sub,ver", VERS)
def test_unit_data_declarations(sub, ver):
    t = parse_tpu(fx(sub, "UNIT3.TPU"))
    assert [(v.name.lower(), v.size, v.in_interface) for v in t.var_blocks] == [("gv", 2, True)]
    assert [(c.name.lower(), c.data) for c in t.const_blocks] == [("tc", bytes([1, 2, 3, 4]))]
    text = reconstruct(fx(sub, "UNIT3.TPU"), "UNIT3.TPU").lower()
    gv = "gv: word;" if ver == "7.0" else "gv: array[0..1] of byte;"
    assert gv in text and "tc: array[0..3] of byte = (1,2,3,4);" in text


@pytest.mark.parametrize("sub,ver", VERS)
def test_unit_reconstruction_shape(sub, ver):
    text = reconstruct(fx(sub, "UNIT4.TPU"), "UNIT4.TPU")
    low = text.lower()
    assert "unit unit4;" in low and "procedure outer;" in low
    assert ("procedure inner; forward;" in low) == (ver == "5.5")  # 7.0 tables prune it: Inner precedes Outer
    assert ("call inner" in low) == (ver == "7.0")                 # 5.5 expresses it as `Inner;`
    assert ("  inner;\n" in low) == (ver == "5.5")
    assert "{$S-}" in text and text.rstrip().endswith("end.")


@pytest.mark.parametrize("sub,ver", VERS)
def test_unit_args_flagged(sub, ver):
    # F(a: integer) in the round-trip reference units: argument count is detected but not recovered
    t = parse_tpu(fx(sub, "UNIT5.TPU"))
    assert [(p.name.lower(), p.num_args) for p in t.procs] == [("f", 1), ("g", 0)]
    assert "1 argument(s) NOT recovered" in reconstruct(fx(sub, "UNIT5.TPU"), "UNIT5.TPU")


@pytest.mark.parametrize("sub", ["tp70", "tp55"])
@pytest.mark.slow
def test_output_is_deterministic(sub):
    for f in ("HELLO.EXE", "UNIT2.TPU"):
        d = fx(sub, f)
        assert reconstruct(d, f) == reconstruct(d, f)


def test_cli_progress_reports_phases(tmp_path, capsys):
    """Progress goes to stderr; stdout PAS stays clean; -v adds timings."""
    from tpdecomp.cli import main
    p = tmp_path / "x.exe"
    p.write_bytes(fx("tp70", "HELLO.EXE"))
    assert main([str(p), "--only-main"]) == 0
    captured = capsys.readouterr()
    assert "program X;" in captured.out
    assert "analyse:" not in captured.err
    assert "tpdecomp: x.exe" in captured.err
    assert "PAS lines on stdout" in captured.err
    assert captured.err.count(".") >= 3
    assert main([str(p), "--only-main", "-v"]) == 0
    assert "s] analyse:" in capsys.readouterr().err


def test_cli_requires_project_dir_or_only_main(tmp_path, capsys):
    """Mode follows the target: bare EXE and mixed modes fail, TPU and -o imply single-file."""
    from tpdecomp.cli import main
    p = tmp_path / "x.exe"
    p.write_bytes(fx("tp70", "HELLO.EXE"))
    with pytest.raises(SystemExit):
        main([str(p)])
    with pytest.raises(SystemExit):
        main([str(p), "--only-main", "--project-dir",
              str(tmp_path / "bundle")])
    with pytest.raises(SystemExit):
        main([str(p), "-o", str(tmp_path / "x.pas"),
              "--project-dir", str(tmp_path / "bundle")])
    assert main([str(p), "-o", str(tmp_path / "x.pas")]) == 0
    assert (tmp_path / "x.pas").read_text().startswith("{ tpdecomp:")
    t = tmp_path / "u.tpu"
    t.write_bytes(fx("tp70", "UNIT1.TPU"))
    assert main([str(t)]) == 0
    assert capsys.readouterr().out.startswith("unit Unit1;")


def test_cli_project_dir_is_shorthand_for_tpu(tmp_path, capsys):
    """With TPU input, -p DIR writes single-file DIR/<Unit>.PAS (bundle mode is EXE-only)."""
    from tpdecomp.cli import main
    t = tmp_path / "u.tpu"
    t.write_bytes(fx("tp70", "UNIT1.TPU"))
    outdir = tmp_path / "proj"
    assert main([str(t), "-p", str(outdir)]) == 0
    pas = list(outdir.glob("*.PAS"))
    assert len(pas) == 1
    assert pas[0].read_text().startswith("unit Unit1;")
    outdir2 = tmp_path / "proj2"
    assert main([str(t), "-m", "-p", str(outdir2)]) == 0
    assert len(list(outdir2.glob("*.PAS"))) == 1


def _require_tpu_verify():
    """Skip unless a TP 7.x rebuild can run under DOSBox-X."""
    from tpdecomp import emu
    if emu.dosbox_cmd() is None or \
            (emu.compiler_dir("7.0") is None
             and emu.compiler_dir("7.01") is None):
        pytest.skip("DOSBox-X and/or a TP 7.x compiler not available")


@pytest.mark.slow
def test_cli_tpu_reports_byte_perfect(tmp_path, capsys):
    """A TPU whose rebuild matches earns the green line plus digests."""
    import hashlib
    from tpdecomp.cli import main
    _require_tpu_verify()
    t = tmp_path / "MONSTRA.TPU"
    t.write_bytes(corpus_bytes("BOMBKI", "MONSTRA.TPU"))
    outdir = tmp_path / "proj"
    assert main([str(t), "-p", str(outdir)]) == 0
    assert "Decompiled byte-perfect." in capsys.readouterr().err
    assert (outdir / "byte-perfect.txt").read_text().count(
        hashlib.sha256(t.read_bytes()).hexdigest()) == 2


@pytest.mark.slow
def test_cli_tpu_stays_silent_unless_exact(tmp_path, capsys):
    """A TPU whose rebuild differs earns no byte-perfect claim.

    UNIT4's decompile expands its single-line bodies, shifting
    the regenerated line tables, so the honest report is none.
    """
    from tpdecomp.cli import main
    _require_tpu_verify()
    t = tmp_path / "UNIT4.TPU"
    t.write_bytes(fx("tp70", "UNIT4.TPU"))
    outdir = tmp_path / "proj"
    assert main([str(t), "-p", str(outdir)]) == 0
    assert "byte-perfect" not in capsys.readouterr().err.lower()
    assert not (outdir / "byte-perfect.txt").exists()


def test_cli_tpu_skips_verify_without_toolchain(tmp_path, capsys,
                                                monkeypatch):
    """Without DOSBox the TPU path still decompiles, noting the skip."""
    import tpdecomp.emu as emu
    from tpdecomp.cli import main
    monkeypatch.setattr(emu, "dosbox_cmd", lambda: None)
    t = tmp_path / "u.tpu"
    t.write_bytes(fx("tp70", "UNIT1.TPU"))
    assert main([str(t), "-p", str(tmp_path / "proj")]) == 0
    err = capsys.readouterr().err
    assert "byte-perfect" not in err
    assert "verify skipped" in err


def test_dots_shift_hue_thirty_degrees():
    """Terse dots cycle twelve hues, wrapping mod 360."""
    from tpdecomp.cli import _hue_dot
    assert _hue_dot(0) == "\x1b[38;2;255;0;0m.\x1b[0m"
    assert _hue_dot(4) == "\x1b[38;2;0;255;0m.\x1b[0m"
    assert _hue_dot(8) == "\x1b[38;2;0;0;255m.\x1b[0m"
    assert _hue_dot(2) == "\x1b[38;2;255;255;0m.\x1b[0m"
    dots = [_hue_dot(n) for n in range(13)]
    assert len(set(dots[:12])) == 12
    assert dots[12] == dots[0]


def test_color_verbose_paints_whole_subject():
    """Multi-word subjects paint cyan whole; indent survives."""
    from tpdecomp.cli import (_STEP_HUE_INDEX, _color_verbose,
                              _hue_text)
    cyan = lambda text: _hue_text(text, _STEP_HUE_INDEX)
    line = _color_verbose("[   5.4s] var carve: main block")
    assert cyan("var carve:") in line
    assert "var carve:" not in line.replace(cyan("var carve:"), "")
    sub = _color_verbose("[   0.9s]   var model: sweeping layouts")
    assert cyan("var model:") in sub
    assert "]\x1b[0m   \x1b[" in sub
    # A bare group lead (subject alone) paints too.
    assert cyan("groups:") in _color_verbose("[   5.7s] groups:")


def test_banner_rainbows_brand_and_whitens_filename():
    """Banner spreads the brand across the hue wheel, filename white."""
    from tpdecomp.cli import _rainbow_text, _white
    brand = _rainbow_text("tpdecomp")
    assert brand.startswith("\x1b[38;2;255;0;0mt\x1b[0m")
    assert brand.count("\x1b[38;2;") == 8
    assert brand.endswith("p\x1b[0m")
    assert _white("BOMBKI.EXE") == "\x1b[97mBOMBKI.EXE\x1b[0m"


def test_verbose_line_paints_time_step_numbers():
    """Verbose lines: gray stamp, cyan step, yellow numbers."""
    from tpdecomp.cli import _color_verbose
    line = _color_verbose("[   0.4s] analyse: 45263 pre-entry bytes")
    assert line.startswith("\x1b[90m[   0.4s]\x1b[0m")
    assert "\x1b[38;2;0;255;255manalyse:\x1b[0m" in line
    assert "\x1b[38;2;255;255;0m45263\x1b[0m" in line
    # Hex words and dotted names never fragment (the step
    # itself still paints).
    assert _color_verbose("[   0.0s] x: 0x1A and v1.2") == \
        "\x1b[90m[   0.0s]\x1b[0m \x1b[38;2;0;255;255mx:\x1b[0m 0x1A and v1.2"


def test_report_ratio_paints_file_and_numbers(capsys):
    """Report lines whiten the filename and yellow the numbers."""
    from tpdecomp.cli import _report_ratio
    _report_ratio("U.PAS", "unit U;\ninterface\nbegin\n  asm\n  end;\nend.\n",
                  color=True)
    err = capsys.readouterr().err
    assert "\x1b[97mU.PAS\x1b[0m" in err
    assert err.count("\x1b[38;2;255;255;0m") == 3
    _report_ratio("U.PAS", "unit U;\nbegin\nend.\n")
    assert "\x1b[" not in capsys.readouterr().err


def test_dots_color_only_on_live_terminal(tmp_path, monkeypatch):
    """Escape codes reach a TTY only; pipes, NO_COLOR and dumb stay plain."""
    import sys
    from tpdecomp import cli
    from tpdecomp.cli import main
    assert not cli._color_enabled()
    monkeypatch.setenv("NO_COLOR", "1")

    class Stub:
        def __init__(self):
            self.text = ""

        def write(self, s):
            self.text += s

        def flush(self):
            pass

        def isatty(self):
            return True

    stub = Stub()
    monkeypatch.setattr(sys, "stderr", stub)
    monkeypatch.setenv("TERM", "xterm")
    p = tmp_path / "x.exe"
    p.write_bytes(fx("tp70", "HELLO.EXE"))
    assert main([str(p), "--only-main", "-o", str(tmp_path / "x.pas")]) == 0
    assert "\x1b[" not in stub.text
    assert stub.text.count(".") >= 3
    monkeypatch.delenv("NO_COLOR")
    stub.text = ""
    assert main([str(p), "--only-main", "-o", str(tmp_path / "x.pas")]) == 0
    assert stub.text.count("\x1b[38;2;") >= 3
    assert stub.text.count("\x1b[0m") >= 3
    # Banner rainbows the brand and whitens the filename; the
    # summary whitens the name and yellows its numbers.
    assert "\x1b[38;2;255;0;0mt\x1b[0m" in stub.text
    assert "\x1b[97mx.exe\x1b[0m" in stub.text
    monkeypatch.setenv("TERM", "dumb")
    stub.text = ""
    assert main([str(p), "--only-main", "-o", str(tmp_path / "x.pas")]) == 0
    assert "\x1b[" not in stub.text


def test_reconstruct_progress_lists_phases():
    """Library stays silent without progress; phases arrive in order."""
    data = fx("tp70", "HELLO.EXE")
    reconstruct(data, "HELLO.EXE")
    phases = []
    reconstruct(data, "HELLO.EXE", progress=phases.append)
    majors = [p for p in phases if not p.startswith(" ")]
    assert [p.split(":")[0] for p in majors] == [
        "analyse", "groups", "var", "emit"]
    # Lead-first grouping: each group opens flush with its subject,
    # its details follow indented two spaces under the same subject,
    # and no group reopens once another subject intervenes.
    lead = None
    for line in phases:
        subject = line.strip().split(":")[0]
        if line.startswith(" "):
            assert subject == lead
        else:
            lead = subject
    # The long silent stretch (main-segment disassembly) is the
    # analyse lead itself, announced once; its counts are a detail.
    assert phases[0] == "analyse: disassembling main code segment"
    assert phases.count("analyse: disassembling main code segment") == 1
    assert any(p.startswith("  analyse: ") and "pre-entry bytes" in p
               for p in phases)
    assert "groups:" in phases
    assert any(p.startswith("  groups: ") and "statements" in p
               for p in phases)


def test_analyse_progress_is_opt_in(capsys):
    """analyse() stays silent by default; progress is one lead line."""
    from tpdecomp.reconstruct import analyse
    data = fx("tp70", "HELLO.EXE")
    analyse(data)
    assert capsys.readouterr().err == ""
    phases = []
    analyse(data, phases.append)
    assert phases == ["analyse: disassembling main code segment"]


def test_disassemble_memoizes_shared_objects():
    """Repeated sweeps share cache entries and objects.

    Insn objects are shared across calls (never mutated -
    see the audit in disassemble: no caller assigns Insn
    attributes or mutates the lists); only the list
    container is fresh per call, so list-level appends
    stay private.
    """
    first = disassemble(b"\x90\x90", 0, set())
    second = disassemble(b"\x90\x90", 0, set())
    assert first == second
    assert all(one is other for one, other in zip(first, second))
    first.append(second[0])
    assert len(disassemble(b"\x90\x90", 0, set())) == 2


def test_first_crossed_matches_convert_crossed():
    """Indexed first-mark search equals per-mark rescans.

    For every mark list, `_first_crossed` returns the first mark
    with a non-empty `_convert_crossed` set and that same set.
    """
    import importlib
    R = importlib.import_module("tpdecomp.reconstruct")

    def jump(addr, target):
        return _Line(f"    je @L{target:04X}", nbytes=2, refs=(target,),
                     insn=Insn(addr, b"\x74\x00", "je", hex(target),
                               branch_target=target))

    def brute(items, marks, def_index):
        for mark in marks:
            got = R._convert_crossed(list(items), mark - 1, def_index)
            if got:
                return mark, got
        return None, set()

    cases = [
        [("def", 16), ("jump", 20), ("call",), ("jump", 16), ("def", 20)],
        [("def", 16), ("jump", 16), ("def", 20), ("jump", 20)],
        [("jump", 16), ("call",), ("def", 16)],
    ]
    for case in cases:
        items, def_index, addr = [], {}, 0
        for kind, *rest in case:
            if kind == "def":
                items.append(_Line(f"  @L{rest[0]:04X}:", defs=(rest[0],)))
                def_index[rest[0]] = len(items) - 1
            elif kind == "jump":
                items.append(jump(addr, rest[0]))
                addr += 2
            else:
                items.append(_Line("  P;", nbytes=3, call_to=0))
        marks = [i for i, line in enumerate(items)
                 if line.call_to is not None]
        assert R._first_crossed(items, marks, def_index) == \
            brute(items, marks, def_index)


@pytest.mark.slow
@pytest.mark.extra
def test_unit_span_census_reports_progress(otchlan_census_bundle):
    """Span census distinguishes 99% from 0% PAS+OBJ units.
    reconstruct_bundle fills converted/total spans plus the
    first blocking gate per decoded-candidate unit (driven
    read-only: emissions are discarded, so OBJ output never
    changes): decoded units read N/N with no gate, parked
    ones their share (0CFB and 17C6 whole; 0D57 now whole
    but parked on its absolute data view; 13ED is whole but
    parked on the host uses cycle).
    BOMBKI's decoded units read whole too.
    """
    from tpdecomp.project import reconstruct_bundle
    data = game_data("BOMBKI.EXE")
    census: dict = {}
    reconstruct_bundle(data, "BOMBKI.EXE", census=census)
    assert census["TPD0F5D.PAS"][2] is None
    assert census["TPD0F5D.PAS"][0] == census["TPD0F5D.PAS"][1]
    assert census["TPD129D.PAS"][2] is None
    assert census["TPD129D.PAS"][0] == census["TPD129D.PAS"][1]
    census = otchlan_census_bundle[1]
    assert census["TPD0CFB.PAS"] == (1, 1, None)
    assert census["TPD0D57.PAS"] == (49, 49, None)
    assert census["TPD13ED.PAS"] == (15, 15, None)
    assert census["TPD17C6.PAS"] == (11, 11, None)


def test_audit_comment_wraps_partial_text():
    """Parked-unit audit comments stay balanced Pascal comments.

    The banner carries converted/total spans plus the first
    gate; content braces substitute (counted when nonzero)
    so no `{...}` block ever terminates early; empty source
    yields the banner alone.
    """
    from tpdecomp.project import _audit_comment
    text = _audit_comment("unit X;\nprocedure P;\nbegin\nend.",
                          1, 2, "shapes")
    assert text.startswith(
        "{ Partial reconstruction: 1/2 spans convert "
        "(first gate: shapes); OBJ-backed audit copy, "
        "not compiled. }\n")
    assert text.count("{") == text.count("}")
    tricky = _audit_comment("S := '}';", 1, 2, None)
    assert "}" not in tricky.splitlines()[1]
    assert "braces substituted: 1" in tricky
    assert _audit_comment("", 0, 1, "shapes").count("{") == 1
    full = _audit_comment("unit X;\nend.", 11, 11, None,
                          parked_full=True)
    assert full.startswith(
        "{ Full reconstruction parked: 11/11 spans convert; "
        "absolute data view, OBJ-backed audit copy, not compiled")
    assert full.count("{") == full.count("}")


def test_unit_base_alias_renames_unreferenced_entry():
    """A source TPU exports the segment base by renaming a free entry.

    The rename changes no code offset: only the public name moves,
    so an OBJ caller's segment-base external resolves without a stub.
    """
    from tpdecomp.project import _alias_unit_base_publics
    from tpdecomp.unit_reconstruct import UnitSource
    src = ("unit U1;\ninterface\nprocedure P0001;\n"
           "procedure P0002;\nimplementation\n"
           "procedure P0001;\nbegin\nend;\n"
           "procedure P0002;\nbegin\nend;\nend.\n")
    emission = UnitSource(src, (1, 2), ("P0001", "P0002"), 0)
    main = "program M;\nuses U1;\nbegin\n{ P0001 is free }\nP0002;\nend.\n"
    sources = {"U1.PAS": src}
    aliases, main_out = _alias_unit_base_publics(
        sources, main, {0x100: emission},
        {0x100: {1: "P0001", 2: "P0002"}},
        {0x100: ("U1", "TPDRU1")},
        {0x200: {0: "TPDRU1"}})
    assert aliases == [(0x100, "P0001", "TPDRU1")]
    assert "procedure TPDRU1;" in sources["U1.PAS"]
    assert "P0001" not in sources["U1.PAS"]
    assert main_out == main
    # A name used by another unit's code is never renamed by default.
    sources = {"U1.PAS": src}
    aliases, _ = _alias_unit_base_publics(
        sources,
        "program M;\nuses U1;\nbegin\nP0001;\nP0002;\nend.\n",
        {0x100: emission},
        {0x100: {1: "P0001", 2: "P0002"}},
        {0x100: ("U1", "TPDRU1")},
        {0x200: {0: "TPDRU1"}})
    assert aliases == []
    assert sources["U1.PAS"] == src
    # With rewrite allowed, the least-referenced entry moves and its
    # qualified callers follow it.
    sources = {"U1.PAS": src,
               "U2.PAS": "unit U2;\ninterface\nuses U1;\n"
                         "implementation\nprocedure Q;\n"
                         "begin\nU1.P0002;\nend;\nend.\n"}
    aliases, _ = _alias_unit_base_publics(
        sources,
        "program M;\nuses U1;\nbegin\nP0001;\nend.\n",
        {0x100: emission},
        {0x100: {1: "P0001", 2: "P0002"}},
        {0x100: ("U1", "TPDRU1")},
        {0x200: {0: "TPDRU1"}}, allow_rewrite=True)
    assert aliases == [(0x100, "P0002", "TPDRU1")]
    assert "U1.TPDRU1;" in sources["U2.PAS"]


@pytest.mark.slow
def test_cli(tmp_path, capsys):
    p = tmp_path / "x.exe"
    p.write_bytes(fx("tp70", "HELLO.EXE"))
    assert main(["--detect", str(p)]) == 0
    assert "version=7.0" in capsys.readouterr().out
    assert main([str(p), "--only-main"]) == 0
    assert "program X;" in capsys.readouterr().out
    p = corpus("BOMBKI", "BOMBKI.EXE")
    out = tmp_path / "bombki.pas"
    assert main([str(p), "--only-main", "-o", str(out)]) == 0
    # The bundle's main file (one path, see cli._main_program_text).
    assert out.read_bytes().startswith(b"{ tpdecomp: reconstructed from")
    assert b"program Bombki;" in out.read_bytes()
    q = tmp_path / "u.tpu"
    q.write_bytes(fx("tp55", "UNIT1.TPU"))
    assert main([str(q), "--only-main"]) == 0
    assert "unit u" in capsys.readouterr().out.lower()


def test_cli_short_flags_match_long_ones(tmp_path, capsys):
    """Short flags spell the same behavior as their long forms."""
    p = tmp_path / "x.exe"
    p.write_bytes(fx("tp70", "HELLO.EXE"))
    assert main(["-d", str(p)]) == 0
    assert "version=7.0" in capsys.readouterr().out
    out = tmp_path / "bundle"
    assert main([str(p), "-p", str(out)]) == 0
    assert (out / "X.PAS").exists() or list(out.iterdir())
    assert main([str(p), "-m", "-o", str(tmp_path / "m.pas")]) == 0
    assert (tmp_path / "m.pas").read_text().startswith("{ tpdecomp:")


def test_config_default_file_matches_builtin_defaults():
    """The shipped tpdecomp.ini spells out the built-in defaults.

    Loading the default file must yield exactly `Config()`, so
    the defaults live in the code and the file at the same
    values; a drift would silently change every run.
    """
    from tpdecomp.config import Config, DEFAULT_CONFIG_PATH, load_config
    assert DEFAULT_CONFIG_PATH.is_file()
    assert load_config() == Config()
    assert load_config(DEFAULT_CONFIG_PATH) == Config()


def test_config_override_file_replaces_the_default(tmp_path):
    """--config: present keys replace, absent keys keep defaults."""
    from tpdecomp.config import Config, load_config
    path = tmp_path / "custom.ini"
    path.write_text("[output]\ncomments = no\nsystem_names = yes\n"
                    "unused_byte_type = byte\ndrop_padding = no\n"
                    "[compiler]\ntoolchains = 7.0, 5.5\n")
    assert load_config(path) == Config(comments=False, system_names=True,
                                       unused_byte_type="byte",
                                       drop_padding=False,
                                       toolchains=("7.0", "5.5"))


def test_config_rejects_typos_and_bad_values(tmp_path):
    """Unknown names and malformed values error, naming the file."""
    from tpdecomp.config import load_config
    cases = (
        ("[output]\nnope = yes\n", "unknown key [output] nope"),
        ("[bogus]\nx = 1\n", "unknown section [bogus]"),
        ("[output]\ncomments = maybe\n", "must be a boolean"),
        ("[output]\nelide_begin_end = yes\n", "must be one of"),
        ("[output]\nunused_byte_type = signed\n", "must be one of"),
        ("[compiler]\ntoolchains = 7.05\n", "unknown toolchain '7.05'"),
        ("[compiler]\ntoolchains =\n", "toolchains is empty"),
    )
    for text, want in cases:
        path = tmp_path / "bad.ini"
        path.write_text(text)
        with pytest.raises(ValueError) as err:
            load_config(path)
        assert want in str(err.value)
    with pytest.raises(ValueError) as err:
        load_config(tmp_path / "absent.ini")
    assert "config not found" in str(err.value)


def test_config_toolchains_reach_the_ledger(tmp_path):
    """`[compiler] toolchains` lands in the ledger's preference.

    The bundle ledger picks the first listed toolchain with a
    compiler and DOSBox-X available, so the config value must
    reach `ledger._TOOLCHAINS` (restored afterwards: the state
    is process-wide).
    """
    from tpdecomp import ledger
    from tpdecomp.config import apply_config, load_config
    path = tmp_path / "custom.ini"
    path.write_text("[compiler]\ntoolchains = 7.0\n")
    try:
        apply_config(load_config(path))
        assert ledger._TOOLCHAINS == ("7.0",)
    finally:
        apply_config(load_config())


def test_config_solve_checksums_reaches_reconstruct(tmp_path):
    """`[output] solve_checksums` lands in the reconstruct flag."""
    import sys
    import tpdecomp.reconstruct
    rec = sys.modules["tpdecomp.reconstruct"]
    from tpdecomp.config import apply_config, load_config
    path = tmp_path / "custom.ini"
    path.write_text("[output]\nsolve_checksums = yes\n")
    try:
        assert rec._SOLVE_CHECKSUMS is False
        apply_config(load_config(path))
        assert rec._SOLVE_CHECKSUMS is True
    finally:
        apply_config(load_config())


def test_solver_falls_back_to_full_domain(monkeypatch):
    """n<=4 solver scans full 1..8 after the lucky domain misses.

    No DOSBox: both evaluators mocked, OVERLAY bytes only parsed.
    Forces the legacy path (closed form declined).
    """
    import tpdecomp.tpu_solver as S
    from helpers import corpus_bytes
    data = corpus_bytes("TP70", "TURBO.TPL", "OVERLAY.TPU")
    o = S.Oracle(data, "OVERLAY.TPU", "OVERLAY", [0xEF, 0xF0])
    calls = []

    def fake_run(self, vectors):
        calls.append(list(vectors))
        if len(calls) == 1:
            return [0x1234] * len(vectors)
        return [o.target if v == [2, 3, 5] else 0x1234
                for v in vectors]

    class FakeScorer:
        def __init__(self, *a):
            raise S.ChecksumDeclined("mocked")

    monkeypatch.setattr(S.Batched, "run", fake_run)
    monkeypatch.setattr(S.Oracle, "ask", lambda self, v: o.target)
    monkeypatch.setattr(S.Oracle, "build", lambda self, v: data)
    monkeypatch.setattr(S, "CkScorer", FakeScorer)
    assert S.solve_unit_lengths(data, "OVERLAY.TPU", "OVERLAY",
                                [0xEF, 0xF0]) == [2, 3, 5]
    assert len(calls) == 2 and len(calls[0]) == 64


def test_kept_vars_drops_last_interface_proc():
    """kept_vars drops the trailing tunable iff it is last declared."""
    from types import SimpleNamespace
    from tpdecomp.tpu_solver import kept_vars

    def proc(name, off, iface=True):
        return SimpleNamespace(name=name, rec_off=off,
                               in_interface=iface)

    o = SimpleNamespace(
        vars=[("P", 1), ("Q", 1), ("R", 1)],
        t=SimpleNamespace(procs=[proc("P", 1), proc("Q", 2),
                                   proc("R", 3)]))
    assert kept_vars(o) == [0, 1]
    o.t.procs.append(proc("S", 4))
    assert kept_vars(o) == [0, 1, 2]
    o2 = SimpleNamespace(vars=[("P", 1)],
                         t=SimpleNamespace(procs=[proc("P", 1)]))
    assert kept_vars(o2) == [0]


def test_try_read_checksum_tolerates_corrupt():
    """Corrupt compiler output reads as None, never raises."""
    from tpdecomp.tpu_solver import read_checksum, try_read_checksum
    from helpers import corpus_bytes
    data = corpus_bytes("TP70", "TURBO.TPL", "OVERLAY.TPU")
    assert (try_read_checksum(data, "OVERLAY")
            == read_checksum(data, "OVERLAY"))
    assert try_read_checksum(data[:1024], "OVERLAY") is None
    assert try_read_checksum(b"\x00" * 100, "OVERLAY") is None


def test_cli_config_override_drives_the_render(tmp_path, capsys):
    """--config feeds the render; the decisions left the CLI.

    With `comments = no` the provenance header disappears (the
    notes never carry bytes), while the default run keeps it.
    The old flag spellings now error: the output decisions are
    config keys, not CLI surface.
    """
    p = tmp_path / "x.exe"
    p.write_bytes(fx("tp70", "HELLO.EXE"))
    cfg = tmp_path / "custom.ini"
    cfg.write_text("[output]\ncomments = no\n")
    out = tmp_path / "m.pas"
    assert main([str(p), "-m", "-o", str(out), "--config", str(cfg)]) == 0
    assert not out.read_text().startswith("{ tpdecomp:")
    assert main([str(p), "-m", "-o", str(out)]) == 0
    assert out.read_text().startswith("{ tpdecomp:")
    capsys.readouterr()
    for flag in ("--no-comments", "--conservative-bytes",
                 "--byte-arrays", "-s", "--system-names"):
        with pytest.raises(SystemExit):
            main([flag, str(p)])
    capsys.readouterr()


def test_code_ratio_counts_blocks():
    """Asm spans run from the `asm` line through its closing `end;`.

    Inline `asm ... end;` counts once. Comments never count,
    anywhere: comment-only lines inside and outside `asm` blocks
    are ignored, and trailing comments change nothing. Comment
    stripping is string-aware, so `'{'` stays code. The example is
    a complete unit TPC 7.01 accepts (verified via emu
    compile in this session); everything else with content counts
    as decompiled.
    """
    from tpdecomp.reconstruct import code_ratio
    text = "\n".join([
        "unit U;",
        "interface",
        "const C = 1;",
        "implementation",
        "var G: Integer;",
        "procedure P; far;",
        "begin",
        "  G := 1; { trailing }",
        "  G := Ord('{'); (* trailing *)",
        "  asm",
        "    mov ax, bx { trailing }",
        "    { note }",
        "    (* note *)",
        "  end;",
        "  asm mov cx, dx end;",
        "end;",
        "end.",
    ])
    assert code_ratio(text) == (11, 4)
    commented = ("{ header }\n" + text.replace(
        "  asm\n", "  { extra }\n  (* extra *)\n  asm\n") + "\n{ footer }")
    assert code_ratio(commented) == (11, 4)
    retagged = text.replace("{ trailing }", "{ changed comment }")
    assert code_ratio(retagged) == (11, 4)


def test_reindent_nests_without_touching_bytes():
    """Reindent only ever increases leading whitespace.

    Block depth sets the indent (closers align with their
    opener, unbraced `then` bodies gain a level); already-deeper
    lines stay, over-long lines are skipped, comment prose
    (`with` inside a multi-line `{...}`, `begin` inside
    `(*...*)`) never shifts depth, and a second pass is a fixed
    point. TPC ignores leading whitespace, so compiled bytes are
    untouched (the bundle gate proves it per build).
    """
    from tpdecomp.reindent import plan
    text = ("begin\n"
            "X := 1;\n"
            "if C then\n"
            "begin\n"
            "Y := 2;\n"
            "end;\n"
            "repeat\n"
            "Z := 3;\n"
            "until K;\n"
            "end.\n")
    new, indented, skipped = plan(text, 127)
    assert skipped == []
    assert new.splitlines() == [
        "begin",
        "  X := 1;",
        "  if C then",
        "  begin",
        "    Y := 2;",
        "  end;",
        "  repeat",
        "    Z := 3;",
        "  until K;",
        "end.",
    ]
    again, more, _ = plan(new, 127)
    assert again == new and more == []
    # Already-deeper alignment survives; over-long lines skip.
    deep, indented, skipped = plan("begin\n      X := 1;\nend.\n", 127)
    assert deep == "begin\n      X := 1;\nend.\n" and indented == []
    long = "begin\n" + "X" * 126 + ";\nend.\n"
    _, _, skipped = plan(long, 127)
    assert len(skipped) == 1
    # Comment prose never shifts depth.
    commented = ("var\n"
                 "  { Synthetic globals\n"
                 "    data with file I/O otherwise. }\n"
                 "  G: Integer;\n"
                 "procedure Q;\n"
                 "assembler;\n"
                 "asm\n"
                 "end;\n"
                 "begin\n"
                 "  (* begin *)\n"
                 "  X := 1;\n"
                 "end.\n")
    same, indented, _ = plan(commented, 127)
    assert same == commented and indented == []


def test_detect_build_matches_sample_exes():
    bombki = game_data("BOMBKI.EXE")
    assert stackcheck_offset(bombki) == 0x2CD
    assert shift_helper_form(bombki) == "7.01"
    assert detect_build(bombki) == "7.01"
    otchlan = game_data("OTCHLAN.EXE")
    assert stackcheck_offset(otchlan) == 0x530
    assert shift_helper_form(otchlan) is None
    assert detect_build(otchlan) is None


def test_detect_build_rejects_non_exe():
    assert detect_build(fx("tp70", "UNIT1.TPU")) is None


def test_toolchain_records_parse():
    from tpdecomp.toolchain import expected_hashes
    expected = expected_hashes()
    assert expected["tools/tp70/TPC.EXE"] == \
        "970fa7aca0b85e773a9cabaca521b3790170297e797117d1312c00a30f2dd3e8"
    assert expected["tools/tp70/TURBO.TPL"] == \
        "656ba42e0220e911277089e1f239d89f84abb8a06bdcf94a8a2c55340b53678d"
    assert expected["tools/tp701/TPC.EXE"] == \
        "72211facc2159c758fd6db2a6076517568d82654f1a6b92539745af50274e3f0"
    assert expected["tools/tp701/TURBO.TPL"] == \
        "025cf348b34b737f7db84e98b77041d25c7d62e6210e2c410e660f5149c05896"


def test_toolchain_verify_file(tmp_path):
    from tpdecomp.toolchain import verify_file
    probe = tmp_path / "TPC.EXE"
    probe.write_bytes(b"fake-toolchain")
    import hashlib
    digest = hashlib.sha256(b"fake-toolchain").hexdigest()
    assert verify_file(probe, {str(probe): digest}) is True
    assert verify_file(probe, {str(probe): "0" * 64}) is False
    assert verify_file(probe, {}) is None


def test_toolchain_live_pins():
    from tpdecomp.toolchain import verify_file, expected_hashes
    from pathlib import Path as P
    root = P(__file__).parent.parent
    expected = expected_hashes()
    live = [rel for rel in expected if (root / rel).exists()]
    if not live:
        pytest.skip("no extracted toolchains present")
    for rel in live:
        assert verify_file(root / rel, expected) is True


def test_toolchain_mismatch_fails_compile(tmp_path, monkeypatch):
    import emu
    import tpdecomp.toolchain as toolchain
    if emu.dosbox_cmd() is None:
        pytest.skip("DOSBox-X unavailable")
    fake = tmp_path / "tp70x"
    fake.mkdir()
    (fake / "TPC.EXE").write_bytes(b"tampered")
    monkeypatch.setenv("TP70_DIR", str(fake))
    monkeypatch.setattr(toolchain, "expected_hashes",
                        lambda: {str(fake / "TPC.EXE"): "0" * 64})
    with pytest.raises(ValueError, match="recorded SHA"):
        emu.compile_all("7.0", {"X": "program X;\nbegin\nend.\n"})


def test_chunk_bounds_align_on_ret_bytes():
    data = b"\x90" * 11000 + b"\xC3" + b"\x90" * 20000
    assert _chunk_bounds(data, []) == [(0, 11001), (11001, len(data))]


def test_chunk_bounds_without_candidate_covers_all():
    data = b"\x90" * 20000
    assert _chunk_bounds(data, []) == [(0, len(data))]


def test_chunk_bounds_skip_cuts_inside_instructions():
    insn = Insn(100, b"\x90\x90\xC3\x90\x90", "nop", "")
    data = b"\x90" * 100 + insn.raw + b"\x90" * 20000
    assert _chunk_bounds(data, [insn]) == [(0, len(data))]


def test_split_chunks_flushes_notes_with_content():
    note = _Line("{ rec }", is_comment=True)
    db = _Line("    db 01h", nbytes=1, span=(0, 1))
    label = _Line("  @L0001:", defs=(1,))
    insn = _Line("    ret", nbytes=1, span=(1, 2))
    pieces = _split_chunks([note, db, label, insn], [(0, 1), (1, 2)])
    assert [line.text for line in pieces[0]] == ["{ rec }", "    db 01h"]
    assert [line.text for line in pieces[1]] == ["  @L0001:", "    ret"]


def test_convert_cross_chunk_rewrites_crossing_reference():
    insn = Insn(20, b"\x74\x00", "je", "0x10", branch_target=16)
    target = _Line("  @L0010:", defs=(16,))
    same = _Line("    nop", nbytes=1,
                 insn=Insn(16, b"\x90", "nop", ""))
    other = _Line("    je @L0010", nbytes=2, refs=(16,), insn=insn)
    pieces = [[target, same], [other]]
    _convert_cross_chunk(pieces)
    assert [line.text for line in pieces[0]] == ["  @L0010:", "    nop"]
    assert len(pieces[1]) == 1
    assert pieces[1][0].text == ("    db 74h, 00h "
        "{ je 0x10 -- label in another asm statement, emitted as data }")


def test_convert_cross_chunk_turns_cross_piece_call_into_offset_call():
    # A piece leads with a const run: the procedure's own entry is the
    # run's start, so a cross-piece call to the code after it needs the
    # run's length as an offset (probes CALLD, CALLF, CALLL).
    const = _Line("    db 01h, 02h, 03h, 04h", nbytes=4, span=(0, 4))
    target = _Line("  @L0004:", defs=(4,))
    same = _Line("    nop", nbytes=1,
                 insn=Insn(4, b"\x90", "nop", ""))
    call = Insn(20, b"\xE8\xDE\xFF", "call", "0x4", branch_target=4)
    other = _Line("    call @L0004", nbytes=3, refs=(4,), insn=call)
    pieces = [[const, target, same], [other]]
    _convert_cross_chunk(pieces)
    assert pieces[1][0].text == "    call TPD_CODE_PREFIX_00 + 4h"
    assert pieces[1][0].nbytes == 3
    assert pieces[1][0].insn is not None


def test_convert_cross_chunk_plain_call_to_piece_start():
    # A call that targets the piece start itself (no const run) stays a
    # plain named call, and a call to a later piece stays data (the
    # procedure is not declared yet at that point).
    target = _Line("  @L0000:", defs=(0,))
    same = _Line("    nop", nbytes=1, span=(0, 1),
                 insn=Insn(0, b"\x90", "nop", ""))
    back = _Line("    call @L0000", nbytes=3, refs=(0,),
                 insn=Insn(20, b"\xE8\xDB\xFF", "call", "0x0",
                           branch_target=0))
    fwd = _Line("    call @L0020", nbytes=3, refs=(32,),
                insn=Insn(24, b"\xE8\x0B\x00", "call", "0x20",
                          branch_target=32))
    later = _Line("  @L0020:", defs=(32,))
    pieces = [[target, same], [back], [fwd], [later]]
    _convert_cross_chunk(pieces)
    assert pieces[1][0].text == "    call TPD_CODE_PREFIX_00"
    assert len(pieces[2]) == 1
    assert pieces[2][0].text == ("    db 0E8h, 0Bh, 00h "
        "{ call 0x20 -- label in another asm statement, emitted as data }")


def test_convert_cross_chunk_bare_call_to_spliced_start_is_pascal():
    # A bare near call to a spliced piece's span start renders as a
    # Pascal call (probe PC1 in probes/py/piececall_probe.py): the
    # spliced procedure enters on the span itself, so `NAME;`
    # compiles to the same E8 rel16. A call alone in its
    # renderer-owned wrapper takes the whole triple.
    same = _Line("    nop", nbytes=1, span=(0, 1),
                 insn=Insn(0, b"\x90", "nop", ""))
    call = Insn(20, b"\xE8\xEB\xFF", "call", "0x0", branch_target=0)
    wrapped = [_Line("  asm", stmt=True),
               _Line("    call near ptr P0000", nbytes=3, stmt=True,
                     insn=call, span=(20, 23)),
               _Line("  end;", stmt=True)]
    pieces = [[same], wrapped]
    _convert_cross_chunk(pieces, {}, {}, {0: 0})
    assert [line.text for line in pieces[1]] == ["  TPD_CODE_PREFIX_00;"]
    assert pieces[1][0].call_to == 0
    assert pieces[1][0].insn is None
    assert pieces[1][0].span == (20, 23)
    # Without the wrapper (plain path) the single line swaps in place.
    bare = _Line("    call @L0000", nbytes=3, refs=(0,),
                 insn=Insn(20, b"\xE8\xEB\xFF", "call", "0x0",
                           branch_target=0))
    pieces = [[same], [bare]]
    _convert_cross_chunk(pieces, {}, {}, {0: 0})
    assert pieces[1][0].text == "  TPD_CODE_PREFIX_00;"
    assert pieces[1][0].call_to == 0
    # Declines keep the assembler form: consecutive pushes behind
    # the call (arguments), an offset into the piece, an
    # unspliced callee, and a jump-targeted call.
    push = _Line("    push ax", nbytes=1,
                 insn=Insn(19, b"\x50", "push", "ax"))
    call2 = _Line("    call @L0000", nbytes=3, refs=(0,),
                  insn=Insn(20, b"\xE8\xEB\xFF", "call", "0x0",
                            branch_target=0))
    pieces = [[same], [push, call2]]
    _convert_cross_chunk(pieces, {}, {}, {0: 0})
    assert pieces[1][1].text == "    call TPD_CODE_PREFIX_00"
    off = _Line("    call @L0004", nbytes=3, refs=(4,),
                insn=Insn(20, b"\xE8\xEF\xFF", "call", "0x4",
                          branch_target=4))
    pieces = [[same], [off]]
    _convert_cross_chunk(pieces, {}, {}, {4: 0})
    assert pieces[1][0].text == "    call TPD_CODE_PREFIX_00 + 4h"
    pieces = [[same], [bare]]
    _convert_cross_chunk(pieces)
    assert pieces[1][0].text == "    call TPD_CODE_PREFIX_00"
    tagged = _Line("  @L0014:", defs=(20,))
    call3 = _Line("    call @L0000", nbytes=3, refs=(0,),
                  insn=Insn(20, b"\xE8\xEB\xFF", "call", "0x0",
                            branch_target=0))
    pieces = [[same], [tagged, call3]]
    _convert_cross_chunk(pieces, {}, {}, {0: 0})
    assert pieces[1][1].text == "    call TPD_CODE_PREFIX_00"
    # A renderer-owned call mid-run (its wrapper delimiters sit
    # farther out) splits the run: the content half keeps its
    # wrapper and the call renders as Pascal after it, so no
    # Pascal strands inside assembler bytes.
    mid = [_Line("  asm", stmt=True),
           _Line("    nop", nbytes=1, stmt=True,
                 insn=Insn(19, b"\x90", "nop", "")),
           _Line("    call near ptr P0000", nbytes=3, stmt=True,
                 insn=call, span=(20, 23)),
           _Line("  end;", stmt=True)]
    pieces = [[same], mid]
    _convert_cross_chunk(pieces, {}, {}, {0: 0})
    assert [line.text for line in pieces[1]] == [
        "  asm", "    nop", "  end;", "  TPD_CODE_PREFIX_00;"]
    assert pieces[1][3].call_to == 0


def test_small_word_immediate_alu_is_emitted_as_data():
    """TPC assembles `add di, 9` to 83 C7 09, one byte shorter than 81 C7 09 00.

    Probe: probes/py/imm16form_probe.py (decimal, hex and const spellings
    all shorten; only raw bytes keep the word form).
    """
    note = "word immediate TPC would shorten, emitted as data"
    small = Insn(0, b"\x81\xC7\x09\x00", "add", "di, 9")
    assert db_note(small, {}) == note
    neg = Insn(0, b"\x81\xC7\xF6\xFF", "add", "di, 0xfff6")
    assert db_note(neg, {}) == note
    cmp_mem = Insn(0, b"\x81\x3E\x50\x00\x05\x00", "cmp", "word ptr [0x50], 5")
    assert db_note(cmp_mem, {}) == note
    wide = Insn(0, b"\x81\xC7\x00\x01", "add", "di, 0x100")
    assert db_note(wide, {}) is None
    short = Insn(0, b"\x83\xC7\x09", "add", "di, 9")
    assert db_note(short, {}) is None


def test_near_jump_to_label_is_emitted_as_data():
    labels = {5: "@L0005", 5000: "@L1388"}
    near = Insn(0, b"\xE9\x05\x00", "jmp", "0x5", branch_target=5)
    assert db_note(near, labels) == "TPC shortens near jumps, emitted as data"
    far = Insn(0, b"\xE9\x05\x00", "jmp", "0x1388", branch_target=5000)
    assert db_note(far, labels) is None
    short = Insn(0, b"\xEB\x05", "jmp", "0x7", branch_target=7)
    assert db_note(short, {7: "@L0007"}) is None
    call = Insn(0, b"\xE8\x05\x00", "call", "0x5", branch_target=5)
    assert db_note(call, labels) is None


def test_nop_carries_no_known_lifting_note():
    """A NOP renders as asm with a no-known-lifting note.

    TPC is not known to emit NOP (hand patches only, e.g.
    the cracked OTCHLAN's 12 nopped bytes): the byte
    assembles as written and says why it stays asm.
    """
    nop = Insn(0, b"\x90", "nop", "")
    assert db_note(nop, {}) is None
    assert basm(nop, {}, None) == "nop { no known lifting exists }"
    other = Insn(1, b"\x40", "inc", "ax")
    assert basm(other, {}, None) == "inc ax"


def test_trailing_note_shortens_then_stays_silent():
    from tpdecomp.reconstruct import _trailing_note
    code = "    db 74h, 00h"
    assert _trailing_note(code, "je 0x10",
                          "label in another asm statement, emitted as data",
                          120) == (f"{code} "
        "{ je 0x10 -- label in another asm statement, emitted as data }")
    long_code = "    db " + ", ".join(["0FFh"] * 12)
    assert _trailing_note(long_code, "mov ax, ds",
                          "segment reloc, emitted as data",
                          120) == f"{long_code} {{ segment reloc, emitted as data }}"
    assert _trailing_note(long_code, "mov ax, ds",
                          "segment reloc, emitted as data", 60) is None


def test_asm_block_trails_db_note_on_data_line():
    from tpdecomp.unit_reconstruct import _asm_block
    reloc = Insn(0, b"\x8C\xD8", "mov", "ax, ds", reloc=True)
    lines = _asm_block([reloc], {}, {}, None)
    assert [line.text for line in lines] == [
        "  asm",
        "    db $8C, $D8 { mov ax, ds -- segment reloc, emitted as data }",
        "  end;"]


def test_asm_block_trails_db_note_on_out_of_range_branch():
    from tpdecomp.unit_reconstruct import _asm_block
    jne = Insn(0, b"\x75\x2C", "jne", "0x2e", branch_target=0x2E)
    lines = _asm_block([jne], {}, {}, None)
    assert [line.text for line in lines] == [
        "  asm",
        "    db $75, $2C { jne 0x2e -- no label at target, "
        "emitted as data }",
        "  end;"]


def test_asm_block_leaves_undecodable_bytes_silent():
    from tpdecomp.unit_reconstruct import _asm_block
    raw = Insn(0, b"\xFF", "db", "")
    lines = _asm_block([raw], {}, {}, None)
    assert [line.text for line in lines] == [
        "  asm",
        "    db $FF",
        "  end;"]


def test_data_byte_hex_style():
    """Data bytes render numeric, letter-leading with a zero."""
    from tpdecomp.reconstruct import _data_byte
    assert _data_byte(0x00) == "00h"
    assert _data_byte(0x8B) == "8Bh"
    assert _data_byte(0xF8) == "0F8h"
    assert _data_byte(0xFF) == "0FFh"


@pytest.mark.parametrize("name", ["BOMBKI.EXE", "OTCHLAN.EXE"])
@pytest.mark.slow
def test_large_executable_chunk_procedures_fit_metric(name):
    data = game_data(name)
    text = reconstruct(data, name)
    headers = {"BOMBKI.EXE": "procedure TPD_CODE_PREFIX_00;",
               "OTCHLAN.EXE":
                   "procedure TPD_CODE_PREFIX_00(const A0: string);"}
    assert headers[name] in text
    pre, body, _, _, _ = _asm_groups(data)
    assert pre
    for group in pre + body:
        assert _group_metric(group) < 32700


@pytest.mark.slow
@pytest.mark.extra
def test_far_names_name_system_calls():
    """System routine names are comments only (library render).

    reconstruct() alone, without the bundle's unit models: the names
    annotate far transfers and change no code.
    """
    from tpdecomp.tpu import SystemSymbols
    data = game_data("OTCHLAN.EXE")
    plain = reconstruct(data, "OTCHLAN.EXE")
    assert "-- far transfer to System." not in plain
    syms = SystemSymbols({0x530: "SomeHelper"})
    named = reconstruct(data, "OTCHLAN.EXE", far_names=syms)
    assert ("{ lcall 0x1bae, 0x530 -- far transfer to System.SomeHelper"
            in named)
    assert "sha256" not in named
    proven = reconstruct(data, "OTCHLAN.EXE", far_names=SystemSymbols(
        {0x530: "SomeHelper"}, source="/x/TURBO.TPL", sha256="ab" * 32))
    assert "{ System routine names from TURBO.TPL sha256:" in proven
    # names are comments only: strip them and the sources match
    strip = lambda text: "\n".join(
        line.split("{")[0] for line in text.splitlines())
    assert strip(named) == strip(plain)


def test_far_names_db_note_names_system_transfer():
    from tpdecomp.disasm import Insn, db_note
    ins = Insn(0, b"\x9A\x9D\x05\x71\x1C", "lcall", "0x1c71, 0x59d",
               reloc=True, far_call=(0x1C71, 0x59D))
    assert db_note(ins, {}, 0x1C71, {0x59D: "ParamCount"}) == \
        "far transfer to System.ParamCount, emitted as data"
    assert db_note(ins, {}, 0x1C71, None) == "segment reloc, emitted as data"
    assert db_note(ins, {}, 0x1C71, {}) == "segment reloc, emitted as data"


def test_shortenable_jump_margin():
    """Only near jumps TPC would shorten stay data.

    E9/0F8x with |disp| <= 143 (byte range plus layout margin) must
    keep bytes TPC would re-encode; anything farther assembles
    as-is. Short jumps and non-jumps never qualify, whatever
    their target.
    """
    from tpdecomp.disasm import Insn, shortenable_jump
    far = Insn(0x4A1, bytes.fromhex("e924ff"), "jmp", "0x3c8",
               branch_target=0x3C8)
    assert shortenable_jump(far) is False
    near = Insn(0x100, bytes.fromhex("e97f00"), "jmp", "0x182",
                branch_target=0x182)
    assert shortenable_jump(near) is True
    cond = Insn(0x100, bytes.fromhex("0f841000"), "je", "0x114",
                branch_target=0x114)
    assert shortenable_jump(cond) is True
    short = Insn(0x100, bytes.fromhex("7502"), "jne", "0x104",
                 branch_target=0x104)
    assert shortenable_jump(short) is False
    plain = Insn(0x100, bytes.fromhex("9a0000711c"), "lcall",
                 "0x1c71, 0", far_call=(0x1C71, 0))
    assert shortenable_jump(plain) is False


def test_stmt_lines_break_asm_blocks():
    """A `stmt` line emits as Pascal outside the asm statement.

    Synthetic group: asm instruction, converted assignment, asm
    instruction. The block closes before the statement and reopens
    after; the splitter treats the statement as a hard cut like
    `call_to`. Its metric is the probe-calibrated one (see
    `_STMT_EXTRA` and `_BLOCK_EXTRA`): a Pascal statement costs more
    than the `mov` it replaces, and it opens one extra asm block.
    """
    from tpdecomp.reconstruct import (_asm_block, _group_metric,
                                      _split_statements, _BLOCK_EXTRA,
                                      _STMT_EXTRA)
    mov = _Line("    mov word ptr [50h], 0Ah", nbytes=6,
                insn=Insn(0, bytes.fromhex("c70650000a00"), "mov",
                          "word ptr [0x50], 0xa"))
    stmt = _Line("  G0050 := 10;", nbytes=6, stmt=True)
    out = _asm_block([mov, stmt, mov], "  ")
    assert out == ["  asm", "    mov word ptr [50h], 0Ah", "  end;",
                   "  G0050 := 10;", "  asm", "    mov word ptr [50h], 0Ah",
                   "  end;"]
    assert _STMT_EXTRA == 5.0 and _BLOCK_EXTRA == 6.06
    # The statement line (6 + 1.5 + 5.0) replaces a mov line
    # (2.0 + 0.5 * 6) and opens one extra asm run.
    assert _group_metric([mov, stmt, mov]) - _group_metric([mov, mov, mov]) \
        == pytest.approx((12.5 - 5.0) + _BLOCK_EXTRA)
    assert _split_statements([mov, stmt, mov]) == [[mov, stmt, mov]]
    head = _Line("  @L0010:", defs=(16,))
    jump = _Line("    je @L0010", nbytes=2, refs=(16,),
                 insn=Insn(20, b"\x74\x00", "je", "0x10", branch_target=16))
    groups = _split_statements([head, stmt, jump])
    assert len(groups) == 1
    assert groups[0][:2] == [head, stmt]
    assert not [line.refs for line in groups[0] if line.refs]


def test_far_gotoif_pins_name_its_head(monkeypatch):
    """A converted far jump pins the split by name, not by failure.

    One `if ... then goto` line whose exit lies past the overflow
    frontier admits no cut between head and exit (Pascal labels are
    procedure-local), and every cut below the frontier is spanned by
    its edge. The splitter names the head address
    (`_BlockedByFarGoto`) so the caller can dissolve that one
    conversion and split again, instead of failing on the
    irreducible edge.
    """
    import importlib
    from tpdecomp.reconstruct import _split_statements
    R = importlib.import_module("tpdecomp.reconstruct")
    monkeypatch.setattr(R, "_STMT_TARGET", 190.0)
    items = [_Line("    nop", nbytes=1,
                   insn=Insn(n, b"\x90", "nop", "nop")) for n in range(85)]
    items[10] = _Line("  if S = 'AA' then goto L9999;", nbytes=18,
                      stmt=True, refs=(999,), site=0x1234)
    items[75] = _Line("  L9999:", plabel=True, defs=(999,))
    with pytest.raises(_BlockedByFarGoto) as exc:
        _split_statements(items)
    assert exc.value.addrs == [0x1234]


def test_probe_split_far_goto_pins_do_not_dissolve_with_spans(monkeypatch):
    """The throwaway probe split never dissolves gotos on spanned inputs.

    The combined probe split's verdict only matters for inputs
    without located procedures (const-only pre-entries keep the
    combined form); span-bearing inputs rebuild everything on
    the piece path, so pinned cuts there must not dissolve
    gotos the real per-group splits carry inside single parts.
    Inputs without spans keep the raise (their multi-part
    verdict needs the skip loop).
    """
    import importlib
    R = importlib.import_module("tpdecomp.reconstruct")
    real_split = R._split_statements
    calls = []

    def boom(items, progress=None, block_extra=0.0, cap=None):
        calls.append(True)
        if len(calls) == 1:
            raise _BlockedByFarGoto([0xB385])
        return real_split(items, progress, block_extra, cap)

    monkeypatch.setattr(R, "_split_statements", boom)
    data = game_data("BOMBKI.EXE")
    pre, body, _, _, _ = R._asm_groups_once(data)
    assert pre and len(body) == 1
    calls.clear()
    monkeypatch.setattr(R, "_procedure_spans", lambda *a, **k: [])
    with pytest.raises(_BlockedByFarGoto):
        R._asm_groups_once(data)


def test_writeln_call_rejects_near_shape():
    """The fingerprint gate: a bare 28-byte run without the helpers.

    Each of the three far calls must resolve to its catalogued helper,
    and the argument setup must be exactly the eight instructions, so
    a same-length different sequence is not a call site.
    """
    shape = [Insn(0, bytes.fromhex("bfa207"), "mov", "di, 0x7a2"),
             Insn(3, b"\x1e", "push", "ds"),
             Insn(4, b"\x57", "push", "di"),
             Insn(5, bytes.fromhex("bf8651"), "mov", "di, 0x5186"),
             Insn(8, b"\x0e", "push", "cs"),
             Insn(9, b"\x57", "push", "di"),
             Insn(10, b"\x31\xc0", "xor", "ax, ax"),
             Insn(12, b"\x50", "push", "ax")]
    calls = [(0x701, "text_write_str"), (0x5DD, "text_writeln"),
             (0x291, "io_check")]
    window = shape + [
        Insn(13 + 5 * n, b"\x9a" + off.to_bytes(2, "little") + b"\x71\x1c",
             "lcall", f"0x1c71, {off:#x}", reloc=True,
             far_call=(0x1C71, off))
        for n, (off, _) in enumerate(calls)]
    helpers = {off: HelperShape(name, 0, False, "") for off, name in calls}
    assert writeln_call(window, 0, helpers) == (0x7A2, 0x5186, 28)
    # No helpers at all: the bytes are not a call site.
    assert writeln_call(window, 0, {}) is None
    # One helper replaced by another catalogued routine.
    wrong = dict(helpers)
    wrong[0x5DD] = HelperShape("io_check", 0, False, "")
    assert writeln_call(window, 0, wrong) is None
    # Truncated run, and a shifted window.
    assert writeln_call(window[:-1], 0, helpers) is None
    assert writeln_call(window, 1, helpers) is None
    # A relocated argument instruction is not the plain sequence.
    moved = list(window)
    moved[0] = Insn(0, bytes.fromhex("bfa207"), "mov", "di, 0x7a2", reloc=True)
    assert writeln_call(moved, 0, helpers) is None


def test_les_ptr_load_shapes():
    """Far-pointer loads: absolute, indexed, and fielded (probes M/N).

    `les di, [P]` (C4 3E) and `les di, [di+D]` (C4 BD, probes
    M1/M2 in probes/py/les2_probe.py) name the pointer offset
    and indexedness; an immediately following `add di, F`
    names the record-field offset (probes N1/N3 in
    probes/py/les3_probe.py). Anything else - other
    destinations, other modrms, relocated bytes - stays out.
    """
    absolute = [Insn(0, bytes.fromhex("c43e5000"), "les", "di, [0x50]")]
    assert les_ptr_load(absolute, 0) == (0x50, 0, False, 4)
    fielded = absolute + [Insn(4, bytes.fromhex("81c70100"), "add",
                               "di, 1")]
    assert les_ptr_load(fielded, 0) == (0x50, 1, False, 8)
    indexed = [Insn(0, bytes.fromhex("c4bd5000"), "les",
                    "di, [di + 0x50]")]
    assert les_ptr_load(indexed, 0) == (0x50, 0, True, 4)
    assert les_ptr_load(indexed + fielded[1:], 0) == (0x50, 1, True, 8)
    other = [Insn(0, bytes.fromhex("c41e5000"), "les", "si, [0x50]")]
    assert les_ptr_load(other, 0) is None
    moved = [Insn(0, bytes.fromhex("c43e5000"), "les", "di, [0x50]",
                  reloc=True)]
    assert les_ptr_load(moved, 0) is None
    assert les_ptr_load(absolute, 1) is None


def test_ptr_str_source_and_store_shapes():
    """`S := P^` and `P^.B[d] := N` (probes Q1/N2).

    The source spelling loads far and assigns into an
    ordinary near string variable; the byte store is `les`
    plus `mov byte es:[di+d], imm8` (probe N2 in
    probes/py/les3_probe.py).
    """
    helpers = {0x716: HelperShape("str_insert", 0, False, "")}
    source = [Insn(0, bytes.fromhex("c43e5000"), "les", "di, [0x50]"),
              Insn(4, b"\x06", "push", "es"),
              Insn(5, b"\x57", "push", "di"),
              Insn(6, bytes.fromhex("bf5400"), "mov", "di, 0x54"),
              Insn(9, b"\x1e", "push", "ds"),
              Insn(10, b"\x57", "push", "di"),
              Insn(11, bytes.fromhex("b8ff00"), "mov", "ax, 0xff"),
              Insn(14, b"\x50", "push", "ax"),
              Insn(15, b"\x9a\x16\x07\x07\x00", "lcall", "7, 0x716",
                   reloc=True, far_call=(7, 0x716))]
    assert ptr_str_source(source, 0, helpers) == (0x50, 0x54, 0xFF, 20)
    assert ptr_str_source(source, 1, helpers) is None
    store = [Insn(0, bytes.fromhex("c43e5000"), "les", "di, [0x50]"),
             Insn(4, bytes.fromhex("26c6450900"), "mov",
                  "byte ptr es:[di + 9], 0")]
    assert ptr_byte_store(store, 0) == (0x50, 0, 9, 0, 9)
    assert ptr_byte_store(store, 1) is None
    near = [Insn(0, bytes.fromhex("8b3e5000"), "mov", "ax, [0x50]"),
            Insn(4, bytes.fromhex("26c6450900"), "mov",
                 "byte ptr es:[di + 9], 0")]
    assert ptr_byte_store(near, 0) is None


def test_pointer_type_decl_and_carves():
    """Record synthesis, sole-string sugar, and cell carves.

    A sole whole-pointee string declares `^`-to-`string[N]`;
    fielded layouts declare packed records tiling [0, extent)
    with Byte fillers; overlaps, cap-less strings, and empty
    layouts decline.
    """
    from tpdecomp.unit_reconstruct import (_carve_pointer_cells,
                                           _carve_string_cells,
                                           pointer_type_decl)
    name, lines = pointer_type_decl(0x304C, {0: ("string", 8)})
    assert name == "T304C"
    assert lines == ["  T304C = string[8];"]
    name, lines = pointer_type_decl(
        0x304C, {0: ("string", 8), 9: ("string", 28)})
    assert lines == ["  T304C = record",
                     "    F0000: string[8];",
                     "    F0009: string[28];",
                     "  end;"]
    assert pointer_type_decl(0x50, {}) is None
    assert pointer_type_decl(0x50, {0: ("string", None)}) is None
    assert pointer_type_decl(0x50, {0: ("string", 8),
                                    5: ("byte", None)}) is None
    items = [("filler", 0x3040, 0x200)]
    assert _carve_pointer_cells(items, {0x304C: {}}) == [
        ("filler", 0x3040, 12), ("pointer", 0x304C, 4),
        ("filler", 0x3050, 0x1F0)]
    assert _carve_pointer_cells(items, {}) == items
    assert _carve_string_cells(items, {0x3048: 100}) == [
        ("filler", 0x3040, 8), ("string", 0x3048, 101),
        ("filler", 0x30AD, 0x193)]
    assert _carve_string_cells(items, {}) == items


def test_global_record_sized_strings():
    """Sized strings declare capacities like the main path.

    Open strings keep the plain spelling (BOMBKI has no
    other kind); capacity-evidenced cells declare
    `string[N]`, and pointer cells declare through their
    layout's type.
    """
    from tpdecomp.unit_reconstruct import _global_record
    packed, names, size = _global_record([
        ("string", 0x100, 256), ("string", 0x200, 101)])
    assert names[0x100] == ("G0100", "string")
    assert names[0x200] == ("G0200", "string")
    assert "  G0100: string; { ds:0100h }" in packed
    assert "  G0200: string[100]; { ds:0200h }" in packed
    assert size == 0x200 + 101 - 0x52
    layouts = {0x300: {0: ("string", 8)}}
    packed, names, _ = _global_record(
        [("filler", 0x200, 0x100), ("pointer", 0x300, 4)],
        base=0x200, pointer_layouts=layouts)
    assert names[0x300] == ("G0300", "pointer")
    assert "  G0300: ^T0300; { ds:0300h }" in packed
    # No layout: the cell declares plain `Pointer` (same 4
    # bytes, probes/py/ptrplain_probe.py; see
    # test_global_record_plain_pointer).
    plain = _global_record(
        [("pointer", 0x300, 4)], base=0x300, pointer_layouts={})
    assert plain is not None
    assert "  G0300: Pointer; { ds:0300h }" in plain[0]


def test_local_cmp_cond_frame_shapes():
    """Frame-local compare-and-skip tuples (probe F1).

    `cmp [bp-N], imm` plus a short skip jump follows num_cond
    conventions (width 1 for imm8, 2 for imm16, 0 for byte
    cells) so if_cond_text renders it unchanged; only
    negative displacements (locals) qualify, and any
    relocated instruction stays bytes.
    """
    from tpdecomp.disasm import if_cond_text
    word = [Insn(0, bytes.fromhex("837efe64"), "cmp",
                 "word ptr [bp - 2], 0x64"),
            Insn(4, bytes.fromhex("75c0"), "jne", "0x2e1",
                 branch_target=0x2E1)]
    got = local_cmp_cond(word, 0)
    assert got == ("mem", 2, 0x64, True, 1, "jne", 0x2E1, 6)
    assert if_cond_text(got, {2: ("L2", "word")}, "") == "L2 = 100"
    byte = [Insn(0, bytes.fromhex("807ef70a"), "cmp",
                 "byte ptr [bp - 9], 0xa"),
            Insn(4, bytes.fromhex("75d3"), "jne", "0x2f3",
                 branch_target=0x2F3)]
    got = local_cmp_cond(byte, 0)
    assert got == ("mem", 9, 0xA, True, 0, "jne", 0x2F3, 6)
    assert if_cond_text(got, {9: ("L9", "byte")}, "") == "L9 = 10"
    wide = [Insn(0, bytes.fromhex("81bee8ffe800"), "cmp",
                 "word ptr [bp - 0x18], 0xe8"),
            Insn(6, bytes.fromhex("7e03"), "jle", "0x61",
                 branch_target=0x61)]
    got = local_cmp_cond(wide, 0)
    assert got[1:6] == (0x18, 0xE8, True, 2, "jle")
    positive = [Insn(0, bytes.fromhex("837e0601"), "cmp",
                     "word ptr [bp + 6], 1"),
                Insn(4, bytes.fromhex("7502"), "jne", "0x8",
                     branch_target=0x8)]
    assert local_cmp_cond(positive, 0) is None
    moved = [Insn(0, bytes.fromhex("837efe64"), "cmp",
                  "word ptr [bp - 2], 0x64", reloc=True),
             Insn(4, bytes.fromhex("75c0"), "jne", "0x2e1",
                  branch_target=0x2E1)]
    assert local_cmp_cond(moved, 0) is None
    assert local_cmp_cond(word, 1) is None


def test_lea_str_assign_far_param_arm():
    """`les di, [bp+N]` arms name a far string parameter.

    A `var string` parameter's four-byte slot holds the caller's
    far pointer; `les di, [bp+N] ; push es ; push di` is an
    address arm for it (probe strstmt_probe.py T2, varstr_probe.py
    for the type identity). The assignment rows resolve the
    parameter name from the span's recovered slots.
    """
    from tpdecomp.disasm import lea_str_assign, str_chain_arm
    from tpdecomp.helpers import HelperShape
    frame = [Insn(0, bytes.fromhex("8dbe00fe"), "lea",
                  "di, [bp - 0x200]"),
             Insn(4, b"\x16", "push", "ss"),
             Insn(5, b"\x57", "push", "di")]
    ptr = [Insn(6, bytes.fromhex("c47e06"), "les",
                "di, ptr [bp + 6]"),
           Insn(9, b"\x06", "push", "es"),
           Insn(10, b"\x57", "push", "di")]
    tail = [Insn(11, bytes.fromhex("b8ff00"), "mov", "ax, 0xff"),
            Insn(14, b"\x50", "push", "ax"),
            Insn(15, bytes.fromhex("9a840aae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xA84))]
    helpers = {0xA84: HelperShape("str_insert", 10, False, "")}
    assert str_chain_arm(ptr, 0) == ("ptr", 6, 5)
    assert lea_str_assign(frame + ptr + tail, 0, helpers) == (
        "lea", 0x200, "ptr", 6, 0xFF, 20)
    assert lea_str_assign(ptr + frame + tail, 0, helpers) == (
        "ptr", 6, "lea", 0x200, 0xFF, 20)


def test_string_chain_levels_pin_frame_workspaces():
    """TPC's string-expression workspaces per emitted shape.

    Probe CHAIN/COPY in probes/py/frm_probe.py measures the
    0x100-byte frame temp its compiler adds per live string
    temporary: a function result keeps its own buffer and the
    accumulator reuses the first buffer when the chain starts
    with a function result, so `S + F` takes two levels,
    `F + S`, `F`, `F + 'x'` and Copy take one, `F + G` and
    `S + F + 'x'` take two, and a plain copy takes none.
    """
    from tpdecomp.unit_reconstruct import _string_chain_levels
    src = ("src", "global", 0x1234)
    call = ("callsrc", 0x6912, ())
    copy = ("copyfn", ("frame", 0x100), ("lit", 1), ("lit", 1))
    assert _string_chain_levels([src]) == 0
    assert _string_chain_levels([src, src]) == 1
    assert _string_chain_levels([src, call]) == 2
    assert _string_chain_levels([call, src]) == 1
    assert _string_chain_levels([call, call]) == 2
    assert _string_chain_levels([call]) == 1
    assert _string_chain_levels([copy]) == 1


def test_sweep_string_op_depths_names_operands():
    """String-operand depths evidence kind exactly.

    A frame depth compared through str_eq or written
    through a Write string group holds a string (game
    13ED:39E0 writes depth 0x202); other shapes and
    depths stay out, and the partition declares the open
    string on a clean region with balanced books.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import (_partition_frame_locals,
                                           sweep_string_op_depths)
    helpers = {0xB5B: HelperShape("str_eq", 8, False, ""),
               0x964: HelperShape("text_write_str", 10, False, ""),
               0x840: HelperShape("text_writeln", 6, False, ""),
               0x4F4: HelperShape("io_check", 0, False, "")}
    cmp_site = [Insn(0, bytes.fromhex("8dbefefd"), "lea",
                     "di, [bp - 0x202]"),
                Insn(4, b"\x16", "push", "ss"),
                Insn(5, b"\x57", "push", "di"),
                Insn(6, bytes.fromhex("bf4200"), "mov", "di, 0x42"),
                Insn(9, b"\x0e", "push", "cs"),
                Insn(10, b"\x57", "push", "di"),
                Insn(11, b"\x9a\x5b\x0b\xae\x1b", "lcall", "x",
                     reloc=True, far_call=(0x1BAE, 0xB5B)),
                Insn(16, b"\x74\x03", "je", "x", branch_target=19)]
    assert sweep_string_op_depths(cmp_site, helpers) == {0x202}
    assert sweep_string_op_depths(cmp_site[:6], helpers) == set()
    wrt_site = [Insn(0, bytes.fromhex("bf0200"), "mov", "di, 2"),
                Insn(3, b"\x1e", "push", "ds"),
                Insn(4, b"\x57", "push", "di"),
                Insn(5, bytes.fromhex("8dbefefd"), "lea",
                     "di, [bp - 0x202]"),
                Insn(9, b"\x16", "push", "ss"),
                Insn(10, b"\x57", "push", "di"),
                Insn(11, bytes.fromhex("31c0"), "xor", "ax, ax"),
                Insn(13, b"\x50", "push", "ax"),
                Insn(14, b"\x9a\x64\x09\xae\x1b", "lcall", "x",
                     reloc=True, far_call=(0x1BAE, 0x964)),
                Insn(19, b"\x9a\x40\x08\xae\x1b", "lcall", "x",
                     reloc=True, far_call=(0x1BAE, 0x840)),
                Insn(24, b"\x9a\xf4\x04\xae\x1b", "lcall", "x",
                     reloc=True, far_call=(0x1BAE, 0x4F4))]
    assert sweep_string_op_depths(wrt_site, helpers) == {0x202}
    got = _partition_frame_locals(wrt_site, 0x400, 0, caps={},
                                  op_depths={0x202})
    assert got is not None
    assert got[1][0x202] == ("L514", "string")


def test_sweep_frame_caps_from_str_calls():
    """`Str` maxlens evidence frame strings like copies do.

    A bounded conversion into a frame destination carries
    the same capacity evidence as an Insert tail (game
    0D57:104E targets depth 0x612 with maxlen FF); the
    partition declares the open string and the books
    balance. Conflicting maxlens decline as before.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import (_partition_frame_locals,
                                           sweep_frame_caps)
    helpers = {0x124E: HelperShape("str_of_long", 12, True, "")}
    body = [Insn(0, bytes.fromhex("8dbef2fb"), "lea",
                 "di, [bp - 0x40e]"),
            Insn(4, b"\x16", "push", "ss"),
            Insn(5, b"\x57", "push", "di"),
            Insn(6, bytes.fromhex("b8ff00"), "mov", "ax, 0xff"),
            Insn(9, b"\x50", "push", "ax"),
            Insn(10, b"\x9a\x84\x0a\xae\x1b", "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x124E))]
    assert sweep_frame_caps(body, helpers) == {}
    full = [Insn(0, bytes.fromhex("8a86fffd"), "mov",
                 "al, byte ptr [bp - 0x201]"),
            Insn(4, bytes.fromhex("30e4"), "xor", "ah, ah"),
            Insn(6, bytes.fromhex("31d2"), "xor", "dx, dx"),
            Insn(8, b"\x52", "push", "dx"),
            Insn(9, b"\x50", "push", "ax"),
            Insn(10, bytes.fromhex("31c0"), "xor", "ax, ax"),
            Insn(12, b"\x50", "push", "ax")] + body
    caps = sweep_frame_caps(full, helpers)
    assert caps == {0x40E: 0xFF}
    got = _partition_frame_locals(full, 0x500, 0, caps=caps)
    assert got is not None
    assert got[1][0x40E] == ("L1038", "string")


def test_trivial_call_rejects_extra_args():
    """1-argument trivial calls own every push behind them.

    Game 0CFB pushes two words for 0D57:3E2F, yet the last
    push plus call matches 1-argument: converting would
    strand the first push and unbalance the stack (plus the
    declaration mismatches - TPC Error 85), so the row
    declines and the site pools as BASM. A lone push plus
    call still converts.
    """
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    two = [Insn(0, bytes.fromhex("b81d00"), "mov", "ax, 0x1d"),
           Insn(3, b"\x50", "push", "ax"),
           Insn(4, bytes.fromhex("b000"), "mov", "al, 0"),
           Insn(6, b"\x50", "push", "ax"),
           Insn(7, b"\x9a\x2f\x3e\x57\x0d", "lcall", "x",
                reloc=True, far_call=(0xD57, 0x3E2F))]
    entries = {0xD57: {0x3E2F: "P3E2F"}}
    ctx = _SpanCtx({}, {}, "", {}, (), (), (0,), entries,
                   entries, {}, None, 0xCFB, 0, 12, {}, {})
    shapes = _span_shapes(two, ctx)
    assert shapes is not None
    assert shapes.flats == {}
    one = [Insn(0, bytes.fromhex("b000"), "mov", "al, 0"),
           Insn(2, b"\x50", "push", "ax"),
           Insn(3, b"\x9a\x2f\x3e\x57\x0d", "lcall", "x",
                reloc=True, far_call=(0xD57, 0x3E2F))]
    ctx = _SpanCtx({}, {}, "", {}, (), (), (0,), entries,
                   entries, {}, None, 0xCFB, 0, 8, {}, {})
    shapes = _span_shapes(one, ctx)
    assert shapes is not None
    assert [v[1] for v in shapes.flats.values()] == [
        ["  P3E2F(0);"]]


def test_table_bounds_and_uses_shapes():
    """Loop bounds and scaled-index uses (probes B1/W1/W2).

    Equality compares against a byte/word counter observe
    the bound (0-based tables hold bound + 1 - probe B1 in
    probes/py/arraybase_probe.py proves 1-based folds the
    base instead); index chains scale (`mov al ; xor ;
    mov dx,K ; mul ; mov di,ax`, optional `add di,BASE`).
    Word counters use `mov di,MEM`; shl chains repeat
    `shl di,1` or use `mov si,di ; shl di,1 ; add di,si`
    for a factor of three (probes W3/W4/W5 in
    probes/py/tableidx_probe.py). Anything else - relational
    jumps, relocated bytes, frameless-main locals - stays
    out.
    """
    from tpdecomp.disasm import sweep_table_bounds, sweep_table_uses
    cmp_ = [Insn(0, bytes.fromhex("80befffe0a"), "cmp",
                 "byte ptr [bp - 0x101], 0xa"),
            Insn(5, bytes.fromhex("75d3"), "jne", "x",
                 branch_target=0x2F3)]
    assert sweep_table_bounds(cmp_, (0x17C6, 0x2C6)) == {
        ((0x17C6, 0x2C6), "local", 0x101): 0xA}
    assert sweep_table_bounds(cmp_, "main") == {}
    assert sweep_table_bounds(cmp_[:1], (0, 0)) == {}
    wcmp = [Insn(0, bytes.fromhex("833e640009"), "cmp",
                 "word ptr [0x64], 9"),
            Insn(5, bytes.fromhex("75f0"), "jne", "x",
                 branch_target=0)]
    assert sweep_table_bounds(wcmp, (0x17C6, 0x2C6)) == {
        ((0x17C6, 0x2C6), "global", 0x64): 9}
    chain = [Insn(0, bytes.fromhex("8a86fffe"), "mov",
                  "al, [bp - 0x101]"),
             Insn(4, bytes.fromhex("30e4"), "xor", "ah, ah"),
             Insn(6, bytes.fromhex("ba1f00"), "mov", "dx, 0x1f"),
             Insn(9, bytes.fromhex("f7e2"), "mul", "dx"),
             Insn(11, bytes.fromhex("8bf8"), "mov", "di, ax"),
             Insn(13, bytes.fromhex("81c77b45"), "add",
                  "di, 0x457b")]
    assert sweep_table_uses(chain, (0x17C6, 0x2C6)) == [
        (((0x17C6, 0x2C6), "local", 0x101), 0x1F, 0x457B, 6)]
    assert sweep_table_uses(chain[:5], (0, 0)) == [
        (((0, 0), "local", 0x101), 0x1F, None, 5)]
    word = list(disassemble(
        bytes.fromhex("8b3e6400 d1e7 89855000"), 0, set()))
    assert sweep_table_uses(word, (0x17C6, 0x2C6)) == [
        (((0x17C6, 0x2C6), "global", 0x64), 2, None, 2)]
    byte = list(disassemble(
        bytes.fromhex("a06400 30e4 8bf8 d1e7 89955000"), 0, set()))
    assert sweep_table_uses(byte, (0x17C6, 0x2C6)) == [
        (((0x17C6, 0x2C6), "global", 0x64), 2, None, 4)]
    record = list(disassemble(
        bytes.fromhex("8b3e7800 d1e7 d1e7 89855000"), 0, set()))
    assert sweep_table_uses(record, (0x17C6, 0x2C6)) == [
        (((0x17C6, 0x2C6), "global", 0x78), 4, None, 3)]
    stride3 = list(disassemble(
        bytes.fromhex("8b3e6e00 8bf7 d1e7 01f7 c685500001"),
        0, set()))
    assert sweep_table_uses(stride3, (0x17C6, 0x2C6)) == [
        (((0x17C6, 0x2C6), "global", 0x6E), 3, None, 4)]
    based = list(disassemble(
        bytes.fromhex("8b3e6400 d1e7 81c75000"), 0, set()))
    assert sweep_table_uses(based, (0x17C6, 0x2C6)) == [
        (((0x17C6, 0x2C6), "global", 0x64), 2, 0x50, 3)]


def test_record_type_decl_spells_packed_fields():
    """Record layouts declare packed T.... records.

    Mixed word/string evidence at one stride (game 0x46C1
    record of 15) renders `T46C1 = record` with `F....`
    fields; gaps, overlaps, unknown kinds, unsized
    strings, or empty fields decline.
    """
    from tpdecomp.unit_reconstruct import record_type_decl
    fields = ((0, "word", None), (2, "word", None),
              (4, "word", None), (6, "string", 8))
    assert record_type_decl(0x46C1, fields) == (
        "T46C1",
        ["  T46C1 = record",
         "    F0000: Word;",
         "    F0002: Word;",
         "    F0004: Word;",
         "    F0006: string[8];",
         "  end;"])
    assert record_type_decl(0x46C1, ()) is None
    assert record_type_decl(
        0x46C1, ((2, "word", None),)) is None
    assert record_type_decl(
        0x46C1, ((0, "word", None), (4, "word", None))) is None
    assert record_type_decl(
        0x46C1, ((0, "string", None),)) is None
    assert record_type_decl(
        0x46C1, ((0, "real", None),)) is None


def test_record_cells_carve_and_declare():
    """Record extents carve from filler and evidenced fields.

    A layout-backed record carves its exact extent from a
    covering filler run and declares `G....: array[0..N]
    of T....`; it also supersedes the scalar/string cells
    that tile the same extent (the field evidence that
    proves the layout), while a Text cell, table/record
    overlap, partial non-filler item, or layout-less record
    declines instead of guessing.
    """
    from tpdecomp.unit_reconstruct import (_carve_table_cells,
                                           _global_record)
    records = {0x300: (2, 15, ((0, "word", None),
                                (2, "word", None),
                                (4, "word", None),
                                (6, "string", 8)))}
    carved = _carve_table_cells([("filler", 0x300, 30)], {}, records)
    assert carved == [("record", 0x300, 30)]
    packed, names, _ = _global_record(carved, base=0x300,
                                      record_layouts=records)
    assert names[0x300] == ("G0300", "record")
    assert "  G0300: array[0..1] of T0300; { ds:0300h }" in packed
    assert _global_record([("record", 0x300, 30)], base=0x300,
                          record_layouts={}) is None
    split = [("filler", 0x2F0, 16),
             ("integer", 0x300, 2), ("integer", 0x302, 2),
             ("integer", 0x304, 2), ("string", 0x306, 9),
             ("filler", 0x30F, 15)]
    assert _carve_table_cells(split, {}, records) == [
        ("filler", 0x2F0, 16), ("record", 0x300, 30)]
    text = [("filler", 0x300, 2), ("text", 0x302, 28)]
    assert _carve_table_cells(text, {}, records) == text
    tables = {0x300: (2, 15, "word", None)}
    assert _carve_table_cells([("filler", 0x300, 30)], tables,
                              records) == [("filler", 0x300, 30)]


def test_str_num_call_shapes():
    """`Str(v, s)` argument shapes (probes S1/S2, game 2F8B/15D4).

    LongInt global pairs push hi/lo; word sources ride
    `mov ax` plus `xor dx,dx` (Word) or `cdq` (Integer);
    byte sources ride `mov al` plus `cbw`; all take a zero
    width, a dest arm, a maxlen, and the fingerprinted
    core. Relocated setups and foreign cores decline.
    """
    from tpdecomp.disasm import Insn, str_num_call
    helpers = {0x663: HelperShape("str_of_long", 12, True, "")}
    other = {0x663: HelperShape("str_copy", 4, False, "")}
    call = [Insn(99, b"\x9a\x63\x06\x05\x00", "lcall", "x",
                 reloc=True, far_call=(6, 0x663))]
    # LongInt global pair (probe S1).
    long = [Insn(0, bytes.fromhex("ff365201"), "push",
                 "word ptr [0x152]"),
            Insn(4, bytes.fromhex("ff365001"), "push",
                 "word ptr [0x150]"),
            Insn(8, bytes.fromhex("31c0"), "xor", "ax, ax"),
            Insn(10, b"\x50", "push", "ax"),
            Insn(11, bytes.fromhex("bf5000"), "mov", "di, 0x50"),
            Insn(14, b"\x1e", "push", "ds"),
            Insn(15, b"\x57", "push", "di"),
            Insn(16, bytes.fromhex("b8ff00"), "mov", "ax, 0xff"),
            Insn(19, b"\x50", "push", "ax")] + call
    got = str_num_call(long, 0, helpers)
    assert got is not None
    assert got[0] == ("long", 0x152, 0x150)
    assert got[1] == ("mov", 0x50) and got[2] == 0xFF
    assert str_num_call(long, 0, other) is None
    # Byte local plus cbw (game 2F8B).
    cbw = [Insn(0, bytes.fromhex("8a86fffd"), "mov",
                "al, byte ptr [bp - 0x201]"),
           Insn(4, bytes.fromhex("30e4"), "xor", "ah, ah"),
           Insn(6, bytes.fromhex("31d2"), "xor", "dx, dx"),
           Insn(8, b"\x52", "push", "dx"),
           Insn(9, b"\x50", "push", "ax"),
           Insn(10, bytes.fromhex("31c0"), "xor", "ax, ax"),
           Insn(12, b"\x50", "push", "ax"),
           Insn(13, bytes.fromhex("8dbef2fb"), "lea",
                "di, [bp - 0x40e]"),
           Insn(17, b"\x16", "push", "ss"),
           Insn(18, b"\x57", "push", "di"),
           Insn(19, bytes.fromhex("b8ff00"), "mov", "ax, 0xff"),
           Insn(22, b"\x50", "push", "ax")] + call
    got = str_num_call(cbw, 0, helpers)
    assert got is not None
    assert got[0] == ("mem", False, "local", 0x201, 1)
    assert got[1] == ("lea", 0x40E)
    assert str_num_call(cbw[1:], 0, helpers) is None
    # A value parameter rides a positive stack offset (game
    # PREFIX_17 A0: Byte and 0D57 A0/A1: Word).
    param_byte = [Insn(0, bytes.fromhex("8a4604"), "mov",
                       "al, byte ptr [bp + 4]")] + cbw[1:]
    got = str_num_call(param_byte, 0, helpers)
    assert got is not None
    assert got[0] == ("mem", False, "param", 4, 1)
    param_word = [Insn(0, bytes.fromhex("8b4608"), "mov",
                       "ax, word ptr [bp + 8]"),
                  Insn(3, bytes.fromhex("31d2"), "xor", "dx, dx"),
                  Insn(5, b"\x52", "push", "dx"),
                  Insn(6, b"\x50", "push", "ax")] + long[2:4] + long[4:]
    got = str_num_call(param_word, 0, helpers)
    assert got is not None
    assert got[0] == ("mem", False, "param", 8, 2)
    # Integer global plus cdq (probe S2).
    cdq = [Insn(0, bytes.fromhex("a15c00"), "mov",
                "ax, word ptr [0x5c]"),
           Insn(3, b"\x99", "cdq", ""),
           Insn(4, b"\x52", "push", "dx"),
           Insn(5, b"\x50", "push", "ax")]
    shape = cdq + long[2:4] + long[4:]
    assert str_num_call(shape, 0, helpers) is not None
    assert str_num_call(shape, 0, helpers)[0] == (
        "mem", True, "global", 0x5C, 2)


def test_str_num_call_indexed_table_element():
    """Indexed word-table Str matches from its index setup.

    OTCHLAN PREFIX_09 feeds `Str(Integer(G3F82[L80]),
    L10)` from `mov di, [bp-X] ; shl di, 1 ;
    mov ax, [di + BASE]` plus `cdq` (probe W5 in
    probes/py/strtable_probe.py). The row regenerates
    the setup, so the match starts there: matching at
    the load orphans the pair in BASM and the link
    emits it twice (+20 bytes over the four game
    sites). Only the signed (`cdq`) form converts through
    the word-table arm; the unsigned form parses as a
    scaled record field and converts only where a record
    layout covers the base.
    """
    from tpdecomp.disasm import Insn, str_num_call
    helpers = {0x663: HelperShape("str_of_long", 12, True, "")}
    call = [Insn(99, b"\x9a\x63\x06\x05\x00", "lcall", "x",
                 reloc=True, far_call=(6, 0x663))]
    shape = [Insn(0, bytes.fromhex("8b7eb0"), "mov",
                  "di, word ptr [bp - 0x50]"),
             Insn(3, bytes.fromhex("d1e7"), "shl", "di, 1"),
             Insn(5, bytes.fromhex("8b85823f"), "mov",
                  "ax, word ptr [di + 0x3f82]"),
             Insn(9, b"\x99", "cdq", ""),
             Insn(10, b"\x52", "push", "dx"),
             Insn(11, b"\x50", "push", "ax"),
             Insn(12, bytes.fromhex("31c0"), "xor", "ax, ax"),
             Insn(14, b"\x50", "push", "ax"),
             Insn(15, bytes.fromhex("8d7ef6"), "lea",
                  "di, [bp - 0x0a]"),
             Insn(18, b"\x16", "push", "ss"),
             Insn(19, b"\x57", "push", "di"),
             Insn(20, bytes.fromhex("b80800"), "mov", "ax, 8"),
             Insn(23, b"\x50", "push", "ax")] + call
    got = str_num_call(shape, 0, helpers)
    assert got is not None
    assert got[0] == ("indexed", True, 0x3F82, 0x50)
    assert got[1] == ("lea", 0x0A) and got[2] == 8
    assert got[3] == sum(len(ins.raw) for ins in shape)
    unsigned = list(shape)
    unsigned[3] = Insn(9, bytes.fromhex("31d2"), "xor", "dx, dx")
    unsigned_got = str_num_call(unsigned, 0, helpers)
    # The unsigned form parses as a scaled record field
    # instead (see scaled_word_field); the row still
    # declines it where no record layout covers the base.
    assert unsigned_got is not None
    assert unsigned_got[0] == (
        "recfield", False,
        ("ifield", ("counter", "local", 0x50, 0), 2, 0x3F82, 2))


def test_str_num_renders_conversion_call():
    """A `Str(v, s)` site commits (game 2F8B shape).

    Byte-local value through `cbw`, zero width, lea
    string destination with open maxlen: renders
    `Str(L201, L40E);` through frame locals.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0xA84: HelperShape("str_of_long", 12, True, "")}
    body = [Insn(0x200, bytes.fromhex("8a86fffd"), "mov",
                 "al, byte ptr [bp - 0x201]"),
            Insn(0x204, bytes.fromhex("30e4"), "xor", "ah, ah"),
            Insn(0x206, bytes.fromhex("31d2"), "xor", "dx, dx"),
            Insn(0x208, b"\x52", "push", "dx"),
            Insn(0x209, b"\x50", "push", "ax"),
            Insn(0x20A, bytes.fromhex("31c0"), "xor", "ax, ax"),
            Insn(0x20C, b"\x50", "push", "ax"),
            Insn(0x20D, bytes.fromhex("8dbef2fb"), "lea",
                 "di, [bp - 0x40e]"),
            Insn(0x211, b"\x16", "push", "ss"),
            Insn(0x212, b"\x57", "push", "di"),
            Insn(0x213, bytes.fromhex("b8ff00"), "mov", "ax, 0xff"),
            Insn(0x216, b"\x50", "push", "ax"),
            Insn(0x217, b"\x9a\x84\x0a\xae\x1b", "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xA84))]
    ctx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x200,), {}, {}, {}, None,
        -1, 0x200, 0x21C, {}, {},
        frame_locals={0x201: ("L201", "byte"),
                      0x40E: ("L40E", "string")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x200][1] == ["  Str(L201, L40E);"]


def test_text_file_arm_frame_reads():
    """Frame-local Text files in the read rows (game PREFIX_0A).

    `lea di, [bp-N] ; push ss ; push di` names the declared
    Text local; readln_call, read_str_call, read_int_call and
    readln_local_call return the negative depth, and the closer
    twin read_str_local_call accepts the same file arm.
    """
    from tpdecomp.disasm import (Insn, read_int_call, read_str_call,
                                 read_str_local_call, readln_call,
                                 readln_local_call)
    helpers = {0x635: HelperShape("text_read_str", 10, False, ""),
               0x59D: HelperShape("text_readln", 6, False, ""),
               0x5FE: HelperShape("text_write_close", 4, False, ""),
               0x291: HelperShape("io_check", 0, False, ""),
               0x990: HelperShape("text_read_int", 8, False, "")}

    def call(off):
        return Insn(0, b"\x9a" + off.to_bytes(2, "little") + b"\x05\x00",
                    "lcall", "x", reloc=True, far_call=(5, off))

    file_arm = [Insn(0, bytes.fromhex("8dbe00fe"), "lea",
                     "di, [bp - 0x200]"),
                Insn(5, b"\x16", "push", "ss"),
                Insn(6, b"\x57", "push", "di")]
    dest = [Insn(7, bytes.fromhex("bf202b"), "mov", "di, 0x2b20"),
            Insn(10, b"\x1e", "push", "ds"),
            Insn(11, b"\x57", "push", "di")]
    maxlen = [Insn(12, bytes.fromhex("b8ff00"), "mov", "ax, 0xff"),
              Insn(15, b"\x50", "push", "ax")]
    global_dest = file_arm + dest + maxlen
    shape = global_dest + [call(0x635), call(0x59D), call(0x291)]
    got = readln_call(shape, 0, helpers)
    assert got is not None and got[:3] == (-0x200, 0x2B20, 0xFF)
    closer = global_dest + [call(0x635), call(0x5FE), call(0x291)]
    got = read_str_call(closer, 0, helpers)
    assert got is not None and got[:3] == (-0x200, 0x2B20, 0xFF)
    numeric = file_arm + [
        call(0x990),
        Insn(7, bytes.fromhex("a38458"), "mov",
             "word ptr [0x5884], ax"),
        call(0x59D), call(0x291)]
    got = read_int_call(numeric, 0, helpers)
    assert got is not None
    assert got[:3] == (-0x200, ("word", 0x5884), True)
    local_dest = file_arm + [
        Insn(7, bytes.fromhex("8dbe00ff"), "lea", "di, [bp - 0x100]"),
        Insn(12, b"\x16", "push", "ss"),
        Insn(13, b"\x57", "push", "di"),
        Insn(14, bytes.fromhex("b85000"), "mov", "ax, 0x50"),
        Insn(17, b"\x50", "push", "ax")]
    shape = local_dest + [call(0x635), call(0x59D), call(0x291)]
    got = readln_local_call(shape, 0, helpers)
    assert got is not None and got[:3] == (-0x200, 0x100, 0x50)
    closer = local_dest + [call(0x635), call(0x5FE), call(0x291)]
    got = read_str_local_call(closer, 0, helpers)
    assert got is not None and got[:3] == (-0x200, 0x100, 0x50)


def test_read_char_call_shapes():
    """Read/ReadLn Char destinations (probes RC2/RC5/RC6).

    The char arm returns the character in al; the store
    after it names the destination - `mov [C], al` (A2)
    for a global Char, `mov [bp-N], al` (88 46/86) for a
    frame Char at positive depth. The write closer spells
    Read, the readln terminator ReadLn; a word or positive
    store is not this shape.
    """
    from tpdecomp.disasm import Insn, read_char_call
    helpers = {0x898: HelperShape("text_read_char", 4, False, ""),
               0x800: HelperShape("text_readln", 4, False, ""),
               0x4EC: HelperShape("text_write_close", 4, False, ""),
               0x4F4: HelperShape("io_check", 0, False, "")}

    def call(off):
        return Insn(0, b"\x9a" + off.to_bytes(2, "little") + b"\x05\x00",
                    "lcall", "x", reloc=True, far_call=(5, off))

    file_arm = [Insn(0, bytes.fromhex("bf0259"), "mov", "di, 0x5902"),
                Insn(3, b"\x1e", "push", "ds"),
                Insn(4, b"\x57", "push", "di")]
    frame_ln = file_arm + [
        call(0x898),
        Insn(10, bytes.fromhex("8846ff"), "mov",
             "byte ptr [bp - 1], al"),
        call(0x800), call(0x4F4)]
    got = read_char_call(frame_ln, 0, helpers)
    assert got is not None
    assert got[:3] == (0x5902, ("frame", 1), True)
    wide = file_arm + [
        call(0x898),
        Insn(10, bytes.fromhex("888600fe"), "mov",
             "byte ptr [bp - 0x200], al"),
        call(0x4EC), call(0x4F4)]
    got = read_char_call(wide, 0, helpers)
    assert got is not None
    assert got[:3] == (0x5902, ("frame", 0x200), False)
    global_dest = file_arm + [
        call(0x898),
        Insn(10, bytes.fromhex("a25201"), "mov",
             "byte ptr [0x152], al"),
        call(0x800), call(0x4F4)]
    got = read_char_call(global_dest, 0, helpers)
    assert got is not None
    assert got[:3] == (0x5902, ("global", 0x152), True)
    word_store = file_arm + [
        call(0x898),
        Insn(10, bytes.fromhex("8946ff"), "mov",
             "word ptr [bp - 1], ax"),
        call(0x800), call(0x4F4)]
    assert read_char_call(word_store, 0, helpers) is None
    positive = file_arm + [
        call(0x898),
        Insn(10, bytes.fromhex("884606"), "mov",
             "byte ptr [bp + 6], al"),
        call(0x800), call(0x4F4)]
    assert read_char_call(positive, 0, helpers) is None


def test_case_chain_shapes():
    """Case dispatch chains (probes C1..C5 in case_probe.py).

    Each arm is `cmp ax/al, imm ; jne NEXT` plus a body
    plus an exit jmp; the last arm falls through, and an
    else body sits between the last exit jmp and the end.
    Duplicate values, mixed registers, and a missing exit
    jmp are not this shape.
    """
    from tpdecomp.disasm import Insn, case_chain

    def ins(addr, raw, mnem, text, target=None):
        return Insn(addr, bytes.fromhex(raw), mnem, text,
                    branch_target=target)

    plain = [
        ins(0, "3d0100", "cmp", "ax, 1"),
        ins(3, "7503", "jne", "0x8", 8),
        ins(5, "90", "nop", ""),
        ins(6, "eb07", "jmp", "0xf", 15),
        ins(8, "3d0200", "cmp", "ax, 2"),
        ins(11, "7502", "jne", "0xf", 15),
        ins(13, "90", "nop", ""),
        ins(14, "90", "nop", ""),
        ins(15, "c3", "ret", ""),
    ]
    got = case_chain(plain, 0)
    assert got is not None
    arms, end, els, length = got
    assert (end, els, length) == (15, None, 15)
    assert arms == ((1, False, 0, 5, 6, 6),
                    (2, False, 8, 13, 15, None))
    with_else = [
        ins(0, "3d0100", "cmp", "ax, 1"),
        ins(3, "7503", "jne", "0x8", 8),
        ins(5, "90", "nop", ""),
        ins(6, "eb09", "jmp", "0x11", 17),
        ins(8, "3d0200", "cmp", "ax, 2"),
        ins(11, "7502", "jne", "0xf", 15),
        ins(13, "eb02", "jmp", "0x11", 17),
        ins(15, "90", "nop", ""),
        ins(16, "90", "nop", ""),
        ins(17, "c3", "ret", ""),
    ]
    got = case_chain(with_else, 0)
    assert got is not None
    arms, end, els, _ = got
    assert (end, els) == (17, 15)
    assert arms[-1] == (2, False, 8, 13, 13, 13)
    dup = [ins(0, "3d0100", "cmp", "ax, 1"),
           ins(3, "7503", "jne", "0x8", 8),
           ins(5, "90", "nop", ""),
           ins(6, "eb07", "jmp", "0xf", 15),
           ins(8, "3d0100", "cmp", "ax, 1"),
           ins(11, "7502", "jne", "0xf", 15),
           ins(13, "90", "nop", ""),
           ins(14, "90", "nop", ""),
           ins(15, "c3", "ret", "")]
    assert case_chain(dup, 0) is None
    no_exit = [ins(0, "3d0100", "cmp", "ax, 1"),
               ins(3, "7503", "jne", "0x8", 8),
               ins(5, "90", "nop", ""),
               ins(6, "9090", "nop", ""),
               ins(8, "3d0200", "cmp", "ax, 2"),
               ins(11, "7502", "jne", "0xf", 15),
               ins(13, "90", "nop", ""),
               ins(14, "90", "nop", ""),
               ins(15, "c3", "ret", "")]
    assert case_chain(no_exit, 0) is None


def test_real_trunc_write_group():
    """Trunc(integer / real) write groups (probe realwrite_probe).

    The compiler promotes the integer source with int_to_real,
    loads the six-byte Real constant into cx:si:di, divides or
    multiplies, truncates to LongInt and writes the dx:ax pair
    through text_write_long - identical in both TPL builds and the
    game link (probes/py/realwrite_probe.py).
    """
    from tpdecomp.disasm import real_trunc_group, write_stmt
    helpers = {0x10A3: HelperShape("int_to_real", 0, False, ""),
               0x1095: HelperShape("real_div", 0, False, ""),
               0x108F: HelperShape("real_mul", 0, False, ""),
               0x10A7: HelperShape("real_trunc", 0, False, ""),
               0x09EC: HelperShape("text_write_long", 6, True, ""),
               0x0964: HelperShape("text_write_str", 6, True, ""),
               0x0840: HelperShape("text_writeln", 4, True, ""),
               0x04F4: HelperShape("io_check", 0, False, "")}

    def shape(text):
        return list(disassemble(bytes.fromhex(text), 0, set()))

    def call(prefix):
        return prefix + "9a" + "9510ae1b"

    # LongInt source divided by 180.0, default width.
    body = ("a16212" "8b166412" "9aa310ae1b" "b98800" "31f6" "bf0034"
            "9a9510ae1b" "9aa710ae1b" "52" "50" "31c0" "50"
            "9aec09ae1b")
    got = real_trunc_group(shape(body), 0, helpers)
    assert got == (("realtrunc", ("long", 0x1262), "/",
                    bytes.fromhex("880000000034"), 0),
                   len(bytes.fromhex(body)))
    # Integer source times 0.05, explicit width.
    body = ("a19258" "99" "9aa310ae1b" "b97ccd" "becccc" "bfcc4c"
            "9a8f10ae1b" "9aa710ae1b" "52" "50" "b80500" "50"
            "9aec09ae1b")
    got = real_trunc_group(shape(body), 0, helpers)
    assert got is not None
    group, _ = got
    assert group[0] == "realtrunc" and group[1] == ("int", 0x5892)
    assert group[2] == "*" and group[4] == 5
    # Frame source: `mov ax, [bp-4] ; cdq`.
    body = ("8b46fc" "99" "9aa310ae1b" "b98200" "31f6" "31ff"
            "9a9510ae1b" "9aa710ae1b" "52" "50" "31c0" "50"
            "9aec09ae1b")
    got = real_trunc_group(shape(body), 0, helpers)
    assert got is not None and got[0][1] == ("frame", -4)
    # A foreign arithmetic core declines.
    wrong = dict(helpers)
    wrong[0x1095] = HelperShape("real_mul", 0, False, "")
    assert real_trunc_group(shape(body), 0, wrong)[0][2] == "*"
    # Full write statement: file setup, one Real group, terminator.
    text = ("bf025a" "1e" "57" + body +
            "9a4008ae1b" "9af404ae1b")
    hit = write_stmt(shape(text), 0, helpers)
    assert hit is not None
    file_off, groups, is_writeln, _ = hit
    assert file_off == 0x5A02 and is_writeln
    assert groups == (("realtrunc", ("frame", -4), "/",
                       bytes.fromhex("820000000000"), 0),)
    # A differing high-word load is not a LongInt pair.
    bad = shape("a16212" "8b166612" "9aa310ae1b" "b98800" "31f6"
                "bf0034" "9a9510ae1b" "9aa710ae1b" "52" "50"
                "31c0" "50" "9aec09ae1b")
    assert real_trunc_group(bad, 0, helpers) is None


def test_val_call_shapes():
    """Val(S, V, Code) argument and store shapes (probe val_probe).

    The compiler passes the source string and the code pointer to
    the Val core, then stores dx:ax itself by the value's width
    and location (probes/py/val_probe.py: identical core bytes in
    both TPL builds and the game link). Data-segment sources and
    code, frame sources and code, far var parameters, byte stores
    and LongInt pairs all share the skeleton.
    """
    from tpdecomp.disasm import val_call
    helpers = {0x6AE: HelperShape("val_core", 8, True, "")}

    def shape(text):
        return list(disassemble(bytes.fromhex(text), 0, set()))

    got = val_call(shape("bf66001e57" "bf7e001e57" "9aae060a00"
                         "a37c00"), 0, helpers)
    assert got == (("word", 0x7C), ("global", 0x7E),
                   ("mov", 0x66), 18)
    got = val_call(shape("8d7efc1657" "bf70011e57" "9aae060a00"
                         "8946fe"), 0, helpers)
    assert got == (("lword", 2), ("global", 0x170),
                   ("lea", 4), 18)
    got = val_call(shape("8dbe00fd1657" "8d7efc1657" "9aae060a00"
                         "c47e04" "268905"), 0, helpers)
    assert got == (("fword", 4), ("local", 4), ("lea", 0x300), 22)
    got = val_call(shape("bf66001e57" "bf7e001e57" "9aae060a00"
                         "a36c01" "89166e01"), 0, helpers)
    assert got == (("long", 0x16C), ("global", 0x7E),
                   ("mov", 0x66), 22)
    got = val_call(shape("bf66001e57" "bf7e001e57" "9aae060a00"
                         "a26a01"), 0, helpers)
    assert got == (("byte", 0x16A), ("global", 0x7E),
                   ("mov", 0x66), 18)
    # A foreign core and a relocated setup word decline.
    other = {0x6AE: HelperShape("str_insert", 8, True, "")}
    assert val_call(shape("bf66001e57" "bf7e001e57" "9aae060a00"
                          "a37c00"), 0, other) is None
    moved = shape("bf66001e57" "bf7e001e57" "9aae060a00" "a37c00")
    moved[0] = moved[0].__class__(0, moved[0].raw, moved[0].mnemonic,
                                  moved[0].op_str, reloc=True)
    assert val_call(moved, 0, helpers) is None


def test_readln_local_renders_frame_dest():
    """A `ReadLn(F, local)` site commits (game 0D57:20C9 shape).
    Global Text file plus `lea` string destination with
    open maxlen renders `ReadLn(F, L306);` through the
    frame local; capacity mismatches pool to BASM.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0x635: HelperShape("text_read_str", 10, False, ""),
               0x59D: HelperShape("text_readln", 6, False, ""),
               0x291: HelperShape("io_check", 0, False, "")}
    body = [Insn(0x300, bytes.fromhex("bf0200"), "mov", "di, 2"),
            Insn(0x303, b"\x1e", "push", "ds"),
            Insn(0x304, b"\x57", "push", "di"),
            Insn(0x305, bytes.fromhex("8dbefdfd"), "lea",
                 "di, [bp - 0x203]"),
            Insn(0x309, b"\x16", "push", "ss"),
            Insn(0x30A, b"\x57", "push", "di"),
            Insn(0x30B, bytes.fromhex("b8ff00"), "mov", "ax, 0xff"),
            Insn(0x30E, b"\x50", "push", "ax"),
            Insn(0x30F, b"\x9a\x35\x06\x05\x00", "lcall", "x",
                 reloc=True, far_call=(5, 0x635)),
            Insn(0x314, b"\x9a\x9d\x05\x05\x00", "lcall", "x",
                 reloc=True, far_call=(5, 0x59D)),
            Insn(0x319, b"\x9a\x91\x02\x05\x00", "lcall", "x",
                 reloc=True, far_call=(5, 0x291))]
    ctx = _SpanCtx(
        helpers, {2: ("F", "text")}, "", {}, (), (), (0x300,),
        {}, {}, {}, None, -1, 0x300, 0x31E, {}, {},
        frame_locals={0x203: ("L203", "string")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == ["  ReadLn(F, L203);"]


def test_readln_frame_array_renders_element():
    """`ReadLn(F, A[i])` into a frame array element commits.

    The element arm feeds the shared read shape; the maxlen must
    equal the declared element capacity (stride - 1).
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0x929: HelperShape("text_read_str", 10, False, ""),
               0x800: HelperShape("text_readln", 6, False, ""),
               0x4F4: HelperShape("io_check", 0, False, "")}
    body = [Insn(0x300, bytes.fromhex("bf0200"), "mov", "di, 2"),
            Insn(0x303, b"\x1e", "push", "ds"),
            Insn(0x304, b"\x57", "push", "di"),
            Insn(0x305, bytes.fromhex("8a46fe"), "mov",
                 "al, byte ptr [bp - 2]"),
            Insn(0x308, b"\x30\xe4", "xor", "ah, ah"),
            Insn(0x30A, bytes.fromhex("ba5100"), "mov", "dx, 0x51"),
            Insn(0x30D, bytes.fromhex("f7e2"), "mul", "dx"),
            Insn(0x30F, bytes.fromhex("8bf8"), "mov", "di, ax"),
            Insn(0x311, bytes.fromhex("8dbb51f9"), "lea",
                 "di, [bp + di - 0x6af]"),
            Insn(0x315, b"\x16", "push", "ss"),
            Insn(0x316, b"\x57", "push", "di"),
            Insn(0x317, bytes.fromhex("b85000"), "mov", "ax, 0x50"),
            Insn(0x31A, b"\x50", "push", "ax"),
            Insn(0x31B, b"\x9a\x29\x09\xae\x1b", "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x929)),
            Insn(0x320, b"\x9a\x00\x08\xae\x1b", "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x800)),
            Insn(0x325, b"\x9a\xf4\x04\xae\x1b", "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x4F4))]
    ctx = _SpanCtx(
        helpers, {2: ("F", "text")}, "", {}, (), (), (0x300,),
        {}, {}, {}, None, -1, 0x300, 0x32A, {}, {},
        frame_locals={0x65E: ("L65E", "array:1711:81:1"),
                      2: ("L2", "byte")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == ["  ReadLn(F, L65E[L2]);"]
    # A capacity that disagrees with the stride pools to BASM.
    body[12] = Insn(0x317, bytes.fromhex("b85100"), "mov", "ax, 0x51")
    shapes = _span_shapes(body, ctx)
    assert shapes is None or 0x300 not in shapes.flats


def test_sweep_frame_arrays_sizes_from_bounds():
    """Element arms plus the counter's compare bound size the array."""
    from tpdecomp.disasm import Insn
    from tpdecomp.unit_reconstruct import sweep_frame_arrays
    body = [Insn(0, bytes.fromhex("8a46fe"), "mov",
                 "al, byte ptr [bp - 2]"),
            Insn(3, b"\x30\xe4", "xor", "ah, ah"),
            Insn(5, bytes.fromhex("ba5100"), "mov", "dx, 0x51"),
            Insn(8, bytes.fromhex("f7e2"), "mul", "dx"),
            Insn(10, bytes.fromhex("8bf8"), "mov", "di, ax"),
            Insn(12, bytes.fromhex("8dbb51f9"), "lea",
                 "di, [bp + di - 0x6af]"),
            Insn(16, bytes.fromhex("807efe0f"), "cmp",
                 "byte ptr [bp - 2], 0xf"),
            Insn(20, bytes.fromhex("75a0"), "jne", "0x0",
                 branch_target=0)]
    assert sweep_frame_arrays(body, "S") == {(0x6AF, 0x51): 15}
    # Without the compare the arm alone proves no extent.
    assert sweep_frame_arrays(body[:-2], "S") == {}


def test_carve_frame_arrays_splits_pad():
    """A proved array replaces the tail of its pad cell.

    The folded displacement pins the element-1 base to the pad's
    far end; a 1-based array folds one stride out, so the pad
    ends at D - stride and the lower pad stays a pad. The total
    tiling is unchanged.
    """
    from tpdecomp.unit_reconstruct import _carve_frame_arrays
    decls = [("L1", "Byte", 4),
             ("Pad1", "array[0..1625] of Byte", 1626)]
    locals_map = {1: ("L1", "byte")}
    _carve_frame_arrays(decls, locals_map, {(0x6AF, 0x51): 15})
    assert decls == [("L1", "Byte", 4),
                     ("Pad1", "array[0..491] of Byte", 492),
                     ("L65E", "array[1..14] of string[80]", 1134)]
    assert locals_map[1630] == ("L65E", "array:1711:81:1")


def test_assign_names_file_and_literal():
    """An `Assign(F, name)` site commits (game 0D57:1A42 shape).

    Global Text file plus hoisted short-string name
    renders `Assign(F, 'tn.dat');`; unnameable files
    fail the span.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0x549: HelperShape("file_assign", 8, False, "")}
    body = [Insn(0x300, bytes.fromhex("bf0200"), "mov", "di, 2"),
            Insn(0x303, b"\x1e", "push", "ds"),
            Insn(0x304, b"\x57", "push", "di"),
            Insn(0x305, bytes.fromhex("bf4200"), "mov", "di, 0x42"),
            Insn(0x308, b"\x0e", "push", "cs"),
            Insn(0x309, b"\x57", "push", "di"),
            Insn(0x30A, b"\x9a\x49\x05\xae\x1b", "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x549))]
    record = {0x42: b"tn.dat"}
    ctx = _SpanCtx(
        helpers, {2: ("F", "text")}, "", record, (0x42,),
        ((0x40, 0x50),), (0x300,), {}, {}, {}, None, -1, 0x300,
        0x311, {}, {})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == ["  Assign(F, 'tn.dat');"]
    assert shapes.order == [0x42]


def test_str_repeat_closes_loop():
    """A backward-jump string compare renders `until` (game 0D57:5431).

    Frame-local string plus hoisted 1-char literal through
    the equality helper, closed by `jne` back to the loop
    top, renders `until L200 = '@';` and claims the
    literal; a forward close stays the if row's.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0xB5B: HelperShape("str_eq", 8, False, "")}
    body = [Insn(0x300, bytes.fromhex("50"), "push", "ax"),
            Insn(0x301, bytes.fromhex("8dbe00fe"), "lea",
                 "di, [bp - 0x200]"),
            Insn(0x305, bytes.fromhex("16"), "push", "ss"),
            Insn(0x306, bytes.fromhex("57"), "push", "di"),
            Insn(0x307, bytes.fromhex("bf4200"), "mov", "di, 0x42"),
            Insn(0x30A, bytes.fromhex("0e"), "push", "cs"),
            Insn(0x30B, bytes.fromhex("57"), "push", "di"),
            Insn(0x30C, bytes.fromhex("9a5b0bae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xB5B)),
            Insn(0x311, bytes.fromhex("75ed"), "jne", "0x300",
                 branch_target=0x300)]
    record = {0x42: b"@"}
    ctx = _SpanCtx(
        helpers, {}, "", record, (0x42,),
        ((0x40, 0x50),), (0x300,), {}, {}, {}, None, -1, 0x300,
        0x313, {}, {},
        frame_locals={0x200: ("L200", "string")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.repeats[0x301] == (
        0x300, 0x313, "  until L200 = '@';")
    assert shapes.order == [0x42]


def test_assign_local_call_shape():
    """`Assign(F, local)` file-arm shape (game 13ED:390B).

    A `lea` file arm plus the code-segment name arm and
    the far Assign core returns the frame depth with the
    name offset; near file arms, parameter displacements,
    and foreign cores decline.
    """
    from tpdecomp.disasm import Insn, assign_local_call
    from tpdecomp.helpers import HelperShape
    helpers = {0x549: HelperShape("file_assign", 8, False, "")}
    body = [Insn(0x300, bytes.fromhex("8dbefefe"), "lea",
                 "di, [bp - 0x102]"),
            Insn(0x304, bytes.fromhex("16"), "push", "ss"),
            Insn(0x305, bytes.fromhex("57"), "push", "di"),
            Insn(0x306, bytes.fromhex("bfe638"), "mov", "di, 0x38e6"),
            Insn(0x309, bytes.fromhex("0e"), "push", "cs"),
            Insn(0x30A, bytes.fromhex("57"), "push", "di"),
            Insn(0x30B, bytes.fromhex("9a4905ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x549))]
    got = assign_local_call(body, 0, helpers)
    assert got is not None
    assert got[:2] == (0x102, 0x38E6)
    near = [Insn(0x300, bytes.fromhex("bf0200"), "mov", "di, 2"),
            Insn(0x303, bytes.fromhex("1e"), "push", "ds"),
            Insn(0x304, bytes.fromhex("57"), "push", "di")] + body[3:]
    assert assign_local_call(near, 0, helpers) is None
    param = [Insn(0x300, bytes.fromhex("8d7606"), "lea",
                  "di, [bp + 6]"),
             Insn(0x303, bytes.fromhex("16"), "push", "ss"),
             Insn(0x304, bytes.fromhex("57"), "push", "di")] + body[3:]
    assert assign_local_call(param, 0, helpers) is None


def test_assign_local_renders_frame_text():
    """An `Assign(F, name)` site with a frame file commits.

    Frame Text plus hoisted short-string name renders
    `Assign(LF, 'book.dat');` through the frame local;
    string-kind depths fail the span.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0x549: HelperShape("file_assign", 8, False, "")}
    body = [Insn(0x300, bytes.fromhex("8dbefefe"), "lea",
                 "di, [bp - 0x102]"),
            Insn(0x304, bytes.fromhex("16"), "push", "ss"),
            Insn(0x305, bytes.fromhex("57"), "push", "di"),
            Insn(0x306, bytes.fromhex("bf4200"), "mov", "di, 0x42"),
            Insn(0x309, bytes.fromhex("0e"), "push", "cs"),
            Insn(0x30A, bytes.fromhex("57"), "push", "di"),
            Insn(0x30B, bytes.fromhex("9a4905ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x549))]
    record = {0x42: b"book.dat"}
    ctx = _SpanCtx(
        helpers, {}, "", record, (0x42,),
        ((0x40, 0x50),), (0x300,), {}, {}, {}, None, -1, 0x300,
        0x310, {}, {},
        frame_locals={0x102: ("LF", "text")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == ["  Assign(LF, 'book.dat');"]
    assert shapes.order == [0x42]


def test_carve_untyped_cells():
    """128-byte `file` cells carve with text-carve discipline.

    Even offsets with a clean 128-byte extent inside a
    covering run carve; odd offsets, overruns, and overlaps
    decline the run.
    """
    from tpdecomp.unit_reconstruct import (_carve_file_cells,
                                           _carve_untyped_cells)
    items = [("filler", 0x100, 0x200), ("bytes", 0x400, 0x100)]
    got = _carve_untyped_cells(items, {0x100, 0x180, 0x181, 0x300})
    assert ("file", 0x100, 128) in got
    assert ("file", 0x180, 128) in got
    assert all(off not in (0x181, 0x300)
               for _, off, _ in got)
    assert _carve_untyped_cells([("filler", 0x100, 0x200)],
                                {0x100, 0x140}) == \
        [("filler", 0x100, 0x200)]
    assert _carve_untyped_cells([("string", 0x100, 9)], {0x100}) == \
        [("string", 0x100, 9)]
    # Gapped cuts carve; only true overlaps decline the run.
    gapped = _carve_untyped_cells([("filler", 0x100, 0x300)],
                                  {0x100, 0x200})
    assert ("file", 0x100, 128) in gapped
    assert ("file", 0x200, 128) in gapped
    assert _carve_file_cells([("filler", 0x100, 0x400)],
                             {0x100, 0x140}) == \
        [("filler", 0x100, 0x400)]
    assert ("text", 0x100, 256) in _carve_file_cells(
        [("filler", 0x100, 0x500)], {0x100, 0x300})


def test_untyped_file_name():
    """`_untyped_file_name` resolves kind "file" only."""
    from types import SimpleNamespace
    from tpdecomp.unit_reconstruct import _untyped_file_name
    ctx = SimpleNamespace(frame_locals={128: ("L128", "file"),
                                        256: ("L256", "text")},
                          variables={0xC612: ("GC612", "file"),
                                     0xC92A: ("GC92A", "text")},
                          prefix="U_")
    assert _untyped_file_name(ctx, -128) == "L128"
    assert _untyped_file_name(ctx, 0xC612) == "U_GC612"
    assert _untyped_file_name(ctx, -256) is None
    assert _untyped_file_name(ctx, 0xC92A) is None
    assert _untyped_file_name(ctx, -64) is None
    assert _untyped_file_name(ctx, 0x100) is None


def test_reset_rewrite_sized_call_shape():
    """Sized `Reset(f, N)` / `Rewrite(f, N)` arm shape.

    Probe U1/U2/U5/U6 in probes/py/ufio_probe.py: the file
    arm, the record-size push (`push imm8/imm16` under G+,
    `mov ax, imm16 ; push ax` under G-), and the far
    untyped open core with no trailing check. Stock cores
    (unsized callees), relocated setups, and bare
    register pushes decline.
    """
    from tpdecomp.disasm import Insn, reset_rewrite_sized_call
    from tpdecomp.helpers import HelperShape
    helpers = {0xA15: HelperShape("file_open_reset_untyped", 6,
                                  True, ""),
               0x364: HelperShape("file_open_reset", 4, True, "")}
    arm = [Insn(0x300, bytes.fromhex("8dbe80ff"), "lea",
                "di, [bp - 0x80]"),
           Insn(0x304, bytes.fromhex("16"), "push", "ss"),
           Insn(0x305, bytes.fromhex("57"), "push", "di")]
    call = Insn(0x308, bytes.fromhex("9a150a341a"), "lcall", "x",
                reloc=True, far_call=(0x1A34, 0xA15))
    body = arm + [Insn(0x306, bytes.fromhex("6a01"), "push",
                       "push 1"), call]
    got = reset_rewrite_sized_call(body, 0, helpers)
    assert got is not None
    assert got[:3] == (-128, False, 1)
    wide = arm + [Insn(0x306, bytes.fromhex("680002"), "push",
                       "push 0x200"), call]
    assert reset_rewrite_sized_call(wide, 0, helpers)[:3] == \
        (-128, False, 512)
    narrow = arm + [Insn(0x306, bytes.fromhex("b80100"), "mov",
                         "mov ax, 1"),
                    Insn(0x309, bytes.fromhex("50"), "push",
                         "push ax"), call]
    assert reset_rewrite_sized_call(narrow, 0, helpers)[:3] == \
        (-128, False, 1)
    stock = dict(helpers)
    stock_call = Insn(0x308, bytes.fromhex("9a6403ae1b"), "lcall",
                      "x", reloc=True, far_call=(0x1BAE, 0x364))
    assert reset_rewrite_sized_call(
        arm + [body[3], stock_call], 0, stock) is None
    reloced = [Insn(0x306, bytes.fromhex("6a01"), "push", "push 1",
                    reloc=True)]
    assert reset_rewrite_sized_call(
        arm + reloced + [call], 0, helpers) is None
    reg = arm + [Insn(0x306, bytes.fromhex("50"), "push", "push ax"),
                 call]
    assert reset_rewrite_sized_call(reg, 0, helpers) is None


def test_sized_reset_renders_frame_file():
    """A sized `Reset(f, 1)` site with a frame file commits.

    Frame `file` plus push-immediate size renders
    `Reset(L128, 1);` wrapped in `{$I-}`/`{$I+}` (the unchecked
    core regenerates only with I/O checking off; units mix $I
    regions mid-procedure, so the directives wrap the statement).
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0xA15: HelperShape("file_open_reset_untyped", 6,
                                  True, "")}
    body = [Insn(0x300, bytes.fromhex("8dbe80ff"), "lea",
                 "di, [bp - 0x80]"),
            Insn(0x304, bytes.fromhex("16"), "push", "ss"),
            Insn(0x305, bytes.fromhex("57"), "push", "di"),
            Insn(0x306, bytes.fromhex("6a01"), "push", "push 1"),
            Insn(0x308, bytes.fromhex("9a150a341a"), "lcall", "x",
                 reloc=True, far_call=(0x1A34, 0xA15))]
    ctx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x300,), {}, {}, {}, None,
        -1, 0x300, 0x310, {}, {},
        frame_locals={128: ("L128", "file")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == ["  {$I-}", "  Reset(L128, 1);",
                                      "  {$I+}"]
    assert ctx.i_minus == [True]


def test_sized_reset_renders_bare_under_pure_header():
    """A sized `Reset(f, 1)` site renders bare when pure.

    With `io_bare` (the unit carries no io_check call, so the
    header `{$I-}` covers the whole unit) the statement renders
    bare while still recording its evidence.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0xA15: HelperShape("file_open_reset_untyped", 6,
                                  True, "")}
    body = [Insn(0x300, bytes.fromhex("8dbe80ff"), "lea",
                 "di, [bp - 0x80]"),
            Insn(0x304, bytes.fromhex("16"), "push", "ss"),
            Insn(0x305, bytes.fromhex("57"), "push", "di"),
            Insn(0x306, bytes.fromhex("6a01"), "push", "push 1"),
            Insn(0x308, bytes.fromhex("9a150a341a"), "lcall", "x",
                 reloc=True, far_call=(0x1A34, 0xA15))]
    ctx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x300,), {}, {}, {}, None,
        -1, 0x300, 0x310, {}, {},
        frame_locals={128: ("L128", "file")}, io_bare=True)
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == ["  Reset(L128, 1);"]
    assert ctx.i_minus == [True]


def test_untyped_close_renders_frame_file():
    """A `Close(f)` site with a frame file commits.

    Frame `file` plus the untyped close core renders
    `Close(L128);` wrapped in `{$I-}`/`{$I+}`; the checked Text
    spelling stays bare (ambient `{$I+}` regenerates it).
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0xA96: HelperShape("file_close_untyped", 4,
                                  True, "")}
    body = [Insn(0x300, bytes.fromhex("8dbe80ff"), "lea",
                 "di, [bp - 0x80]"),
            Insn(0x304, bytes.fromhex("16"), "push", "ss"),
            Insn(0x305, bytes.fromhex("57"), "push", "di"),
            Insn(0x306, bytes.fromhex("9a960a341a"), "lcall", "x",
                 reloc=True, far_call=(0x1A34, 0xA96))]
    ctx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x300,), {}, {}, {}, None,
        -1, 0x300, 0x310, {}, {},
        frame_locals={128: ("L128", "file")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == ["  {$I-}", "  Close(L128);",
                                      "  {$I+}"]
    assert ctx.i_minus == [True]
    checked_helpers = {
        0x3BE: HelperShape("file_close", 4, True, ""),
        0x291: HelperShape("io_check", 0, False, "")}
    checked = body[:3] + [
        Insn(0x306, bytes.fromhex("9abe03711c"), "lcall", "x",
             reloc=True, far_call=(0x1C71, 0x3BE)),
        Insn(0x30B, bytes.fromhex("9a9102711c"), "lcall", "x",
             reloc=True, far_call=(0x1C71, 0x291))]
    checked_ctx = _SpanCtx(
        checked_helpers, {}, "", {}, (), (), (0x300,), {}, {},
        {}, None, -1, 0x300, 0x312, {}, {},
        frame_locals={128: ("L128", "text")})
    checked_shapes = _span_shapes(checked, checked_ctx)
    assert checked_shapes is not None
    assert checked_shapes.flats[0x300][1] == ["  Close(L128);"]
    assert checked_ctx.i_minus == []


def test_untyped_assign_renders_frame_file():
    """An `Assign(f, name)` site with a frame file commits.

    Frame `file` plus hoisted short-string name renders
    `Assign(L128, 'x.dat');` through the untyped core and
    stays bare like its text twin (Assign carries no check
    in any spelling, so it records nothing).
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    body = [Insn(0x300, bytes.fromhex("8dbe80ff"), "lea",
                 "di, [bp - 0x80]"),
            Insn(0x304, bytes.fromhex("16"), "push", "ss"),
            Insn(0x305, bytes.fromhex("57"), "push", "di"),
            Insn(0x306, bytes.fromhex("bf4200"), "mov", "di, 0x42"),
            Insn(0x309, bytes.fromhex("0e"), "push", "cs"),
            Insn(0x30A, bytes.fromhex("57"), "push", "di"),
            Insn(0x30B, bytes.fromhex("9ada09341a"), "lcall", "x",
                 reloc=True, far_call=(0x1A34, 0x9DA))]
    record = {0x42: b"x.dat"}
    ctx = _SpanCtx(
        {0x9DA: HelperShape("file_assign_untyped", 8, False, "")},
        {}, "", record, (0x42,), ((0x40, 0x50),), (0x300,), {},
        {}, {}, None, -1, 0x300, 0x310, {}, {},
        frame_locals={128: ("L128", "file")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == ["  Assign(L128, 'x.dat');"]
    assert ctx.i_minus == []
    twin = body[:-1] + [
        Insn(0x30B, bytes.fromhex("9ae602ae1b"), "lcall", "x",
             reloc=True, far_call=(0x1BAE, 0x2E6))]
    twin_ctx = _SpanCtx(
        {0x2E6: HelperShape("file_assign", 8, False, "")},
        {}, "", record, (0x42,), ((0x40, 0x50),), (0x300,), {},
        {}, {}, None, -1, 0x300, 0x310, {}, {},
        frame_locals={128: ("L128", "text")})
    twin_shapes = _span_shapes(twin, twin_ctx)
    assert twin_shapes is not None
    assert twin_shapes.flats[0x300][1] == \
        ["  Assign(L128, 'x.dat');"]
    assert twin_ctx.i_minus == []


def test_seek_const_call_shape():
    """Const `Seek(f, N)` arm shape, high word first.

    Probe U1/U6/U7 in probes/py/ufio_probe.py: the file
    arm, two pushed words (push-immediate under G+,
    staged push-ax/push-dx under G-), and the far Seek
    core with no trailing check. Memory pushes (variable
    positions), foreign cores, and relocated setups
    decline.
    """
    from tpdecomp.disasm import Insn, seek_const_call
    from tpdecomp.helpers import HelperShape
    helpers = {0xB68: HelperShape("file_seek", 8, True, "")}
    arm = [Insn(0x300, bytes.fromhex("8dbe80ff"), "lea",
                "di, [bp - 0x80]"),
           Insn(0x304, bytes.fromhex("16"), "push", "ss"),
           Insn(0x305, bytes.fromhex("57"), "push", "di")]
    call = Insn(0x30A, bytes.fromhex("9a680b341a"), "lcall", "x",
                reloc=True, far_call=(0x1A34, 0xB68))
    body = arm + [Insn(0x306, bytes.fromhex("6a02"), "push",
                       "push 2"),
                  Insn(0x308, bytes.fromhex("6800f7"), "push",
                       "push 0xf700"), call]
    got = seek_const_call(body, 0, helpers)
    assert got is not None
    assert got[:2] == (-128, 194304)
    staged = arm + [Insn(0x306, bytes.fromhex("b80300"), "mov",
                         "mov ax, 3"),
                    Insn(0x309, bytes.fromhex("33d2"), "xor",
                         "xor dx, dx"),
                    Insn(0x30B, bytes.fromhex("52"), "push",
                         "push dx"),
                    Insn(0x30C, bytes.fromhex("50"), "push",
                         "push ax"), call]
    assert seek_const_call(staged, 0, helpers)[:2] == (-128, 3)
    mem = arm + [Insn(0x306, bytes.fromhex("ff361086"), "push",
                      "push word ptr [0x8610]"),
                 Insn(0x30A, bytes.fromhex("ff360e86"), "push",
                      "push word ptr [0x860e]"), call]
    assert seek_const_call(mem, 0, helpers) is None
    foreign = dict(helpers)
    foreign[0xB68] = HelperShape("file_block_read", 14, False, "")
    assert seek_const_call(body, 0, foreign) is None
    reloced = [Insn(0x306, bytes.fromhex("6a02"), "push", "push 2",
                    reloc=True)]
    assert seek_const_call(
        arm + reloced + body[4:], 0, helpers) is None


def test_seek_const_renders_frame_file():
    """A const `Seek(f, 3)` site with a frame file commits.

    Frame `file` plus a constant long renders
    `Seek(L128, 3);` wrapped in `{$I-}`/`{$I+}`; text files
    decline (Seek rejects Text at compile time).
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0xB68: HelperShape("file_seek", 8, True, "")}
    body = [Insn(0x300, bytes.fromhex("8dbe80ff"), "lea",
                 "di, [bp - 0x80]"),
            Insn(0x304, bytes.fromhex("16"), "push", "ss"),
            Insn(0x305, bytes.fromhex("57"), "push", "di"),
            Insn(0x306, bytes.fromhex("6a00"), "push", "push 0"),
            Insn(0x308, bytes.fromhex("6a03"), "push", "push 3"),
            Insn(0x30A, bytes.fromhex("9a680b341a"), "lcall", "x",
                 reloc=True, far_call=(0x1A34, 0xB68))]
    ctx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x300,), {}, {}, {}, None,
        -1, 0x300, 0x310, {}, {},
        frame_locals={128: ("L128", "file")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == ["  {$I-}", "  Seek(L128, 3);",
                                      "  {$I+}"]
    assert ctx.i_minus == [True]
    text_ctx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x300,), {}, {}, {}, None,
        -1, 0x300, 0x310, {}, {},
        frame_locals={128: ("L128", "text")})
    assert _span_shapes(body, text_ctx) is None


def test_block_transfer_call_shape():
    """BlockRead/BlockWrite arm shape with a constant count.

    Probes B1..B10 in probes/py/blockbuf_probe.py: the
    file arm, the buffer far pointer (global, frame,
    les-global, les-frame, absolute-Ptr, or Mem-dance),
    one count word (push-immediate under G+, `mov ax,
    imm16 ; push ax` under G-), the 3-form nil pair or a
    far result pointer, and the far block core. Variable
    counts, computed buffers, foreign cores, and
    relocated setups decline.
    """
    from tpdecomp.disasm import Insn, block_transfer_call
    from tpdecomp.helpers import HelperShape
    helpers = {0xB00: HelperShape("file_block_read", 14, False, ""),
               0xB07: HelperShape("file_block_write", 14, False, "")}
    arm = [Insn(0x300, bytes.fromhex("8dbe80ff"), "lea",
                "di, [bp - 0x80]"),
           Insn(0x304, bytes.fromhex("16"), "push", "ss"),
           Insn(0x305, bytes.fromhex("57"), "push", "di")]
    read = Insn(0x320, bytes.fromhex("9a000b341a"), "lcall", "x",
                reloc=True, far_call=(0x1A34, 0xB00))
    buf_global = [Insn(0x306, bytes.fromhex("bfda04"), "mov",
                       "di, 0x4da"),
                  Insn(0x309, bytes.fromhex("1e"), "push", "ds"),
                  Insn(0x30A, bytes.fromhex("57"), "push", "di")]
    count = [Insn(0x30B, bytes.fromhex("6800fa"), "push",
                  "push 0xfa00")]
    nil = [Insn(0x30E, bytes.fromhex("31c0"), "xor", "xor ax, ax"),
           Insn(0x310, bytes.fromhex("50"), "push", "push ax"),
           Insn(0x311, bytes.fromhex("50"), "push", "push ax")]
    got = block_transfer_call(arm + buf_global + count + nil + [read],
                              0, helpers)
    assert got is not None
    assert got[:7] == (-128, False, "global", 0x4DA, 64000,
                       None, None)
    buf_frame = [Insn(0x306, bytes.fromhex("8dbe78fc"), "lea",
                      "di, [bp - 0x388]"),
                 Insn(0x30A, bytes.fromhex("16"), "push", "ss"),
                 Insn(0x30B, bytes.fromhex("57"), "push", "di")]
    narrow = [Insn(0x30C, bytes.fromhex("6a12"), "push", "push 0x12")]
    result = [Insn(0x30E, bytes.fromhex("8d7efe"), "lea",
                   "di, [bp - 2]"),
              Insn(0x311, bytes.fromhex("16"), "push", "ss"),
              Insn(0x312, bytes.fromhex("57"), "push", "di")]
    write = Insn(0x320, bytes.fromhex("9a070b341a"), "lcall", "x",
                 reloc=True, far_call=(0x1A34, 0xB07))
    got = block_transfer_call(arm + buf_frame + narrow + result
                              + [write], 0, helpers)
    assert got is not None
    assert got[:7] == (-128, True, "frame", -904, 18,
                       "frame", -2)
    staged = [Insn(0x30C, bytes.fromhex("b86400"), "mov",
                   "mov ax, 100"),
              Insn(0x30F, bytes.fromhex("50"), "push", "push ax")]
    got = block_transfer_call(arm + buf_frame + staged + nil
                              + [read], 0, helpers)
    assert got is not None
    assert got[4] == 100
    buf_gles = [Insn(0x306, bytes.fromhex("c43e0ac6"), "les",
                     "di, [0xc60a]"),
                Insn(0x30A, bytes.fromhex("06"), "push", "es"),
                Insn(0x30B, bytes.fromhex("57"), "push", "di")]
    got = block_transfer_call(arm + buf_gles + count + nil
                              + [read], 0, helpers)
    assert got is not None
    assert got[2:4] == ("gles", 0xC60A)
    buf_fles = [Insn(0x306, bytes.fromhex("c4be7cff"), "les",
                     "di, [bp - 0x84]"),
                Insn(0x30A, bytes.fromhex("06"), "push", "es"),
                Insn(0x30B, bytes.fromhex("57"), "push", "di")]
    got = block_transfer_call(arm + buf_fles + count + nil
                              + [read], 0, helpers)
    assert got is not None
    assert got[2:4] == ("fles", -132)
    buf_abs = [Insn(0x306, bytes.fromhex("bf0000"), "mov",
                    "di, 0"),
               Insn(0x309, bytes.fromhex("b800a0"), "mov",
                    "mov ax, 0xa000"),
               Insn(0x30C, bytes.fromhex("50"), "push", "push ax"),
               Insn(0x30D, bytes.fromhex("57"), "push", "di")]
    got = block_transfer_call(arm + buf_abs + count + nil
                              + [read], 0, helpers)
    assert got is not None
    assert got[2:4] == ("abs", (0xA000, 0))
    buf_mem = [Insn(0x306, bytes.fromhex("b800a0"), "mov",
                    "mov ax, 0xa000"),
               Insn(0x309, bytes.fromhex("50"), "push", "push ax"),
               Insn(0x30A, bytes.fromhex("31ff"), "xor",
                    "xor di, di"),
               Insn(0x30C, bytes.fromhex("07"), "pop", "pop es"),
               Insn(0x30D, bytes.fromhex("06"), "push", "push es"),
               Insn(0x30E, bytes.fromhex("57"), "push", "di")]
    got = block_transfer_call(arm + buf_mem + count + nil
                              + [read], 0, helpers)
    assert got is not None
    assert got[2:4] == ("mem", (0xA000, 0))
    var_count = [Insn(0x30B, bytes.fromhex("a11086"), "mov",
                      "ax, [0x8610]"),
                 Insn(0x30E, bytes.fromhex("50"), "push",
                      "push ax")]
    assert block_transfer_call(arm + buf_global + var_count + nil
                               + [read], 0, helpers) is None
    computed = [Insn(0x306, bytes.fromhex("8bf8"), "mov",
                     "di, ax")]
    assert block_transfer_call(arm + computed + count + nil
                               + [read], 0, helpers) is None
    foreign = {0xB68: HelperShape("file_seek", 8, True, "")}
    seek = Insn(0x320, bytes.fromhex("9a680b341a"), "lcall", "x",
                reloc=True, far_call=(0x1A34, 0xB68))
    assert block_transfer_call(arm + buf_global + count + nil
                               + [seek], 0, foreign) is None
    reloced = [Insn(0x30B, bytes.fromhex("6800fa"), "push",
                    "push 0xfa00", reloc=True)]
    assert block_transfer_call(arm + buf_global + reloced + nil
                               + [read], 0, helpers) is None


def test_carve_buf_arrays():
    """Block-buffer arrays carve with file-carve discipline.

    Even offsets with an even in-range extent inside a
    covering run carve; odd offsets, odd or out-of-range
    extents, overruns, and overlaps decline the run.
    """
    from tpdecomp.unit_reconstruct import (_carve_buf_arrays,
                                           _carve_buf_pointers)
    items = [("filler", 0x400, 0x7000)]
    got = _carve_buf_arrays(items, {0x4DA: 25600, 0x4DB: 100,
                                    0x7300: 0x200, 0x6A00: 101,
                                    0x6C00: 65522, 0x6E00: 1})
    assert ("bytes", 0x4DA, 25600) in got
    carved_offs = {off for _, off, _ in got}
    assert not (carved_offs & {0x4DB, 0x7300, 0x6A00, 0x6C00,
                               0x6E00})
    assert _carve_buf_arrays([("filler", 0x100, 0x200)],
                             {0x100: 0x100, 0x140: 0x100}) == \
        [("filler", 0x100, 0x200)]
    assert _carve_buf_arrays([("string", 0x100, 9)],
                             {0x100: 8}) == [("string", 0x100, 9)]
    assert ("pointer", 0xC60A, 4) in _carve_buf_pointers(
        [("filler", 0xC000, 0x800)], {0xC60A, 0xC60B})
    assert _carve_buf_pointers([("filler", 0x100, 0x10)],
                               {0x100, 0x102}) == \
        [("filler", 0x100, 0x10)]


def test_blockrw_renders_frame_buf():
    """BlockRead/BlockWrite sites with declared bufs commit.

    Frame and global buffers, les dereferences, and the
    4-form result render through their declarations and
    wrap in `{$I-}`/`{$I+}` (the unchecked cores regenerate only
    with I/O checking off).
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0xB00: HelperShape("file_block_read", 14, False, ""),
               0xB07: HelperShape("file_block_write", 14,
                                  False, "")}
    arm = [Insn(0x300, bytes.fromhex("8dbe80ff"), "lea",
                "di, [bp - 0x80]"),
           Insn(0x304, bytes.fromhex("16"), "push", "ss"),
           Insn(0x305, bytes.fromhex("57"), "push", "di")]
    buf = [Insn(0x306, bytes.fromhex("8dbe78fc"), "lea",
                "di, [bp - 0x388]"),
           Insn(0x30A, bytes.fromhex("16"), "push", "ss"),
           Insn(0x30B, bytes.fromhex("57"), "push", "di")]
    def tail(call):
        return [
            Insn(0x30C, bytes.fromhex("680003"), "push",
                 "push 0x300"),
            Insn(0x30F, bytes.fromhex("31c0"), "xor",
                 "xor ax, ax"),
            Insn(0x311, bytes.fromhex("50"), "push", "push ax"),
            Insn(0x312, bytes.fromhex("50"), "push", "push ax"),
            call]
    read = Insn(0x313, bytes.fromhex("9a000b341a"), "lcall", "x",
                reloc=True, far_call=(0x1A34, 0xB00))
    ctx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x300,), {}, {}, {}, None,
        -1, 0x300, 0x320, {}, {},
        frame_locals={128: ("L128", "file"),
                      904: ("L904", "buf")})
    shapes = _span_shapes(arm + buf + tail(read), ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == ["  {$I-}",
                                      "  BlockRead(L128, L904, 768);",
                                      "  {$I+}"]
    assert ctx.i_minus == [True]
    glob = [Insn(0x306, bytes.fromhex("bfda04"), "mov",
                 "di, 0x4da"),
            Insn(0x309, bytes.fromhex("1e"), "push", "ds"),
            Insn(0x30A, bytes.fromhex("57"), "push", "di")]
    write = Insn(0x313, bytes.fromhex("9a070b341a"), "lcall", "x",
                 reloc=True, far_call=(0x1A34, 0xB07))
    getx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x300,), {}, {}, {}, None,
        -1, 0x300, 0x320, {}, {0x4DA: ("B04DA", 25600)},
        frame_locals={128: ("L128", "file")})
    shapes = _span_shapes(arm + glob + tail(write), getx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == \
        ["  {$I-}", "  BlockWrite(L128, B04DA, 768);", "  {$I+}"]
    fles = [Insn(0x306, bytes.fromhex("c4be7cff"), "les",
                 "di, [bp - 0x84]"),
            Insn(0x30A, bytes.fromhex("06"), "push", "es"),
            Insn(0x30B, bytes.fromhex("57"), "push", "di")]
    fourth = [Insn(0x30C, bytes.fromhex("6a64"), "push",
                   "push 100"),
              Insn(0x30E, bytes.fromhex("8d7efe"), "lea",
                   "di, [bp - 2]"),
              Insn(0x311, bytes.fromhex("16"), "push", "ss"),
              Insn(0x312, bytes.fromhex("57"), "push", "di"),
              read]
    resx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x300,), {}, {}, {}, None,
        -1, 0x300, 0x320, {}, {},
        frame_locals={128: ("L128", "file"),
                      132: ("L132", "pointer"),
                      2: ("L2", "word")})
    shapes = _span_shapes(arm + fles + fourth, resx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == \
        ["  {$I-}", "  BlockRead(L128, L132^, 100, L2);", "  {$I+}"]
    gles = [Insn(0x306, bytes.fromhex("c43e0ac6"), "les",
                 "di, [0xc60a]"),
            Insn(0x30A, bytes.fromhex("06"), "push", "es"),
            Insn(0x30B, bytes.fromhex("57"), "push", "di")]
    absx = _SpanCtx(
        helpers, {0xC60A: ("GC60A", "pointer")}, "", {}, (), (),
        (0x300,), {}, {}, {}, None, -1, 0x300, 0x320, {}, {},
        frame_locals={128: ("L128", "file")})
    shapes = _span_shapes(arm + gles + tail(read), absx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == \
        ["  {$I-}", "  BlockRead(L128, GC60A^, 768);", "  {$I+}"]


def test_blockrw_renders_abs_buf():
    """Absolute-buffer block sites commit without declarations.

    `Ptr(seg, off)^` and `Mem[seg:off]` buffers name no
    variable, so the rows resolve them outright; text
    files decline (block calls reject Text at compile
    time).
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0xB00: HelperShape("file_block_read", 14, False, "")}
    arm = [Insn(0x300, bytes.fromhex("8dbe80ff"), "lea",
                "di, [bp - 0x80]"),
           Insn(0x304, bytes.fromhex("16"), "push", "ss"),
           Insn(0x305, bytes.fromhex("57"), "push", "di")]
    buf = [Insn(0x306, bytes.fromhex("bf0000"), "mov", "di, 0"),
           Insn(0x309, bytes.fromhex("b800a0"), "mov",
                "mov ax, 0xa000"),
           Insn(0x30C, bytes.fromhex("50"), "push", "push ax"),
           Insn(0x30D, bytes.fromhex("57"), "push", "di")]
    tail = [Insn(0x30E, bytes.fromhex("6800fa"), "push",
                 "push 0xfa00"),
            Insn(0x311, bytes.fromhex("31c0"), "xor",
                 "xor ax, ax"),
            Insn(0x313, bytes.fromhex("50"), "push", "push ax"),
            Insn(0x314, bytes.fromhex("50"), "push", "push ax"),
            Insn(0x315, bytes.fromhex("9a000b341a"), "lcall", "x",
                 reloc=True, far_call=(0x1A34, 0xB00))]
    ctx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x300,), {}, {}, {}, None,
        -1, 0x300, 0x320, {}, {},
        frame_locals={128: ("L128", "file")})
    shapes = _span_shapes(arm + buf + tail, ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == ["  {$I-}",
                                      "  BlockRead(L128, Ptr($A000, 0)^, 64000);",
                                      "  {$I+}"]
    assert ctx.i_minus == [True]
    mem = [Insn(0x306, bytes.fromhex("b800a0"), "mov",
                "mov ax, 0xa000"),
           Insn(0x309, bytes.fromhex("50"), "push", "push ax"),
           Insn(0x30A, bytes.fromhex("31ff"), "xor",
                "xor di, di"),
           Insn(0x30C, bytes.fromhex("07"), "pop", "pop es"),
           Insn(0x30D, bytes.fromhex("06"), "push", "push es"),
           Insn(0x30E, bytes.fromhex("57"), "push", "di")]
    mem_ctx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x300,), {}, {}, {}, None,
        -1, 0x300, 0x320, {}, {},
        frame_locals={128: ("L128", "file")})
    shapes = _span_shapes(arm + mem + tail, mem_ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == \
        ["  {$I-}", "  BlockRead(L128, Mem[$A000:0], 64000);", "  {$I+}"]
    text_ctx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x300,), {}, {}, {}, None,
        -1, 0x300, 0x320, {}, {},
        frame_locals={128: ("L128", "text")})
    assert _span_shapes(arm + buf + tail, text_ctx) is None


def test_move_fillchar_call_shape():
    """Move/FillChar arm shapes with constant count and value.

    Probes M1..M4/F1..F5 in probes/py/movefill_probe.py:
    far-pointer buffers (global, frame, les-global,
    les-frame, absolute-Ptr), one count word
    (push-immediate under G+, `mov ax, imm16 ; push ax`
    under G-), one value byte for FillChar
    (push-immediate-byte under G+, `mov al, imm8 ; push
    ax` under G-), and the far core. Wide value
    spellings, computed buffers, foreign cores, and
    relocated setups decline.
    """
    from tpdecomp.disasm import Insn, fillchar_call, move_call
    from tpdecomp.helpers import HelperShape
    helpers = {0x1C80: HelperShape("move", 10, False, ""),
               0x1CA4: HelperShape("fill_char", 8, False, "")}
    src = [Insn(0x300, bytes.fromhex("c4be7cff"), "les",
                "di, [bp - 0x84]"),
           Insn(0x304, bytes.fromhex("06"), "push", "es"),
           Insn(0x305, bytes.fromhex("57"), "push", "di")]
    dst = [Insn(0x306, bytes.fromhex("bf0000"), "mov", "di, 0"),
           Insn(0x309, bytes.fromhex("b800a0"), "mov",
                "mov ax, 0xa000"),
           Insn(0x30C, bytes.fromhex("50"), "push", "push ax"),
           Insn(0x30D, bytes.fromhex("57"), "push", "di")]
    count = [Insn(0x30E, bytes.fromhex("6800fa"), "push",
                  "push 0xfa00")]
    call = Insn(0x311, bytes.fromhex("9a801c341a"), "lcall", "x",
                reloc=True, far_call=(0x1A34, 0x1C80))
    got = move_call(src + dst + count + [call], 0, helpers)
    assert got is not None
    assert got[:5] == ("fles", -132, "abs", (0xA000, 0), 64000)
    glob = [Insn(0x300, bytes.fromhex("bfda04"), "mov",
                 "di, 0x4da"),
            Insn(0x303, bytes.fromhex("1e"), "push", "ds"),
            Insn(0x304, bytes.fromhex("57"), "push", "di")]
    frame = [Insn(0x305, bytes.fromhex("8dbe78fc"), "lea",
                  "di, [bp - 0x388]"),
             Insn(0x309, bytes.fromhex("16"), "push", "ss"),
             Insn(0x30A, bytes.fromhex("57"), "push", "di")]
    staged = [Insn(0x30B, bytes.fromhex("b86400"), "mov",
                   "mov ax, 100"),
              Insn(0x30E, bytes.fromhex("50"), "push", "push ax")]
    got = move_call(glob + frame + staged + [call], 0, helpers)
    assert got is not None
    assert got[:5] == ("global", 0x4DA, "frame", -904, 100)
    gles = [Insn(0x300, bytes.fromhex("c43ebc03"), "les",
                 "di, [0x3bc]"),
            Insn(0x304, bytes.fromhex("06"), "push", "es"),
            Insn(0x305, bytes.fromhex("57"), "push", "di")]
    wide = [Insn(0x306, bytes.fromhex("68fc0f"), "push",
                 "push 0xffc")]
    value = [Insn(0x309, bytes.fromhex("6a80"), "push",
                  "push -0x80")]
    fill = Insn(0x30B, bytes.fromhex("9aa41c341a"), "lcall", "x",
                reloc=True, far_call=(0x1A34, 0x1CA4))
    got = fillchar_call(gles + wide + value + [fill], 0, helpers)
    assert got is not None
    assert got[:4] == ("gles", 0x3BC, 4092, 0x80)
    staged_value = [Insn(0x309, bytes.fromhex("b007"), "mov",
                         "mov al, 7"),
                    Insn(0x30B, bytes.fromhex("50"), "push",
                         "push ax")]
    got = fillchar_call(
        glob + staged + staged_value + [fill], 0, helpers)
    assert got is not None
    assert got[:4] == ("global", 0x4DA, 100, 7)
    wide_value = [Insn(0x309, bytes.fromhex("680007"), "push",
                       "push 7")]
    assert fillchar_call(
        glob + staged + wide_value + [fill], 0,
        helpers) is None
    computed = [Insn(0x300, bytes.fromhex("8bf8"), "mov",
                     "di, ax")]
    assert move_call(computed + dst + count + [call], 0,
                     helpers) is None
    foreign = {0xB00: HelperShape("file_block_read", 14, False,
                                  "")}
    block = Insn(0x311, bytes.fromhex("9a000b341a"), "lcall", "x",
                 reloc=True, far_call=(0x1A34, 0xB00))
    assert move_call(src + dst + count + [block], 0,
                     foreign) is None
    reloced = [Insn(0x30E, bytes.fromhex("6800fa"), "push",
                    "push 0xfa00", reloc=True)]
    assert move_call(src + dst + reloced + [call], 0,
                     helpers) is None


def test_move_fillchar_render_buffers():
    """Move/FillChar sites with declared buffers commit.

    les dereferences, absolute pointers, and global
    arrays render through their declarations with
    decimal counts and values; memory intrinsics stay bare.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0x1C80: HelperShape("move", 10, False, ""),
               0x1CA4: HelperShape("fill_char", 8, False, "")}
    src = [Insn(0x300, bytes.fromhex("c4be7cff"), "les",
                "di, [bp - 0x84]"),
           Insn(0x304, bytes.fromhex("06"), "push", "es"),
           Insn(0x305, bytes.fromhex("57"), "push", "di")]
    dst = [Insn(0x306, bytes.fromhex("bf0000"), "mov", "di, 0"),
           Insn(0x309, bytes.fromhex("b800a0"), "mov",
                "mov ax, 0xa000"),
           Insn(0x30C, bytes.fromhex("50"), "push", "push ax"),
           Insn(0x30D, bytes.fromhex("57"), "push", "di")]
    def tail(call):
        return [
            Insn(0x30E, bytes.fromhex("6800fa"), "push",
                 "push 0xfa00"), call]
    call = Insn(0x311, bytes.fromhex("9a801c341a"), "lcall", "x",
                reloc=True, far_call=(0x1A34, 0x1C80))
    ctx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x300,), {}, {}, {}, None,
        -1, 0x300, 0x320, {}, {},
        frame_locals={132: ("L132", "pointer")})
    shapes = _span_shapes(src + dst + tail(call), ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == \
        ["  Move(L132^, Ptr($A000, 0)^, 64000);"]
    assert ctx.i_minus == []
    gles = [Insn(0x300, bytes.fromhex("c43ebc03"), "les",
                 "di, [0x3bc]"),
            Insn(0x304, bytes.fromhex("06"), "push", "es"),
            Insn(0x305, bytes.fromhex("57"), "push", "di")]
    fill_tail = [
        Insn(0x306, bytes.fromhex("68fc0f"), "push",
             "push 0xffc"),
        Insn(0x309, bytes.fromhex("6a80"), "push", "push -0x80"),
        Insn(0x30B, bytes.fromhex("9aa41c341a"), "lcall", "x",
             reloc=True, far_call=(0x1A34, 0x1CA4))]
    getx = _SpanCtx(
        helpers, {0x3BC: ("G03BC", "pointer")}, "", {}, (), (),
        (0x300,), {}, {}, {}, None, -1, 0x300, 0x320, {}, {},
        frame_locals={})
    shapes = _span_shapes(gles + fill_tail, getx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == \
        ["  FillChar(G03BC^, 4092, 128);"]
    assert getx.i_minus == []


def test_ioresult_near_renders_own_call():
    """Near error calls render through their slot (probes IOR3/IOR4).

    The shared IOResult prefix plus a one-word near call
    to a recovered-parameter own span commits with the
    constant spelled from its slot (Boolean takes
    True/False); static-link pushes, cross-unit tails,
    and other arities decline.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0x4ED: HelperShape("ioresult", 0, False, "")}
    head = [Insn(0x300, bytes.fromhex("9aed04341a"), "lcall", "x",
                 reloc=True, far_call=(0x1A34, 0x4ED)),
            Insn(0x305, bytes.fromhex("09c0"), "or", "or ax, ax"),
            Insn(0x307, bytes.fromhex("7405"), "je", "je 0x30e",
                 branch_target=0x30E)]

    def run(push, call, slots):
        ctx = _SpanCtx(
            helpers, {}, "", {}, (), (), (0x300, 0x400),
            {0xBBB: {0x400: "P0400"}}, {}, {}, None, 0xBBB,
            0x300, 0x320, {}, {}, params=slots)
        return _span_shapes(head + [push, call], ctx)

    push = Insn(0x309, bytes.fromhex("6a01"), "push", "push 1")
    call = Insn(0x30B, bytes.fromhex("e8f20f"), "call", "0x400",
                branch_target=0x400)
    boolean = {0x400: (ParamSlot(6, 2, False, "Boolean", None),)}
    shapes = run(push, call, boolean)
    assert shapes is not None
    assert shapes.flats[0x300][1] == \
        ["  if IOResult <> 0 then P0400(True);"]
    word = {0x400: (ParamSlot(6, 2, False, "Word", None),)}
    shapes = run(push, call, word)
    assert shapes is not None
    assert shapes.flats[0x300][1] == \
        ["  if IOResult <> 0 then P0400(1);"]
    big = Insn(0x309, bytes.fromhex("6800fc"), "push",
               "push 0xfc00")
    call2 = Insn(0x30C, bytes.fromhex("e8f10f"), "call", "0x400",
                 branch_target=0x400)
    shapes = run(big, call2, word)
    assert shapes is not None
    assert shapes.flats[0x300][1] == \
        ["  if IOResult <> 0 then P0400(64512);"]
    assert run(big, call2, boolean).flats == {}
    link = Insn(0x309, bytes.fromhex("55"), "push", "push bp")
    assert run(link, call, boolean).flats == {}
    far = Insn(0x30B, bytes.fromhex("9a0000bbaa"), "lcall", "x",
               reloc=True, far_call=(0xAAA, 0x0))
    assert run(push, far, boolean).flats == {}
    two = {0x400: (ParamSlot(6, 2, False, "Word", None),
                   ParamSlot(8, 2, False, "Word", None))}
    assert run(push, call, two).flats == {}


def test_ioresult_zero_opens_cond():
    """`if IOResult = 0 then` opens a condition (probe IOR5).

    The read-and-clear call, `or ax, ax`, and the
    inverted short forward `jne` commit a condition over
    the join; near jumps and invalid targets decline.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0x4ED: HelperShape("ioresult", 0, False, "")}
    body = [Insn(0x300, bytes.fromhex("9aed04341a"), "lcall", "x",
                 reloc=True, far_call=(0x1A34, 0x4ED)),
            Insn(0x305, bytes.fromhex("09c0"), "or", "or ax, ax"),
            Insn(0x307, bytes.fromhex("756a"), "jne", "jne 0x373",
                 branch_target=0x373),
            Insn(0x309, bytes.fromhex("90"), "nop", "nop"),
            Insn(0x373, bytes.fromhex("90"), "nop", "nop")]
    ctx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x300,), {}, {}, {}, None,
        -1, 0x300, 0x380, {}, {})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.conds[0x300] == \
        (0x373, "  if IOResult = 0 then", 0x309)
    near = [Insn(0x300, bytes.fromhex("9aed04341a"), "lcall", "x",
                 reloc=True, far_call=(0x1A34, 0x4ED)),
            Insn(0x305, bytes.fromhex("09c0"), "or", "or ax, ax"),
            Insn(0x307, bytes.fromhex("0f85ff00"), "jne",
                 "jne 0x40a", branch_target=0x40A)]
    assert _span_shapes(near, ctx).conds == {}


def test_str_eq_repeat_closes_loop():
    """A backward-jump global compare renders `until` (game 0D57:17B6).

    Global string variable plus hoisted literal through
    the equality helper, closed by `jne` back to the loop
    top, renders `until S = 'x';` and claims the literal.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0xB5B: HelperShape("str_eq", 8, False, "")}
    body = [Insn(0x300, bytes.fromhex("50"), "push", "ax"),
            Insn(0x301, bytes.fromhex("bf5000"), "mov", "di, 0x50"),
            Insn(0x304, bytes.fromhex("1e"), "push", "ds"),
            Insn(0x305, bytes.fromhex("57"), "push", "di"),
            Insn(0x306, bytes.fromhex("bf4200"), "mov", "di, 0x42"),
            Insn(0x309, bytes.fromhex("0e"), "push", "cs"),
            Insn(0x30A, bytes.fromhex("57"), "push", "di"),
            Insn(0x30B, bytes.fromhex("9a5b0bae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xB5B)),
            Insn(0x310, bytes.fromhex("75ee"), "jne", "0x300",
                 branch_target=0x300)]
    record = {0x42: b"x"}
    ctx = _SpanCtx(
        helpers, {0x50: ("S", "string")}, "", record, (0x42,),
        ((0x40, 0x50),), (0x300,), {}, {}, {}, None, -1, 0x300,
        0x312, {}, {})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.repeats[0x301] == (
        0x300, 0x312, "  until S = 'x';")
    assert shapes.order == [0x42]


def test_chain_dead_slot_commits():
    """A chain temp in a dead named slot converts (game 17C6:2F05).

    The accumulator temp needs no scratch anonymity when
    nothing outside the chain observes it: a named slot
    with no outside references renders `LD := '*' + LD;`
    and claims the literal.
    """
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers, body, end = _chain_body()
    record = {0x42: b"*"}
    ctx = _SpanCtx(
        helpers, {}, "", record, (0x42,),
        ((0x40, 0x50),), (0x300,), {}, {}, {}, None, -1, 0x300,
        end, {}, {},
        frame_locals={0x300: ("LT", "string"),
                      0x200: ("LD", "string")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == ["  LD := '*' + LD;"]
    assert shapes.order == [0x42]


def test_chain_live_temp_declines():
    """A chain temp read back stays bytes.

    A trailing address-take of the accumulator slot
    observes the chain value as the variable's - the
    chain pools to BASM instead of converting. The failed
    row rolls its literal note back, so the run pools the
    record through a dead statement, isolating the row
    verdict from the literal bookkeeping.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers, body, end = _chain_body(
        extra=[Insn(0x32A, bytes.fromhex("8dbe00fd"), "lea",
                    "di, [bp - 0x300]"),
               Insn(0x32E, bytes.fromhex("16"), "push", "ss"),
               Insn(0x32F, bytes.fromhex("57"), "push", "di")])
    record = {0x42: b"*"}
    ctx = _SpanCtx(
        helpers, {0x50: ("S", "string")}, "", record, (0x42,),
        (), (0x300,), {}, {}, {}, None, -1, 0x300,
        end, {}, {},
        frame_locals={0x300: ("LT", "string"),
                      0x200: ("LD", "string")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert 0x300 not in shapes.flats
    assert shapes.order == []
    assert shapes.pool == ["  if False then S := '*';"]


def test_str_repeat_tolerates_forward_exit():
    """A repeat with a forward exit jump converts (game 0D57:1B92).

    A `jmp` past the until inside the loop body no longer
    vetoes the repeat: the goto rows own the transfer and
    the gates arbitrate the join. The until still claims
    its literal.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0xB5B: HelperShape("str_eq", 8, False, "")}
    body = [Insn(0x300, bytes.fromhex("50"), "push", "ax"),
            Insn(0x301, bytes.fromhex("eb1d"), "jmp", "0x320",
                 branch_target=0x320),
            Insn(0x303, bytes.fromhex("8dbe00fe"), "lea",
                 "di, [bp - 0x200]"),
            Insn(0x307, bytes.fromhex("16"), "push", "ss"),
            Insn(0x308, bytes.fromhex("57"), "push", "di"),
            Insn(0x309, bytes.fromhex("bf4200"), "mov", "di, 0x42"),
            Insn(0x30C, bytes.fromhex("0e"), "push", "cs"),
            Insn(0x30D, bytes.fromhex("57"), "push", "di"),
            Insn(0x30E, bytes.fromhex("9a5b0bae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xB5B)),
            Insn(0x313, bytes.fromhex("75eb"), "jne", "0x300",
                 branch_target=0x300),
            Insn(0x315, bytes.fromhex("50"), "push", "bx"),
            Insn(0x320, bytes.fromhex("53"), "push", "bx")]
    record = {0x42: b"@"}
    ctx = _SpanCtx(
        helpers, {}, "", record, (0x42,),
        ((0x40, 0x50),), (0x300,), {}, {}, {}, None, -1, 0x300,
        0x321, {}, {},
        frame_locals={0x200: ("L200", "string")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.repeats[0x303] == (
        0x300, 0x315, "  until L200 = '@';")
    assert shapes.order == [0x42]


def test_chain_conditional_entry_commits():
    """A chain opening at a conditional entry converts (game 0D57:4FD0).

    A branch from outside may land on the chain's first
    address (a then-block body: `jne` taken to the chain,
    `jmp` over it); landings past it still decline. The
    chain claims its literal.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers, body, end = _chain_body()
    entry = [Insn(0x2F0, bytes.fromhex("807e0600"), "cmp",
                  "byte ptr [bp + 6], 0"),
             Insn(0x2F4, bytes.fromhex("750a"), "jne", "0x300",
                  branch_target=0x300),
             Insn(0x2F6, bytes.fromhex("eb48"), "jmp", "0x340",
                  branch_target=0x340)]
    tail = [Insn(0x340, bytes.fromhex("50"), "push", "ax")]
    tend = 0x341
    record = {0x42: b"*"}
    ctx = _SpanCtx(
        helpers, {}, "", record, (0x42,),
        ((0x40, 0x50),), (0x2F0,), {}, {}, {}, None, -1, 0x2F0,
        tend, {}, {},
        frame_locals={0x300: ("LT", "string"),
                      0x200: ("LD", "string")})
    full = entry + body + tail
    shapes = _span_shapes(full, ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == ["  LD := '*' + LD;"]
    assert shapes.order == [0x42]


def test_param_call_names_const_arg():
    """A call with a const string argument renders (game 0D57:345B).

    Callee interfaces recovered unit-wide let caller rows
    spell arguments: a hoisted short-string constant
    through the manual-far shape renders `P0400('pomoc');`
    and claims the literal.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    body = [Insn(0x300, bytes.fromhex("bf4200"), "mov", "di, 0x42"),
            Insn(0x303, bytes.fromhex("0e"), "push", "cs"),
            Insn(0x304, bytes.fromhex("57"), "push", "di"),
            Insn(0x305, bytes.fromhex("0e"), "push", "cs"),
            Insn(0x306, bytes.fromhex("e8f70f"), "call", "0x400",
                 branch_target=0x400),
            Insn(0x309, bytes.fromhex("5d"), "pop", "bp")]
    record = {0x42: b"pomoc"}
    ctx = _SpanCtx(
        {}, {}, "", record, (0x42,),
        ((0x40, 0x50),), (0x300, 0x400), {0xD57: {0x400: "P0400"}},
        {0xD57: {0x400: "P0400"}}, {}, None, 0xD57, 0x300,
        0x30A, {}, {},
        params={0x400: (ParamSlot(6, 4, False, "string", None),)})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == ["  P0400('pomoc');"]
    assert shapes.order == [0x42]


def test_cdq_promotes_frame_integer():
    """`mov ax, [bp-N]` feeding `cdq` spells Integer (game 0D57:12CA).

    A word slot loaded into AX for a sign-extending
    `cdq` upgrades to Integer (probe W9 in
    probes/py/writelong_probe.py, like W5 globally);
    other loads and Byte slots stay put.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.unit_reconstruct import _partition_frame_locals
    body = [Insn(0x300, bytes.fromhex("8b8600fe"), "mov",
                 "ax, word ptr [bp - 0x200]"),
            Insn(0x304, bytes.fromhex("99"), "cdq", ""),
            Insn(0x305, bytes.fromhex("8b9efdff"), "mov",
                 "bx, word ptr [bp - 0x203]"),
            Insn(0x309, bytes.fromhex("99"), "cdq", "")]
    decls, locals_map = _partition_frame_locals(body, 0x300, 0)
    assert locals_map[0x200] == ("L512", "integer")
    assert locals_map[0x203] == ("L515", "word")


def test_frame_long_group_shape():
    """Frame-long Write groups parse (game 0D57:12CA).

    `mov ax, [bp-N]` plus the `cdq` tail and the far
    WriteLong core returns the frame depth with its
    width; absolute loads stay the global shape.
    """
    from tpdecomp.disasm import Insn, write_stmt
    from tpdecomp.helpers import HelperShape
    helpers = {0x9EC: HelperShape("text_write_long", 8, False, ""),
               0x840: HelperShape("text_writeln", 6, False, ""),
               0x4F4: HelperShape("io_check", 0, False, "")}
    body = [Insn(0x300, bytes.fromhex("bf0200"), "mov", "di, 2"),
            Insn(0x303, bytes.fromhex("1e"), "push", "ds"),
            Insn(0x304, bytes.fromhex("57"), "push", "di"),
            Insn(0x305, bytes.fromhex("8b86e6f9"), "mov",
                 "ax, word ptr [bp - 0x61a]"),
            Insn(0x304, bytes.fromhex("99"), "cdq", ""),
            Insn(0x305, bytes.fromhex("52"), "push", "dx"),
            Insn(0x306, bytes.fromhex("50"), "push", "ax"),
            Insn(0x307, bytes.fromhex("31c0"), "xor", "ax, ax"),
            Insn(0x309, bytes.fromhex("50"), "push", "ax"),
            Insn(0x30A, bytes.fromhex("9aec09ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x9EC)),
            Insn(0x30F, bytes.fromhex("9a4008ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x840)),
            Insn(0x314, bytes.fromhex("9af404ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x4F4))]
    got = write_stmt(body, 0, helpers)
    assert got is not None
    assert got[1] == (("llocal", 0x61A, 0),)


def test_frame_long_renders_integer():
    """A Write over a frame Integer renders (game 0D57:12CA).

    A `text_write_long` group on a declared frame Integer
    renders the local name; Word locals decline.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0x964: HelperShape("text_write_str", 10, False, ""),
               0x9EC: HelperShape("text_write_long", 8, False, ""),
               0x840: HelperShape("text_writeln", 6, False, ""),
               0x4F4: HelperShape("io_check", 0, False, "")}
    body = [Insn(0x300, bytes.fromhex("bf0200"), "mov", "di, 2"),
            Insn(0x303, bytes.fromhex("1e"), "push", "ds"),
            Insn(0x304, bytes.fromhex("57"), "push", "di"),
            Insn(0x305, bytes.fromhex("bf4200"), "mov", "di, 0x42"),
            Insn(0x308, bytes.fromhex("0e"), "push", "cs"),
            Insn(0x309, bytes.fromhex("57"), "push", "di"),
            Insn(0x30A, bytes.fromhex("31c0"), "xor", "ax, ax"),
            Insn(0x30C, bytes.fromhex("50"), "push", "ax"),
            Insn(0x30D, bytes.fromhex("9a6409ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x964)),
            Insn(0x312, bytes.fromhex("8b8600fe"), "mov",
                 "ax, word ptr [bp - 0x200]"),
            Insn(0x316, bytes.fromhex("99"), "cdq", ""),
            Insn(0x317, bytes.fromhex("52"), "push", "dx"),
            Insn(0x318, bytes.fromhex("50"), "push", "ax"),
            Insn(0x319, bytes.fromhex("31c0"), "xor", "ax, ax"),
            Insn(0x31B, bytes.fromhex("50"), "push", "ax"),
            Insn(0x31C, bytes.fromhex("9aec09ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x9EC)),
            Insn(0x321, bytes.fromhex("9a4008ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x840)),
            Insn(0x326, bytes.fromhex("9af404ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x4F4))]
    record = {0x42: b"s"}
    ctx = _SpanCtx(
        helpers, {2: ("F", "text")}, "", record, (0x42,),
        ((0x40, 0x50),), (0x300,), {}, {}, {}, None, -1, 0x300,
        0x32B, {}, {},
        frame_locals={0x200: ("L512", "integer")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == [
        "  WriteLn(F, 's', L512);"]
    assert shapes.order == [0x42]


def test_frame_word_arg_parses():
    """Frame-word call arguments parse (game 0D57:3E44, probe A1).

    A self-contained `push word [bp+-N]` counts as a word
    argument like the absolute form; bare register pushes
    still decline.
    """
    from tpdecomp.disasm import Insn, call_with_args
    body = [Insn(0x300, bytes.fromhex("8dbefeff"), "lea",
                 "di, [bp - 0x102]"),
            Insn(0x304, bytes.fromhex("16"), "push", "ss"),
            Insn(0x305, bytes.fromhex("57"), "push", "di"),
            Insn(0x306, bytes.fromhex("ff7608"), "push",
                 "word ptr [bp + 8]"),
            Insn(0x309, bytes.fromhex("0e"), "push", "cs"),
            Insn(0x30A, bytes.fromhex("e8f500"), "call", "0x400",
                 branch_target=0x400)]
    got = call_with_args(body, 0, {0x400}, {0x400: 6}, 0xD57)
    assert got is not None
    assert got[0] == 0x400
    assert got[1] == [("far", 2, 0), ("word", 1, 3)]
    bare = [Insn(0x300, bytes.fromhex("50"), "push", "ax"),
            Insn(0x301, bytes.fromhex("e8f500"), "call", "0x400",
                 branch_target=0x400)]
    assert call_with_args(bare, 0, {0x400}, {0x400: 2}, 0xD57) is None


def test_frame_word_arg_names():
    """Frame-word arguments name caller slots and locals.

    `[bp+N]` renders through the caller span's own
    parameter slots, `[bp-N]` through word/integer/byte
    frame locals; unknown offsets decline.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _param_arg_text
    param = [Insn(0, bytes.fromhex("ff7608"), "push",
                  "word ptr [bp + 8]")]
    slot = ParamSlot(8, 2, False, "Word", None)
    own = (ParamSlot(8, 2, False, "Word", None),)
    assert _param_arg_text(param, 0, slot, {}, {}, "", [],
                           {}, own) == "A0"
    assert _param_arg_text(param, 0, slot, {}, {}, "", [],
                           {}) is None
    local = [Insn(0, bytes.fromhex("ff76fe"), "push",
                  "word ptr [bp - 2]")]
    assert _param_arg_text(local, 0, slot, {}, {}, "", [],
                           {2: ("W", "word")}) == "W"
    assert _param_arg_text(local, 0, slot, {}, {}, "", [],
                           {2: ("S", "string")}) is None


def test_byte_slot_arg_casts_wide_cells():
    """A low-byte cell load spells a Byte slot, casting down.

    Probes PCA1/PCA1B/PCA1C pin `mov al, [cell]; push
    ax` with no AH cleaning (global Integer cell, global
    Byte cell, frame Word local): Byte cells name bare,
    word/integer cells through `Byte()`. Any other slot
    would read the garbage high byte, so only Byte spells;
    high-byte registers never do.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _param_arg_text
    slot = ParamSlot(6, 2, False, "Byte", None)
    push = Insn(3, bytes.fromhex("50"), "push", "ax")
    wide = [Insn(0, bytes.fromhex("a07c58"), "mov",
                 "al, byte ptr [0x587c]"),
            push]
    assert _param_arg_text(wide, 0, slot, {0x587C: ("G587C", "integer")},
                           {}, "", []) == "Byte(G587C)"
    assert _param_arg_text(wide, 0, slot, {0x587C: ("B587C", "byte")},
                           {}, "", []) == "B587C"
    assert _param_arg_text(wide, 0, slot, {}, {}, "", []) is None
    narrow = [Insn(0, bytes.fromhex("8a86a6f4"), "mov",
                   "al, byte ptr [bp - 0xb5a]"),
              push]
    assert _param_arg_text(narrow, 0, slot, {}, {}, "", [],
                           {0xB5A: ("L2906", "word")}) == "Byte(L2906)"
    assert _param_arg_text(narrow, 0, slot, {}, {}, "", [],
                           {0xB5A: ("L2906", "string")}) is None
    word = ParamSlot(6, 2, False, "Word", None)
    assert _param_arg_text(wide, 0, word, {0x587C: ("G587C", "integer")},
                           {}, "", []) is None
    high = [Insn(0, bytes.fromhex("8a260001"), "mov",
                 "ah, byte ptr [0x100]"),
            push]
    assert _param_arg_text(high, 0, slot, {0x100: ("B", "byte")},
                           {}, "", []) is None


def test_body_string_call_matches_global_run():
    """A main-body far-pointer run spells a global string call.

    Probe PCA2 pins `mov di, imm ; push ds ; push di ;
    call` for a value-string actual: the row matches the
    exact bytes (BF/1E/57) adjacent in the body and in the
    emitted tail, names the string-kind global, and reports
    the lines to consume. Labels on the run, non-string
    cells, other mov forms, address gaps, and non-line tail
    content all decline.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.reconstruct import _body_string_call
    mov = Insn(0, bytes.fromhex("bf7c02"), "mov", "di, 0x27c")
    seg = Insn(3, bytes.fromhex("1e"), "push", "ds")
    off = Insn(4, bytes.fromhex("57"), "push", "di")
    call = Insn(5, bytes.fromhex("e80000"), "call", "0x8",
                branch_target=0x8)
    body = [mov, seg, off, call]
    items = [_Line("    mov di, 27Ch", nbytes=3, insn=mov),
             _Line("    push ds", nbytes=1, insn=seg),
             _Line("    push di", nbytes=1, insn=off)]
    variables = {0x27C: ("G027C", "string")}
    assert _body_string_call(body, 3, variables, {},
                             list(items)) == (3, "G027C", 0, 8)
    assert _body_string_call(body, 3, variables, {0: "@L"},
                             list(items)) is None
    assert _body_string_call(body, 3, {0x27C: ("W", "word")}, {},
                             list(items)) is None
    db_tail = [_Line("    db 0BFh", nbytes=1),
               _Line("    push ds", nbytes=1, insn=seg),
               _Line("    push di", nbytes=1, insn=off)]
    assert _body_string_call(body, 3, variables, {},
                             db_tail) is None
    wide = Insn(0, bytes.fromhex("c7057c02"), "mov",
                "word ptr [di], 0x27c")
    assert _body_string_call([wide, seg, off, call], 3, variables,
                             {}, list(items)) is None
    gapped = Insn(6, bytes.fromhex("e80000"), "call", "0x9",
                   branch_target=0x9)
    assert _body_string_call([mov, seg, off, gapped], 3, variables,
                             {}, list(items)) is None
    assert _body_string_call(body, 2, variables, {},
                             list(items)) is None


def test_param_temp_arg_names_parameter():
    """A temp-depth lea spells its value-string parameter.

    Probe PCA3B pins `P1F(P, P)` lowering to the double
    lea-push of the callee-side temp copy's address: when
    no frame local owns the depth, a recognized parameter
    temp (see attempt_param_copy) names the parameter for
    value and `var` string slots alike. A declared local
    wins over a temp at the same depth; unknown depths
    decline.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _param_arg_text
    arm = [Insn(0, bytes.fromhex("8dbe00ff"), "lea",
                "di, [bp - 0x100]"),
           Insn(4, bytes.fromhex("16"), "push", "ss"),
           Insn(5, bytes.fromhex("57"), "push", "di")]
    value = ParamSlot(8, 4, False, "string", None)
    var = ParamSlot(12, 4, True, "string", None)
    assert _param_arg_text(arm, 0, value, {}, {}, "", [],
                           {}, (), param_temps={256: "A0"}) == "A0"
    assert _param_arg_text(arm, 0, var, {}, {}, "", [],
                           {}, (), param_temps={256: "A0"}) == "A0"
    assert _param_arg_text(arm, 0, value, {}, {}, "", [],
                           {256: ("L256", "string")}, (),
                           param_temps={256: "A0"}) == "L256"
    assert _param_arg_text(arm, 0, value, {}, {}, "", [],
                           {}, ()) is None


def test_word_table_store_covers_value_and_zero():
    """Word table stores name counter and value through the layout.

    Probes STORE1/ZERO1 pin the shape: a frame word load
    ahead of a direct word index plus the indexed store
    renders `G[W] := V`, while a widened byte index plus
    xor-zero renders `G[B] := 0` (a leading counter inc
    stays out: loop head-jumps land past it). Missing
    layouts, non-table bases, and kind/shape mismatches
    decline.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.unit_reconstruct import _span_shapes
    value = [Insn(0x100, bytes.fromhex("8b86fcf9"), "mov",
                  "ax, word ptr [bp - 0x604]"),
             Insn(0x104, bytes.fromhex("8bbefef9"), "mov",
                  "di, word ptr [bp - 0x602]"),
             Insn(0x108, bytes.fromhex("d1e7"), "shl", "di, 1"),
             Insn(0x10A, bytes.fromhex("89853237"), "mov",
                  "word ptr [di + 0x3732], ax")]
    shapes = _span_shapes(value, _word_table_ctx())
    assert shapes is not None
    assert shapes.flats[0x100][1] == ["  G3732[L1538] := L1540;"]
    zero = [Insn(0x100, bytes.fromhex("8a86fffe"), "mov",
                 "al, byte ptr [bp - 0x101]"),
            Insn(0x104, bytes.fromhex("30e4"), "xor", "ah, ah"),
            Insn(0x106, bytes.fromhex("8bf8"), "mov", "di, ax"),
            Insn(0x108, bytes.fromhex("d1e7"), "shl", "di, 1"),
            Insn(0x10A, bytes.fromhex("31c0"), "xor", "ax, ax"),
            Insn(0x10C, bytes.fromhex("89853237"), "mov",
                 "word ptr [di + 0x3732], ax")]
    shapes = _span_shapes(zero, _word_table_ctx())
    assert shapes is not None
    assert shapes.flats[0x100][1] == ["  G3732[L257] := 0;"]
    shapes = _span_shapes(value, _word_table_ctx(
        {1538: ("L1538", "byte"), 1540: ("L1540", "word")}))
    assert shapes is None or 0x100 not in shapes.flats


def test_word_table_read_names_counter_and_dest():
    """Word table reads name counter and dest through the layout.

    Probe RMW1 pins the shape: a direct word index plus
    the indexed load into a frame word renders `L4 :=
    G[W]`. Missing layouts, non-table bases, and
    kind/shape mismatches decline.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.unit_reconstruct import _span_shapes
    body = [Insn(0x100, bytes.fromhex("8b7efe"), "mov",
                 "di, word ptr [bp - 2]"),
            Insn(0x103, bytes.fromhex("d1e7"), "shl", "di, 1"),
            Insn(0x105, bytes.fromhex("8b853237"), "mov",
                 "ax, word ptr [di + 0x3732]"),
            Insn(0x109, bytes.fromhex("8946fc"), "mov",
                 "word ptr [bp - 4], ax")]
    ctx = _word_table_ctx({2: ("L2", "word"), 4: ("L4", "word")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x100][1] == ["  L4 := G3732[L2];"]
    shapes = _span_shapes(body, _word_table_ctx(
        {2: ("L2", "byte"), 4: ("L4", "word")}))
    assert shapes is None or 0x100 not in shapes.flats


def test_word_table_sub_reads_and_writes():
    """A table read-modify-write names counter, base, and param.

    Probe RMW1 pins the shape: a byte parameter widened
    into dx, the indexed element read into ax, `sub ax,
    dx`, the index recomputed, the indexed store renders
    `G[W] := G[W] - A0`. Split counters or bases decline.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _span_shapes
    body = [Insn(0x100, bytes.fromhex("8a4606"), "mov",
                 "al, byte ptr [bp + 6]"),
            Insn(0x103, bytes.fromhex("30e4"), "xor", "ah, ah"),
            Insn(0x105, bytes.fromhex("8bd0"), "mov", "dx, ax"),
            Insn(0x107, bytes.fromhex("8b7efe"), "mov",
                 "di, word ptr [bp - 2]"),
            Insn(0x10A, bytes.fromhex("d1e7"), "shl", "di, 1"),
            Insn(0x10C, bytes.fromhex("8b853237"), "mov",
                 "ax, word ptr [di + 0x3732]"),
            Insn(0x110, bytes.fromhex("2bc2"), "sub", "ax, dx"),
            Insn(0x112, bytes.fromhex("8b7efe"), "mov",
                 "di, word ptr [bp - 2]"),
            Insn(0x115, bytes.fromhex("d1e7"), "shl", "di, 1"),
            Insn(0x117, bytes.fromhex("89853237"), "mov",
                 "word ptr [di + 0x3732], ax")]
    slots = (ParamSlot(6, 2, False, "Byte", None),)
    ctx = _word_table_ctx({2: ("L2", "word")}, slots)
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x100][1] == ["  G3732[L2] := G3732[L2] - A0;"]
    shapes = _span_shapes(body, _word_table_ctx(
        {2: ("L2", "word")}))
    assert shapes is None or 0x100 not in shapes.flats


def test_word_table_goto_renders_break_jump():
    """An indexed table compare-then-goto names the condition.

    Probes IFBREAK1/GOTO1 pin the shape: a direct word
    index plus `cmp [di+disp], 0`, jne-over, jmp-out
    renders `if G[W] = 0 then goto L` (a Break-out reads
    as its goto - same bytes). Split pairs, unknown
    targets, and signedness mismatches decline.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.unit_reconstruct import _span_shapes
    body = [Insn(0x100, bytes.fromhex("8b7efe"), "mov",
                 "di, word ptr [bp - 2]"),
            Insn(0x103, bytes.fromhex("d1e7"), "shl", "di, 1"),
            Insn(0x105, bytes.fromhex("83bd323700"), "cmp",
                 "word ptr [di + 0x3732], 0"),
            Insn(0x10A, bytes.fromhex("7502"), "jne", "0x10e",
                 branch_target=0x10E),
            Insn(0x10C, bytes.fromhex("eb02"), "jmp", "0x110",
                 branch_target=0x110),
            Insn(0x110, bytes.fromhex("8b86fcf9"), "mov",
                 "ax, word ptr [bp - 0x604]"),
            Insn(0x114, bytes.fromhex("8bbefef9"), "mov",
                 "di, word ptr [bp - 0x602]"),
            Insn(0x118, bytes.fromhex("d1e7"), "shl", "di, 1"),
            Insn(0x11A, bytes.fromhex("89853237"), "mov",
                 "word ptr [di + 0x3732], ax")]
    ctx = _word_table_ctx({2: ("L2", "word"),
                           1538: ("L1538", "word"),
                           1540: ("L1540", "word")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.gotos[0x100][:2] == (
        0x110, "  if G3732[L2] = 0 then goto L0110;")
    shapes = _span_shapes(body, _word_table_ctx(
        {2: ("L2", "byte"), 1538: ("L1538", "word"),
         1540: ("L1540", "word")}))
    assert shapes is None or 0x100 not in shapes.gotos


def test_word_table_if_commits_short_join():
    """An indexed table short-if names the condition.

    The jcc-direct-to-join shape (probe WHILE1's exit)
    renders `if G[W] < 0 then` with the body committing
    after it. Split headers and unknown joins decline.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.unit_reconstruct import _span_shapes
    body = [Insn(0x100, bytes.fromhex("8b7efe"), "mov",
                 "di, word ptr [bp - 2]"),
            Insn(0x103, bytes.fromhex("d1e7"), "shl", "di, 1"),
            Insn(0x105, bytes.fromhex("83bd323700"), "cmp",
                 "word ptr [di + 0x3732], 0"),
            Insn(0x10A, bytes.fromhex("7d0e"), "jge", "0x11a",
                 branch_target=0x11A),
            Insn(0x10C, bytes.fromhex("8b86fcf9"), "mov",
                 "ax, word ptr [bp - 0x604]"),
            Insn(0x110, bytes.fromhex("8bbefef9"), "mov",
                 "di, word ptr [bp - 0x602]"),
            Insn(0x114, bytes.fromhex("d1e7"), "shl", "di, 1"),
            Insn(0x116, bytes.fromhex("89853237"), "mov",
                 "word ptr [di + 0x3732], ax"),
            Insn(0x11A, bytes.fromhex("90"), "nop", "")]
    ctx = _word_table_ctx({2: ("L2", "word"),
                           1538: ("L1538", "word"),
                           1540: ("L1540", "word")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.conds[0x100][:2] == (
        0x11A, "  if G3732[L2] < 0 then")


def test_byte_table_store_covers_imm():
    """Byte table imm stores name counter and value via the layout.

    Probes BSTOREI/BSTOREZ pin the shape: a direct word
    index or widened byte index with no shift plus the
    indexed imm store renders `G[I] := v`. Missing
    layouts and kind/shape mismatches decline.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.unit_reconstruct import _span_shapes
    body = [Insn(0x100, bytes.fromhex("8bbefef9"), "mov",
                 "di, word ptr [bp - 0x602]"),
            Insn(0x104, bytes.fromhex("c685ad3701"), "mov",
                 "byte ptr [di + 0x37ad], 1")]
    shapes = _span_shapes(body, _byte_table_ctx())
    assert shapes is not None
    assert shapes.flats[0x100][1] == ["  G37AD[L1538] := 1;"]
    shapes = _span_shapes(body, _byte_table_ctx(
        {1538: ("L1538", "byte")}))
    assert shapes is None or 0x100 not in shapes.flats


def test_byte_table_goto_renders_break_jump():
    """An indexed byte compare-then-goto names the condition.

    Probes BCMPB/BCMPW pin the shape: a widened byte
    index plus `cmp byte [di+disp], 0`, jne-over, jmp-out
    renders `if G[I] = 0 then goto L`. Signed jumps and
    kind/shape mismatches decline.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.unit_reconstruct import _span_shapes
    body = [Insn(0x100, bytes.fromhex("8a46ff"), "mov",
                 "al, byte ptr [bp - 1]"),
            Insn(0x103, bytes.fromhex("30e4"), "xor", "ah, ah"),
            Insn(0x105, bytes.fromhex("8bf8"), "mov", "di, ax"),
            Insn(0x107, bytes.fromhex("80bdad3700"), "cmp",
                 "byte ptr [di + 0x37ad], 0"),
            Insn(0x10C, bytes.fromhex("7502"), "jne", "0x110",
                 branch_target=0x110),
            Insn(0x10E, bytes.fromhex("eb01"), "jmp", "0x111",
                 branch_target=0x111),
            Insn(0x110, bytes.fromhex("90"), "nop", ""),
            Insn(0x111, bytes.fromhex("8bbefef9"), "mov",
                 "di, word ptr [bp - 0x602]"),
            Insn(0x115, bytes.fromhex("c685ad3701"), "mov",
                 "byte ptr [di + 0x37ad], 1")]
    shapes = _span_shapes(body, _byte_table_ctx())
    assert shapes is not None
    assert shapes.gotos[0x100][:2] == (
        0x111, "  if G37AD[L1] = 0 then goto L0111;")


def test_byte_table_if_commits_short_join():
    """An indexed byte short-if names the condition.

    The jcc-direct-to-join shape renders `if G[W] <> 0
    then` with the body committing after it. Signed
    jumps and split headers decline.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.unit_reconstruct import _span_shapes
    body = [Insn(0x100, bytes.fromhex("8b7efe"), "mov",
                 "di, word ptr [bp - 2]"),
            Insn(0x103, bytes.fromhex("80bdad3700"), "cmp",
                 "byte ptr [di + 0x37ad], 0"),
            Insn(0x108, bytes.fromhex("740c"), "je", "0x116",
                 branch_target=0x116),
            Insn(0x10A, bytes.fromhex("8bbefef9"), "mov",
                 "di, word ptr [bp - 0x602]"),
            Insn(0x10E, bytes.fromhex("c685ad3701"), "mov",
                 "byte ptr [di + 0x37ad], 1"),
            Insn(0x116, bytes.fromhex("90"), "nop", "")]
    shapes = _span_shapes(body, _byte_table_ctx())
    assert shapes is not None
    assert shapes.conds[0x100][:2] == (
        0x116, "  if G37AD[L2] <> 0 then")


def test_calldef_opens_chain():
    """A string-function call opens a chain (game 0D57:3E3E).

    A frame-temp result arm plus argument pushes plus the
    call returns the temp, the target, and the argument
    shapes when the pushed total covers the callee pops
    plus the result pointer; other callees decline.
    """
    from tpdecomp.disasm import Insn, str_expr_calldef
    body = [Insn(0x300, bytes.fromhex("8dbe00fd"), "lea",
                 "di, [bp - 0x300]"),
            Insn(0x304, bytes.fromhex("16"), "push", "ss"),
            Insn(0x305, bytes.fromhex("57"), "push", "di"),
            Insn(0x306, bytes.fromhex("b80700"), "mov", "ax, 7"),
            Insn(0x309, bytes.fromhex("50"), "push", "ax"),
            Insn(0x30A, bytes.fromhex("0e"), "push", "cs"),
            Insn(0x30B, bytes.fromhex("e8f500"), "call", "0x400",
                 branch_target=0x400)]
    got = str_expr_calldef(body, 0, {0x400}, {0x400: 6},
                           {}, 0xD57)
    assert got is not None
    assert got[0] == 0x300
    assert got[1] == 0x400
    assert [k for k, _, _ in got[2]] == ["far", "word"]
    assert str_expr_calldef(body, 0, {0x400}, {0x400: 2},
                            {}, 0xD57) is None


def test_unit_asm_block_names_same_unit_near_calls():
    """A near call to a unit procedure renders by name, not as data.

    The manual-far idiom's `call rel16` targets a procedure entry
    of the same unit. The name is qualified `near ptr` so it stays
    a 3-byte `E8` like the original (an unqualified call to a
    far-declared procedure assembles as a 5-byte `9A`; probe CALSP
    in probes/py/farcall_probe.py), and the reference keeps the
    callee through the link (probe DROP: an unreferenced unit
    procedure is absent from the linked EXE). A target outside the
    located spans, or a local label inside the run, keeps the
    existing `db`/label rendering.
    """
    from tpdecomp.unit_reconstruct import _asm_block
    pair = [Insn(0x10, b"\x0e", "push", "cs"),
            Insn(0x11, b"\xe8\x20\x12", "call", "0x1234",
                 branch_target=0x1234)]
    texts = [line.text for line in
             _asm_block(pair, {}, {}, None, None, frozenset({0x1234}))]
    assert "    call near ptr P1234" in texts
    assert not any("db $E8" in text for text in texts)
    assert texts[0] == "  asm" and texts[-1] == "  end;"
    # Without the procedure set the call stays bytes (the target
    # is neither a local label nor a named procedure).
    texts = [line.text for line in
             _asm_block(pair, {}, {}, None, None, frozenset())]
    assert any("db $E8" in text for text in texts)
    # A local target keeps the label rendering.
    local = [Insn(0x20, b"\xe8\x00\x00", "call", "0x23",
                  branch_target=0x23),
             Insn(0x23, b"\xc3", "ret", "")]
    texts = [line.text for line in
             _asm_block(local, {}, {}, None, None, frozenset({0x23}))]
    assert not any("call P0023" in text for text in texts)


def test_calldef_chain_renders_call():
    """A call-defined chain renders the call (game 0D57:3E3E).

    The accumulator defined by `P0400(7)` plus a literal
    append plus the assignback renders
    `LD := P0400(7) + ';';` through the callee interface,
    claiming the literal.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0xAE9: HelperShape("str_append", 8, False, ""),
               0xA84: HelperShape("str_insert", 8, False, "")}
    body = [Insn(0x300, bytes.fromhex("8dbe00fd"), "lea",
                 "di, [bp - 0x300]"),
            Insn(0x304, bytes.fromhex("16"), "push", "ss"),
            Insn(0x305, bytes.fromhex("57"), "push", "di"),
            Insn(0x306, bytes.fromhex("b80700"), "mov", "ax, 7"),
            Insn(0x309, bytes.fromhex("50"), "push", "ax"),
            Insn(0x30A, bytes.fromhex("0e"), "push", "cs"),
            Insn(0x30B, bytes.fromhex("e8f500"), "call", "0x400",
                 branch_target=0x400),
            Insn(0x30E, bytes.fromhex("bf4200"), "mov", "di, 0x42"),
            Insn(0x311, bytes.fromhex("0e"), "push", "cs"),
            Insn(0x312, bytes.fromhex("57"), "push", "di"),
            Insn(0x313, bytes.fromhex("9ae90aae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xAE9)),
            Insn(0x318, bytes.fromhex("8dbe00fe"), "lea",
                 "di, [bp - 0x200]"),
            Insn(0x31C, bytes.fromhex("16"), "push", "ss"),
            Insn(0x31D, bytes.fromhex("57"), "push", "di"),
            Insn(0x31E, bytes.fromhex("b8ff00"), "mov", "ax, 0xff"),
            Insn(0x321, bytes.fromhex("50"), "push", "ax"),
            Insn(0x322, bytes.fromhex("9a840aae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xA84))]
    record = {0x42: b";"}
    slots = (ParamSlot(10, 4, False, "string", None, False, True),
             ParamSlot(6, 2, False, "Word", None, False, False))
    ctx = _SpanCtx(
        helpers, {}, "", record, (0x42,),
        ((0x40, 0x50),), (0x300, 0x400), {}, {}, {}, None, 0xD57,
        0x300, 0x327, {}, {},
        params={0x400: slots},
        frame_locals={0x300: ("LT", "string"),
                      0x200: ("LD", "string")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == ["  LD := P0400(7) + ';';"]
    assert shapes.order == [0x42]


def test_calldef_append_chain_renders_call_result():
    """A string call appends as a chain operand (game 0D57:5A1A).

    The operands are a copy definer, a string-function call
    whose hidden result remains on the stack, a literal
    append, and the assignback; the call result renders as
    `P0400(7)` inside `LD := Concat(S, P0400(7), ';');` and the
    literal is claimed once. The call's result temp ([bp-500h]) sits
    deeper than the chain temp ([bp-300h]), which TPC only lays out
    for `Concat` (probes STA/STF in probes/py/strtemp_probe.py; `+`
    puts the call result nearer bp).
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0xA6A: HelperShape("str_copy", 4, False, ""),
               0xAE9: HelperShape("str_append", 4, False, ""),
               0xA84: HelperShape("str_insert", 10, False, "")}
    body = [Insn(0x300, bytes.fromhex("8dbe00fd"), "lea",
                 "di, [bp - 0x300]"),
            Insn(0x304, bytes.fromhex("16"), "push", "ss"),
            Insn(0x305, bytes.fromhex("57"), "push", "di"),
            Insn(0x306, bytes.fromhex("bf5000"), "mov", "di, 0x50"),
            Insn(0x309, bytes.fromhex("1e"), "push", "ds"),
            Insn(0x30A, bytes.fromhex("57"), "push", "di"),
            Insn(0x30B, bytes.fromhex("9a6a0aae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xA6A)),
            Insn(0x310, bytes.fromhex("8dbe00fb"), "lea",
                 "di, [bp - 0x500]"),
            Insn(0x314, bytes.fromhex("16"), "push", "ss"),
            Insn(0x315, bytes.fromhex("57"), "push", "di"),
            Insn(0x316, bytes.fromhex("b80700"), "mov", "ax, 7"),
            Insn(0x319, bytes.fromhex("50"), "push", "ax"),
            Insn(0x31A, bytes.fromhex("0e"), "push", "cs"),
            Insn(0x31B, bytes.fromhex("e8e200"), "call", "0x400",
                 branch_target=0x400),
            Insn(0x31E, bytes.fromhex("9ae90aae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xAE9)),
            Insn(0x323, bytes.fromhex("bf4200"), "mov", "di, 0x42"),
            Insn(0x326, bytes.fromhex("0e"), "push", "cs"),
            Insn(0x327, bytes.fromhex("57"), "push", "di"),
            Insn(0x328, bytes.fromhex("9ae90aae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xAE9)),
            Insn(0x32D, bytes.fromhex("8dbe00fe"), "lea",
                 "di, [bp - 0x200]"),
            Insn(0x331, bytes.fromhex("16"), "push", "ss"),
            Insn(0x332, bytes.fromhex("57"), "push", "di"),
            Insn(0x333, bytes.fromhex("b8ff00"), "mov", "ax, 0xff"),
            Insn(0x336, bytes.fromhex("50"), "push", "ax"),
            Insn(0x337, bytes.fromhex("9a840aae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xA84))]
    record = {0x42: b";"}
    slots = (ParamSlot(8, 4, False, "string", None, False, True),
             ParamSlot(6, 2, False, "Word", None, False, False))
    ctx = _SpanCtx(
        helpers, {0x50: ("S", "string")}, "", record, (0x42,),
        ((0x40, 0x50),), (0x300, 0x400), {}, {}, {}, None, 0xD57,
        0x300, 0x33C, {}, {},
        params={0x400: slots},
        frame_locals={0x300: ("LT", "string"),
                      0x200: ("LD", "string")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == \
        ["  LD := Concat(S, P0400(7), ';');"]
    assert shapes.order == [0x42]


def test_table_source_chain_renders_element():
    """A scaled string-table element is a chain operand (0D57:1F43).

    The chain starts with a literal copy definer, appends the
    element selected by a Word counter minus its lower bound,
    and inserts into the result local. The table layout names
    the element and the literal is claimed once.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0xA6A: HelperShape("str_copy", 4, False, ""),
               0xAE9: HelperShape("str_append", 4, False, ""),
               0xA84: HelperShape("str_insert", 10, False, "")}
    body = [Insn(0x300, bytes.fromhex("8dbe00fe"), "lea",
                 "di, [bp - 0x200]"),
            Insn(0x304, bytes.fromhex("16"), "push", "ss"),
            Insn(0x305, bytes.fromhex("57"), "push", "di"),
            Insn(0x306, bytes.fromhex("bf4200"), "mov", "di, 0x42"),
            Insn(0x309, bytes.fromhex("0e"), "push", "cs"),
            Insn(0x30A, bytes.fromhex("57"), "push", "di"),
            Insn(0x30B, bytes.fromhex("9a6a0aae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xA6A)),
            Insn(0x310, bytes.fromhex("8b86f2fb"), "mov",
                 "ax, word ptr [bp - 0x40e]"),
            Insn(0x314, bytes.fromhex("2dc800"), "sub", "ax, 0xc8"),
            Insn(0x317, bytes.fromhex("ba1f00"), "mov", "dx, 0x1f"),
            Insn(0x31A, bytes.fromhex("f7e2"), "mul", "dx"),
            Insn(0x31C, bytes.fromhex("8bf8"), "mov", "di, ax"),
            Insn(0x31E, bytes.fromhex("81c77b45"), "add", "di, 0x457b"),
            Insn(0x322, bytes.fromhex("1e"), "push", "ds"),
            Insn(0x323, bytes.fromhex("57"), "push", "di"),
            Insn(0x324, bytes.fromhex("9ae90aae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xAE9)),
            Insn(0x329, bytes.fromhex("8dbe00ff"), "lea",
                 "di, [bp - 0x100]"),
            Insn(0x32D, bytes.fromhex("16"), "push", "ss"),
            Insn(0x32E, bytes.fromhex("57"), "push", "di"),
            Insn(0x32F, bytes.fromhex("b8ff00"), "mov", "ax, 0xff"),
            Insn(0x332, bytes.fromhex("50"), "push", "ax"),
            Insn(0x333, bytes.fromhex("9a840aae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xA84))]
    record = {0x42: b"*"}
    ctx = _SpanCtx(
        helpers, {0x457B: ("T", "table")}, "", record, (0x42,),
        ((0x40, 0x50),), (0x300,), {}, {}, {}, None, 0xD57,
        0x300, 0x33C, {}, {},
        frame_locals={0x100: ("LO", "string"),
                      0x200: ("LT", "string"),
                      0x40E: ("L1038", "word")},
        frame_caps={0x100: 0xFF},
        table_layouts={0x457B: (11, 31, "string", 30)})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x300][1] == \
        ["  LO := '*' + T[L1038 - 200];"]
    assert shapes.order == [0x42]


def test_result_slot_declares_function():
    """String-result slots declare functions; scalar exits declare Word/Boolean.

    A hidden string-result slot renders its procedure as
    a `function` returning string; a scalar-result exit
    idiom (`mov [bp-N],ax ; mov ax,[bp-N]` at teardown,
    probe FUNCRES) renders `Word`; a 0/1 byte-temp exit
    (`mov byte [bp-N],0/1 ; mov al,[bp-N]`, probe FB in
    probes/py/funcres_probe.py) renders `Boolean`; anything
    else stays a procedure. Game anchors: OTCHLAN
    0D57:66A7 (Word) and 13ED:3645 (Boolean).
    """
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _result_decl_text, \
        _word_result_idiom, _bool_result_idiom
    from tpdecomp.disasm import disassemble
    slots = (ParamSlot(10, 4, False, "string", None, False, True),
             ParamSlot(6, 2, False, "Word", None, False, False))
    assert _result_decl_text(slots, []) == "string"
    assert _result_decl_text(slots[1:], []) is None
    idiom = list(disassemble(bytes.fromhex("8946fe8b46fe"), 0, set()))
    assert _word_result_idiom(idiom) is True
    assert _result_decl_text(slots[1:], idiom) == "Word"
    looped = list(disassemble(bytes.fromhex("8946fe908b46fe"), 0, set()))
    assert _word_result_idiom(looped) is True
    bare = list(disassemble(bytes.fromhex("8946fea35200"), 0, set()))
    assert _word_result_idiom(bare) is False
    assert _result_decl_text(slots[1:], bare) is None
    split = list(disassemble(bytes.fromhex("8946fe8b46fc"), 0, set()))
    assert _word_result_idiom(split) is False
    boolean = list(disassemble(
        bytes.fromhex("c646ff01c646ff008a46ff"), 0, set()))
    assert _bool_result_idiom(boolean) is True
    assert _result_decl_text(slots[1:], boolean) == "Boolean"
    one_sided = list(disassemble(
        bytes.fromhex("c646ff018a46ff"), 0, set()))
    assert _bool_result_idiom(one_sided) is False
    assert _result_decl_text(slots[1:], one_sided) is None


def test_bool_result_idiom_accepts_al_store():
    """A computed byte stored through AL still names a Boolean result.

    Like the Word idiom (any `mov [bp-N], ax` plus the
    reload), the Boolean idiom accepts a `mov [bp-N], al`
    store before the AL reload: a procedure never ends on
    a dead reload of a stored local. A reload with no
    store at all stays a procedure.
    """
    from tpdecomp.unit_reconstruct import _result_decl_text, \
        _bool_result_idiom
    from tpdecomp.disasm import disassemble
    from tpdecomp.reconstruct import ParamSlot
    slots = (ParamSlot(6, 2, False, "Word", None, False, False),)
    kept = list(disassemble(bytes.fromhex("e800008846ff8a46ff"), 0,
                            set()))
    assert _bool_result_idiom(kept) is True
    assert _result_decl_text(slots, kept) == "Boolean"
    bare = list(disassemble(bytes.fromhex("90908a46ff"), 0, set()))
    assert _bool_result_idiom(bare) is False
    assert _result_decl_text(slots, bare) is None


def test_result_temp_bytes_by_funct():
    """Hidden result-slot bytes above the value-string temps.

    A Word result takes one word closest to bp; a Boolean
    result takes one byte with no string temps, two bytes
    (result plus alignment pad) above open-string temps,
    and none above a lone string[8] temp (the result hides
    in the temp box slack). Anything else with a scalar
    result is unprobed and declines (probes R1..R5 in
    probes/py/restemp_probe.py).
    """
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _result_temp_bytes
    word = ParamSlot(6, 2, False, "Word", None, False, False)
    var = ParamSlot(6, 4, True, "string", None, False, False)
    op = ParamSlot(8, 4, False, "string", None, False, False)
    op2 = ParamSlot(12, 4, False, "string", None, False, False)
    cap8 = ParamSlot(6, 4, False, "string", 8, False, False)
    cap7 = ParamSlot(6, 4, False, "string", 7, False, False)
    assert _result_temp_bytes("Word", ()) == 2
    assert _result_temp_bytes("Word", (op,)) == 2
    assert _result_temp_bytes(None, ()) == 0
    assert _result_temp_bytes("string", ()) == 0
    assert _result_temp_bytes("Boolean", ()) == 1
    assert _result_temp_bytes("Boolean", (word,)) == 1
    assert _result_temp_bytes("Boolean", (var,)) == 1
    assert _result_temp_bytes("Boolean", (op,)) == 2
    assert _result_temp_bytes("Boolean", (cap8,)) == 0
    assert _result_temp_bytes("Boolean", (cap7,)) is None
    assert _result_temp_bytes("Boolean", (op, op2)) == 2
    assert _result_temp_bytes("Boolean", (op, cap8)) is None


def test_low_data_unit_source_variant_views():
    """Low linked tables share one packed typed-constant record.

    TPC places typed constants at ds:0002h; a one-based field
    folds the lower bound back into the displacement, so the
    code sees the original base (0, 2Eh, 5Bh). Overlapping
    string widths read the same `Bytes` variant.
    """
    from tpdecomp.unit_reconstruct import low_data_unit_source
    raw = bytes(range(194))
    src = low_data_unit_source(
        raw, {0: (98, 2), 0x2E: (75, 2), 0x5B: (35, 3)}, "TPDLOW")
    assert src is not None
    assert "unit TPDLOW;" in src
    assert "0: (Bytes: array[0..193] of Byte);" in src
    assert "1: (K0000: array[1..97] of string[1]);" in src
    assert ("2: (Pad002E: array[0..45] of Byte; "
            "K002E: array[1..74] of string[1]);") in src
    assert ("3: (Pad005C: array[0..91] of Byte; "
            "K005B: array[1..34] of string[2]);") in src
    assert "const Low: TLow = (Bytes: (" in src
    assert "0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15" in src
    assert low_data_unit_source(b"\0" * 10, {0: (100, 2)}, "X") is None
    assert low_data_unit_source(b"\0" * 10, {0: (1, 2)}, "X") is None


def test_system_data_range_split_and_randseed_alias():
    """The TP 7 System block fingerprints at ds:0088h..00D6h.

    Its cells belong to System, not the first source unit: the
    trim drops them, keeps the post-System tail, and the aligned
    boundary pad is the compiler's (no declared filler). A
    referenced RandSeed pair becomes an absolute Integer array.
    """
    from tpdecomp.project import (_system_aliases, _system_data_range,
                                  _SYSTEM_DATA_PATTERN, _trim_system_items)
    image = bytearray(0x200)
    image[0xC8:0xC8 + len(_SYSTEM_DATA_PATTERN)] = _SYSTEM_DATA_PATTERN
    assert _system_data_range(bytes(image), 0, 0x200) == (0x88, 0xD6)
    items = [("filler", 0x52, 0x36), ("integer", 0xC4, 2),
             ("integer", 0xC6, 2), ("filler", 0xC8, 0x10),
             ("byte", 0xD8, 1)]
    kept, system = _trim_system_items(items, 0x88, 0xD6)
    assert system == [("integer", 0xC4, 2), ("integer", 0xC6, 2)]
    assert kept == [("filler", 0x52, 0x36), ("byte", 0xD8, 1)]
    names, lines = _system_aliases(system, (0x88, 0xD6), {0xC4, 0xC6})
    assert names == {0xC4: ("G00C4[0]", "integer"),
                     0xC6: ("G00C4[1]", "integer")}
    assert lines == [
        "  G00C4: array[0..1] of Integer absolute System.RandSeed;"]


def test_scrub_var_evidence_keeps_honest():
    """Evidence scrubbing keeps carve-honoring offsets.

    Even offsets in filler gaps and word/integer cells
    survive; odd offsets (element accesses, never
    variables), string extents (string surgery), and
    uncovered gaps drop instead of failing the whole
    refinement.
    """
    from tpdecomp.unit_reconstruct import scrub_var_evidence
    items = [("filler", 0x100, 8), ("string", 0x200, 256),
             ("word", 0x300, 2)]
    evidence = {0x102: "word", 0x103: "word", 0x204: "word",
                0x300: "word", 0x400: "word"}
    assert scrub_var_evidence(items, evidence) == {0x102: "word",
                                                   0x300: "word"}


def test_str_eq_cmp_local_lea_form():
    """Caller-local string compares: `lea` variable side.

    The same equality shape with `lea REG, [bp-N] ; push ss ;
    push REG` for the variable returns the depth N (positive),
    never a data offset; disp8 and disp16 both count, other
    registers (si/bx) count, and anything else declines -
    global callers pass the default and see nothing new.
    """
    from tpdecomp.disasm import Insn, str_eq_cmp
    helpers = {0x9D7: HelperShape("str_eq", 0, False, "")}
    local = [
        Insn(0, bytes.fromhex("8dbefeff"), "lea", "di, [bp - 2]"),
        Insn(4, b"\x16", "push", "ss"),
        Insn(5, b"\x57", "push", "di"),
        Insn(6, bytes.fromhex("bfc05f"), "mov", "di, 0x5fc0"),
        Insn(9, b"\x0e", "push", "cs"),
        Insn(10, b"\x57", "push", "di"),
        Insn(11, b"\x9a" + (0x9D7).to_bytes(2, "little") + b"\x71\x1c",
             "lcall", "0x1c71, 0x9d7", reloc=True,
             far_call=(0x1C71, 0x9D7)),
        Insn(16, b"\x75\x05", "jne", "0x1d", branch_target=0x1D)]
    assert str_eq_cmp(local, 0, helpers) is None
    assert str_eq_cmp(local, 0, helpers, local=True) == \
        (2, 0x5FC0, 0x1D, 18, "=")
    disp8 = list(local)
    disp8[0] = Insn(0, bytes.fromhex("8d76f9"), "lea", "si, [bp - 7]")
    disp8[2] = Insn(5, b"\x56", "push", "si")
    assert str_eq_cmp(disp8, 0, helpers, local=True)[0] == 7
    positive = list(local)
    positive[0] = Insn(0, bytes.fromhex("8d7606"), "lea", "di, [bp + 6]")
    assert str_eq_cmp(positive, 0, helpers, local=True) is None
    wrongreg = list(local)
    wrongreg[0] = Insn(0, bytes.fromhex("8d45f9"), "lea", "ax, [bp - 7]")
    wrongreg[2] = Insn(5, b"\x50", "push", "ax")
    assert str_eq_cmp(wrongreg, 0, helpers, local=True) is None
    mismatch = list(local)
    mismatch[2] = Insn(5, b"\x56", "push", "si")
    assert str_eq_cmp(mismatch, 0, helpers, local=True) is None
    direct = list(local)
    direct[0] = Insn(0, bytes.fromhex("8d3e3412"), "lea", "di, [0x1234]")
    assert str_eq_cmp(direct, 0, helpers, local=True) is None


def test_or_chain_local_lea_rungs():
    """Frame-local `or` chains thread like the global form (probe LOR).

    Two `lea`-arm rungs (`je H` plus terminal `jne T`) fuse with
    frame depths, never data offsets; the default call sees nothing
    new, and mixed global/local rungs decline both ways.
    """
    from tpdecomp.disasm import Insn, or_chain

    def rung(addr, depth, literal, jump, target):
        disp = (target - addr - 16 - 2) & 0xFF
        return [
            Insn(addr, bytes.fromhex("8dbe") + (-depth).to_bytes(
                2, "little", signed=True), "lea",
                 f"di, [bp - {depth}]"),
            Insn(addr + 4, b"\x16", "push", "ss"),
            Insn(addr + 5, b"\x57", "push", "di"),
            Insn(addr + 6, b"\xbf" + literal.to_bytes(2, "little"),
                 "mov", f"di, {literal:#x}"),
            Insn(addr + 9, b"\x0e", "push", "cs"),
            Insn(addr + 10, b"\x57", "push", "di"),
            Insn(addr + 11, b"\x9a\xd7\x09\x71\x1c", "lcall",
                 "0x1c71, 0x9d7", reloc=True,
                 far_call=(0x1C71, 0x9D7)),
            Insn(addr + 16, bytes([jump, disp]),
                 "je" if jump == 0x74 else "jne", hex(target),
                 branch_target=target)]

    helpers = {0x9D7: HelperShape("str_eq", 0, False, "")}
    head, join = 0x24, 0x30
    pair = rung(0, 2, 0x5FC0, 0x74, head) \
        + rung(18, 4, 0x5FD0, 0x75, join)
    assert or_chain(pair, 0, helpers) is None
    hit = or_chain(pair, 0, helpers, local=True)
    assert hit == ([(2, 0x5FC0), (4, 0x5FD0)], head, join, 36)
    mixed = rung(0, 2, 0x5FC0, 0x74, head) + [
        Insn(18, bytes.fromhex("bf0002"), "mov", "di, 0x200"),
        Insn(21, b"\x1e", "push", "ds"),
        Insn(22, b"\x57", "push", "di"),
        Insn(23, bytes.fromhex("bfd05f"), "mov", "di, 0x5fd0"),
        Insn(26, b"\x0e", "push", "cs"),
        Insn(27, b"\x57", "push", "di"),
        Insn(28, b"\x9a\xd7\x09\x71\x1c", "lcall", "0x1c71, 0x9d7",
             reloc=True, far_call=(0x1C71, 0x9D7)),
        Insn(33, b"\x75\x0d", "jne", hex(join), branch_target=join)]
    assert or_chain(mixed, 0, helpers) is None
    assert or_chain(mixed, 0, helpers, local=True) is None


def test_pascal_string_literal_escapes_shortstring_bytes():
    """Native Pascal literals keep quotes and arbitrary bytes exact."""
    from tpdecomp.reconstruct import _pas_string_literal
    assert _pas_string_literal(b"plain 'text'") == "'plain ''text'''"
    assert _pas_string_literal(b"A\x01B\x80\xff") == "'A'#1'B'#128#255"
    assert _pas_string_literal(b"") == "''"


def test_unused_byte_type_is_configurable():
    """One-byte fillers default to ShortInt; Byte stays available.

    The spelling is layout-neutral (both occupy one byte with no
    alignment effect), so this is a readability choice, not a
    recovered type. Restore the process-wide default afterwards.
    """
    from tpdecomp.data_layout import gap_filler_type, set_unused_byte_type
    from tpdecomp.reconstruct import _emit_var_section
    assert gap_filler_type(1) == "ShortInt"
    try:
        set_unused_byte_type("byte")
        assert gap_filler_type(1) == "Byte"
        assert "  F0052: Byte;" in _emit_var_section(
            [("filler", 0x52, 1)])
    finally:
        set_unused_byte_type("shortint")
    assert gap_filler_type(1) == "ShortInt"


def test_padding_filler_candidates_and_drop_gate():
    """Only exact TPC alignment padding is marked and dropped.

    TPC word-aligns strings, words and multi-byte arrays but packs
    byte scalars and one-byte arrays (probe pad_probe). A one-byte
    filler at an odd offset before the former is the compiler's own
    padding; the latter and unaligned gaps are data. The drop gate
    is asm-free output only, so the candidate spelling is still
    present (annotated) in a source that keeps an asm block.
    """
    from tpdecomp.data_layout import padding_filler_offsets
    from tpdecomp.reconstruct import (_drop_filler_lines, _emit_var_section,
                                      drop_padding_from_sources,
                                      set_drop_padding)

    word_items = [("byte", 0x52, 1), ("filler", 0x53, 1),
                  ("word", 0x54, 2)]
    assert padding_filler_offsets(word_items) == {0x53}
    string_items = [("byte", 0x52, 1), ("filler", 0x53, 1),
                    ("string", 0x54, 4)]
    assert padding_filler_offsets(string_items) == {0x53}
    assert padding_filler_offsets([
        ("byte", 0x52, 1), ("filler", 0x53, 1),
        ("bytes", 0x54, 2)]) == {0x53}
    # A byte scalar or one-byte array packs, so the gap is data.
    assert padding_filler_offsets([
        ("byte", 0x52, 1), ("filler", 0x53, 1),
        ("byte", 0x54, 1)]) == set()
    assert padding_filler_offsets([
        ("byte", 0x52, 1), ("filler", 0x53, 1),
        ("bytes", 0x54, 1)]) == set()
    # An even filler is not alignment padding.
    assert padding_filler_offsets([
        ("byte", 0x52, 1), ("filler", 0x54, 1),
        ("word", 0x56, 2)]) == set()

    section = _emit_var_section(string_items)
    assert ("  F0053: ShortInt; { unreferenced gap at ds:0053h;"
            " possibly padding }") in section
    assert "possibly padding" not in _emit_var_section(
        [("byte", 0x52, 1), ("filler", 0x53, 1),
         ("byte", 0x54, 1)])
    dropped = _drop_filler_lines(section, {0x53})
    assert "F0053" not in dropped and "G0054" in dropped

    pure = "program PADSRC;\n" + section + "begin\nend.\n"
    out = drop_padding_from_sources({"PADSRC.PAS": pure}, [string_items])
    assert "F0053" not in out["PADSRC.PAS"]
    asm = "program PADSRC;\n" + section + (
        "begin\n  asm\n    db 0\n  end;\nend.\n")
    kept = drop_padding_from_sources({"PADSRC.PAS": asm}, [string_items])
    assert "F0053" in kept["PADSRC.PAS"]
    try:
        set_drop_padding(False)
        off = drop_padding_from_sources({"PADSRC.PAS": pure}, [string_items])
        assert "F0053" in off["PADSRC.PAS"]
    finally:
        set_drop_padding(True)


def test_word_const_assign_shape():
    """C7 06 recognizer: synthetic shapes plus BOMBKI-anchored sites.

    Probe probes/py/wordasg_probe.py proves plain Pascal `GW := N`
    emits the same C7 06 bytes as the assembler spelling, so the
    shape catalogues as `Gxxxx := N;`. Emission stays deferred:
    pieces carry db far-calls no Pascal procedure can express.
    """
    hit = Insn(0x1748, bytes.fromhex("c7068e010a00"), "mov",
               "word ptr [0x18e], 0xa")
    assert word_const_assign(hit) == (0x18E, 10)
    assert word_const_assign(Insn(0, bytes.fromhex("c7065000f401"),
                                  "mov", "word ptr [0x50], 0x1f4")) == (0x50, 500)
    reg = Insn(0, bytes.fromhex("c7000a00"), "mov",
               "word ptr [bx+si], 0xa")
    assert word_const_assign(reg) is None
    fixed = Insn(0, bytes.fromhex("c7068e010a00"), "mov",
                 "word ptr [0x18e], 0xa", reloc=True)
    assert word_const_assign(fixed) is None
    other = Insn(0, b"\x89\x06\x50\x00", "mov", "word ptr [0x50], ax")
    assert word_const_assign(other) is None
    short = Insn(0, b"\xC7\x06\x50", "mov", "word ptr [0x50]")
    assert word_const_assign(short) is None


def test_word_copy_shape():
    """A1/A3 pair recognizer: synthetic shapes plus BOMBKI-anchored sites.

    Probe WC in probes/py/wordcopy_goto_probe.py proves plain Pascal
    `W := W` emits exactly `mov ax, [src]` plus `mov [dst], ax`
    for Word and Integer pairs alike, so the pair catalogues as
    `Gdst := Gsrc;`. Relocated words and longer shapes opening
    with A1 (Write-Long groups) never match here.
    """
    pair = [Insn(0x3121, bytes.fromhex("a38001"), "mov",
                 "word ptr [0x180], ax"),
            Insn(0x3124, bytes.fromhex("a3d601"), "mov",
                 "word ptr [0x1d6], ax")]
    src = Insn(0x311E, bytes.fromhex("a1d601"), "mov",
               "ax, word ptr [0x1d6]")
    assert word_copy([src] + pair, 0) == (0x180, 0x1D6, 6)
    assert word_copy(pair, 0) is None
    assert word_copy([src], 0) is None
    fixed = Insn(0x311E, bytes.fromhex("a1d601"), "mov",
                 "ax, word ptr [0x1d6]", reloc=True)
    assert word_copy([fixed] + pair, 0) is None
    store = Insn(0, bytes.fromhex("c70680010000"), "mov",
                 "word ptr [0x180], 0")
    assert word_copy([src, store], 0) is None


def test_num_or_chain_shape():
    """`or` of numeric equalities: je-rungs plus terminal skip, one header.

    Probe JEOR/JEOR3 in probes/py/jeorfull_probe.py proves TPC
    threads an `or` of equalities as je-to-body per disjunct with
    a final skip-to-join and no trailing jump. The recognizer
    takes (n - 1) je-rungs sharing one body plus the terminal,
    with the body starting immediately past it.
    """
    from tpdecomp.disasm import num_or_chain

    def cmp8(addr, off, imm):
        return Insn(addr, bytes([0x83, 0x3E, off & 0xFF, off >> 8, imm]),
                    "cmp", hex(off))

    def je(addr, target):
        return Insn(addr, bytes([0x74, (target - addr - 2) & 0xFF]),
                    "je", hex(target), branch_target=target)

    def jne(addr, target):
        return Insn(addr, bytes([0x75, (target - addr - 2) & 0xFF]),
                    "jne", hex(target), branch_target=target)

    def jle(addr, target):
        return Insn(addr, bytes([0x7E, (target - addr - 2) & 0xFF]),
                    "jle", hex(target), branch_target=target)

    def jmpn(addr, target):
        disp = (target - addr - 3) & 0xFFFF
        return Insn(addr, bytes([0xE9, disp & 0xFF, disp >> 8]),
                    "jmp", hex(target), branch_target=target)

    def nop(addr):
        return Insn(addr, b"\x90", "nop", "nop")

    body, join = 0x100, 0x110
    pair = [cmp8(0x00, 0x50, 1), je(0x05, body),
            cmp8(0x07, 0x50, 2), jne(0x0C, join), nop(body)]
    hit = num_or_chain(pair, 0)
    assert hit is not None
    disjuncts, rbody, rjoin, nbytes = hit
    assert len(disjuncts) == 2 and rbody == body and rjoin == join
    assert [d[1:4] for d in disjuncts] == [(0x50, 1, True), (0x50, 2, True)]
    assert nbytes == 5 + 2 + 5 + 2
    triple = [cmp8(0x00, 0x50, 1), je(0x05, body),
              cmp8(0x07, 0x50, 2), je(0x0C, body),
              cmp8(0x0E, 0x50, 3), jle(0x13, join), nop(body)]
    hit3 = num_or_chain(triple, 0)
    assert hit3 is not None and len(hit3[0]) == 3
    assert hit3[1:] == (body, join, 5 + 2 + 5 + 2 + 5 + 2)
    # Lone je-rung with no terminal pair stays a single if.
    assert num_or_chain(pair[:3] + [nop(0x07)], 0) is None
    # Terminal back into the body is not an or join.
    bad = [cmp8(0x00, 0x50, 1), je(0x05, body),
           cmp8(0x07, 0x50, 2), jne(0x0C, body), nop(body)]
    assert num_or_chain(bad, 0) is None
    # Body must start immediately past the terminal.
    gap = [cmp8(0x00, 0x50, 1), je(0x05, body),
           cmp8(0x07, 0x50, 2), jne(0x0C, join), nop(body + 1)]
    assert num_or_chain(gap, 0) is None
    # je-over rungs (cmp plus je plus jmp) never open a chain.
    over = [cmp8(0x00, 0x50, 1), je(0x05, 0x07), jmpn(0x07, 0x20),
            nop(body)]
    assert num_or_chain(over, 0) is None
    # Relational rungs (probe ORREL in
    # probes/py/condidiom_probe.py): `ja BODY` rungs with a
    # `jbe JOIN` terminal thread the same way as equality.
    def ja(addr, target):
        return Insn(addr, bytes([0x77, (target - addr - 2) & 0xFF]),
                    "ja", hex(target), branch_target=target)

    def jbe(addr, target):
        return Insn(addr, bytes([0x76, (target - addr - 2) & 0xFF]),
                    "jbe", hex(target), branch_target=target)

    rpair = [cmp8(0x00, 0x50, 1), ja(0x05, body),
             cmp8(0x07, 0x50, 2), jbe(0x0C, join), nop(body)]
    hitr = num_or_chain(rpair, 0)
    assert hitr is not None and len(hitr[0]) == 2
    assert hitr[1:] == (body, join, 5 + 2 + 5 + 2)
    assert [d[5] for d in hitr[0]] == ["ja", "jbe"]


    # Distance-driven far forms (probes OR24/ORMIX2 in
    # probes/py/or24_probe.py and probes/py/orfar2_probe.py):
    # far rungs thread skip plus transfer to the body, near
    # rungs stay bare taken, and a far join threads the
    # terminal taken-to-body plus transfer.
    fbody, fjoin = 0xA9, 0x300
    chain = []
    chain.extend([cmp8(0x00, 0x50, 1), jne(0x05, 0x0A),
                  jmpn(0x07, fbody)])
    chain.extend([cmp8(0x0A, 0x50, 2), je(0x0F, 0x14),
                  jmpn(0x11, fbody)])
    chain.extend([cmp8(0x14, 0x50, 3), jne(0x19, 0x1E),
                  jmpn(0x1B, fbody)])
    chain.extend([cmp8(0x1E, 0x50, 4), jne(0x23, 0x28),
                  jmpn(0x25, fbody)])
    addr = 0x28
    for val in range(5, 22):
        chain.extend([cmp8(addr, 0x50, val), je(addr + 5, fbody)])
        addr += 7
    assert addr == 0x9F
    chain.extend([cmp8(addr, 0x50, 22), je(addr + 5, fbody),
                  jmpn(addr + 7, fjoin), nop(fbody)])
    hitf = num_or_chain(chain, 0)
    assert hitf is not None and len(hitf[0]) == 22
    assert hitf[1:] == (fbody, fjoin, 4 * 10 + 17 * 7 + 10)
    assert [d[5] for d in hitf[0][:4]] == ["je"] * 4
    assert hitf[0][-1][5] == "je-over"


def test_arith_test_shapes():
    """Computed compares: mul, sub, and add prefixes plus short jump.

    Probes MULIF/MULREP/SUBFAR/ADDAND/ADDSKIP in
    probes/py/arith_probe.py: `mov ax, N; mul [V];
    cmp ax, [W]; jcc` reads `N * V rel W`, `mov ax, [A];
    sub ax, N; cmp ax, [B]; jcc` reads `(A - N) rel B`,
    and `mov ax, [A]; add ax, N; cmp ax, [B]; jcc` reads
    `(A + N) rel B`, each rendered skip-meaning for
    if-skips like an if-test and taken-meaning for rungs
    and exits, with the shared word/integer kind rules.
    """
    from tpdecomp.disasm import arith_test, arith_cond_text

    def jcc(addr, target, op):
        return Insn(addr, bytes([op, (target - addr - 2) & 0xFF]),
                    {0x73: "jae", 0x7D: "jge", 0x7E: "jle",
                     0x7F: "jg"}[op],
                    hex(target), branch_target=target)

    wvars = {0x50: ("V", "word"), 0x52: ("W", "word")}
    ivars = {0x50: ("A", "integer"), 0x52: ("B", "integer")}
    imul = [Insn(0x00, bytes([0xB8, 10, 0]), "mov", "ax, 0xa"),
            Insn(0x03, bytes([0xF7, 0x26, 0x50, 0]), "mul", "[V]"),
            Insn(0x07, bytes([0x3B, 0x06, 0x52, 0]), "cmp", "ax, [W]"),
            jcc(0x0B, 0x0F, 0x73)]
    hit = arith_test(imul, 0)
    assert hit == ("mul", 10, 0x50, 0x52, "jae", 0x0F, 13)
    assert arith_cond_text(hit, wvars, "") == "10 * V < W"
    assert arith_cond_text(hit, wvars, "", taken=True) == \
        "10 * V >= W"
    assert arith_cond_text(hit, ivars, "") is None
    isub = [Insn(0x00, bytes([0xA1, 0x50, 0]), "mov", "ax, [A]"),
            Insn(0x03, bytes([0x2D, 10, 0]), "sub", "ax, 0xa"),
            Insn(0x06, bytes([0x3B, 0x06, 0x52, 0]), "cmp", "ax, [B]"),
            jcc(0x0A, 0x0F, 0x7D)]
    hits = arith_test(isub, 0)
    assert hits == ("sub", 0x50, 10, 0x52, "jge", 0x0F, 12)
    assert arith_cond_text(hits, ivars, "") == "(A - 10) < B"
    assert arith_cond_text(hits, ivars, "", taken=True) == \
        "(A - 10) >= B"
    assert arith_cond_text(hits, wvars, "") is None
    iadd = [Insn(0x00, bytes([0xA1, 0x50, 0]), "mov", "ax, [A]"),
            Insn(0x03, bytes([0x05, 30, 0]), "add", "ax, 0x1e"),
            Insn(0x06, bytes([0x3B, 0x06, 0x52, 0]), "cmp", "ax, [B]"),
            jcc(0x0A, 0x0F, 0x7E)]
    hita = arith_test(iadd, 0)
    assert hita == ("add", 0x50, 30, 0x52, "jle", 0x0F, 12)
    assert arith_cond_text(hita, ivars, "") == "(A + 30) > B"
    assert arith_cond_text(hita, ivars, "", taken=True) == \
        "(A + 30) <= B"
    assert arith_cond_text(hita, wvars, "") is None
    isub8 = [Insn(0x00, bytes([0xA1, 0x50, 0]), "mov", "ax, [A]"),
             Insn(0x03, bytes([0x83, 0xC0, 30]), "add", "ax, 30"),
             Insn(0x06, bytes([0x3B, 0x06, 0x52, 0]), "cmp", "ax, [B]"),
             jcc(0x0A, 0x0F, 0x7E)]
    assert arith_test(isub8, 0) is None
    plain = [Insn(0x00, bytes([0x83, 0x3E, 0x50, 0, 10]), "cmp",
                  "x"),
             jcc(0x05, 0x0F, 0x7E)]
    assert arith_test(plain, 0) is None
    assert arith_test(imul, 1) is None


def test_far_and_chain_shape():
    """Far-body `and` chains: taken-to-NEXT rungs plus E9 transfers.

    Probes AFAR/AFAR125 in probes/py/andfar_probe.py fix the
    threading TPC uses when the join stays past short range
    from every test: each rung jumps taken-meaning into the
    next test over its own E9 transfer to the shared join,
    and the terminal jumps taken-meaning into the body the
    same way. A lone terminal is no chain (a far then-only
    if owns that shape), a veering join voids the chain, and
    an EB transfer never threads one.
    """
    from tpdecomp.disasm import and_chain

    def cmp8(addr, off, imm):
        return Insn(addr, bytes([0x83, 0x3E, off & 0xFF, off >> 8, imm]),
                    "cmp", hex(off))

    def jcc(addr, target, op, name):
        return Insn(addr, bytes([op, (target - addr - 2) & 0xFF]),
                    name, hex(target), branch_target=target)

    def jmpn(addr, target):
        disp = (target - addr - 3) & 0xFFFF
        return Insn(addr, bytes([0xE9, disp & 0xFF, disp >> 8]),
                    "jmp", hex(target), branch_target=target)

    def nop(addr):
        return Insn(addr, b"\x90", "nop", "nop")

    body, join = 0x1E, 0x130
    chain = [cmp8(0x00, 0x50, 3), jcc(0x05, 0x0A, 0x74, "je"),
             jmpn(0x07, join),
             cmp8(0x0A, 0x52, 1), jcc(0x0F, 0x14, 0x7C, "jl"),
             jmpn(0x11, join),
             cmp8(0x14, 0x54, 0), jcc(0x19, body, 0x7F, "jg"),
             jmpn(0x1B, join), nop(body)]
    hit = and_chain(chain, 0)
    assert hit is not None
    disjuncts, rbody, rjoin, nbytes = hit
    assert len(disjuncts) == 3 and rbody == body and rjoin == join
    assert [d[5] for d in disjuncts] == ["je", "jl", "jg"]
    assert nbytes == 3 * (5 + 2 + 3)
    # A lone terminal is a far then-only if, not an `and`.
    assert and_chain(chain[6:], 0) is None
    # A rung veering to another join voids the whole chain.
    veer = list(chain)
    veer[2] = jmpn(0x07, 0x140)
    assert and_chain(veer, 0) is None
    # An EB transfer never threads an `and` chain.
    short = list(chain)
    short[2] = Insn(0x07, b"\xEB\x01", "jmp", "0x0A",
                    branch_target=0x0A)
    assert and_chain(short, 0) is None
    # Overflow jumps never thread one either.
    assert and_chain(
        [cmp8(0x00, 0x50, 3),
         jcc(0x05, 0x0A, 0x70, "jo"), jmpn(0x07, join),
         cmp8(0x0A, 0x52, 1), jcc(0x0F, 0x14, 0x7C, "jl"),
         jmpn(0x11, join)], 0) is None


def test_bare_goto_converts_unpaired_transfer():
    """A bare transfer with no pairing jump commits a source goto.

    Probe IE3 in probes/py/ifelse_probe.py: the transfer
    follows a converted then-body (no conditional jump above
    it), targets the procedure end, and regenerates EB there,
    so the row commits `Exit` through the shared goto
    machinery; a transfer riding directly behind its
    conditional jump stays out for the paired rows.
    """
    from tpdecomp.unit_reconstruct import _span_shapes
    body = [Insn(0x100, b"\x90", "nop", "nop"),
            Insn(0x101, b"\xEB\x01", "jmp", "0x104")]
    body[1].branch_target = 0x104
    ctx = _param_shapes_ctx(())
    ctx = ctx.__class__(**{**ctx.__dict__, "body_start": 0x100,
                           "body_end": 0x104})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.gotos[0x101][:2] == (0x104, "  Exit;")
    paired = [Insn(0x100, b"\x74\x02", "je", "0x104"),
              Insn(0x102, b"\xEB\x02", "jmp", "0x106")]
    paired[0].branch_target = 0x104
    paired[1].branch_target = 0x106
    shapes = _span_shapes(paired, ctx)
    assert shapes is not None
    assert 0x102 not in shapes.gotos


def test_guard_goto_flips_to_far_then():
    """A lone guard-goto with a far straight body flips to a then-block.

    Probe TF15 in probes/py/thenfar_probe.py: a then-block
    past short range lowers far (`cmp; taken BODY; jmp JOIN`
    with an E9 transfer), so a lone `if C then goto` whose
    transfer is E9, whose join sits past short range from
    the transfer, and whose fall-through range is straight
    code rereads as the far-then block it regenerates. An
    E9 transfer inside short range stays out (TPC would emit
    EB there, so the goto reading stands).
    """
    from tpdecomp.unit_reconstruct import _span_shapes, _SpanCtx
    cmp = Insn(0x100, bytes.fromhex("83 3e 52 00 05"), "cmp",
               "word ptr [0x52], 5")
    skip = Insn(0x105, bytes.fromhex("75 03"), "jne", "0x10a")
    skip.branch_target = 0x10A
    trans = Insn(0x107, bytes.fromhex("e9 f6 00"), "jmp", "0x200")
    trans.branch_target = 0x200
    body = [Insn(a, b"\x90", "nop", "nop")
            for a in range(0x10A, 0x200)]
    join = Insn(0x200, b"\x90", "nop", "nop")
    ctx = _SpanCtx({}, {0x52: ("V", "word")}, "", {}, (), (),
                   (0x100,), {}, {}, {}, None, -1, 0x100, 0x300,
                   {}, {})
    shapes = _span_shapes([cmp, skip, trans] + body + [join], ctx)
    assert shapes is not None
    assert shapes.conds[0x100][1] == "  if V <> 5 then"
    assert 0x100 not in shapes.gotos
    near = Insn(0x107, bytes.fromhex("e9 46 00"), "jmp", "0x150")
    near.branch_target = 0x150
    shapes = _span_shapes([cmp, skip, near] + body[:0x46] +
                          [Insn(0x150, b"\x90", "nop", "nop")], ctx)
    assert shapes is not None
    assert 0x100 not in shapes.conds
    assert 0x100 not in shapes.gotos


def test_flipped_guard_with_tail_and_single_reads_else():
    """A flipped body ending in a tail over a single reads if/else.

    Probes NEST1-NEST4 in probes/py/nestfar_probe.py: a nested
    then-only at the end of a far then-block lowers its skip
    onto the then-tail, and the tail jumps over the else - so
    a flip body ending with a short jump over a straight-line
    single is the if/else it regenerates, byte- and
    meaning-identical to the plain flip (whose tail renders
    as a goto over a fall-through single), minus the goto.
    A body not ending in a jump keeps the plain flip.
    """
    from tpdecomp.unit_reconstruct import _span_shapes, _SpanCtx
    cmp = Insn(0x100, bytes.fromhex("83 3e 52 00 05"), "cmp",
               "word ptr [0x52], 5")
    skip = Insn(0x105, bytes.fromhex("75 03"), "jne", "0x10a")
    skip.branch_target = 0x10A
    trans = Insn(0x107, bytes.fromhex("e9 f6 00"), "jmp", "0x200")
    trans.branch_target = 0x200
    body = [Insn(a, b"\x90", "nop", "nop")
            for a in range(0x10A, 0x1FE)]
    tail = Insn(0x1FE, bytes.fromhex("eb 03"), "jmp", "0x203")
    tail.branch_target = 0x203
    single = [Insn(a, b"\x90", "nop", "nop")
              for a in range(0x200, 0x203)]
    join = Insn(0x203, b"\x90", "nop", "nop")
    ctx = _SpanCtx({}, {0x52: ("V", "word")}, "", {}, (), (),
                   (0x100,), {}, {}, {}, None, -1, 0x100, 0x300,
                   {}, {})
    shapes = _span_shapes([cmp, skip, trans] + body + [tail] +
                          single + [join], ctx)
    assert shapes is not None
    assert shapes.conds[0x100][1] == "  if V <> 5 then"
    assert shapes.conds[0x100][0] == 0x203
    assert shapes.elses[0x100] == (0x200, 0x203, 0x1FE)
    assert 0x100 not in shapes.gotos
    assert 0x1FE not in shapes.gotos


def test_or_rung_text_taken_meaning():
    """Numeric `or`-rungs keep the jump's taken-meaning.

    A rung jumps to the body when its disjunct holds, so `ja`
    renders `>` and `je` renders `=` (probe ORREL in
    probes/py/condidiom_probe.py); unmapped jumps stay bytes.
    """
    from tpdecomp.disasm import or_rung_text
    assert or_rung_text(("mem", 0, 10, True, 1, "ja", 0, 0),
                        {0: ("G", "word")}) == "G > 10"
    assert or_rung_text(("mem", 0, 10, True, 1, "je", 0, 0),
                        {0: ("G", "word")}) == "G = 10"
    assert or_rung_text(("mem", 0, 10, True, 1, "jg", 0, 0),
                        {0: ("G", "integer")}) == "G > 10"
    assert or_rung_text(("mem", 0, 10, True, 1, "jg", 0, 0),
                        {0: ("G", "word")}) is None
    assert or_rung_text(("mem", 0, 10, True, 1, "jo", 0, 0),
                        {0: ("G", "word")}) is None


def test_noncanonical_direction_emits_data():
    """Reg-reg moves TPC would re-encode keep exact bytes as db.

    Probes DU/DU8 in probes/py/dualmov_probe.py: TPC always emits
    the direction-bit-clear form for this spelling, so the set-bit
    form keeps exact bytes as db; a Pascal lowering is open.
    Canonical forms and memory operands are
    unaffected.
    """
    from tpdecomp.disasm import Insn, db_note
    dual = Insn(0, bytes.fromhex("8bc8"), "mov", "cx, ax")
    assert db_note(dual, {}) == "non-canonical direction, emitted as data"
    assert db_note(Insn(0, bytes.fromhex("2bc1"), "sub", "ax, cx"), {}) == \
        "non-canonical direction, emitted as data"
    assert db_note(Insn(0, bytes.fromhex("89c1"), "mov", "cx, ax"), {}) is None
    assert db_note(Insn(0, bytes.fromhex("31c0"), "xor", "ax, ax"), {}) is None
    mem = Insn(0, bytes.fromhex("8b060001"), "mov", "ax, word ptr [0x100]")
    assert db_note(mem, {}) is None


def test_shortenable_disp16_emits_data():
    """disp16 TPC would shorten keeps exact bytes as db.

    probes/py/dispform_probe.py: every text spelling of a
    signed-byte displacement assembles to disp8 on both
    toolchains, so the wide form (modrm mod 10) survives
    only as data; canonical disp8, wide, and absolute
    forms are unaffected.
    """
    from tpdecomp.disasm import Insn, db_note
    note = "displacement TPC would shorten, emitted as data"
    wide = Insn(0, bytes.fromhex("ffb55c00"), "push",
                "word ptr [di + 0x5c]")
    assert db_note(wide, {}) == note
    narrow = Insn(0, bytes.fromhex("ff755c"), "push",
                  "word ptr [di + 0x5c]")
    assert db_note(narrow, {}) is None
    frame = Insn(0, bytes.fromhex("8b86fcff"), "mov",
                 "ax, word ptr [bp - 4]")
    assert db_note(frame, {}) == note
    far = Insn(0, bytes.fromhex("8b863412"), "mov",
               "ax, word ptr [bp + 0x1234]")
    assert db_note(far, {}) is None
    prefixed = Insn(0, bytes.fromhex("36ffb582ff"), "push",
                    "word ptr ss:[di - 0x7e]")
    assert db_note(prefixed, {}) == note
    unshortenable = Insn(0, bytes.fromhex("36ffb57eff"), "push",
                         "word ptr ss:[di - 0x82]")
    assert db_note(unshortenable, {}) is None
    absolute = Insn(0, bytes.fromhex("8b060001"), "mov",
                    "ax, word ptr [0x100]")
    assert db_note(absolute, {}) is None
    alu = Insn(0, bytes.fromhex("01855c00"), "add",
               "word ptr [di + 0x5c], ax")
    assert db_note(alu, {}) == note


def test_word_mod_shr_shapes():
    """Remainder and Word-divide shapes (probes MOD4/SHR*).

    word_mod_assign reads the idiv threading with `xchg
    ax, dx` (divisor 4, self destinations only);
    word_shr_div_assign reads shr repeats (counts 1-2)
    and the cl form (counts 3-4) with any Word endpoints.
    Neither fires on the artifacts, so probe-shaped bytes
    pin the parsers instead.
    """
    from tpdecomp.disasm import disassemble, word_mod_assign, \
        word_shr_div_assign

    def at(hexbytes):
        return disassemble(bytes.fromhex(hexbytes), 0, set())

    assert word_mod_assign(at("a1 ac 01 99 b9 04 00 f7 f9 92 "
                               "a3 ac 01"), 0) == (0x1AC, 0x1AC, 4, 13)
    assert word_mod_assign(at("a1 ac 01 99 b9 04 00 f7 f9 92 "
                               "a3 ad 01"), 0) is None
    assert word_mod_assign(at("a1 ac 01 99 b9 03 00 f7 f9 92 "
                               "a3 ac 01"), 0) is None
    assert word_shr_div_assign(at("a1 ac 01 d1 e8 a3 ac 01"),
                               0) == (0x1AC, 0x1AC, 2, 8)
    assert word_shr_div_assign(at("a1 ac 01 d1 e8 d1 e8 a3 ad 01"),
                               0) == (0x1AD, 0x1AC, 4, 10)
    assert word_shr_div_assign(at("a1 ac 01 b1 03 d3 e8 a3 ac 01"),
                               0) == (0x1AC, 0x1AC, 8, 10)
    assert word_shr_div_assign(at("a1 ac 01 b1 04 d3 e8 a3 ac 01"),
                               0) == (0x1AC, 0x1AC, 16, 10)
    assert word_shr_div_assign(at("a1 ac 01 b1 05 d3 e8 a3 ac 01"),
                               0) is None
    assert word_shr_div_assign(at("a1 ac 01 d1 e0 a3 ac 01"),
                               0) is None


def test_long_cond_goto_twin():
    """Long guard rows render a goto twin (probe LONGTWIN).

    A long row whose body opens with a transfer (the guard-chain
    idiom `if L rel C then goto J;`) gets the taken-meaning twin
    naming that transfer's target; the twinned source recompiles
    to the same cascade plus the transfer (probe LONGTWIN in
    probes/py/longtwin_probe.py banks all six relations with the
    transfer). Rows without a body transfer and calls without the
    jump map keep the structured header alone.
    """
    from tpdecomp.reconstruct import _qualify_chunk_num_conds
    var_names = {0x50: ("L0050", "longint")}
    row = ("long", 0x50, 480, True, 2, "ge", 0x200, 16)
    spans = [(0, 0x1000)]
    got = _qualify_chunk_num_conds({0x100: row}, var_names, set(),
                                   spans, {0x110: 0x300})
    header, goto, length, target, twin_target = got[0x100]
    assert header == "  if L0050 >= 480 then"
    assert goto == "  if L0050 >= 480 then goto L0300;"
    assert (length, target, twin_target) == (16, 0x200, 0x300)
    assert _qualify_chunk_num_conds({0x100: row}, var_names, set(),
                                    spans, {})[0x100][1] is None
    assert _qualify_chunk_num_conds({0x100: row}, var_names, set(),
                                    spans)[0x100][1] is None


def test_long_far_mirror_shapes():
    """Far long heads cover all six relations (probes *199F).

    long_cond reads the far lt/ge/eq/ne mirrors beside the
    landed gt/le (probes LT199F/GE199F/EQ199F/NE199F in
    probes/py/longcmp_probe.py pin both toolchains): lt and
    ge thread taken-first with twin transfers, eq chains
    the halves with twin transfers, ne takes the body from
    either half with one transfer. No artifact carries
    them, so probe-shaped bytes pin the parser instead.
    """
    from tpdecomp.disasm import disassemble, long_cond

    def at(hexbytes):
        return list(disassemble(bytes.fromhex(hexbytes), 0x400,
                                set()))

    lt = at("83 3E 02 05 00 7C 10 7E 03 E9 90 01"
            " 81 3E 00 05 C7 00 72 03 E9 85 01 A1 54 00")
    assert long_cond(lt, 0) == ("long", 0x500, 199, True, 2,
                                "lt", 0x59C, 23)
    ge = at("83 3E 02 05 00 7F 10 7D 03 E9 90 01"
            " 81 3E 00 05 C7 00 73 03 E9 85 01 A1 54 00")
    assert long_cond(ge, 0) == ("long", 0x500, 199, True, 2,
                                "ge", 0x59C, 23)
    eq = at("83 3E 02 05 00 74 03 E9 90 01"
            " 81 3E 00 05 C7 00 74 03 E9 85 01 A1 54 00")
    assert long_cond(eq, 0) == ("long", 0x500, 199, True, 2,
                                "eq", 0x59A, 21)
    ne = at("83 3E 02 05 00 75 0B"
            " 81 3E 00 05 C7 00 75 03 E9 85 01 A1 54 00")
    assert long_cond(ne, 0) == ("long", 0x500, 199, True, 2,
                                "ne", 0x597, 18)
    # A join inside short range threads transferless: the
    # single-transfer ne with a near join stays out.
    near = at("83 3E 02 05 00 75 0B"
              " 81 3E 00 05 C7 00 75 03 E9 10 00 A1 54 00")
    assert long_cond(near, 0) is None


def test_trivial_jump_conversion():
    """Lone asm jumps render as `goto` statements (probes V1-V3, LP2).

    A BASM jump and the `goto` statement re-encode identically
    (short stays short, near stays near with the exact
    displacement, and the original bytes came from a
    TPC-compiled goto in the same layout), so a jump whose
    target already carries a Pascal label in its statement part
    converts and the asm block disappears. Guards: a piece with
    no statements keeps its asm (the mode flip would re-encode
    asm-local labels - see _unshape_asm_only_span_stmts), a jump
    TPC would shorten keeps asm (`shortenable_jump`), and a pair
    a new statement cut would sever keeps asm (Error 82, and the
    splitter's own promotions own that rewrite).
    """
    from tpdecomp.reconstruct import _Line, _goto_trivial_jumps
    from tpdecomp.disasm import Insn

    def jump_line(addr, target, raw=b"\xE9\x00\x80"):
        raw = bytearray(raw)
        if len(raw) == 3:
            disp = (target - (addr + 3)) & 0xFFFF
            raw[1:3] = disp.to_bytes(2, "little")
        else:
            disp = (target - (addr + 2)) & 0xFF
            raw[1] = disp
        return _Line(f"    jmp L{target:04X}", nbytes=len(raw),
                     insn=Insn(addr, bytes(raw), "jmp",
                               f"0x{target:X}", branch_target=target))

    hdr = _Line("  if G0052 = 1 then", nbytes=8, stmt=True)
    far_def = _Line("  L1000:", defs=(0x1000,), refs=(0x1000,), plabel=True)
    group = [hdr, far_def, jump_line(0x200, 0x1000)]
    _goto_trivial_jumps(group)
    assert group[2].text == "  goto L1000;"
    assert group[2].stmt and group[2].refs == (0x1000,)
    # A short jump converts the same way (TPC never re-encodes EB).
    group = [hdr, far_def, jump_line(0x200, 0x1000, raw=b"\xEB\x00")]
    _goto_trivial_jumps(group)
    assert group[2].text == "  goto L1000;"
    # A near jump TPC would shorten keeps its asm form.
    near_def = _Line("  L0210:", defs=(0x210,), refs=(0x210,), plabel=True)
    group = [hdr, near_def, jump_line(0x200, 0x210)]
    _goto_trivial_jumps(group)
    assert group[2].text.strip().startswith("jmp")
    # An asm-only piece keeps asm: no statement may flip it.
    group = [far_def, jump_line(0x200, 0x1000)]
    _goto_trivial_jumps(group)
    assert group[1].text.strip().startswith("jmp")
    # An asm-local pair spanning the new cut keeps asm (Error 82).
    group = [hdr, far_def,
             _Line("    jmp @L0300", nbytes=3,
                    insn=Insn(0x1F0, b"\xE9\x00\x01", "jmp", "0x300",
                              branch_target=0x300)),
             jump_line(0x200, 0x1000),
             _Line("    @L0300:", nbytes=0)]
    _goto_trivial_jumps(group)
    assert group[3].text.strip().startswith("jmp")


def test_repeat_cond_near_end_shape():
    """Near-form numeric repeat exits: continue-tests to one top.

    Probes REPCOND/REPROWS in probes/py/repcond_probe.py and
    probes/py/reprows_probe.py fix every row: `repeat body
    until COND` with a near body tests inline as
    continue-while-not-done per disjunct (`cmp` plus a backward
    jump), `and`-chained disjuncts falling through to the exit.
    The recognizer takes one or more tests sharing one top;
    anything else (forward jumps, split tops, non-test
    fallthrough shapes) ends or voids the chain.
    """
    from tpdecomp.disasm import repeat_cond_near_end

    def cmp8(addr, off, imm):
        return Insn(addr, bytes([0x83, 0x3E, off & 0xFF, off >> 8, imm]),
                    "cmp", hex(off))

    def jcc(addr, target, op=0x7E):
        return Insn(addr, bytes([op, (target - addr - 2) & 0xFF]),
                    {0x74: "je", 0x75: "jne", 0x7E: "jle",
                     0x7F: "jg"}[op],
                    hex(target), branch_target=target)

    def jmpn(addr, target):
        disp = (target - addr - 3) & 0xFFFF
        return Insn(addr, bytes([0xE9, disp & 0xFF, disp >> 8]),
                    "jmp", hex(target), branch_target=target)

    def nop(addr):
        return Insn(addr, b"\x90", "nop", "nop")

    top, join = 0x100, 0x120
    single = [cmp8(0x110, 0x50, 10), jcc(0x115, top, 0x7E), nop(join)]
    hit = repeat_cond_near_end(single, 0)
    assert hit is not None
    tests, rtop, nbytes, xterm = hit
    assert len(tests) == 1 and rtop == top and nbytes == 5 + 2
    assert not xterm
    assert tests[0][:6] == ("mem", 0x50, 10, True, 1, "jle")
    pair = [cmp8(0x110, 0x50, 10), jcc(0x115, top, 0x7E),
            cmp8(0x117, 0x52, 20), jcc(0x11C, top, 0x75), nop(join)]
    hit2 = repeat_cond_near_end(pair, 0)
    assert hit2 is not None and len(hit2[0]) == 2
    assert hit2[1:] == (top, 5 + 2 + 5 + 2, False)
    # Forward jumps never continue a loop.
    fwd = [cmp8(0x110, 0x50, 10), jcc(0x115, 0x200, 0x7E), nop(join)]
    assert repeat_cond_near_end(fwd, 0) is None
    # A second test to another top voids the whole chain.
    split = [cmp8(0x110, 0x50, 10), jcc(0x115, top, 0x7E),
             cmp8(0x117, 0x52, 20), jcc(0x11C, 0x50, 0x7E), nop(join)]
    assert repeat_cond_near_end(split, 0) is None
    # A forward test after a clean prefix ends the chain there.
    pre = [cmp8(0x110, 0x50, 10), jcc(0x115, top, 0x7E),
           cmp8(0x117, 0x52, 20), jcc(0x11C, 0x300, 0x75), nop(join)]
    hitp = repeat_cond_near_end(pre, 0)
    assert hitp is not None and len(hitp[0]) == 1
    # Byte compares match with width 0 for byte cells.
    bytecmp = [Insn(0x110, bytes([0x80, 0x3E, 0x50, 0x00, 10]),
                    "cmp", "byte"), jcc(0x115, top, 0x7E), nop(join)]
    hitb = repeat_cond_near_end(bytecmp, 0)
    assert hitb is not None and len(hitb[0]) == 1
    # Far terminal (probes RAND/RANDFAR in
    # probes/py/repand_probe.py): the last disjunct jumps
    # taken-meaning to the forward exit past a far E9 back to
    # top.
    exit = 0x181
    term = [cmp8(0x170, 0x50, 10), jcc(0x175, top, 0x7E),
            cmp8(0x177, 0x52, 20), jcc(0x17C, exit, 0x7F),
            jmpn(0x17E, top), nop(exit)]
    hitt = repeat_cond_near_end(term, 0)
    assert hitt is not None and len(hitt[0]) == 2
    assert hitt[1:] == (top, 5 + 2 + 5 + 2 + 3, True)
    assert hitt[0][-1][:6] == ("mem", 0x52, 20, True, 1, "jg")
    # Far retry rung (game sites L0104/L0285/L05CC): taken to
    # NEXT past a far E9 back to top threads AFAR-style with
    # a backward join.
    def jmpn(addr, target):
        disp = (target - addr - 3) & 0xFFFF
        return Insn(addr, bytes([0xE9, disp & 0xFF, disp >> 8]),
                    "jmp", hex(target), branch_target=target)

    chain = [cmp8(0x170, 0x50, 10), jcc(0x175, top, 0x7E),
             cmp8(0x177, 0x52, 20), jcc(0x17C, 0x181, 0x7F),
             jmpn(0x17E, top),
             cmp8(0x181, 0x54, 30), jcc(0x186, top, 0x7E),
             nop(0x189)]
    hitf = repeat_cond_near_end(chain, 0)
    assert hitf is not None and len(hitf[0]) == 3
    assert hitf[1:] == (top, 5 + 2 + 5 + 2 + 3 + 5 + 2, False)
    assert [t[5] for t in hitf[0]] == ["jle", "jle", "jle"]
    assert hitb[0][0][:6] == ("mem", 0x50, 10, True, 0, "jle")
    assert hitb[1:] == (top, 5 + 2, False)


def test_assign_variable_name_shapes():
    """`Assign(F, S)` takes string-variable names in both segments.

    Probe FILELOCAL: the name arm is a literal (`push cs`), a
    data-segment string (`mov di, off ; push ds`) or a frame string
    (`lea di, [bp-N] ; push ss`), and the file arm is global or
    frame-local. The parse reports which space owns the name.
    """
    from tpdecomp.disasm import Insn, assign_variable_call
    from tpdecomp.helpers import HelperShape
    helpers = {0x549: HelperShape("file_assign", 8, False, "")}

    def lcall(addr):
        return Insn(addr, bytes.fromhex("9a4905ae1b"), "lcall", "x",
                    reloc=True, far_call=(0x1BAE, 0x549))

    # Assign(local Text, local string).
    body = [Insn(0x300, bytes.fromhex("8dbe00ff"), "lea",
                 "di, [bp - 0x100]"),
            Insn(0x304, b"\x16", "push", "ss"),
            Insn(0x305, b"\x57", "push", "di"),
            Insn(0x306, bytes.fromhex("8dbef0fe"), "lea",
                 "di, [bp - 0x110]"),
            Insn(0x30A, b"\x16", "push", "ss"),
            Insn(0x30B, b"\x57", "push", "di"),
            lcall(0x30C)]
    assert assign_variable_call(body, 0, helpers) == \
        (-0x100, "ss", 0x110, 17)
    # Assign(global Text, local string).
    body = [Insn(0x300, bytes.fromhex("bf5000"), "mov", "di, 0x50"),
            Insn(0x303, b"\x1e", "push", "ds"),
            Insn(0x304, b"\x57", "push", "di"),
            Insn(0x305, bytes.fromhex("8dbef0fe"), "lea",
                 "di, [bp - 0x110]"),
            Insn(0x309, b"\x16", "push", "ss"),
            Insn(0x30A, b"\x57", "push", "di"),
            lcall(0x30B)]
    assert assign_variable_call(body, 0, helpers) == (0x50, "ss", 0x110, 16)
    # Assign(local Text, global string).
    body = [Insn(0x300, bytes.fromhex("8dbe00ff"), "lea",
                 "di, [bp - 0x100]"),
            Insn(0x304, b"\x16", "push", "ss"),
            Insn(0x305, b"\x57", "push", "di"),
            Insn(0x306, bytes.fromhex("bf5001"), "mov", "di, 0x150"),
            Insn(0x309, b"\x1e", "push", "ds"),
            Insn(0x30A, b"\x57", "push", "di"),
            lcall(0x30B)]
    assert assign_variable_call(body, 0, helpers) == (0x100 - 0x200, "ds",
                                                      0x150, 16)
    # A foreign core declines.
    wrong = {0x549: HelperShape("file_close", 8, False, "")}
    assert assign_variable_call(body, 0, wrong) is None


def test_open_close_frame_file_shapes():
    """`Reset`/`Rewrite`/`Close` accept a frame-local Text.

    Probe FILELOCAL: the file arm may be `lea di, [bp-N] ; push ss
    ; push di`; the open core still fixes Reset vs Rewrite and both
    checked rows keep the I/O check.
    """
    from tpdecomp.disasm import (Insn, close_call,
                                 reset_rewrite_call)
    from tpdecomp.helpers import HelperShape
    helpers = {0x5C7: HelperShape("file_open_reset", 0, False, ""),
               0x5CC: HelperShape("file_open_rewrite", 0, False, ""),
               0x621: HelperShape("file_close", 0, False, ""),
               0x4F4: HelperShape("io_check", 0, False, "")}

    def arm(addr, name, off):
        return Insn(addr, bytes.fromhex("9a") + off.to_bytes(2, "little")
                    + bytes.fromhex("ae1b"), "lcall", name,
                    reloc=True, far_call=(0x1BAE, off))

    setup = [Insn(0x300, bytes.fromhex("8dbe00ff"), "lea",
                  "di, [bp - 0x100]"),
             Insn(0x304, b"\x16", "push", "ss"),
             Insn(0x305, b"\x57", "push", "di")]
    body = setup + [arm(0x306, "rewrite", 0x5CC),
                    arm(0x30B, "check", 0x4F4)]
    assert reset_rewrite_call(body, 0, helpers) == (-0x100, True, 16)
    body = setup + [arm(0x306, "reset", 0x5C7),
                    arm(0x30B, "check", 0x4F4)]
    assert reset_rewrite_call(body, 0, helpers) == (-0x100, False, 16)
    body = setup + [arm(0x306, "close", 0x621),
                    arm(0x30B, "check", 0x4F4)]
    assert close_call(body, 0, helpers) == (-0x100, 16)


def test_str_mixed_arg_call_matches_threaded_plains():
    """Chain temps beside plain pushes validate against ret N.

    The PREFIX_22 P5EBF shape (probe chainargmixed_probe.py
    M1): two copy/append chains thread their temps, three
    plain far pushes follow inline, and the call's ret covers
    all five arguments. All-chain runs stay with
    str_chain_arg_call; a ret mismatch declines.
    """
    from tpdecomp.disasm import (Insn, str_chain_arg_call,
                                 str_mixed_arg_call)
    from tpdecomp.helpers import HelperShape
    helpers = {0xA6A: HelperShape("str_copy", 4, False, ""),
               0xAE9: HelperShape("str_append", 4, False, "")}
    key = (0xD57 << 16) | 0x5EBF
    raw = [("8dbe00ff", "lea", "di, [bp - 0x100]", {}),
           ("16", "push", "ss", {}),
           ("57", "push", "di", {}),
           ("bfd88f", "mov", "di, 0x8fd8", {}),
           ("0e", "push", "cs", {}),
           ("57", "push", "di", {}),
           ("9a6a0aae1b", "lcall", "0x1bae, 0xa6a",
            {"reloc": True, "far_call": (0x1BAE, 0xA6A)}),
           ("bfb001", "mov", "di, 0x1b0", {}),
           ("1e", "push", "ds", {}),
           ("57", "push", "di", {}),
           ("9ae90aae1b", "lcall", "0x1bae, 0xae9",
            {"reloc": True, "far_call": (0x1BAE, 0xAE9)}),
           ("8dbe00fe", "lea", "di, [bp - 0x200]", {}),
           ("16", "push", "ss", {}),
           ("57", "push", "di", {}),
           ("bfe08f", "mov", "di, 0x8fe0", {}),
           ("0e", "push", "cs", {}),
           ("57", "push", "di", {}),
           ("9a6a0aae1b", "lcall", "0x1bae, 0xa6a",
            {"reloc": True, "far_call": (0x1BAE, 0xA6A)}),
           ("bfb001", "mov", "di, 0x1b0", {}),
           ("1e", "push", "ds", {}),
           ("57", "push", "di", {}),
           ("9ae90aae1b", "lcall", "0x1bae, 0xae9",
            {"reloc": True, "far_call": (0x1BAE, 0xAE9)}),
           ("bf4201", "mov", "di, 0x142", {}),
           ("1e", "push", "ds", {}),
           ("57", "push", "di", {}),
           ("bf4201", "mov", "di, 0x142", {}),
           ("1e", "push", "ds", {}),
           ("57", "push", "di", {}),
           ("8d7efd", "lea", "di, [bp - 3]", {}),
           ("16", "push", "ss", {}),
           ("57", "push", "di", {}),
           ("9abf5e570d", "lcall", "0xd57, 0x5ebf",
            {"reloc": True, "far_call": (0xD57, 0x5EBF)})]
    body, addr = [], 0
    for hx, mn, op, kw in raw:
        code = bytes.fromhex(hx)
        body.append(Insn(addr, code, mn, op, **kw))
        addr += len(code)
    hit = str_mixed_arg_call(body, 0, set(), {}, helpers,
                             cross_bytes={key: 20})
    assert hit is not None
    target, items, _ = hit
    assert target == key
    assert [item[0] for item in items] == [
        "chain", "chain", "plain", "plain", "plain"]
    assert [item[1] for item in items[:2]] == [0x100, 0x200]
    assert str_mixed_arg_call(body, 0, set(), {}, helpers,
                              cross_bytes={key: 16}) is None
    chains = body[:22] + body[-1:]
    assert str_mixed_arg_call(chains, 0, set(), {}, helpers,
                              cross_bytes={key: 8}) is None
    assert str_chain_arg_call(chains, 0, set(), {}, helpers,
                              cross_bytes={key: 8}) is not None


def test_param_arg_text_records_var_string_relaxation():
    """A sized actual names for an open var slot only with a sink.

    G0142 (string[100]) into `var s: string` compiles only
    under `{$V-}` (probe varstrrelax_probe.py V1/V3): with a
    sink the name renders and the relaxation is recorded;
    without one the site stays BASM, and an unevidenced
    capacity still declines.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _param_arg_text
    body = [Insn(0, bytes.fromhex("bf4201"), "mov", "di, 0x142"),
            Insn(3, b"\x1e", "push", "ds"),
            Insn(4, b"\x57", "push", "di")]
    slot = ParamSlot(0xA, 4, True, "string", None)
    names = {0x142: ("G0142", "string")}
    assert _param_arg_text(body, 0, slot, names, {}, "",
                           []) is None
    assert _param_arg_text(body, 0, slot, names, {}, "", [],
                           {}, (), None, None, {}) is None
    sink = []
    assert _param_arg_text(body, 0, slot, names, {}, "", [],
                           {}, (), None, None, {0x142: 100},
                           sink=sink) == "G0142"
    assert sink == [True]


def test_delete_call_shapes():
    """`Delete(Dest, Index, Count)` parses its three arms.

    Probe insertdelete_probe.py pins the game's delete core
    (0C12h): a far destination arm, then pushed index and count
    words. Frame and global destinations and immediate, local
    and widened-byte word operands all resolve.
    """
    from tpdecomp.disasm import delete_call, disassemble
    from tpdecomp.helpers import HelperShape
    helpers = {0xC12: HelperShape("str_delete", 8, True, "")}
    frame = bytes.fromhex("8dbedafe1657b8010050b8030050"
                          "9a120cae1b")
    insns = disassemble(frame, 0, set())
    got = delete_call(insns, 0, helpers)
    assert got == ("lea", 0x126, "imm", 1, "imm", 3, len(frame))
    glob = bytes.fromhex("bf50001e57ffb6e0ff8a46f030e450"
                         "9a120cae1b")
    insns = disassemble(glob, 0, set())
    got = delete_call(insns, 0, helpers)
    assert got == ("mov", 0x50, "local", 0x20,
                   "adj", ("local", 0x10, 0, "byte"), len(glob))
    literal = bytes.fromhex("bf00000e57b8010050b8010050"
                            "9a120cae1b")
    insns = disassemble(literal, 0, set())
    assert delete_call(insns, 0, helpers) is None
    other = {0xC12: HelperShape("str_copy", 10, False, "")}
    insns = disassemble(frame, 0, set())
    assert delete_call(insns, 0, other) is None


def test_str_chain_arg_call_shapes():
    """String-expression call arguments parse the definer run.

    Probe strarg_probe.py SA1 pins the lowering: each argument is
    evaluated into its own string temp in declaration order, then
    the call. Two Copy arms and a Concat arm are pinned here; a
    plain push argument stays with call_with_args.
    """
    from tpdecomp.disasm import disassemble, str_chain_arg_call
    from tpdecomp.helpers import HelperShape
    helpers = {0xAA8: HelperShape("str_copy_fn", 4, False, ""),
               0xA6A: HelperShape("str_copy", 4, False, ""),
               0xAE9: HelperShape("str_append", 4, False, "")}
    copies = bytes.fromhex(
        "8dbee2fd16578dbee6fe1657b8010050b80400509aa80aae1b"
        "8dbee2fc16578dbee6fe1657b8050050b80900509aa80aae1b"
        "e8d30f")
    insns = disassemble(copies, 0, set())
    target, args, length = str_chain_arg_call(
        insns, 0, {0x1008}, {0x1008: 8}, helpers)
    assert target == 0x1008 and length == len(copies)
    assert [temp for temp, _ in args] == [0x21E, 0x31E]
    assert args[0][1][0][1] == "copyfn"
    assert args[0][1][0][2][1][1] == 1
    assert args[1][1][0][2][1][1] == 5
    concat = bytes.fromhex(
        "8dbe00ff1657bfb0011e579a6a0aae1b"
        "bf42011e579ae90aae1be8f30f")
    insns = disassemble(concat, 0, set())
    target, args, length = str_chain_arg_call(
        insns, 0, {0x1010}, {0x1010: 4}, helpers)
    assert target == 0x1010 and length == len(concat)
    assert len(args) == 1
    assert args[0][1][0][1] == "copy"
    assert args[0][1][1][0] == "src"
    wrong = dict(helpers)
    wrong[0xAE9] = HelperShape("str_eq", 4, False, "")
    insns = disassemble(concat, 0, set())
    assert str_chain_arg_call(insns, 0, {0x1010},
                              {0x1010: 4}, wrong) is None


def test_str_pair_cmp_shapes():
    """Two-variable string compares parse both arms and both polarities.

    Probe strpair_probe.py SP1 pins the lowering: two
    `mov`/`lea`/`les`-plus-two-pushes arms, the equality helper
    and a bare `je`/`jne`. `jne` spells `=` and `je` spells `<>`
    (the str_eq_cmp reading). A literal arm belongs to the literal
    rows and any other helper declines.
    """
    from tpdecomp.disasm import disassemble, str_pair_cmp, str_operand_arm
    from tpdecomp.helpers import HelperShape
    helpers = {0xB5B: HelperShape("str_eq", 0, False, "")}
    pair = bytes.fromhex("bf50001e57bf60001e579a5b0bae1b7503")
    insns = disassemble(pair, 0, set())
    assert str_operand_arm(insns, 0) == ("mov", 0x50, 3)
    assert str_pair_cmp(insns, 0, helpers) == (
        ("mov", 0x50), ("mov", 0x60), 0x14, len(pair), "=")
    negated = bytes.fromhex("bf50001e57bf60001e579a5b0bae1b7403")
    insns = disassemble(negated, 0, set())
    assert str_pair_cmp(insns, 0, helpers)[-1] == "<>"
    frames = bytes.fromhex("8dbedafe16578dbe00ff1657"
                           "9a5b0bae1b7503")
    insns = disassemble(frames, 0, set())
    got = str_pair_cmp(insns, 0, helpers)
    assert got[:2] == (("lea", 0x126), ("lea", 0x100))
    ptr = bytes.fromhex("c47e040657bf60001e579a5b0bae1b7503")
    insns = disassemble(ptr, 0, set())
    assert str_pair_cmp(insns, 0, helpers)[0] == ("ptr", 4)
    literal = bytes.fromhex("bf00000e57bf60001e579a5b0bae1b7503")
    insns = disassemble(literal, 0, set())
    assert str_pair_cmp(insns, 0, helpers) is None
    other = {0xB5B: HelperShape("str_copy", 0, False, "")}
    insns = disassemble(pair, 0, set())
    assert str_pair_cmp(insns, 0, other) is None


def test_str_idx_char_cmp_shapes():
    """Di-indexed char compares parse both producers and polarities.

    Probe copyexpr_probe.py pins the lowering: a
    zero-extended byte load (C2) or a Copy length (C1/C3:
    the `copyfn` definer plus `pop di ; pop es ;
    mov al, es:[di] ; xor ah, ah`) feeds `mov di, ax`
    (8b f8), then `cmp [bp+di-N]/[di+ABS], imm8` plus
    jne/je-over-jmp. `jne` spells `=` and `je` spells
    `<>` (the str_pair reading); A must be the jmp's
    fallthrough, and any other Copy helper declines.
    """
    from tpdecomp.disasm import disassemble, str_idx_char_cmp
    from tpdecomp.helpers import HelperShape
    var = bytes.fromhex("a0500130e48bf880bd50003b7502eb08")
    insns = disassemble(var, 0, set())
    assert str_idx_char_cmp(insns, 0, {}) == (
        None, "var", ("global", 0x150), "global", 0x50,
        0x3B, 24, "=", len(var))
    negated = bytes.fromhex(
        "a0500130e48bf880bd50003b7402eb08")
    insns = disassemble(negated, 0, set())
    assert str_idx_char_cmp(insns, 0, {})[-2] == "<>"
    helpers = {0x4D7: HelperShape("str_copy_fn", 8, False, "")}
    copylen = bytes.fromhex(
        "8dbefefe1657bf50001e57b8010050a0500230e450"
        "9ad7040c005f07268a0530e48bf880bd50013b7502eb08")
    insns = disassemble(copylen, 0, set())
    assert str_idx_char_cmp(insns, 0, helpers) == (
        0x102, "copylen",
        (("mov", 0x50, 5), ("imm", 1, 4, 2),
         ("adj", ("global", 0x250, 0, "byte"), 6, 3)),
        "global", 0x150, 0x3B, 52, "=", len(copylen))
    skewed = bytes.fromhex(
        "a0500130e48bf880bd50003b7505eb08")
    insns = disassemble(skewed, 0, set())
    assert str_idx_char_cmp(insns, 0, {}) is None
    other = {0x4D7: HelperShape("str_copy", 4, False, "")}
    insns = disassemble(copylen, 0, set())
    assert str_idx_char_cmp(insns, 0, other) is None


def test_random_call_arg_shapes():
    """Random results pushed as call arguments parse (RNDAR C04-C07).

    `random_call_push` matches the head with its addend through
    `push ax`; the callee resolution stays with the row (the
    trivial row's setup grammar cannot see through a computed
    argument). Only the Random helper matches; a relocated
    setup or a missing push declines.
    """
    from tpdecomp.disasm import random_call_push
    from tpdecomp.helpers import HelperShape
    helpers = {0x10C9: HelperShape("random_limit", 2, False, "")}
    call = bytes.fromhex("9a c9 10 ae 1b")
    plain = list(disassemble(bytes.fromhex("b8 09 00 50") + call
                             + bytes.fromhex("50"), 0, set()))
    assert random_call_push(plain, 0, helpers) == ("imm", 9, 0, 10)
    assert random_call_push(plain, 0, {}) is None
    bare = list(disassemble(bytes.fromhex("50") + call
                            + bytes.fromhex("50"), 0, set()))
    assert random_call_push(bare, 0, helpers) == ("regax", 0, 0, 7)
    added = list(disassemble(bytes.fromhex("b8 0a 00 50") + call
                             + bytes.fromhex("40 05 03 00 50"),
                             0, set()))
    assert random_call_push(added, 0, helpers) == ("imm", 10, 4,
                                                   14)
    var = list(disassemble(bytes.fromhex("ff 36 34 12") + call
                           + bytes.fromhex("50"), 0, set()))
    assert random_call_push(var, 0, helpers) == ("varpush", 0x1234,
                                                 0, 10)
    nopush = list(disassemble(bytes.fromhex("b8 09 00 50") + call,
                              0, set()))
    assert random_call_push(nopush, 0, helpers) is None


def test_random_seed_store_shapes():
    """`RandSeed := Random(N)` parses its halves (game 0D57:48B9).

    `random_seed_store` matches the head with its addend, the
    zeroing, and the two half stores over the RandSeed view.
    Only the Random helper matches; the caller checks the view.
    """
    from tpdecomp.disasm import random_seed_store
    from tpdecomp.helpers import HelperShape
    helpers = {0x10C9: HelperShape("random_limit", 2, False, "")}
    call = bytes.fromhex("9a c9 10 ae 1b")
    seed = list(disassemble(bytes.fromhex("b8 73 14 50") + call
                            + bytes.fromhex("31 d2 a3 c4 00 89 16 "
                                            "c6 00"), 0, set()))
    assert random_seed_store(seed, 0, helpers) == (
        0xC4, "imm", 0x1473, 0, 18)
    assert random_seed_store(seed, 0, {}) is None
    assert random_seed_store(seed[1:], 0, helpers) is None
    broken = list(disassemble(bytes.fromhex("b8 73 14 50") + call
                              + bytes.fromhex("31 d2 a3 c4 00 89 16 "
                                              "c8 00"), 0, set()))
    assert random_seed_store(broken, 0, helpers) is None


def test_random_head_and_tail_shapes():
    """The shared Random head and arithmetic tails parse (RNDAR battery).

    `_random_head` factors every Random-bearing shape's limit,
    doubling, transfer and addend; `random_arith_tail` reads the
    word operations TPC applies to the result still in ax;
    `random_word_sink` names the global/frame/far/push
    destinations; the stashed long forms converted
    piece-wise through long_expr_chain (RNDAR A10/A11/A15
    windows below); the other matchers cover the reversed,
    two-call, call-argument, compare, and div/mod forms.
    Only the Random helper matches; relocated setups
    decline.
    """
    from tpdecomp.disasm import (long_expr_chain, random_arith_tail,
                                 random_call_push, random_cond_cmp,
                                 random_divmod, random_index_use,
                                 random_pushed_trunc_long, random_rev_sub,
                                 random_two_call, random_word_sink,
                                 _random_head)
    from tpdecomp.helpers import HelperShape
    helpers = {0x10C9: HelperShape("random_limit", 2, False, ""),
               0x10A3: HelperShape("int_to_real", 0, False, ""),
               0x108F: HelperShape("real_mul", 0, False, ""),
               0x10A7: HelperShape("real_trunc", 0, False, "")}
    call = bytes.fromhex("9a c9 10 ae 1b")
    iconv = bytes.fromhex("9a a3 10 ae 1b")
    imul = bytes.fromhex("9a 8f 10 ae 1b")
    itrunc = bytes.fromhex("9a a7 10 ae 1b")
    # Head: immediate, variable, doubled, byte-fed, cbw-fed,
    # frame-local, value-param, and computed (push-ax) limits.
    imm = list(disassemble(bytes.fromhex("b8 0a 00 50") + call
                           + bytes.fromhex("a3 78 56"), 0, set()))
    assert _random_head(imm, 0, helpers)[:4] == ("imm", 10, 0, 0)
    var = list(disassemble(bytes.fromhex("ff 36 34 12") + call
                           + bytes.fromhex("a3 78 56"), 0, set()))
    assert _random_head(var, 0, helpers)[:4] == ("varpush", 0x1234,
                                                0, 0)
    mem = list(disassemble(bytes.fromhex("a1 34 12 d1 e0 50") + call
                           + bytes.fromhex("a3 78 56"), 0, set()))
    assert _random_head(mem, 0, helpers)[:4] == ("mem", 0x1234, 1,
                                                0)
    byted = list(disassemble(bytes.fromhex("a0 34 12 30 e4 50")
                             + call + bytes.fromhex("a3 78 56"),
                             0, set()))
    assert _random_head(byted, 0, helpers)[:4] == ("byte", 0x1234,
                                                  0, 0)
    cbwed = list(disassemble(bytes.fromhex("a0 34 12 98 50")
                             + call + bytes.fromhex("a3 78 56"),
                             0, set()))
    assert _random_head(cbwed, 0, helpers)[:4] == ("cbwbyte",
                                                  0x1234, 0, 0)
    frame = list(disassemble(bytes.fromhex("ff 76 fe") + call
                             + bytes.fromhex("a3 78 56"), 0, set()))
    assert _random_head(frame, 0, helpers)[:4] == ("frame", 2, 0,
                                                  0)
    local = list(disassemble(bytes.fromhex("ff 76 06") + call
                             + bytes.fromhex("a3 78 56"), 0, set()))
    assert _random_head(local, 0, helpers)[:4] == ("local", 6, 0,
                                                  0)
    regax = list(disassemble(bytes.fromhex("50") + call
                             + bytes.fromhex("a3 78 56"), 0, set()))
    assert _random_head(regax, 0, helpers)[:4] == ("regax", 0, 0,
                                                  0)
    # Computed limits (probe RNDLIM in probes/py/rndlim_probe.py):
    # `Random(V + C)` folds the add into the pushed limit, and
    # the pushed-ax form (`Random(Trunc(...))`, game 13ED block
    # `.2D8D`) carries no limit of its own.
    vadd = list(disassemble(bytes.fromhex("a1 34 12 05 0a 00 50")
                            + call + bytes.fromhex("a3 78 56"),
                            0, set()))
    assert _random_head(vadd, 0, helpers)[:4] == ("mem", 0x1234, 0,
                                                  10)
    vshl = list(disassemble(bytes.fromhex("a1 34 12 d1 e0 50")
                            + call + bytes.fromhex("a3 78 56"),
                            0, set()))
    assert _random_head(vshl, 0, helpers)[2] == 1
    assert _random_head(vadd, 0, helpers)[3] == 10
    # A bare zeroing after the head is not a tail op: the
    # conversion owns it (probe RNDAR Q01: the word tail must
    # stop before `xor dx, dx ; call int_to_real`).
    from tpdecomp.disasm import random_arith_tail
    zero_call = bytes.fromhex("9a e4 0b 71 1c")
    zero_trunc = bytes.fromhex("9a f0 0b 71 1c")
    zero = list(disassemble(bytes.fromhex("31 d2") + zero_call
                            + zero_trunc, 0, set()))
    assert random_arith_tail(zero, 0) is None
    assert random_arith_tail(zero, 0, no_zero=True) == ([], 2)
    assert _random_head(imm, 0, {})[5][0] == "far"
    bad = list(disassemble(bytes.fromhex("90") + call
                           + bytes.fromhex("a3 78 56"), 0, set()))
    assert _random_head(bad, 0, helpers) is None
    # Tails: inc/dec, add/sub immediates (never 1/2), add/sub
    # memory, shl/shr, mul memory.
    tail = list(disassemble(bytes.fromhex(
        "40 48 05 14 00 2d 05 00 03 06 34 12 2b 06 34 12 "
        "d1 e0 d1 e8 f7 26 34 12 a3 78 56"), 0, set()))
    ops, _ = random_arith_tail(tail, 0)
    assert ops == [("inc",), ("dec",), ("add", 20, None),
                   ("sub", 5, None), ("add", None, 0x1234),
                   ("sub", None, 0x1234), ("shl",), ("shr",),
                   ("mul", 0x1234)]
    assert random_arith_tail(tail, 1) is not None
    one = list(disassemble(bytes.fromhex("05 01 00 a3 78 56"),
                           0, set()))
    assert random_arith_tail(one, 0) is None
    empty = list(disassemble(bytes.fromhex("a3 78 56"), 0, set()))
    assert random_arith_tail(empty, 0) is None
    # Sinks: global, frame word/byte, far, push.
    store = list(disassemble(bytes.fromhex("a3 78 56"), 0, set()))
    assert random_word_sink(store, 0) == ("global", 0x5678, 2, 3)
    fstore = list(disassemble(bytes.fromhex("89 46 fc"), 0, set()))
    assert random_word_sink(fstore, 0) == ("frame", 4, 2, 3)
    bstore = list(disassemble(bytes.fromhex("88 46 fd"), 0, set()))
    assert random_word_sink(bstore, 0) == ("frame", 3, 1, 3)
    far = list(disassemble(bytes.fromhex("c4 7e 0a 26 89 05"),
                           0, set()))
    assert random_word_sink(far, 0) == ("far", 10, 2, 6)
    push = list(disassemble(bytes.fromhex("50 9a c9 10 ae 1b"),
                            0, set()))
    assert random_word_sink(push, 0) == ("push", 0, 2, 1)
    # Combines (retired monolith windows, now chain trees).
    stash = list(disassemble(bytes.fromhex("b8 0a 00 50") + call
                             + bytes.fromhex("05 14 00 31 d2 8b c8 "
                                             "8b da a1 34 12 99 03 c1 "
                                             "13 d3 a3 34 12"),
                             0, set()))
    assert long_expr_chain(stash, 0, helpers)[1] == (
        "bin", "+",
        ("mem", 0x1234, "", 0, "cwd"),
        ("random", "imm", 10, 0, 0, 20))
    # Pushed-limit long combine (probe RNDAR Q05): a trunc
    # pushed as the limit, the call combined 32-bit beside a
    # second trunc.
    pushed = list(disassemble(
        bytes.fromhex("8b 46 1c 99") + iconv
        + bytes.fromhex("b9 7e cd be cc cc bf cc 4c") + imul
        + itrunc + bytes.fromhex("50") + call
        + bytes.fromhex("31 d2 52 50") + bytes.fromhex("8b 46 1c 99")
        + iconv + bytes.fromhex("b9 7f cd be cc cc bf cc 4c")
        + imul + itrunc + bytes.fromhex("8b c8 8b da 8b 46 1c 99 "
                                        "03 c1 13 d3 59 5b 03 c1 "
                                        "13 d3"), 0, set()))
    assert random_pushed_trunc_long(pushed, 0, helpers) == (
        ("frame+", 0x1C), True, bytes.fromhex("7ecdcccccc4c"),
        bytes.fromhex("7fcdcccccc4c"), 0, True, 84)
    par = list(disassemble(bytes.fromhex("8b 46 5e"), 0, set()))
    assert par is not None
    rev = list(disassemble(bytes.fromhex("b8 0a 00 50") + call
                           + bytes.fromhex("8b d0 b8 64 00 2b c2"),
                           0, set()))
    assert random_rev_sub(rev, 0, helpers) == (
        "imm", 10, ("imm", 100), "-", 16)
    plus = list(disassemble(bytes.fromhex("b8 0a 00 50") + call
                            + bytes.fromhex("8b d0 a0 34 12 30 e4 "
                                            "03 c2"),
                            0, set()))
    assert random_rev_sub(plus, 0, helpers) == (
        "imm", 10, ("mem", 0x1234), "+", 18)
    rsub = list(disassemble(
        bytes.fromhex("a1 34 12 99 52 50 b8 0a 00 50") + call
        + bytes.fromhex("31 d2 59 5b 2b c1 1b d3 a3 34 12"),
        0, set()))
    assert long_expr_chain(rsub, 0, helpers)[1] == (
        "bin", "-",
        ("random", "imm", 10, 0, 0, 0),
        ("mem", 0x1234, "", 0, "cwd"))
    # Param side plus far sink (game 13ED `.523` window).
    far = list(disassemble(bytes.fromhex("b8 14 00 50") + call
                           + bytes.fromhex("05 14 00 31 d2 8b c8 "
                                           "8b da 8b 46 5e 99 2b c1 "
                                           "1b d3 c4 7e 36 26 89 05"),
                           0, set()))
    got = long_expr_chain(far, 0, helpers)
    assert got is not None
    assert got[0] == ("far", 0x36)
    assert got[1] == (
        "bin", "-",
        ("param", 0x5E, "", 0),
        ("random", "imm", 20, 0, 0, 20))
    two = list(disassemble(bytes.fromhex("b8 14 00 50") + call
                           + bytes.fromhex("50 b8 0a 00 50") + call
                           + bytes.fromhex("5a 03 c2"), 0, set()))
    assert random_two_call(two, 0, helpers)[:3] == (
        ("imm", 20, 0), ("imm", 10, 0), "add")
    # Reversed two-call falsification (probe RNDAR A16/A17):
    # `Random(20) + Random(10)` emits the 10-limit call first
    # (right-first), and a bytefed second call (cbw widening)
    # still parses.
    rev = list(disassemble(bytes.fromhex("b8 0a 00 50") + call
                           + bytes.fromhex("50 b8 14 00 50") + call
                           + bytes.fromhex("5a 03 c2"), 0, set()))
    assert random_two_call(rev, 0, helpers)[:3] == (
        ("imm", 10, 0), ("imm", 20, 0), "add")
    bytetwo = list(disassemble(
        bytes.fromhex("a0 54 00 98 50") + call
        + bytes.fromhex("50 b8 0a 00 50") + call
        + bytes.fromhex("5a 03 c2"), 0, set()))
    assert random_two_call(bytetwo, 0, helpers)[:3] == (
        ("cbwbyte", 0x54, 0), ("imm", 10, 0), "add")
    pusharg = list(disassemble(bytes.fromhex("b8 0a 00 50") + call
                               + bytes.fromhex("50"), 0, set()))
    assert random_call_push(pusharg, 0, helpers) == ("imm", 10, 0,
                                                     10)
    cond = list(disassemble(bytes.fromhex("b8 0a 00 50") + call
                            + bytes.fromhex("3d 05 00"), 0, set()))
    assert random_cond_cmp(cond, 0, helpers) == ("imm", 10, 0, 5,
                                                12)
    # Conditions and indexed uses parse (RNDAR C01/B06/B08).
    from tpdecomp.disasm import random_index_use
    wtab = list(disassemble(bytes.fromhex("8b f8 d1 e7 8b 85 64 00"),
                            0, set()))
    assert random_index_use(wtab, 0) == ("wordtab", 0x64, 2, 8)
    btab = list(disassemble(bytes.fromhex("8b f8 8a 85 78 00 30 e4"),
                            0, set()))
    assert random_index_use(btab, 0) == ("bytetab", 0x78, 1, 8)
    mod = list(disassemble(bytes.fromhex("b8 0a 00 50") + call
                           + bytes.fromhex("31 d2 b9 07 00 f7 f1 92"),
                           0, set()))
    assert random_divmod(mod, 0, helpers) == (
        "imm", 10, 0, "mod", ("imm", 7), 17)
    idx = list(disassemble(bytes.fromhex("8b f8 d1 e7 8b 85 64 00"),
                           0, set()))
    assert random_index_use(idx, 0) == ("wordtab", 0x64, 2, 8)


def test_random_self_op_shapes():
    """Random self-op combines parse over globals and frame slots.

    `B := B +/- Random(N)` parks in dx and truncates the
    byte store; `I := I +/- Random(N)` stashes long and
    truncates the word store (probes N1-N4/F1-F4 in
    probes/py/rndnop_probe.py). Load and store must name
    the same cell; mismatched cells and non-helpers
    decline.
    """
    from tpdecomp.disasm import random_byte_self_op, random_int_self_op
    from tpdecomp.helpers import HelperShape
    helpers = {0x10C9: HelperShape("random_limit", 2, False, "")}
    call = bytes.fromhex("9a c9 10 ae 1b")
    byte = list(disassemble(bytes.fromhex("b8 0f 00 50") + call
                            + bytes.fromhex("8b d0 a0 34 12 30 e4 "
                                            "03 c2 a2 34 12"),
                            0, set()))
    assert random_byte_self_op(byte, 0, helpers) == (
        "global", 0x1234, 15, "+", 21)
    frame = list(disassemble(bytes.fromhex("b8 0f 00 50") + call
                             + bytes.fromhex("8b d0 8a 86 fe fe "
                                             "30 e4 2b c2 88 86 "
                                             "fe fe"),
                             0, set()))
    assert random_byte_self_op(frame, 0, helpers) == (
        "local", 0x102, 15, "-", 23)
    intop = list(disassemble(bytes.fromhex("b8 0f 00 50") + call
                             + bytes.fromhex("31 d2 8b c8 8b da "
                                             "8b 86 fc fa 99 03 c1 "
                                             "13 d3 89 86 fc fa"),
                             0, set()))
    assert random_int_self_op(intop, 0, helpers) == (
        "local", 0x504, 15, "+", 28)
    split = list(disassemble(bytes.fromhex("b8 0f 00 50") + call
                             + bytes.fromhex("8b d0 a0 34 12 30 e4 "
                                             "03 c2 a2 78 56"),
                             0, set()))
    assert random_byte_self_op(split, 0, helpers) is None
    plain = list(disassemble(bytes.fromhex("b8 0f 00 50")
                             + bytes.fromhex("9a 00 00 00 00")
                             + bytes.fromhex("8b d0 a0 34 12 30 e4 "
                                             "03 c2 a2 34 12"),
                             0, set()))
    assert random_byte_self_op(plain, 0, helpers) is None


def test_plaintable_io_shapes():
    """File-I/O table shapes parse the 13ED P3082 bytes.

    The write span (shl index, folded load, cwd, dx:ax,
    default width, text_write_long/writeln/io_check) and
    the read span (text_read_int, dx park, shl index,
    folded store, readln/io_check) both resolve the
    folded base with factor 2 (probe T4 in
    probes/py/tablewrite_probe.py, R1 in
    probes/py/absoverlay_probe.py). A cx park, a missing
    widening, and non-helper calls decline.
    """
    from tpdecomp.disasm import (read_int_plaintable_call,
                                 write_int_plaintable_call)
    helpers = {0x09EC: HelperShape("text_write_long", 6, True, ""),
               0x0840: HelperShape("text_writeln", 4, True, ""),
               0x0800: HelperShape("text_readln", 4, True, ""),
               0x0990: HelperShape("text_read_int", 0, True, ""),
               0x04F4: HelperShape("io_check", 0, False, "")}
    arm = "8d be fe fd 16 57"
    idx = "8a 86 ff fe 30 e4 8b f8 d1 e7"
    write = list(disassemble(bytes.fromhex(
        arm + idx + "8b 85 32 37 99 52 50 31 c0 50 "
        "9a ec 09 ae 1b 9a 40 08 ae 1b 9a f4 04 ae 1b"),
        0, set()))
    assert write_int_plaintable_call(write, 0, helpers) == (
        -514, ("table", "local", 257, 0, 2, 0x3732), True, True,
        0, 41)
    read = list(disassemble(bytes.fromhex(
        arm + "9a 90 09 ae 1b 8b d0 " + idx + "89 95 32 37 "
        "9a 00 08 ae 1b 9a f4 04 ae 1b"),
        0, set()))
    assert read_int_plaintable_call(read, 0, helpers) == (
        -514, ("table", "local", 257, 0, 2, 0x3732), True, 37)
    cxpark = list(disassemble(bytes.fromhex(
        arm + "9a 90 09 ae 1b 8b c8 " + idx + "89 95 32 37 "
        "9a 00 08 ae 1b 9a f4 04 ae 1b"),
        0, set()))
    assert read_int_plaintable_call(cxpark, 0, helpers) is None
    nowide = list(disassemble(bytes.fromhex(
        arm + idx + "8b 85 32 37 52 50 31 c0 50 "
        "9a ec 09 ae 1b 9a 40 08 ae 1b 9a f4 04 ae 1b"),
        0, set()))
    assert write_int_plaintable_call(nowide, 0, helpers) is None
    plain = list(disassemble(bytes.fromhex(
        arm + idx + "8b 85 32 37 99 52 50 31 c0 50 "
        "9a 00 00 00 00 9a 40 08 ae 1b 9a f4 04 ae 1b"),
        0, set()))
    assert write_int_plaintable_call(plain, 0, helpers) is None


def test_emitted_names_cap_at_dos_83():
    """Emitted program/unit names fit the DOS 8.3 file stem.

    The main program compiles under DOSBox, where its name
    doubles as the file stem TPC opens, so inputs longer
    than 8 characters truncate (OTCHLAN.CRACKED.EXE links
    as OTCHLAN_.PAS; a 14-character stem is Error 15).
    Short names, digit leads, and the TPU fallback keep
    their spellings.
    """
    from tpdecomp.project import main_program_file
    from tpdecomp.reconstruct import _pascal_ident
    from tpdecomp.tpu import _ident
    assert _pascal_ident("OTCHLAN.CRACKED.EXE") == "Otchlan_"
    assert main_program_file("OTCHLAN.CRACKED.EXE") == "OTCHLAN_.PAS"
    assert _pascal_ident("OTCHLAN.EXE") == "Otchlan"
    assert main_program_file("DIGIWARR.EXE") == "DIGIWARR.PAS"
    assert _pascal_ident("9LIVES.EXE") == "P9lives"
    assert _pascal_ident("123456789.EXE") == "P1234567"
    assert _ident("OTCHLAN.CRACKED.EXE") == "Otchlan_"
    assert _ident("MYUNIT.TPU") == "Myunit"


def test_then_body_admits_break_past_join():
    """check_then_body admits the break-out idiom only on past_ok.

    A then-body ending in an unconditional forward jump past
    the join (the BCT3 Break tail) folds when past_ok holds
    and declines by default; a conditional jump past the join
    and a backward escape still decline (probes BCT3/BCT4 in
    probes/py/boolcall_probe.py).
    """
    from tpdecomp.disasm import check_then_body, disassemble
    base = bytes.fromhex("e8 03 00 08 c0 74 04 90 eb 06"
                         " 90 90 90 90 90 90 90")
    insns = list(disassemble(base, 0, set()))
    by_addr = {ins.addr: n for n, ins in enumerate(insns)}
    assert check_then_body(insns, 0, 3, 0x0B, 17, by_addr,
                           set(), {}) is None
    assert check_then_body(insns, 0, 3, 0x0B, 17, by_addr,
                           set(), {}, past_ok=True) is not None
    cond = bytes.fromhex("e8 03 00 08 c0 74 04 90 74 06"
                         " 90 90 90 90 90 90 90")
    pins = list(disassemble(cond, 0, set()))
    pins_by = {ins.addr: n for n, ins in enumerate(pins)}
    assert check_then_body(pins, 0, 3, 0x0B, 17, pins_by,
                           set(), {}, past_ok=True) is None
    back = bytes.fromhex("e8 03 00 08 c0 74 04 90 eb f6"
                         " 90 90 90 90 90 90 90")
    bins = list(disassemble(back, 0, set()))
    bins_by = {ins.addr: n for n, ins in enumerate(bins)}
    assert check_then_body(bins, 0, 3, 0x0B, 17, bins_by,
                           set(), {}, past_ok=True) is None


def test_extractor_signatures_deterministic():
    """Library signatures extract deterministically with provenance.

    The extractor parses every supplied 7.x library unit for
    procedure declarations (names, entries, parameter tags,
    result tags, callee cleanup); records sort by
    (source, unit, name, build) with repo-relative provenance.
    Pinned: the Crt routines the reconstructor relies on, with
    the exact tags, kinds, and cleanup the shapes assume.
    """
    from tpdecomp.extract_signatures_from_tpus import extract_signatures, signatures_for
    first = extract_signatures()
    assert extract_signatures() == first
    assert len(first) > 1000
    sources = {s.source for s in first}
    assert all(not Path(p).is_absolute() for p in sources)
    assert any("tp701" in p for p in sources)
    delay = signatures_for("Crt", "Delay")
    assert delay is not None and delay.nargs == 1
    assert delay.params == ((0x013E, 2),) and delay.arg_bytes == 2
    assert delay.result_tag is None and not delay.returns_bool
    keypressed = signatures_for("Crt", "KeyPressed")
    assert keypressed is not None and keypressed.nargs == 0
    assert keypressed.params == () and keypressed.arg_bytes == 0
    assert keypressed.result_tag == 0x0172 and keypressed.returns_bool
    readkey = signatures_for("Crt", "ReadKey")
    assert readkey is not None and not readkey.returns_bool
    assert readkey.result_tag == 0x01CE
    textcolor = signatures_for("Crt", "TextColor")
    assert textcolor is not None and textcolor.params == ((0x0116, 2),)
    window = signatures_for("Crt", "Window")
    assert window is not None and window.nargs == 4
    assert window.arg_bytes == 8
    gettime = signatures_for("Dos", "GetTime")
    assert gettime is not None and gettime.nargs == 4
    assert all(kind == 6 for _, kind in gettime.params)
    assert gettime.arg_bytes == 16
    assert signatures_for("Crt", "NoSuchRoutine") is None
    assert signatures_for("NoSuchUnit", "Delay") is None


def test_signature_cache_reuse(tmp_path, monkeypatch):
    """Extracted signatures reuse the build cache by SHA.

    The first call with a cache path extracts live and saves a
    manifest of provider hashes plus the records; the next call
    (with a cleared memory cache) loads from disk without
    re-parsing. A manifest mismatch, corrupt JSON, or force=True
    re-extracts instead.
    """
    import json
    import tpdecomp.extract_signatures_from_tpus as ext
    cache = tmp_path / "signatures.json"
    calls = []
    live = ext._extract_live
    monkeypatch.setattr(ext, "_extract_live",
                        lambda: calls.append(1) or live())
    first = ext.extract_signatures(cache=cache)
    assert len(first) > 1000 and len(calls) == 1
    assert cache.exists()
    ext._extract_cached.cache_clear()
    assert ext.extract_signatures(cache=cache) == first
    assert len(calls) == 1
    ext._extract_cached.cache_clear()
    ext.extract_signatures(cache=cache, force=True)
    assert len(calls) == 2
    ext._extract_cached.cache_clear()
    payload = json.loads(cache.read_text(encoding="utf-8"))
    payload["inputs"][0]["sha256"] = "0" * 64
    cache.write_text(json.dumps(payload), encoding="utf-8")
    assert ext.extract_signatures(cache=cache) == first
    assert len(calls) == 3
    ext._extract_cached.cache_clear()
    cache.write_text("{ not json", encoding="utf-8")
    assert ext.extract_signatures(cache=cache) == first
    assert len(calls) == 4


@pytest.mark.slow
@pytest.mark.extra
def test_cli_force_extract_signatures(tmp_path):
    """de.py --force-extract-signatures re-extracts the bundle."""
    from tpdecomp.cli import main
    from tpdecomp.extract_signatures_from_tpus import cache_path
    if cache_path().exists():
        cache_path().unlink()
    out = tmp_path / "bundle"
    assert main([corpus("BOMBKI", "BOMBKI.EXE").as_posix(),
                 "--project-dir", out.as_posix(),
                 "--force-extract-signatures"]) == 0
    assert cache_path().exists()
    assert (out / "BOMBKI.PAS").exists()


def test_anchor_type_ids_stable():
    """Compiler scalar type IDs agree across all 7.x providers.

    The extractor keys Boolean-ness and stub spelling off these
    tags; cross-build agreement (via each TPU's own procedure
    names) fails loudly on drift instead of silently
    mis-rendering.
    """
    from tpdecomp import stockunits
    from tpdecomp.tpu import _hash_objects, PROC_ID
    from tpdecomp.extract_signatures_from_tpus import BOOLEAN_TAG_70
    assert BOOLEAN_TAG_70 == 0x0172
    probes = {"Delay": (0x013E, 1), "TextColor": (0x0116, 1),
              "TextMode": (0x012A, 1), "KeyPressed": (0x0172, 0)}
    for root, build in stockunits._toolchain_roots():
        for filename in ("TURBO.TPL", "TPP.TPL", "TPW.TPL"):
            path = root / filename
            if not path.exists():
                continue
            data = path.read_bytes()
            for off, unit in stockunits._iter_tpus(data):
                if unit.name != "Crt" or unit.version != "7.0":
                    continue
                img = data[off:]
                got = {}
                for _, typ, name, info in _hash_objects(
                        img, unit.hdr["full_hash"] or unit.hdr["hashtable"]):
                    if typ != PROC_ID["7.0"] or name not in probes:
                        continue
                    rec = img[info:info + 30]
                    tag = int.from_bytes(rec[18:20], "little") \
                        if name == "KeyPressed" else int.from_bytes(
                            rec[24:26], "little")
                    got[name] = tag
                for name, (tag, _) in probes.items():
                    assert got.get(name) == tag, (build, filename, name)
                break


def test_longint_argument_shapes():
    """A sign-extended word pushed as a LongInt is one argument.

    `mov ax, [w] ; cwd ; push dx ; push ax` names the LongInt
    value; the combined compare pair `cmp dx, [bp+off+2]` /
    `cmp ax, [bp+off]` recovers one four-byte slot. Game
    13ED:P35DC uses this shape at both OTCHLAN main sites.
    """
    from tpdecomp.disasm import (call_with_args, disassemble,
                                 trivial_arg_text, trivial_call)
    from tpdecomp.reconstruct import _classify_long_pair
    from tpdecomp.unit_reconstruct import ParamSlot, _param_arg_text
    body = disassemble(
        bytes.fromhex("a1ac589952509adc35ed13"), 0, {8})
    target = (0x13ED, 0x35DC)
    key = (target[0] << 16) | target[1]
    assert call_with_args(body, 0, set(), {}, cross_bytes={key: 4}) \
        == (key, [("long", 2, 0)], 11)
    slot = ParamSlot(6, 4, False, "LongInt")
    names = {0x58AC: ("G58AC", "integer")}
    assert _param_arg_text(body, 0, slot, names, {}, "", []) == "G58AC"
    entries = {0x13ED: {0x35DC: "P35DC"}}
    got = trivial_call(body, 0, entries, {}, custom=True)
    assert got == ("P35DC", (("longvar", 0x58AC),), 11)
    assert trivial_arg_text(got[1], names) == "G58AC"
    compare = disassemble(bytes.fromhex("3b56083b4606"), 0, set())
    recovered = _classify_long_pair(compare, 6, {})
    assert recovered is not None
    assert (recovered.size, recovered.typename) == (4, "LongInt")


def test_trivial_arg_text_renders_shared_forms():
    """One renderer spells trivial-call arguments everywhere.

    Bare calls take none, immediates spell numerically, and
    variables resolve through Word/Integer globals only - a
    byte variable stays unnameable even feeding `mov al,
    [b]`. The main body and the pre-entry pieces share it,
    so neither backend can drift from the other.
    """
    from tpdecomp.disasm import trivial_arg_text
    assert trivial_arg_text((), {}) == ""
    assert trivial_arg_text((("imm", 6),), {}) == "6"
    assert trivial_arg_text((("imm", 0),), {}) == "0"
    assert trivial_arg_text((("var", 0x1234),),
                            {0x1234: ("G1234", "word")}) == "G1234"
    assert trivial_arg_text((("var", 0x1234),),
                            {0x1234: ("G1234", "integer")}) == "G1234"
    assert trivial_arg_text((("var", 0x1234),),
                            {0x1234: ("G1234", "byte")}) is None
    assert trivial_arg_text((("var", 0x1234),), {}) is None


def test_repeat_cond_text_shared():
    """Numeric repeat-exit rendering shared by both paths.

    R2's signedness rules (a high-bit imm8 spells a negative
    Integer constant only - probe COND2) and taken-meaning exits
    live in one helper used by the main block and the units:
    every common idiom renders through the taken-to-skip
    complement (probes RPFAR6/RPFARSI6 in
    probes/py/repfar_probe.py), including byte cells, which
    render plain like the `if` rows (probe BYTEREL in
    probes/py/condidiom_probe.py).
    """
    from tpdecomp.disasm import repeat_cond_text
    assert repeat_cond_text(("G", "word"), 2, 5, "jne") == "G <> 5"
    assert repeat_cond_text(("G", "word"), 2, 5, "je") == "G = 5"
    assert repeat_cond_text(("G", "integer"), 1, 0xFE, "jne") == \
        "G <> -2"
    assert repeat_cond_text(("G", "integer"), 2, 0x8000, "jne") == \
        "G <> -32768"
    assert repeat_cond_text(("G", "word"), 1, 0x80, "jne") is None
    assert repeat_cond_text(None, 2, 5, "jne") is None
    assert repeat_cond_text(("G", "byte"), 2, 5, "jne") == "G <> 5"
    assert repeat_cond_text(("G", "byte"), 1, 5, "jne") == "G <> 5"
    assert repeat_cond_text(("G", "word"), 1, 10, "ja") == "G > 10"
    assert repeat_cond_text(("G", "word"), 1, 10, "jbe") == "G <= 10"
    assert repeat_cond_text(("G", "integer"), 1, 10, "jg") == "G > 10"
    assert repeat_cond_text(("G", "integer"), 1, 10, "jle") == "G <= 10"
    assert repeat_cond_text(("G", "word"), 1, 10, "jg") is None
    assert repeat_cond_text(("G", "integer"), 1, 10, "ja") is None
    assert repeat_cond_text(("G", "word"), 1, 10, "jo") is None
    assert repeat_cond_text(("G", "byte"), 0, 5, "ja") == "G > 5"


def test_repeat_bool_far_end_shape():
    """Far boolean repeat exit: over-jump plus backward jmp.

    Probe REPEATFAR in probes/py/repeatfar_probe.py proves a
    body past the short-jump range closes `repeat..until` with
    `jne`-over plus near `jmp`-back (the 1BC4 tune loop at
    0x498); probe RPTFARNE pins the `je`-over mirror (`until
    not`). The short repeat (`je`-back, see repeat_bool_end)
    and while-break (trampoline) match neither. Only the
    backward near form converts; a shortenable E9, a non-over
    jump, or a forward jmp stays bytes, as does anything but
    the exact test bytes.
    """
    from tpdecomp.disasm import disassemble, repeat_bool_far_end
    from tpdecomp.mz import parse_mz
    data = game_data("BOMBKI.EXE")
    code = bytes(parse_mz(data).image[0x1BC4 * 16:0x1BC4 * 16 + 0x500])
    insns = disassemble(code, 0, set())
    pos = next(n for n, i in enumerate(insns) if i.addr == 0x498)
    assert repeat_bool_far_end(insns, pos) == \
        (0x1C0F, 0x308, 0x3C8, 12, "jne")
    # Not the shape: je missing over, jne missing over,
    # forward jmp, shortenable E9, wrong test bytes.
    base = [i.raw for i in insns[pos:pos + 4]]
    assert repeat_bool_far_end(list(disassemble(
        base[0] + b"\x08\xc0\x74\x02" + base[3], 0, set())), 0) is None
    # Negated mirror: `je`-over landing past the jmp exits
    # negated (probe RPTFARNE).
    assert repeat_bool_far_end(list(disassemble(
        base[0] + b"\x08\xc0\x74\x03\xe9\x70\xff", 0x200, set())),
        0)[4] == "je"
    assert repeat_bool_far_end(list(disassemble(
        base[0] + b"\x08\xc0\x75\x05" + base[3], 0, set())), 0) is None
    assert repeat_bool_far_end(list(disassemble(
        base[0] + b"\x08\xc0\x75\x03\xe9\x00\x01", 0, set())), 0) is None
    assert repeat_bool_far_end(list(disassemble(
        base[0] + b"\x08\xc0\x75\x03\xe9\x24\x00", 0, set())), 0) is None
    assert repeat_bool_far_end(list(disassemble(
        base[0] + b"\x09\xc0\x75\x03" + base[3], 0, set())), 0) is None


def test_qualify_segments_rejects_non_70():
    from tpdecomp.segments import qualify_segments
    with pytest.raises(ValueError):
        qualify_segments(fx("tp55", "EMPTY.EXE"))


@pytest.mark.slow
def test_unit_string_candidates_avoid_spans_and_relocations():
    """Candidates avoid located spans and relocation words, not all code.

    Both images, every unit segment: a candidate overlapping a located
    span or relocation site means the detector's structural evidence is
    being misapplied. Frameless code can still resemble a string and is
    checked separately by unit reachability.
    """
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import _procedure_spans
    from tpdecomp.segments import qualify_segments, unit_strings
    for name in ("BOMBKI.EXE", "OTCHLAN.EXE"):
        data = game_data(name)
        mz = parse_mz(data)
        ends = dict(mz.relocation_segment_ranges())
        for seg in qualify_segments(data):
            if seg.kind != "unit":
                continue
            para = seg.paragraph
            body = mz.image[para * 16:ends[para] * 16]
            spans = _procedure_spans(body)
            relocs = {off for seg_no, off in mz.relocs
                      if seg_no == para and off + 2 <= len(body)}
            for rec in unit_strings(data, para):
                covered = set(range(rec.offset, rec.offset + len(rec.text) + 1))
                assert not any(a <= rec.offset and rec.offset + len(rec.text) < b
                               for a, b in spans)
                assert not covered & relocs
                assert len(rec.text) == body[rec.offset]


def test_stock_init_registry_covers_bundled_toolchains():
    """Init matchers exist for every stock TPU that has an init section."""
    from tpdecomp.stockunits import stock_unit_inits
    registry = stock_unit_inits()
    if not registry:
        pytest.skip("no toolchains with stock TPUs installed")
    names = {(entry.unit.lower(), entry.build) for entry in registry}
    assert ("crt", "7.0") in names and ("crt", "7.01") in names
    assert ("printer", "7.0") in names
    assert len([e for e in registry
                if e.unit == "Crt" and e.build == "7.01"][0].code) == 46
    # Units without init sections never register, whatever the build.
    assert not {unit for unit, _ in names} & {
        "system", "overlay", "dos", "strings", "math", "windos",
        "winapi", "wintypes", "winprocs", "win31"}


def test_stock_init_identifies_crt_units():
    """Linked Crt inits match; game units and init-less segments do not."""
    from tpdecomp.stockunits import identify_stock_unit, stock_unit_inits
    if not stock_unit_inits():
        pytest.skip("no toolchains with stock TPUs installed")
    data = game_data("BOMBKI.EXE")
    hits = identify_stock_unit(data, 0x1C0F)
    assert {hit.unit for hit in hits} == {"Crt"}
    assert {"7.0", "7.01"} <= {hit.build for hit in hits}
    assert identify_stock_unit(data, 0x0F5D) == []
    assert identify_stock_unit(data, 0x1BC4) == []
    other = game_data("OTCHLAN.EXE")
    assert {hit.unit for hit in identify_stock_unit(other, 0x1B4C)} == {"Crt"}
    assert identify_stock_unit(other, 0x1CDD) == []


def test_file_argument_implicit_standard_pair():
    """The measured pairing emits no file argument; others stay explicit.

    The offsets are per-run state (see set_standard_files), so the
    test sets the pair it exercises instead of relying on the
    default another build may have replaced.
    """
    from tpdecomp.reconstruct import _file_argument, set_standard_files
    set_standard_files((0x06A2, 0x07A2))
    assert _file_argument("G06A2", 0x06A2) == ""
    assert _file_argument("G07A2", 0x07A2) == ""
    assert _file_argument("Unit.Globals.G07A2", 0x07A2) == ""
    assert _file_argument("G007E", 0x007E) == "G007E, "
    assert _file_argument("T", 0x1234) == "T, "


def test_demote_unreferenced_system():
    """System units demote to underscore doc-only exactly at zero demand.

    Demand counts the System unit's public names (plus qualified
    `UNIT.` uses) in other PAS files only; the stub's own
    declarations never count. Demotion renames the pair (bytes
    kept for debugging reference, never linked - `link_objects`
    excludes underscore objects) and strips the unit from
    every uses clause (dropping an emptied clause entirely);
    game units never demote, and a referenced filler public
    retains the linked stub.
    """
    from tpdecomp.project import _demote_unreferenced_system, link_objects
    units = {0x1C71: ("TPD1C71", "TPDR1C71"),
             0x0F5D: ("TPD0F5D", "TPDR0F5D")}
    kinds = {0x1C71: "system", 0x0F5D: "unit"}
    extras = {0x1C71: {"TPDR1D49": 0xD80}, 0x0F5D: {}}
    main = ("unit BOMBKI;\ninterface\nuses TPD1C71, TPD0F5D;\n"
            "implementation\nend.\n")
    stub = ("unit TPD1C71;\n{ System unit segment: binary object "
            "kept for linking, never decoded }\ninterface\n"
            "procedure TPDR1C71;\nprocedure TPDR1D49;\n"
            "{$L TPD1C71.OBJ}\nimplementation\n"
            "procedure TPDR1C71; external;\n"
            "procedure TPDR1D49; external;\nend.\n")

    # Referenced: everything retained as-is.
    files = {"BOMBKI.PAS": main + "  call TPDR1C71 + 0291h\n",
             "TPD1C71.PAS": stub, "TPD1C71.OBJ": b"obj"}
    assert _demote_unreferenced_system(files, units, kinds, extras) is files

    # Filler public referenced: retained linked.
    files = {"BOMBKI.PAS": main + "  call TPDR1D49\n",
             "TPD1C71.PAS": stub, "TPD1C71.OBJ": b"obj"}
    assert _demote_unreferenced_system(files, units, kinds, extras) is files

    # Qualified unit reference: retained linked.
    files = {"BOMBKI.PAS": main + "  x := TPD1C71.G0052;\n",
             "TPD1C71.PAS": stub, "TPD1C71.OBJ": b"obj"}
    assert _demote_unreferenced_system(files, units, kinds, extras) is files

    # Zero demand: renamed pair kept, uses stripped, rest untouched.
    files = {"BOMBKI.PAS": main,
             "TPD0F5D.PAS": "unit TPD0F5D;\ninterface\nuses TPD1C71;\n"
                            "implementation\nend.\n",
             "TPD1C71.PAS": stub, "TPD1C71.OBJ": b"obj",
             "TPD0F5D.OBJ": b"obj"}
    out = _demote_unreferenced_system(files, units, kinds, extras)
    assert "TPD1C71.PAS" not in out and "TPD1C71.OBJ" not in out
    assert out["_TPD1C71.OBJ"] == b"obj"
    doc = out["_TPD1C71.PAS"]
    assert "unit _TPD1C71;" in doc
    assert "{$L _TPD1C71.OBJ}" in doc
    assert "documentation only: System unit equivalent" in doc
    assert "procedure TPDR1C71; external;" in doc
    assert "TPD1C71" not in out["BOMBKI.PAS"]
    assert "uses TPD0F5D;" in out["BOMBKI.PAS"]
    assert "uses" not in out["TPD0F5D.PAS"]
    assert "TPD0F5D.PAS" in out and "TPD0F5D.OBJ" in out
    assert "_TPD1C71.OBJ" not in link_objects(out)


def test_demote_pinned_system_survives_without_text_demand():
    """OMF-pinned System units survive zero text demand.

    A uses-only edge with no converted reference still needs
    the link when a linked OBJ names the unit's publics in
    its OMF externals (the minimal cyclic pair's System has
    no TPDR text anywhere); `pinned` carries those names from
    the relocation table. Unpinned behavior is unchanged.
    """
    from tpdecomp.project import _demote_unreferenced_system
    units = {0x1C71: ("TPD1C71", "TPDR1C71"),
             0x0F5D: ("TPD0F5D", "TPDR0F5D")}
    kinds = {0x1C71: "system", 0x0F5D: "unit"}
    extras = {0x1C71: {}, 0x0F5D: {}}
    stub = ("unit TPD1C71;\ninterface\nprocedure TPDR1C71;\n"
            "{$L TPD1C71.OBJ}\nimplementation\n"
            "procedure TPDR1C71; external;\nend.\n")
    files = {"BOMBKI.PAS": "unit BOMBKI;\ninterface\nuses TPD0F5D;\n"
                           "implementation\nend.\n",
             "TPD0F5D.PAS": "unit TPD0F5D;\ninterface\nuses TPD1C71;\n"
                            "implementation\nend.\n",
             "TPD1C71.PAS": stub, "TPD1C71.OBJ": b"obj"}
    out = _demote_unreferenced_system(files, units, kinds, extras,
                                      pinned={"TPD1C71"})
    assert "TPD1C71.PAS" in out and "TPD1C71.OBJ" in out
    assert "uses TPD1C71;" in out["TPD0F5D.PAS"]


def test_demote_system_alias_links_symbol_only():
    """A referenced stock System links as a symbol-only alias.

    With try_alias, a System unit whose stock evidence names
    System alone, that no OBJ pins, no Pascal `UNIT.` reference
    names, and that carries no extra publics, keeps its names
    and uses slot but ships an empty object: TPC places the
    zero-width segment at the next unit's address (the linked
    stock System). Pinned units, Pascal references, extra
    publics, missing evidence, and no_alias all decline.
    """
    from tpdecomp.project import _demote_unreferenced_system
    units = {0x1BAE: ("TPD1BAE", "TPDR1BAE"),
             0x0D57: ("TPD0D57", "TPDR0D57")}
    kinds = {0x1BAE: "system", 0x0D57: "unit"}
    stub = ("unit TPD1BAE;\n{ System unit segment: binary object "
            "kept for linking, never decoded }\n"
            "{ stock code match: System (7.0, 7.01) }\ninterface\n"
            "procedure TPDR1BAE;\n{$L TPD1BAE.OBJ}\nimplementation\n"
            "procedure TPDR1BAE; external;\nend.\n")
    main = ("unit TPD0D57;\ninterface\nuses TPD1BAE;\n"
            "implementation\nend.\n")

    def run(consumer, extras, **kwargs):
        files = {"TPD0D57.PAS": consumer,
                 "TPD1BAE.PAS": stub, "TPD1BAE.OBJ": b"full"}
        return _demote_unreferenced_system(files, units, kinds, extras,
                                           try_alias=True, **kwargs)

    raw = main + "  call TPDR1BAE + 10C9h\n"
    out = run(raw, {0x1BAE: {}, 0x0D57: {}})
    assert "TPD1BAE.PAS" in out and "TPD1BAE.OBJ" in out
    assert "uses TPD1BAE;" in out["TPD0D57.PAS"]
    assert "symbol-only alias, stock System provides" in out["TPD1BAE.PAS"]
    assert out["TPD1BAE.OBJ"] != b"full"
    assert out["TPD1BAE.OBJ"].startswith(b"\x80\x04\x00\x02::")

    # Every guard declines back to the full linked object.
    full = run(raw, {0x1BAE: {}, 0x0D57: {}}, pinned={"TPD1BAE"})
    assert full["TPD1BAE.OBJ"] == b"full"
    pascal = run(main + "  x := TPD1BAE.G0052;\n",
                 {0x1BAE: {}, 0x0D57: {}})
    assert pascal["TPD1BAE.OBJ"] == b"full"
    fillers = run(raw, {0x1BAE: {"TPDR1BFF": 0x100}, 0x0D57: {}})
    assert fillers["TPD1BAE.OBJ"] == b"full"
    skipped = run(raw, {0x1BAE: {}, 0x0D57: {}}, no_alias={"TPD1BAE"})
    assert skipped["TPD1BAE.OBJ"] == b"full"
    bare_files = {"TPD0D57.PAS": raw,
                  "TPD1BAE.PAS": stub.replace(
                      "{ stock code match: System (7.0, 7.01) }\n", ""),
                  "TPD1BAE.OBJ": b"full"}
    bare = _demote_unreferenced_system(bare_files, units, kinds,
                                       {0x1BAE: {}, 0x0D57: {}},
                                       try_alias=True)
    assert bare["TPD1BAE.OBJ"] == b"full"


@pytest.mark.slow
def test_bundle_progress_callback_reports_kinds(bombki_bundle):
    """The CLI progress path reports unit kinds without failing.

    `reconstruct_bundle` with a progress callback used to crash
    iterating segment bounds (only the callback-less path ran in
    tests, so `de.py --project-dir` failed). The callback changes
    nothing about the emitted files.
    """
    from tpdecomp.project import reconstruct_bundle
    data = game_data("BOMBKI.EXE")
    seen = []
    first = bombki_bundle
    second = reconstruct_bundle(data, "BOMBKI.EXE", progress=seen.append)
    assert second == first
    assert any(line.startswith("bundle: ") for line in seen)
    assert "unit" in next(line for line in seen
                           if line.startswith("bundle: "))
    # Lead-first grouping across the whole bundle run: every
    # indented detail sits under a flush lead with the same
    # subject, and the main-segment announce happens once.
    lead = None
    for line in seen:
        subject = line.strip().split(":")[0]
        if line.startswith(" "):
            assert subject == lead
        else:
            lead = subject
    assert seen.count("analyse: disassembling main code segment") == 1


@pytest.mark.slow
@pytest.mark.extra
def test_cli_project_dir_writes_bundle(tmp_path):
    """`de.py --project-dir` writes the same bundle the API returns.

    The run takes the shipped defaults, so the expected render is
    the API called the way the CLI calls it: the default config
    names TP 7.0 System routines (`system_names = yes`), which
    adds the symbol-note header comment to the main source.
    """
    from tpdecomp.cli import main
    from tpdecomp.project import reconstruct_bundle
    from tpdecomp.tpu import load_system_symbols
    data = game_data("BOMBKI.EXE")
    bundle = reconstruct_bundle(data, "BOMBKI.EXE",
                                far_names=load_system_symbols(),
                                tpu_dir=corpus("BOMBKI").as_posix())
    out = tmp_path / "bundle"
    assert main([corpus("BOMBKI", "BOMBKI.EXE").as_posix(),
                 "--project-dir", out.as_posix(), "--no-ledger"]) == 0
    on_disk = {path.name: (path.read_bytes() if path.suffix == ".OBJ"
                           else path.read_text())
               for path in sorted(out.iterdir())}
    assert set(on_disk) == set(bundle)
    for filename, contents in bundle.items():
        if isinstance(contents, bytes):
            assert on_disk[filename] == contents
        else:
            assert on_disk[filename] == contents.replace("\r\n", "\n")


def test_strongly_connected_groups_cycles():
    """Uses-graph partition for the bundle emitter: mutual callers group."""
    from tpdecomp.project import _strongly_connected
    assert _strongly_connected({1: {2}, 2: set(), 3: set()}) == [[1], [2], [3]]
    assert _strongly_connected({1: {2}, 2: {1}, 3: {2}}) == [[1, 2], [3]]
    assert _strongly_connected({1: {2}, 2: {3}, 3: set()}) == [[1], [2], [3]]
    assert _strongly_connected({1: {1}}) == [[1]]
    assert _strongly_connected({}) == []


def test_stock_patch_roundtrip(tmp_path):
    """Patch file + recreated TPU verify each other exactly.

    Needs the 7.01 toolchain (skipped without it): the Crt
    patch spans substitute into the stock TPU slice and the
    result re-parses; writing twice is idempotent, new content
    takes the next index.
    """
    if not Path("tools/tp701/TURBO.TPL").exists():
        pytest.skip("no 7.01 toolchain installed")
    from tpdecomp.stockunits import (parse_patch_file,
                                     recreate_patched_tpu,
                                     scan_stock_windows,
                                     stock_tpu_image,
                                     write_stock_patch)
    data = game_data("OTCHLAN.EXE")
    scans = [s for s in scan_stock_windows(data) if s.spans]
    assert len(scans) == 1 and scans[0].paragraph == 0x1B4C
    scan = scans[0]
    stock, source, sha256, tpu_offset = stock_tpu_image(
        scan.unit, scan.builds[0])
    first = write_stock_patch(tmp_path, scan, stock, source,
                               sha256, tpu_offset)
    assert first[2] is True
    again = write_stock_patch(tmp_path, scan, stock, source,
                               sha256, tpu_offset)
    assert again == (first[0], first[1], False)
    assert sorted(p.name for p in tmp_path.iterdir()) == \
        sorted([first[0], first[1]])
    patch = parse_patch_file((tmp_path / first[0]).read_text())
    assert patch.unit == "Crt" and len(patch.spans) == 6
    assert recreate_patched_tpu(stock, patch) == \
        (tmp_path / first[1]).read_bytes()
    with pytest.raises(ValueError):
        parse_patch_file("[patch]\nunit = Crt\n")


def test_find_matching_record_ignores_comments(tmp_path):
    """Record identity is semantic, not textual.

    A stored record matches scan text with different comment
    lines; different spans (or malformed files) never match.
    Uses shipped record 2 (needs it present, no toolchain).
    """
    from tpdecomp.stockunits import find_matching_record
    body = Path("tools/tp701.patches/crt.tpu.patch.2").read_text()
    (tmp_path / "crt.tpu.patch.1").write_text(body)
    stripped = "\n".join(
        line for line in body.splitlines()
        if not line.startswith("#")) + "\n"
    assert stripped != body
    assert find_matching_record(
        tmp_path, "crt", stripped) == ("crt.tpu.patch.1", "crt.tpu.1")
    other = stripped.replace("offset = 0x2C", "offset = 0x2D", 1)
    assert other != stripped
    assert find_matching_record(tmp_path, "crt", other) is None
    (tmp_path / "crt.tpu.patch.1").write_text("not a record\n")
    assert find_matching_record(tmp_path, "crt", stripped) is None


@pytest.mark.parametrize("directory,index,builds,pins", [
    ("tools/tp701.patches", 2, ("7.01", "7.0"), [
        (0x29, "a2", "a3"),
        (0x2C, "a205", "40a3"),
        (0x2F, None, "3bd17205b8ffffeb02"),
    ]),
    ("tools/tp701.patches", 3, ("7.01", "7.0"), [
        (0x53, "b93700", "b97e00"),
    ]),
    ("tools/tp701.patches", 4, ("7.01", "7.0"), [
        (0x53, "b93700", "b9ffff"),
    ]),
    ("tools/tp701.patches", 5, ("7.01", "7.0"), [
        (0x53, "b93700", "b9ff00"),
    ]),
    ("tools/tp701.patches", 6, ("7.01", "7.0"), [
        (0x3A, "bf6c00268a1d263a1d74fb268a1db8e4ff99e83c02"
               "f7d0f7d2b93700f7f1", "90" * 30),
    ]),
    ("tools/tp701.patches", 7, ("7.01", "7.0"), [
        (0x53, "b93700f7f1", "b8ffff9090"),
    ]),
    ("tools/tp701.patches", 8, ("7.01", "7.0"), [
        (0x54, "3700", "2702"),
    ]),
])
def test_recorded_rte200_patch_definitions(directory, index, builds,
                                           pins):
    """Shipped RTE200 patch definitions verify end to end.

    Each recorded patch file parses, names Crt with the pinned
    builds, carries the pinned span bytes, substitutes into its
    declared stock source, and reproduces its sibling .tpu.N
    (which re-parses). Needs the toolchains (skipped without).
    """
    base = Path(directory)
    if not (base / f"crt.tpu.patch.{index}").exists():
        pytest.skip("patch record absent")
    from tpdecomp.stockunits import (parse_patch_file,
                                     recreate_patched_tpu,
                                     stock_tpu_image)
    patch = parse_patch_file(
        (base / f"crt.tpu.patch.{index}").read_text())
    assert patch.unit == "Crt" and patch.builds == builds
    assert len(patch.spans) == len(pins)
    for (offset, original, new), span in zip(pins, patch.spans):
        assert span[0] == offset
        if original is not None:
            assert span[1] == bytes.fromhex(original)
        assert bytes.fromhex(new) in span[2]
    if not Path(patch.source).exists():
        pytest.skip("no 7.01 toolchain installed")
    stock, source, sha256, tpu_offset = stock_tpu_image("Crt", "7.01")
    assert (patch.source, patch.source_sha256,
            patch.tpu_offset) == (source, sha256, tpu_offset)
    assert recreate_patched_tpu(stock, patch) == \
        (base / f"crt.tpu.{index}").read_bytes()


def test_patch_cli_flags_and_refusal(tmp_path, capsys, monkeypatch):
    """--yes/--no conflict errors; non-TTY refuses without hanging.

    The offer helper is driven directly (no DOSBox): --yes
    writes patch files under a tmp root, --no and non-TTY
    refuse with a note. Interactive accept answers y. An
    identical already-recorded patch is skipped silently in
    every mode - never asked for twice. Needs the 7.01
    toolchain for detection (skipped without).
    """
    if not Path("tools/tp701/TURBO.TPL").exists():
        pytest.skip("no 7.01 toolchain installed")
    import io
    import sys
    from tpdecomp import cli as _cli
    from tpdecomp import stockunits as _su
    from tpdecomp.stockunits import scan_stock_windows
    data = game_data("OTCHLAN.EXE")
    scans = [s for s in scan_stock_windows(data) if s.spans]
    assert len(scans) == 1
    monkeypatch.setattr(_su, "stock_patches_dir",
                        lambda version, root=None: tmp_path)
    real_image = _su.stock_tpu_image
    monkeypatch.setattr(_su, "stock_tpu_image",
                        lambda unit, build: real_image(unit, build))
    _cli._offer_stock_patches(data, False)
    assert "patch available" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    _cli._offer_stock_patches(data, None)
    assert "-y records it" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []

    class _Tty(io.StringIO):
        def isatty(self):
            return True

    for answer in ("y", "YES"):
        for name in ("crt.tpu.patch.1", "crt.tpu.1"):
            p = tmp_path / name
            if p.exists():
                p.unlink()
        monkeypatch.setattr(sys, "stdin", _Tty(answer + "\n"))
        _cli._offer_stock_patches(data, None)
        assert (tmp_path / "crt.tpu.patch.1").exists()
    monkeypatch.setattr(sys, "stdin", _Tty("n\n"))
    capsys.readouterr()
    for name in ("crt.tpu.patch.1", "crt.tpu.1"):
        (tmp_path / name).unlink()
    _cli._offer_stock_patches(data, None)
    assert "patch available" not in capsys.readouterr().err

    import time as _time
    ticks = iter([100.0, 105.0])
    monkeypatch.setattr(_time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(sys, "stdin", _Tty("y\n"))
    waited = _cli._offer_stock_patches(data, None)
    assert waited == 5.0
    assert (tmp_path / "crt.tpu.patch.1").exists()
    # Already recorded: every mode stays silent from here on.
    capsys.readouterr()
    _cli._offer_stock_patches(data, True)
    _cli._offer_stock_patches(data, False)
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    _cli._offer_stock_patches(data, None)
    assert capsys.readouterr().err == ""
    assert sorted(p.name for p in tmp_path.iterdir()) == \
        ["crt.tpu.1", "crt.tpu.patch.1"]

    p = tmp_path / "x.exe"
    p.write_bytes(game_data("BOMBKI.EXE"))
    with pytest.raises(SystemExit):
        _cli.main([str(p), "-p", str(tmp_path / "b"),
                   "--yes", "--no"])
    """`Dos` (7.x) wins over `DOS` (5.5), deterministically."""
    from tpdecomp.project import _stock_unit_name
    assert _stock_unit_name(["Dos", "Dos", "DOS"],
                            ["7.0", "7.01", "5.5"]) == "Dos"
    assert _stock_unit_name(["DOS", "Dos"],
                            ["5.5", "7.0"]) == "Dos"
    assert _stock_unit_name(["Crt"], ["7.01"]) == "Crt"


def test_cycle_impl_edges_prefers_lower_para_impl_user():
    """2-cycle orientation is forced by image order (probe R-b).

    The impl-user links first, so the lower-para member takes
    implementation-uses regardless of member order; larger
    cycles take minimal feedback-arc sets, lexicographic
    tie-break; acyclic input needs nothing. All deterministic.
    """
    from tpdecomp.project import _cycle_impl_edges
    assert _cycle_impl_edges([0xD57, 0x13ED],
                             {0xD57: {0x13ED}, 0x13ED: {0xD57}}) == \
        {0xD57: {0x13ED}}
    assert _cycle_impl_edges([0x13ED, 0xD57],
                             {0xD57: {0x13ED}, 0x13ED: {0xD57}}) == \
        {0xD57: {0x13ED}}
    assert _cycle_impl_edges([2, 4], {2: {4}, 4: {2}}) == {2: {4}}
    assert _cycle_impl_edges([1, 2, 3],
                             {1: {2}, 2: {3}, 3: {1}}) == {1: {2}}
    assert _cycle_impl_edges([1, 2], {1: {2}, 2: set()}) == {}
    assert _cycle_impl_edges([1], {1: set()}) == {}


def test_entry_renames_unique_link_wide():
    """Colliding P-names gain a unit suffix, lowest para keeps the base.

    OMF publics share one link namespace (the minimal pair has
    P0000 twice); uncollided names map to themselves, so DAG
    inputs are unaffected.
    """
    from tpdecomp.project import _entry_renames
    assert _entry_renames([2, 4], {2: {0: "P0000"}, 4: {0: "P0000"}}) == \
        {(4, "P0000"): "P0000_U0004"}
    assert _entry_renames([4, 2], {2: {0: "P0000"}, 4: {0: "P0000"}}) == \
        {(4, "P0000"): "P0000_U0004"}
    assert _entry_renames([2, 4], {2: {0: "P0000"},
                                   4: {1: "P0001"}}) == {}


@pytest.mark.slow
def test_no_comments_render_is_code_identical(bombki_bundle):
    """`comments = no` strips notes without touching any code line.

    The config key (set_comments) removes every explanatory note:
    the file headers, the `{ code at ... }` region markers, the
    instruction notes and the inline var comments. Directives are
    not notes and stay: the stubs keep their `{$L ...OBJ}`
    links, and the main block needs no `{$S}` toggle (every
    part compiles with stack checking on). Removing all comment
    spans from both renders leaves identical code, so the switch
    cannot change a compiled byte; the parked-unit audit wrapper
    is a wrapper (not a note) and survives as it is.
    """
    from tpdecomp.project import reconstruct_bundle
    from tpdecomp.reconstruct import set_comments
    data = game_data("BOMBKI.EXE")
    set_comments(False)
    try:
        plain = reconstruct_bundle(data, "BOMBKI.EXE")
    finally:
        set_comments(True)

    def strip(source):
        lines = []
        in_comment = False
        for line in source.splitlines():
            buf = ""
            for ch in line:
                if in_comment:
                    if ch == "}":
                        in_comment = False
                elif ch == "{":
                    in_comment = True
                else:
                    buf += ch
            lines.append(buf.rstrip())
        return [line for line in lines if line.strip()]

    for name, default in bombki_bundle.items():
        if not name.endswith(".PAS") or not isinstance(default, str):
            continue
        assert strip(plain[name]) == strip(default), name
    assert "{ ds:" not in plain["TPD129D.PAS"]
    assert "{$L _TPD1C71.OBJ}" in plain["_TPD1C71.PAS"]
    assert "{$S-" not in plain["BOMBKI.PAS"]


@pytest.mark.slow
@pytest.mark.extra
def test_cli_ratio_marks_binary_objects(tmp_path, capsys):
    """The per-unit metric flags OMF-backed stubs as binary objects.

    A stub PAS reports 0 asm lines without containing any decoded
    code, so the report must say so next to the numbers; decoded
    units and the main program carry no marker.
    """
    from tpdecomp.cli import main
    out = tmp_path / "bundle"
    assert main([corpus("BOMBKI", "BOMBKI.EXE").as_posix(),
                 "--project-dir", out.as_posix()]) == 0
    report = capsys.readouterr().err
    rows = {}
    extra = {}
    for line in report.splitlines():
        tokens = line.split()
        if not tokens:
            continue
        if tokens[0].endswith(".PAS"):
            rows[tokens[0]] = tokens[1:]
        elif tokens[0] == "System":
            extra[tokens[0]] = tokens[1:]
    # 1529: interface fits the $D+ line budget (provenance trails
    # on the unit line, var blocks join per TPU block), the dropped
    # plik section is emitted, and bodies relay onto $D+ line
    # tables (packing statements); the 0263h gap models as implicit
    # alignment padding once the main string-if inversions land.
    assert rows["PRZEDM.PAS"][:3] == ["1529", "0", "100.0"]
    assert rows["PRZEDM.PAS"][3:6] == ["37488", "/", "37488"]
    assert rows["PRZEDM.PAS"][6] == "129D"
    assert rows["PRZEDM.PAS"][7] == "0"
    assert rows["PRZEDM.PAS"][8:11] == ["1288", "/", "1288"]
    assert rows["PRZEDM.PAS"][11:14] == ["33", "/", "33"]
    assert rows["SWIAT.PAS"][:3] == ["434", "0", "100.0"]
    assert rows["MONSTRA.PAS"][:3] == ["52", "0", "100.0"]
    # Documentary wrappers add no code to the link: dashed shares.
    assert rows["_TPD1C0F.PAS"][:3] == ["-", "-", "-"]
    assert rows["_TPD1C0F.PAS"][12:] == [
        "[PAS+OBJ", "==", "Crt", "equiv]"]
    # The demoted System shim: original size kept, no linked side,
    # 7 relocs against 0 (the stub never reaches the link).
    assert rows["_TPD1C71.PAS"][:3] == ["-", "-", "-"]
    assert rows["_TPD1C71.PAS"][3:6] == ["3456", "/", "-"]
    assert rows["_TPD1C71.PAS"][8] == "7"
    assert rows["_TPD1C71.PAS"][10] == "0"
    assert rows["_TPD1C71.PAS"][12:] == [
        "[PAS+OBJ", "==", "System", "equiv]"]
    # Main is fully converted now (2277 named, was 2279 wrapped,
    # 2274 raw and, long ago, 2236 Pascal / 551 asm lines).
    assert rows["BOMBKI.PAS"][:3] == ["2277", "0", "100.0"]
    assert len(rows["BOMBKI.PAS"]) == 12
    assert extra["System"][0:3] == ["-", "-", "-"]
    assert extra["System"][3:6] == ["-", "/", "3456"]
    assert extra["System"][6] == "1C71"
    # Implicit System: no original side, so no reloc tally either.
    assert extra["System"][8] == "-"
    # Byte-perfect: one screen line (no digests there) and both
    # digests in the project dir, one per file line.
    import hashlib
    data = game_data("BOMBKI.EXE")
    digest = hashlib.sha256(data).hexdigest()
    assert "Decompiled byte-perfect." in report
    assert "SHA256" not in report
    assert (out / "byte-perfect.txt").read_text(encoding="ascii") == (
        f"SHA256 EXE source: {digest}\nSHA256 EXE decomp: {digest}\n")
    # Numeric cores align across rows (markers dangle past them).
    cores = [line.split("  [")[0].rstrip() for line in report.splitlines()
             if line.split() and (line.split()[0] in rows
                                  or line.split()[0] in extra)]
    assert len({len(core) for core in cores}) == 1


@pytest.mark.slow
@pytest.mark.extra
def test_cli_table_without_link_has_dashes(tmp_path, capsys):
    """--no-ledger prints the same table with dashed link columns.

    No link means no byte-perfect verdict either: a stale
    byte-perfect.txt from an earlier run is removed.
    """
    from tpdecomp.cli import main
    out = tmp_path / "bundle"
    out.mkdir()
    stale = out / "byte-perfect.txt"
    stale.write_text("SHA256 EXE source: old\n", encoding="ascii")
    assert main([corpus("BOMBKI", "BOMBKI.EXE").as_posix(),
                 "--project-dir", out.as_posix(), "--no-ledger"]) == 0
    assert not stale.exists()
    report = capsys.readouterr().err
    assert "linked with" not in report
    rows = {}
    for line in report.splitlines():
        tokens = line.split()
        if tokens and tokens[0].endswith(".PAS"):
            rows[tokens[0]] = tokens[1:]
    # 1529: interface fits the $D+ line budget and the dropped
    # plik section, and relay bodies onto $D+ line tables.
    assert rows["PRZEDM.PAS"] == ["1529", "0", "100.0", "-", "-",
                                   "-", "-", "33", "/", "33",
                                   "[symbol", "names", "from", "TPU]"]
    assert rows["_TPD1C0F.PAS"][8:] == [
        "[PAS+OBJ", "==", "Crt", "equiv]"]
    assert "System" not in rows


def test_bundle_table_filename_grades_cells_and_source(capsys):
    """Filenames mirror red cells, else green only at 100% native source."""
    from tpdecomp.cli import (_bundle_table, _hue_esc, _BLOCKED_HUE_INDEX,
                              _CLEAN_HUE_INDEX, _NUMBER_HUE_INDEX)
    from tpdecomp.ledger import LedgerRow
    files = {
        "A.PAS": "begin\nend.\n",
        "BOMBKI.PAS": "begin\n  asm\n  end;\nend.\n",
        "C.PAS": "begin\nend.\n",
        "P.PAS": "begin\n  asm\n  end;\nend.\n",
    }
    rows = [LedgerRow("A.PAS", 10, 10, 0, 0, 1, 1),
            LedgerRow("BOMBKI.PAS", 10, 12, 0, 2, 3, 3),
            LedgerRow("C.PAS", 10, 10, 0, 1, 1, 1),
            LedgerRow("P.PAS", 10, 10, 0, 0, 1, 1)]
    _bundle_table(files, rows, color=True)
    err = capsys.readouterr().err
    green = _hue_esc(_CLEAN_HUE_INDEX)
    assert green == "\x1b[38;2;0;255;0m"
    red = _hue_esc(_BLOCKED_HUE_INDEX)
    yellow = _hue_esc(_NUMBER_HUE_INDEX)
    assert f"{green}A.PAS" in err
    assert f"{red}BOMBKI.PAS" in err
    assert f"{red}C.PAS" in err
    assert f"{yellow}P.PAS" in err


def test_bundle_table_paints_tpu_rows_cyan(capsys):
    """TPU rows paint whole-row cyan; TPU-named PAS rows mark only.

    The provenance note on a PAS unit adds a `[symbol names from
    TPU]` marker without touching its per-cell grades.
    """
    from tpdecomp.cli import (_bundle_table, _hue_esc, _TPU_HUE_INDEX,
                              _CLEAN_HUE_INDEX)
    from tpdecomp.ledger import LedgerRow
    files = {
        "U.TPU": b"\x00\x01",
        "V.PAS": "{ TPU symbols from V.TPU }\nbegin\nend.\n",
        "W.PAS": "begin\nend.\n",
    }
    rows = [LedgerRow("U.TPU", 10, 10, 0, 0, 1, 1),
            LedgerRow("V.PAS", 10, 10, 0, 0, 1, 1),
            LedgerRow("W.PAS", 10, 10, 0, 0, 1, 1),
            LedgerRow("V.TPU", 10, 10, 0, 0, 1, 1),
            LedgerRow("SYSX", None, 10, 0, None, None, None)]
    _bundle_table(files, rows, color=True)
    err = capsys.readouterr().err
    cyan = _hue_esc(_TPU_HUE_INDEX)
    assert cyan == "\x1b[38;2;0;255;255m"
    assert f"{cyan}U.TPU" in err
    line = next(ln for ln in err.splitlines() if "U.TPU" in ln)
    codes = set(re.findall(r"\x1b\[38;2;\d+;\d+;\d+m", line))
    assert codes == {cyan}
    assert line.count(cyan) >= 9
    dup = next(ln for ln in err.splitlines() if f"{cyan}V.TPU" in ln)
    assert set(re.findall(r"\x1b\[38;2;\d+;\d+;\d+m", dup)) == {cyan}
    lone = next(ln for ln in err.splitlines() if "SYSX" in ln)
    assert cyan not in lone
    vline = next(ln for ln in err.splitlines() if "V.PAS" in ln)
    assert cyan not in vline
    assert "[symbol names from TPU]" in vline
    green = _hue_esc(_CLEAN_HUE_INDEX)
    assert f"{green}V.PAS" in vline
    assert f"{green}100.0" in vline


def test_stdlib_shim_classification():
    """Stub grading: doc-only demoted, kept linked, patched real."""
    from tpdecomp.ledger import stdlib_shim
    kept_system = ("unit TPD1C71;\n{ System unit segment: binary object "
                   "kept for linking, never decoded }\ninterface\n"
                   "procedure TPDR1C71;\n{$L TPD1C71.OBJ}\n"
                   "implementation\nprocedure TPDR1C71; external;\nend.\n")
    assert stdlib_shim(kept_system) == ("System", False)
    demoted_system = ("unit _TPD1C71;\n{ documentation only: System unit "
                      "equivalent, never linked }\ninterface\n"
                      "procedure TPDR1C71;\nend.\n")
    assert stdlib_shim(demoted_system) == ("System", True)
    demoted_crt = ("unit _TPD1C0F;\n{ documentation only: stdlib Crt "
                   "equivalent, never linked }\ninterface\nend.\n")
    assert stdlib_shim(demoted_crt) == ("Crt", True)
    kept_crt = ("unit TPD1B4C;\n{ stock init match: Crt (7.0, 7.01) }\n"
                "interface\nprocedure TPDR1B4C;\n"
                "procedure ClrScr; far;\n{$L TPD1B4C.OBJ}\nimplementation\n"
                "procedure ClrScr; external;\nend.\n")
    assert stdlib_shim(kept_crt) == ("Crt", False)
    patched = ("unit Crt1;\n{ patch Crt.1 }\n"
               "{ original paragraph 1B4Ch }\ninterface\n"
               "procedure TPDR1B4C;\nprocedure ClrScr; far;\n"
               "{$L Crt1.OBJ}\nimplementation\n"
               "procedure ClrScr; external;\nend.\n")
    assert stdlib_shim(patched) is None
    assert stdlib_shim("unit X;\ninterface\nend.\n") is None


def test_tpu_symbols_source():
    """Provenance note names the provided TPU behind a unit's names."""
    from tpdecomp.ledger import tpu_symbols_source
    assert tpu_symbols_source("{ TPU symbols from PRZEDM.TPU }\n"
                              "unit PRZEDM;\n") == "PRZEDM.TPU"
    assert tpu_symbols_source("unit X;\ninterface\nend.\n") is None


def test_bundle_table_grades_stdlib_shims(capsys):
    """Shim rows grade demotion, not byte content.

    A kept System shim (still linked) is red: filename plus the
    inverted x/non-zero reloc cell, while the equal size and
    zero diffs stay green. Demoted stdlib stubs (System, Crt,
    ...) and the implicit System row carry no grading claim and
    paint entirely white - numbers and marker included - and
    the link-only row keeps its reloc tally dashed.
    """
    from tpdecomp.cli import (_bundle_table, _hue_esc, _BLOCKED_HUE_INDEX,
                              _CLEAN_HUE_INDEX)
    from tpdecomp.ledger import LedgerRow
    kept = ("unit TPD1C71;\n{ System unit segment: binary object kept "
            "for linking, never decoded }\ninterface\n"
            "procedure TPDR1C71;\nprocedure TPDR1D49;\n"
            "{$L TPD1C71.OBJ}\nimplementation\n"
            "procedure TPDR1C71; external;\n"
            "procedure TPDR1D49; external;\nend.\n")
    doc_system = ("unit _TPD1C71;\n{ documentation only: System unit "
                  "equivalent, never linked }\ninterface\n"
                  "procedure TPDR1C71;\nend.\n")
    doc_crt = ("unit _TPD1C0F;\n{ documentation only: stdlib Crt "
               "equivalent, never linked }\ninterface\nend.\n")
    files = {"TPD1C71.PAS": kept, "TPD1C71.OBJ": b"obj",
             "_TPD1C71.PAS": doc_system, "_TPD1C71.OBJ": b"obj",
             "_TPD1C0F.PAS": doc_crt, "_TPD1C0F.OBJ": b"obj"}
    rows = [LedgerRow("TPD1C71.PAS", 3456, 3456, 0x1C71, 0, 7, 7),
            LedgerRow("_TPD1C71.PAS", 3456, None, None, None, 7, 0),
            LedgerRow("_TPD1C0F.PAS", 1568, 1568, 0x1C0F, 0, 4, 4),
            LedgerRow("System", None, 3456, 0x1C71, None, None, None)]
    _bundle_table(files, rows, color=True)
    err = capsys.readouterr().err
    green = _hue_esc(_CLEAN_HUE_INDEX)
    red = _hue_esc(_BLOCKED_HUE_INDEX)
    plain = re.sub(r"\x1b\[[0-9;]*m", "", err)
    kept_line = next(line for line in err.splitlines()
                     if "TPD1C71.PAS" in line and "_TPD1C71" not in line)
    assert f"{red}TPD1C71.PAS" in kept_line
    # Filename, the 0.0 share of a linked wrapper and the inverted
    # 7 / 7 reloc cell; the equal size and zero diffs stay green.
    assert kept_line.count(red) == 3
    doc_line = next(line for line in err.splitlines()
                    if "_TPD1C71.PAS" in line)
    # Demoted System stub: the whole row (marker included) is white.
    assert f"\x1b[97m_TPD1C71.PAS" in doc_line
    assert green not in doc_line and red not in doc_line
    crt_line = next(line for line in err.splitlines()
                    if "_TPD1C0F.PAS" in line)
    # Demoted non-System shims are white too, even when the real
    # linked unit pairs with the stub.
    assert f"\x1b[97m_TPD1C0F.PAS" in crt_line
    assert green not in crt_line and red not in crt_line
    # The link-only implicit row paints entirely white too and
    # keeps no reloc tally.
    raw_system = next(line for line in err.splitlines()
                      if re.sub(r"\x1b\[[0-9;]*m", "", line)
                      .lstrip().startswith("System"))
    assert f"\x1b[97mSystem" in raw_system
    assert green not in raw_system and red not in raw_system
    system_line = next(line for line in plain.splitlines()
                       if line.lstrip().startswith("System"))
    assert system_line.split()[8] == "-"


def test_bundle_table_marks_partial_pas_red(capsys):
    """Every <100% pas share paints red; 100% stays green."""
    from tpdecomp.cli import (_bundle_table, _hue_esc, _BLOCKED_HUE_INDEX,
                              _CLEAN_HUE_INDEX)
    from tpdecomp.ledger import LedgerRow
    files = {"PART.PAS": "begin\n  asm\n  end;\nend.\n",
             "FULL.PAS": "begin\n  X := 1;\nend.\n"}
    rows = [LedgerRow("PART.PAS", 10, 10, 0, 0, 1, 1),
            LedgerRow("FULL.PAS", 10, 10, 0, 0, 1, 1)]
    _bundle_table(files, rows, color=True)
    err = capsys.readouterr().err
    red = _hue_esc(_BLOCKED_HUE_INDEX)
    green = _hue_esc(_CLEAN_HUE_INDEX)
    part = next(line for line in err.splitlines() if "PART.PAS" in line)
    full = next(line for line in err.splitlines() if "FULL.PAS" in line)
    assert f"{red} 50.0" in part
    assert f"{green}100.0" in full


def test_byte_perfect_report_green_message(tmp_path, capsys):
    """The verdict is one plain green line; digests stay in the file."""
    import hashlib
    from tpdecomp.cli import (_report_byte_perfect, _hue_esc,
                              _CLEAN_HUE_INDEX)
    data = b"MZ" + bytes(range(64))
    _report_byte_perfect(data, data, tmp_path, color=True)
    err = capsys.readouterr().err
    green = _hue_esc(_CLEAN_HUE_INDEX)
    assert err == f"{green}Decompiled byte-perfect.\x1b[0m\n"
    assert "SHA256" not in err
    digest = hashlib.sha256(data).hexdigest()
    assert (tmp_path / "byte-perfect.txt").read_text(encoding="ascii") == (
        f"SHA256 EXE source: {digest}\nSHA256 EXE decomp: {digest}\n")
    # Plain terminal: the same message without escape codes.
    _report_byte_perfect(data, data, tmp_path, color=False)
    assert capsys.readouterr().err == "Decompiled byte-perfect.\n"


def test_stock_markers_grade_partial_vs_pinned():
    """Linked stubs grade stock resemblance: `??` partial, `!!` pinned.

    An init/code match with anonymous P-entries left is partial
    (a patched Crt); System-kind stubs and fully renamed stubs
    are identified but pinned by demand. Demoted `==` and plain
    markers are unchanged. Pure text grading, no toolchain.
    """
    from tpdecomp.ledger import stock_evidence_units, unit_stock_marker
    crt = ("unit TPD1B4C;\n{ stock init match: Crt (7.0, 7.01) }\n"
           "interface\nprocedure TPDR1B4C;\nprocedure P000D; far;\n"
           "{$L TPD1B4C.OBJ}\nimplementation\n"
           "procedure P000D; external;\nend.\n")
    assert stock_evidence_units(crt) == ["Crt"]
    assert unit_stock_marker(crt) == "[PAS+OBJ ?? Crt equiv]"
    dos = ("unit TPD1B44;\n{ stock code match: Dos (5.5, 7.0, 7.01) }\n"
           "interface\nprocedure TPDR1B44;\n"
           "procedure GetTime(var A: Word); far;\n"
           "{$L TPD1B44.OBJ}\nimplementation\n"
           "procedure GetTime(var A: Word); external;\nend.\n")
    assert stock_evidence_units(dos) == ["Dos"]
    assert unit_stock_marker(dos) == "[PAS+OBJ !! Dos equiv]"
    system = ("unit TPD1C71;\n{ System unit segment: binary object "
              "kept for linking, never decoded }\ninterface\n"
              "procedure TPDR1C71;\n{$L TPD1C71.OBJ}\n"
              "implementation\nprocedure TPDR1C71; external;\nend.\n")
    assert stock_evidence_units(system) == []
    assert unit_stock_marker(system) == "[PAS+OBJ !! System equiv]"
    plain = ("unit TPD0CFB;\ninterface\nprocedure TPDR0CFB;\n"
             "procedure P0004; far;\n{$L TPD0CFB.OBJ}\nimplementation\n"
             "procedure P0004; external;\nend.\n")
    assert unit_stock_marker(plain) == "[PAS+OBJ]"
    multi = ("unit X;\n{ stock code match: Crt (7.0), Dos (7.0) }\n"
             "interface\nprocedure TPDR0001;\nprocedure P0002; far;\n"
             "{$L X.OBJ}\nimplementation\nend.\n")
    assert stock_evidence_units(multi) == ["Crt", "Dos"]
    assert unit_stock_marker(multi) == "[PAS+OBJ ?? Crt/Dos equiv]"
    patched = ("unit Crt1;\n{ patch Crt.1 }\n"
               "{ original paragraph 1B4Ch }\ninterface\n"
               "procedure TPDR1B4C;\nprocedure ClrScr; far;\n"
               "{$L Crt1.OBJ}\nimplementation\n"
               "procedure ClrScr; external;\n"
               "begin\n  P000D;\nend.\n")
    assert unit_stock_marker(patched) == "[PAS+OBJ == Crt.1 patch]"


def test_ledger_program_detection_and_origin_notes():
    """Programs detect by declaration; renamed units pair by note.

    `program X;` (not filename shape) selects the main file,
    so real-named units like Crt1.PAS never pose as programs;
    their `{ original paragraph XXXXh }` note pairs the
    original segment. Pure text, no toolchain.
    """
    from tpdecomp.ledger import is_program, origin_paragraph
    assert is_program("program Otchlan;\nbegin\nend.\n")
    assert is_program("  program Foo ;\n")
    assert not is_program("unit Crt1;\ninterface\nend.\n")
    assert not is_program("begin\nend.\n")
    assert origin_paragraph("{ original paragraph 1B4Ch }\n") == 0x1B4C
    assert origin_paragraph("unit Crt1;\n") is None
    assert origin_paragraph("{ original paragraph ZZQh }\n") is None


def test_bundle_tpu_wins_by_exclusion():
    """Prebuilt TPUs travel to the linker; their PAS never reaches TPC.

    `link_objects` carries non-doc .TPU files alongside .OBJs
    (underscored side artifacts stay out), `_link_sources`
    drops both same-stem and underscore-shadowed PAS (no
    timestamp race decides the build), and `apply_minted_tpus`
    performs the rename with the wrapper retargeted at its
    own filename. Pure static checks, no toolchain.
    """
    from tpdecomp.ledger import _link_sources, patch_tag_name, tpu_shadowed, \
        tpu_side_text
    from tpdecomp.project import apply_minted_tpus, link_objects
    wrapper = ("unit Crt1;\n{ patch Crt.1 }\n"
               "{ original paragraph 1B4Ch }\ninterface\n"
               "procedure ClrScr; far;\n{$L Crt1.OBJ}\n"
               "implementation\nprocedure ClrScr; external;\n"
               "begin\n  P000D;\nend.\n")
    files = {
        "OTCHLAN.PAS": "program Otchlan;\nuses Crt1;\nbegin\nend.\n",
        "Crt1.PAS": wrapper,
        "Crt1.OBJ": b"obj",
        "TPD0CFB.PAS": "unit TPD0CFB;\ninterface\nprocedure TPDR0CFB;\n"
                       "{$L TPD0CFB.OBJ}\nimplementation\n"
                       "procedure TPDR0CFB; external;\nend.\n",
        "TPD0CFB.OBJ": b"obj",
        "_TPD1B44.PAS": "unit _TPD1B44;\n{ documentation only: stdlib Dos "
                       "equivalent, never linked }\ninterface\nend.\n",
        "_TPD1B44.OBJ": b"obj",
    }
    applied = apply_minted_tpus(files, {"Crt1.TPU": b"tpu"})
    assert applied["Crt1.TPU"] == b"tpu"
    assert "Crt1.PAS" not in applied and "Crt1.OBJ" not in applied
    side = applied["_Crt1.PAS"]
    assert side.startswith("unit _Crt1;\n")
    assert "{$L _Crt1.OBJ}" in side
    assert "{ patch Crt.1 }" in side
    assert "{ original paragraph 1B4Ch }" in side
    assert applied["_Crt1.OBJ"] == b"obj"
    assert tpu_shadowed("_Crt1.PAS", applied)
    assert not tpu_shadowed("_TPD1B44.PAS", applied)
    assert not tpu_shadowed("TPD0CFB.PAS", applied)
    assert tpu_side_text(applied, "Crt1") == side
    assert patch_tag_name(side) == "Crt.1"
    assert patch_tag_name("unit X;\n") is None
    # The TPU travels under the upper-case name TPC looks it
    # up by (CRT.TPU): the toolchain's own copy has that name,
    # so the provided TPU has to overwrite it.
    assert link_objects(applied) == {
        "CRT1.TPU": b"tpu", "TPD0CFB.OBJ": b"obj"}
    sources = _link_sources(applied)
    assert set(sources) == {"OTCHLAN", "TPD0CFB", "_TPD1B44"}
    assert "Crt1" not in sources and "_Crt1" not in sources
    # Idempotent on re-application (harvest twice harmless).
    assert apply_minted_tpus(applied, {"Crt1.TPU": b"tpu2"})["_Crt1.PAS"] \
        == side


def test_chunk_bare_write_statements(monkeypatch):
    """Chunk bare terminators name the implicit or explicit file.

    `write_stmt` matches a zero-group tail, so the chunk qualifier
    must spell `WriteLn;` for a standard file and
    `WriteLn(Name);` for an application Text (probe WB in
    probes/py/writebare_probe.py: both compile identically to the
    file setup plus terminator).
    """
    import sys
    from tpdecomp.reconstruct import _qualify_chunk_write_stmts
    R = sys.modules["tpdecomp.reconstruct"]
    monkeypatch.setattr(R, "STANDARD_FILES", {0x6A2})
    sites = {0x100: (0x6A2, (), True, 15),
             0x200: (0x5A02, (), True, 15)}
    got = _qualify_chunk_write_stmts(
        sites, {0x6A2: "Output", 0x5A02: "G5A02"}, {}, {},
        set(), [(0, 0x300)])
    assert got[0x100] == (("  WriteLn;",), 15, ())
    assert got[0x200] == (("  WriteLn(G5A02);",), 15, ())


def test_elide_begin_end_same_line_join():
    """`same-line` joins a lone body onto its header under 127 columns.

    The join carries the dropped line's metric facts (bytes,
    statement charge, references, the goto site), so the
    statement split sees the same code; a join that would reach
    the 127-column limit keeps the next-line spelling.
    """
    from tpdecomp.reconstruct import (_Line, _elide_begin_end,
                                      set_elide_begin_end)
    lines = [_Line("  if A then begin", stmt=True, nbytes=7),
             _Line("    B := 1;", stmt=True, nbytes=9),
             _Line("  end;", stmt=True)]
    set_elide_begin_end("same-line")
    try:
        _elide_begin_end(lines)
    finally:
        set_elide_begin_end("same-line")
    assert [line.text for line in lines] == ["  if A then B := 1;"]
    assert lines[0].nbytes == 16
    assert lines[0].extra_cost > 0.0
    long_body = "    WriteLn('" + "x" * 120 + "');"
    lines = [_Line("  if A then begin", stmt=True),
             _Line(long_body, stmt=True),
             _Line("  end;", stmt=True)]
    set_elide_begin_end("same-line")
    try:
        _elide_begin_end(lines)
    finally:
        set_elide_begin_end("same-line")
    assert [line.text for line in lines] == ["  if A then", long_body]


def test_ledger_uses_tpu_row():
    """Minted unit TPUs carry the ledger row; wrappers stay silent.

    build_ledger pairs Crt1.TPU by stem (link) and wrapper
    note (origin), skips the shadowed _Crt1.PAS, and the
    table lists the TPU with a [TPU == ...] marker while
    hiding the audit wrapper. No toolchain: hand-made bundle
    with a stub MAP over the real OTCHLAN image.
    """
    from tpdecomp.cli import _bundle_table, _object_marker
    from tpdecomp.ledger import build_ledger, tpu_shadowed
    from tpdecomp.mapfile import LinkMap
    from tpdecomp.mz import parse_mz
    data = game_data("OTCHLAN.EXE")
    mz = parse_mz(data)
    side = ("unit _Crt1;\n{ patch Crt.1 }\n"
            "{ original paragraph 1B4Ch }\ninterface\n"
            "procedure ClrScr; far;\n{$L _Crt1.OBJ}\n"
            "implementation\nprocedure ClrScr; external;\n"
            "begin\n  P000D;\nend.\n")
    bundle = {
        "OTCHLAN.PAS": "program Otchlan;\nuses Crt1;\nbegin\nend.\n",
        "_Crt1.PAS": side,
        "_Crt1.OBJ": b"obj",
        "Crt1.TPU": b"tpu",
    }
    assert tpu_shadowed("_Crt1.PAS", bundle)
    link_map = LinkMap(segments={mz.cs: "Otchlan", 0x1B4C: "Crt1"},
                       publics={})
    rows = build_ledger(data, bundle, data, link_map)
    by_name = {row.filename: row for row in rows}
    assert set(by_name) == {"OTCHLAN.PAS", "Crt1.TPU"}
    tpu_row = by_name["Crt1.TPU"]
    assert tpu_row.linked_para == 0x1B4C
    assert tpu_row.orig_size == tpu_row.linked_size == 1568
    assert tpu_row.content_diffs == 0
    assert _object_marker(bundle, "Crt1.TPU") == "[TPU == Crt.1 patch]"
    assert _object_marker(bundle, "OTCHLAN.PAS") == ""
    _bundle_table(bundle, rows, color=False)


def test_bundle_table_cells_and_markers(capsys):

    """Table cells align, markers dangle, link-only rows join."""
    from tpdecomp.cli import _bundle_table
    from tpdecomp.ledger import LedgerRow
    files = {
        "BOMBKI.PAS": "begin\n  asm\n  end;\nend.\n",
        "TPD1C71.PAS": "unit TPD1C71;\ninterface\nprocedure TPDR1C71;\n"
                       "{$L TPD1C71.OBJ}\nimplementation\n"
                       "procedure TPDR1C71; external;\nend.\n",
        "TPD1C71.OBJ": b"obj",
    }
    rows = [LedgerRow("BOMBKI.PAS", 10, 12, 0, 2, 3, 3),
            LedgerRow("TPD1C71.PAS", 6, 6, 9, 0, 1, 1),
            LedgerRow("System", None, 6, 10, None, 0, 1)]
    _bundle_table(files, rows, color=False)
    lines = capsys.readouterr().err.splitlines()
    assert lines[0].split() == ["file", "pas", "asm", "%pas", "size",
                                "orig/link", "para", "diffs", "relocs",
                                "spans"]
    body = {}
    for line in lines[1:]:
        tokens = line.split()
        body[tokens[0]] = tokens[1:]
    assert body["BOMBKI.PAS"][:3] == ["2", "2", "50.0"]
    assert body["BOMBKI.PAS"][6:8] == ["0000", "2"]
    by_line = {line.split()[0]: line for line in lines[1:]}
    # slash columns pad each side from the left so slashes align
    assert "10 / 12" in by_line["BOMBKI.PAS"]
    assert " 6 /  6" in by_line["TPD1C71.PAS"]
    assert " - /  6" in by_line["System"]
    assert "3 / 3" in by_line["BOMBKI.PAS"]
    assert "1 / 1" in by_line["TPD1C71.PAS"]
    assert "0 / 1" in by_line["System"]
    assert body["System"][:3] == ["-", "-", "-"]
    assert body["TPD1C71.PAS"][11:] == ["-", "[PAS+OBJ]"]
    cores = [line.split("  [")[0].rstrip() for line in lines]
    assert len({len(core) for core in cores}) == 1
    _bundle_table(files, rows, color=False,
                  census={"BOMBKI.PAS": (3, 4, "shapes"),
                          "TPD1C71.PAS": (0, 1, "shapes")})
    lines = capsys.readouterr().err.splitlines()
    by_line = {line.split()[0]: line for line in lines[1:]}
    assert "3 / 4" in by_line["BOMBKI.PAS"]
    assert "0 / 1" in by_line["TPD1C71.PAS"]
    assert by_line["TPD1C71.PAS"].rstrip().endswith("[PAS+OBJ]")


def test_bundle_table_blocked_spans_show_red(capsys):
    """Blocked spans cells render red (not yellow).

    A census gate on a unit paints its bare `23 / 49` spans
    cell at the blocked hue; the filename keeps its own
    color (yellow here for PAS+OBJ wrappers) and unblocked
    cells stay yellow.
    """
    from tpdecomp.cli import _bundle_table, _hue_esc, _BLOCKED_HUE_INDEX
    files = {"TPD0D57.PAS": "unit x;\nend.\n", "TPD0D57.OBJ": b"obj",
             "TPD1CDD.PAS": "unit y;\nend.\n", "TPD1CDD.OBJ": b"obj"}
    _bundle_table(files, None, color=True,
                  census={"TPD0D57.PAS": (23, 49, "shapes"),
                          "TPD1CDD.PAS": (0, 3, "entries")})
    err = capsys.readouterr().err
    red = _hue_esc(_BLOCKED_HUE_INDEX)
    assert f"{red}23 / 49" in err
    assert re.search(re.escape(red) + r"\s*0 /  3", err)
    assert f"{red}TPD0D57.PAS" not in err
    _bundle_table(files, None, color=True)
    err = capsys.readouterr().err
    assert f"{red}23 / 49" not in err


def test_bundle_table_link_colors(capsys):
    """Link columns color by match: green 100%, red below.

    Equal linked/orig sizes read green, differing red;
    zero diffs green, nonzero red; fully held relocs green,
    dropped red. Missing link data stays yellow, like the
    filename fallback and the native-100.0 rule.
    """
    from tpdecomp.cli import (_BLOCKED_HUE_INDEX, _CLEAN_HUE_INDEX,
                              _bundle_table, _hue_esc)
    from tpdecomp.ledger import LedgerRow
    files = {"A.PAS": "unit a;\nend.\n"}
    rows = [LedgerRow("A.PAS", 10, 10, 0, 0, 3, 3),
            LedgerRow("B.PAS", 10, 12, 0, 2, 3, 2)]
    _bundle_table(files, rows, color=True)
    err = capsys.readouterr().err
    green = _hue_esc(_CLEAN_HUE_INDEX)
    red = _hue_esc(_BLOCKED_HUE_INDEX)
    assert re.search(re.escape(green) + r"\s*10 / 10", err)
    assert re.search(re.escape(red) + r"\s*10 / 12", err)
    assert re.search(re.escape(green) + r"\s+0\b", err)
    assert re.search(re.escape(red) + r"\s+2\b", err)
    assert re.search(re.escape(green) + r"\s+3 / 3", err)
    assert re.search(re.escape(red) + r"\s*3 / 2", err)


def test_bundle_table_full_pas_goes_green(capsys):
    """A native 100.0% reads green unless OBJ-backed.

    Fully decompiled units paint `%pas` at the clean hue. A thin
    PAS+OBJ wrapper converted no code, so it reads 0 / 0 / 0.0 with
    the share in red, and its filename stays neutral yellow. A
    native 100.0 filename with no red cells reads green even
    without a ledger row.
    """
    from tpdecomp.cli import (_BLOCKED_HUE_INDEX, _CLEAN_HUE_INDEX,
                              _NUMBER_HUE_INDEX, _bundle_table, _hue_esc)
    from tpdecomp.ledger import LedgerRow
    files = {"TPD0F5D.PAS": "unit x;\nend.\n",
             "TPD1CDD.PAS": "unit y;\nend.\n", "TPD1CDD.OBJ": b"obj"}
    rows = [LedgerRow("TPD1CDD.PAS", 10, 10, 0, 0, 0, 0)]
    _bundle_table(files, rows, color=True)
    err = capsys.readouterr().err
    green = _hue_esc(_CLEAN_HUE_INDEX)
    yellow = _hue_esc(_NUMBER_HUE_INDEX)
    assert f"{green}100.0" in err
    assert f"{_hue_esc(_BLOCKED_HUE_INDEX)}  0.0" in err
    assert f"{yellow}100.0" not in err
    assert f"{yellow}TPD1CDD.PAS" in err
    assert f"{green}TPD1CDD.PAS" not in err
    assert f"{green}TPD0F5D.PAS" in err


def test_bundle_table_zero_asm_paints_counts_green(capsys):
    """Zero-asm native rows paint `pas`/`asm` green too.

    A fully reconstructed unit reads done in all three
    ratio cells; partial rows and the 0 / 0 counts of a
    PAS+OBJ wrapper stay yellow.
    """
    from tpdecomp.cli import (_CLEAN_HUE_INDEX, _NUMBER_HUE_INDEX,
                              _bundle_table, _hue_esc)
    files = {"A.PAS": "begin\nend.\n",
             "B.PAS": "begin\n  asm\n  end;\nend.\n",
             "C.PAS": "unit y;\nend.\n", "C.OBJ": b"obj"}
    _bundle_table(files, [], color=True)
    err = capsys.readouterr().err
    green = _hue_esc(_CLEAN_HUE_INDEX)
    yellow = _hue_esc(_NUMBER_HUE_INDEX)
    assert f"{green}{'2'.rjust(3)}" in err
    assert f"{green}{'0'.rjust(3)}" in err
    assert f"{yellow}{'2'.rjust(3)}" in err
    assert f"{yellow}{'0'.rjust(3)}" in err


def test_arith_guard_text_roles():
    """Byte-computed or-legs read taken-meaning, flipped to [W].

    _arith_guard_text serves both or-of-ands rows (the
    main row admits arith legs alongside str/num; probe
    OR10 pins the parser side on real TPC bytes): the
    jcc's taken meaning is the conjunct for true-role
    legs and its complement for false-role legs, and
    the text always reads `[W] op expr`.
    """
    from tpdecomp.reconstruct import _arith_guard_text
    var_names = {0x25D: ("B025D", "shortint"),
                 0x19E: ("G019E", "integer")}
    add = ("add", 0x25D, 735, 0x19E, "jg", 0x100, 13)
    assert _arith_guard_text(add, "true", var_names, "") == \
        "G019E < B025D + 735"
    assert _arith_guard_text(add, "false", var_names, "") == \
        "G019E >= B025D + 735"
    dbl = ("dbl", 0x25D, 735, 0x19E, "jle", 0x100, 17)
    assert _arith_guard_text(dbl, "true", var_names, "") == \
        "G019E >= B025D + 735 + B025D"
    assert _arith_guard_text(dbl, "false", var_names, "") == \
        "G019E < B025D + 735 + B025D"
    assert _arith_guard_text(add, "true", var_names, "P") == \
        "PG019E < PB025D + 735"
    assert _arith_guard_text(
        ("add", 0x25D, 735, 0x19E, "jmp", 0x100, 13),
        "true", var_names, "") is None
    assert _arith_guard_text(
        add, "true", {0x25D: ("B025D", "word"),
                      0x19E: ("G019E", "integer")}, "") is None


def test_bregz_zero_extend_parses():
    """Plain-Byte feeds parse zero-extended with kind rules.

    bytefed_cond reads `xor ah, ah` as form "bregz"
    (probes BFZEQ/BFZNE/BFZGT/BFZLT/BFZGI in
    probes/py/bytematrix_probe.py); if_cond_text renders
    plain `B rel W` with the jcc signedness following
    the word operand (unsigned for Word, signed for
    Integer). No binary carries the shape, so the
    coverage is parser-level on real-decoded bytes.
    """
    from tpdecomp.disasm import disassemble, bytefed_cond, \
        if_cond_text

    def parse(ext, jcc):
        code = bytes.fromhex("A0 5C 02") + ext + \
            bytes.fromhex("3B 06 9E 01") + bytes([jcc, 0x06])
        return bytefed_cond(disassemble(code, 0x100, set()), 0)

    got = parse(b"\x30\xe4", 0x76)
    assert got is not None and got[0] == "bregz" \
        and got[5] == "jbe" and got[1] == 0x25C \
        and got[2] == 0x19E
    word = {0x25C: ("B025C", "byte"), 0x19E: ("G019E", "word")}
    assert if_cond_text(got, word) == "B025C > G019E"
    assert parse(b"\x30\xe4", 0x74) is not None
    assert if_cond_text(parse(b"\x30\xe4", 0x74), word) == \
        "B025C <> G019E"
    integer = {0x25C: ("B025C", "byte"),
               0x19E: ("G019E", "integer")}
    assert if_cond_text(parse(b"\x30\xe4", 0x7E), integer) == \
        "B025C > G019E"
    assert if_cond_text(parse(b"\x30\xe4", 0x75), integer) == \
        "B025C = G019E"
    assert if_cond_text(parse(b"\x30\xe4", 0x76), integer) is None
    assert if_cond_text(parse(b"\x30\xe4", 0x7E), word) is None
    short = {0x25C: ("B025C", "shortint"),
             0x19E: ("G019E", "integer")}
    assert if_cond_text(parse(b"\x30\xe4", 0x75), short) is None
    cbw = parse(b"\x98", 0x7E)
    assert cbw is not None and cbw[0] == "breg"


def test_split_statements_convert_cross_mark_jump():
    """A jump over a converted statement renders against a Pascal label.

    The asm-local `@L` reference cannot cross the statement's block
    boundary (Error 82); instead of db data the jump keeps its bytes
    as `je L0020` with the label defined before the statement. An
    unlocatable target (here: no span, no instruction) keeps the db.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.reconstruct import _Line, _split_statements
    jmp = _Line("    je @L0020", nbytes=2, refs=(0x20,),
                insn=Insn(0x1C, b"\x74\x02", "je", "0x20",
                          branch_target=0x20))
    stmt = _Line("  G := 1;", nbytes=6, stmt=True, span=(0x20, 0x26))
    head = _Line("    @L0020:", defs=(0x20,))
    tail = _Line("    mov ax, bx", nbytes=2,
                 insn=Insn(0x26, bytes.fromhex("89d8"), "mov", "ax, bx"))
    groups = _split_statements([jmp, stmt, head, tail])
    assert len(groups) == 1
    texts = [line.text for line in groups[0]]
    assert texts[0] == "    je L0020"
    assert texts[1] == "  L0020:"
    assert texts[2] == "  G := 1;"
    assert all("label in another asm statement" not in line.text
               for line in groups[0])
    assert "@L0020" not in "\n".join(texts)
    assert groups[0][1].plabel and groups[0][1].defs == (0x20,)


def test_helper_catalog_windows_well_formed():
    """Fingerprint windows are well formed and unique.

    Exact entries pin 16 bytes; masked entries compare
    fingerprint and mask pairwise, so both share one even
    length; long entries run past the 16-byte prefix they
    disambiguate. A duplicate exact window would shadow
    silently in the lookup dict, and a family name missing
    from the catalog would branch nowhere, so both are
    pinned too.
    """
    from tpdecomp.helpers import (_SHAPES, _SHAPES_INNER, _SHAPES_LONG,
                                  _SHAPES_MASKED, UNTYPED_FILE_HELPERS)
    seen = set()
    for fingerprint, *_ in _SHAPES:
        assert len(fingerprint) == 32, fingerprint
        assert fingerprint not in seen, fingerprint
        seen.add(fingerprint)
    for fingerprint, mask, *_ in _SHAPES_MASKED:
        assert len(fingerprint) == len(mask) > 0, fingerprint
        assert len(fingerprint) % 2 == 0, fingerprint
    for fingerprint, *_ in _SHAPES_INNER:
        assert len(fingerprint) % 2 == 0, fingerprint
    for fingerprint, *_ in _SHAPES_LONG:
        assert len(fingerprint) > 32, fingerprint
        assert len(fingerprint) % 2 == 0, fingerprint
    names = {name for _, name, *_ in _SHAPES}
    names |= {name for _, _, name, *_ in _SHAPES_MASKED}
    names |= {name for _, name, *_ in _SHAPES_INNER}
    names |= {name for _, name, *_ in _SHAPES_LONG}
    assert UNTYPED_FILE_HELPERS <= names


def test_helper_shapes_survive_small_fixtures():
    """5 catalogued bodies verify in tiny tp70 programs."""
    from tpdecomp.helpers import shape_offsets
    names = {s.name for s in shape_offsets(
        (Path(__file__).parent / "fixtures" / "tp70" / "HELLO.EXE")
        .read_bytes()).values()}
    assert {"file_assign", "file_open_reset", "file_open_rewrite",
            "text_write_str", "text_writeln", "io_check"} <= names


def test_stock_copy_function_core():
    """Copy(s, index, count) resolves in both EXEs.

    `str_copy_fn` writes through a hidden result pointer
    pushed first (probe SYSS2 on stock 7.01: same bytes as
    OTCHLAN at 0xAA8; BOMBKI's 7.0 build carries it at
    0x924), src plus index/count after it; `retf 8` pops
    the user args while the frame teardown reclaims the
    result. Index clamps below to 1, count below to 0.
    """
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import analyse
    for name, off in (("OTCHLAN.EXE", 0xAA8), ("BOMBKI.EXE", 0x924)):
        data = game_data(name)
        art, _, system_seg, _, _ = analyse(data)
        mz = parse_mz(data)
        bounds = dict(mz.relocation_segment_ranges())
        found = shape_offsets(
            mz.image[system_seg * 16:bounds[system_seg] * 16])
        assert found[off].name == "str_copy_fn"
        assert found[off].pops == 8 and not found[off].framed


def test_stock_char_to_string_core():
    """S := c resolves in both EXEs, exactly once each.

    `str_of_char` stores [1][byte] through a hidden dest
    pointer (probe CHSTR on stock 7.01: same bytes as
    OTCHLAN at 0xB86 and BOMBKI at 0xA02); `retf 2` pops
    the byte while the dest persists for chains, so pops
    counts 2. The fingerprint hits nowhere else in either
    System segment (zero-spurious gate).
    """
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import analyse
    for name, off in (("OTCHLAN.EXE", 0xB86), ("BOMBKI.EXE", 0xA02)):
        data = game_data(name)
        art, _, system_seg, _, _ = analyse(data)
        mz = parse_mz(data)
        bounds = dict(mz.relocation_segment_ranges())
        found = shape_offsets(
            mz.image[system_seg * 16:bounds[system_seg] * 16])
        assert found[off].name == "str_of_char"
        assert found[off].pops == 2 and not found[off].framed
        assert [o for o, h in found.items()
                if h.name == "str_of_char"] == [off]


def test_stock_long_to_string_core():
    """Str(v, s) resolves in OTCHLAN, exactly once.

    `str_of_long` takes a dx:ax value, a width word and a
    dest pointer plus maxlen (probes S1/S2 in
    probes/py/str124e_probe.py: same bytes as OTCHLAN at
    0x124E; BOMBKI links no Str); `retf 0xc` pops the
    full dozen. The fingerprint hits nowhere else in
    either System segment (zero-spurious gate).
    """
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import analyse
    for name, want in (("OTCHLAN.EXE", [0x124E]), ("BOMBKI.EXE", [])):
        data = game_data(name)
        art, _, system_seg, _, _ = analyse(data)
        mz = parse_mz(data)
        bounds = dict(mz.relocation_segment_ranges())
        found = shape_offsets(
            mz.image[system_seg * 16:bounds[system_seg] * 16])
        assert [o for o, h in found.items()
                if h.name == "str_of_long"] == want
        for off in want:
            assert found[off].pops == 12 and found[off].framed


def test_stock_string_copy_append_cores():
    """Stock assign/append workers resolve in both EXEs.

    `str_copy` (dest := src full copy) and `str_append`
    (dest += src, 255-capped) are stock 7.01 frameless
    stack-arg cores (probes SASTR/SYSS: same bytes in a
    stock link at 0x499/0x518 as in OTCHLAN at
    0xA6A/0xAE9). Both fire in OTCHLAN and in BOMBKI's
    7.0 System (0x8E6/0x965) with factual pops/framed
    facts; the chained-pops convention (dest rides beneath
    until the chain's final core) lives in the catalog
    notes for the future chain shapes.
    """
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import analyse
    for name, copy_off, append_off in (("OTCHLAN.EXE", 0xA6A, 0xAE9),
                                       ("BOMBKI.EXE", 0x8E6, 0x965)):
        data = game_data(name)
        art, _, system_seg, _, _ = analyse(data)
        mz = parse_mz(data)
        bounds = dict(mz.relocation_segment_ranges())
        found = shape_offsets(
            mz.image[system_seg * 16:bounds[system_seg] * 16])
        assert found[copy_off].name == "str_copy"
        assert found[copy_off].pops == 4 \
            and not found[copy_off].framed
        assert found[append_off].name == "str_append"
        assert found[append_off].pops == 4 \
            and not found[append_off].framed


def test_scan_stock_windows_empty_for_stock_crt():
    """A fully stock Crt needs no per-procedure patch windows."""
    from tpdecomp.stockunits import scan_stock_windows
    bombki = game_data("BOMBKI.EXE")
    assert scan_stock_windows(bombki) == []


def test_tpc_rejected_spellings_become_data():
    """Capstone spellings TPC rejects: Error 5 for xlatb/int1, Error 155 over 7Fh."""
    from tpdecomp.disasm import basm
    xlat, = disassemble(b"\xD7", 0, set())
    assert db_note(xlat, {}) is None
    assert basm(xlat, {}, None) == "xlat"
    int1, = disassemble(b"\xF1", 0, set())
    assert db_note(int1, {}) == "mnemonic rejected by TPC, emitted as data"
    for raw in (b"\xD4\x0A", b"\xD4\x7F"):
        assert db_note(disassemble(raw, 0, set())[0], {}) is None
    for raw in (b"\xD4\x80", b"\xD4\xFE", b"\xD5\xFE"):
        assert db_note(disassemble(raw, 0, set())[0], {}) == \
            "aam/aad operand over 7Fh, emitted as data"


def test_system_symbols_load_from_bundled_toolchain():
    from tpdecomp.tpu import load_system_symbols
    syms = load_system_symbols()
    if not syms:
        pytest.skip("bundled TP 7.0 symbols unavailable")
    assert syms.offsets[0x59D] == "ParamCount"
    assert len(syms.sha256) == 64
    assert syms.source.endswith((".TPL", ".TPU"))


def test_recover_params_word_and_declines():
    """recover_params() tiles slots exactly and declines with reasons.

    A lone word access recovers; gaps, opaque far slots and
    caller-pushed totals disagreeing with `ret N` decline -
    never guessed. Kind mismatches only rename (Word/Integer
    share a slot), so the failure modes below are about bytes,
    not names.
    """
    from tpdecomp.reconstruct import recover_params
    word = [Insn(0, b"\x8b\x46\x04", "mov", "ax, word ptr [bp + 4]")]
    got, reason = recover_params(word, 2, False, [2], {}, {})
    assert got is not None and len(got) == 1
    assert (got[0].offset, got[0].size, got[0].typename) == (4, 2, "Word")
    gap, reason = recover_params([], 2, False, [], {}, {})
    assert gap is not None and [p.typename for p in gap] == ["Word"]
    assert reason == "unused@4"
    wide, reason = recover_params([], 4, False, [], {}, {})
    assert wide is None and reason == "unaccessed slot at +4"
    opaque = [Insn(0, b"\x8b\x46\x04", "mov",
                   "ax, dword ptr [bp + 4]")]
    got, reason = recover_params(opaque, 4, False, [4], {}, {})
    assert got is None and "opaque" in reason or "far slot" in reason
    got, reason = recover_params(word, 2, False, [4], {}, {})
    assert got is None and "pushes 4" in reason


def test_call_with_args_matches_push_then_call():
    """call_with_args() parses simple push sequences into arguments.

    A word arg (mov plus push) plus a far arg (setup plus two
    pushes) then a bare near call recovers target, kinds and
    byte length; bare computed pushes, unknown targets and
    push totals disagreeing with `ret N` decline.
    """
    from tpdecomp.disasm import call_with_args
    seq = [
        Insn(0, b"\xb8\x01\x00", "mov", "ax, 1"),
        Insn(3, b"\x50", "push", "ax"),
        Insn(4, b"\xbf\x42\x01", "mov", "di, 0x142"),
        Insn(7, b"\x1e", "push", "ds"),
        Insn(8, b"\x57", "push", "di"),
        Insn(9, b"\xe8\x00\x00", "call", "0x100"),
    ]
    seq[-1].branch_target = 0x100
    got = call_with_args(seq, 0, {0x100}, {0x100: 6})
    assert got is not None
    target, args, length = got
    assert target == 0x100
    assert [kind for kind, _, _ in args] == ["word", "far"]
    assert length == sum(len(i.raw) for i in seq)
    bare = [Insn(0, b"\x50", "push", "ax"),
            Insn(1, b"\xe8\x00\x00", "call", "0x100")]
    bare[-1].branch_target = 0x100
    assert call_with_args(bare, 0, {0x100}, {0x100: 2}) is None
    assert call_with_args(seq, 0, {0x200}, {0x200: 6}) is None
    assert call_with_args(seq, 0, {0x100}, {0x100: 4}) is None


def test_call_with_args_shapes_only_static_link_site():
    """call_with_args() counts static-link sites for holes only.

    A nested call's computed far setups (`mov reg; add reg`
    per probes/py/staticlink_probe.py SLG/SLN), `push imm`
    const actuals (probes PAC/PAD in
    probes/py/gpluspush_probe.py) and the trailing bare
    `push bp` link parse as hole-sizing shapes but keep
    declining for rendering (BASM callers stay byte-exact).
    Register-mismatched setups never parse.
    """
    from tpdecomp.disasm import call_with_args
    far = [
        Insn(0, b"\x8b\x7e\x04", "mov",
             "di, word ptr [bp + 4]"),
        Insn(3, b"\x81\xc7\x0a\xeb", "add", "di, 0xeb0a"),
        Insn(7, b"\x16", "push", "ss"),
        Insn(8, b"\x57", "push", "di"),
    ]
    seq = far + [
        Insn(9, b"\x8b\x7e\x04", "mov",
             "di, word ptr [bp + 4]"),
        Insn(12, b"\x81\xc7\x6a\xe6", "add", "di, 0xe66a"),
        Insn(16, b"\x16", "push", "ss"),
        Insn(17, b"\x57", "push", "di"),
        Insn(18, b"\x6a\x01", "push", "1"),
        Insn(20, b"\x55", "push", "bp"),
        Insn(21, b"\xe8\x00\x00", "call", "0x100"),
    ]
    seq[-1].branch_target = 0x100
    got = call_with_args(seq, 0, {0x100}, {0x100: 12},
                         shapes_only=True)
    assert got is not None
    target, args, length = got
    assert target == 0x100
    assert [(kind, count) for kind, count, _ in args] == [
        ("far", 2), ("far", 2), ("word", 1), ("word", 1)]
    assert length == sum(len(i.raw) for i in seq)
    assert call_with_args(seq, 0, {0x100}, {0x100: 12}) is None
    imm = [Insn(0, b"\x6a\x01", "push", "1"),
           Insn(2, b"\xe8\x00\x00", "call", "0x100")]
    imm[-1].branch_target = 0x100
    assert call_with_args(imm, 0, {0x100}, {0x100: 2},
                          shapes_only=True) is not None
    assert call_with_args(imm, 0, {0x100}, {0x100: 2}) is None
    link = [Insn(0, b"\x55", "push", "bp"),
            Insn(1, b"\xe8\x00\x00", "call", "0x100")]
    link[-1].branch_target = 0x100
    assert call_with_args(link, 0, {0x100}, {0x100: 2},
                          shapes_only=True) is not None
    assert call_with_args(link, 0, {0x100}, {0x100: 2}) is None
    mixed = [
        Insn(0, b"\x8b\x7e\x04", "mov",
             "di, word ptr [bp + 4]"),
        Insn(3, b"\x81\xc6\x0a\xeb", "add", "si, 0xeb0a"),
        Insn(7, b"\x16", "push", "ss"),
        Insn(8, b"\x57", "push", "di"),
        Insn(9, b"\xe8\x00\x00", "call", "0x100"),
    ]
    mixed[-1].branch_target = 0x100
    assert call_with_args(mixed, 0, {0x100}, {0x100: 4},
                          shapes_only=True) is None


def test_call_with_args_manual_far_and_lcall():
    """call_with_args() covers manual-far and true-far calls.

    OTCHLAN 0D57:1F34's sites mix far-pointer locals, a word
    immediate, and a byte immediate in a word slot (`mov al,
    2 ; push ax`): intra-unit sites synthesize the far return
    with `push cs` before a near call, main-code sites spell
    `lcall`. Both validate pushed bytes against `ret N` (12)
    and decline push disagreements, unknown targets, and an
    `lcall` without its paragraph; a `push cs` not immediately
    before the call is never an argument.
    """
    from tpdecomp.disasm import Insn, call_with_args
    args = [
        Insn(0, b"\x8d\xbe\xd2\xf8", "lea",
             "di, [bp - 0x72e]"),
        Insn(4, b"\x16", "push", "ss"),
        Insn(5, b"\x57", "push", "di"),
        Insn(6, b"\xb8\x01\x00", "mov", "ax, 1"),
        Insn(9, b"\x50", "push", "ax"),
        Insn(10, b"\xb0\x02", "mov", "al, 2"),
        Insn(12, b"\x50", "push", "ax"),
        Insn(13, b"\x8d\xbe\xd2\xf7", "lea",
             "di, [bp - 0x82e]"),
        Insn(17, b"\x16", "push", "ss"),
        Insn(18, b"\x57", "push", "di"),
    ]
    spans, rets = {0x1F34}, {0x1F34: 12}
    synth = args + [Insn(19, b"\x0e", "push", "cs"),
                    Insn(20, b"\xe8\x00\x00", "call",
                         "0x1f34")]
    synth[-1].branch_target = 0x1F34
    got = call_with_args(synth, 0, spans, rets)
    assert got is not None
    target, kinds, length = got[0], [k for k, _, _ in got[1]], got[2]
    assert target == 0x1F34
    assert kinds == ["far", "word", "word", "far"]
    assert length == sum(len(i.raw) for i in synth)
    far = args + [Insn(19, b"\x9a\x34\x1f\x57\x0d",
                        "lcall", "0xd57, 0x1f34")]
    far[-1].far_call = (0x0D57, 0x1F34)
    got = call_with_args(far, 0, spans, rets, 0x0D57)
    assert got is not None and got[0] == 0x1F34
    assert [k for k, _, _ in got[1]] == ["far", "word", "word", "far"]
    assert got[2] == sum(len(i.raw) for i in far)
    assert call_with_args(far, 0, spans, rets) is None
    assert call_with_args(far, 0, spans, rets, 0x13ED) is None
    assert call_with_args(synth, 0, spans, {0x1F34: 10}) is None
    assert call_with_args(synth, 0, {0x2000}, rets) is None
    dangling = args + [Insn(19, b"\x0e", "push", "cs"),
                       Insn(20, b"\xb8\x03\x00", "mov",
                            "ax, 3")]
    assert call_with_args(dangling, 0, spans, rets) is None


def test_frame_temp_bytes_pins_frm_probe():
    """Value-string temporaries size TPC frames (probes FRM/STRCAP).

    An open by-value string reserves 256 bytes, a capped one
    reserves maxlen + 1 rounded up to even (`string[20]` takes
    22, `string[12]` takes 14), and `var`/scalar/link/result
    slots reserve nothing. TPC 7.01 builds `sub sp` from
    declarations deterministically (FRMU.TPU: open 256,
    string[20] 22, var 0, 9-byte array 10, additive), so the
    fallback header declares a byte-array of `sub sp` minus
    exactly this.
    """
    from tpdecomp.reconstruct import ParamSlot, frame_temp_bytes
    open_string = ParamSlot(6, 4, False, "string", None, False,
                            False)
    assert frame_temp_bytes((open_string,)) == 256
    assert frame_temp_bytes((open_string, open_string)) == 512
    capped = ParamSlot(6, 4, False, "string", 20, False, False)
    assert frame_temp_bytes((capped,)) == 22
    assert frame_temp_bytes((
        ParamSlot(6, 2, False, "Word", None, False, False),
        ParamSlot(8, 4, True, "string", None, False, False),
        ParamSlot(12, 4, False, "LongInt", None, False, False),
        ParamSlot(16, 2, False, "Word", None, True, False),
        ParamSlot(18, 4, False, "string", None, False, True),
    )) == 0
    assert frame_temp_bytes(()) == 0


def test_hole_covering_args_tiles_multi_arg_holes():
    """Unaccessed holes tile by unanimous caller args.

    One far argument over a 4-byte hole spells Pointer (the
    historical rule); three far arguments over a 12-byte
    hole spell three Pointers, and two word arguments over
    a 4-byte hole spell two Words. Mixed sequences across
    sites, partial cover, word-cover over far, and empty
    sites decline.
    """
    from tpdecomp.reconstruct import _hole_covering_args
    one = [(("word", 1),) * 10 + (("far", 2),) * 11]
    assert _hole_covering_args(one, 6, 70, 6, 10) == [(4, "Pointer")]
    assert _hole_covering_args(one, 6, 70, 14, 26) == [
        (4, "Pointer"), (4, "Pointer"), (4, "Pointer")]
    assert _hole_covering_args(one, 6, 70, 50, 54) == [
        (2, "Word"), (2, "Word")]
    assert _hole_covering_args(one, 6, 70, 6, 14) == [
        (4, "Pointer"), (4, "Pointer")]
    assert _hole_covering_args(one, 6, 70, 14, 20) == []
    two = [(("far", 2), ("far", 2)), (("far", 2), ("word", 2))]
    assert _hole_covering_args(two, 6, 14, 6, 14) == []
    assert _hole_covering_args([], 6, 14, 6, 14) == []


def test_soften_abort_demotes_vetoes_only():
    """_soften_abort maps row vetoes to fallthrough, once.

    Commits and skips pass through with a single evaluation
    (rows commit on first verdict); only the "abort" veto
    becomes "next" for BASM pooling.
    """
    from tpdecomp.unit_reconstruct import _soften_abort
    calls = []
    def attempt(pos):
        calls.append(pos)
        return "abort" if pos == 0 else ("commit", pos + 1)
    soft = _soften_abort(attempt)
    assert soft(0) == "next"
    assert soft(3) == ("commit", 4)
    assert calls == [0, 3]


def test_code_string_uses_names_cs_pointer_loads():
    """Only `push cs` far-pointer triples anchor records.

    A bare-immediate `mov`/`lea` into di/si/bx followed by
    `push cs` plus the same register names a code-segment
    literal (decimal and hex both count); `push ds/ss/es`
    triples name data variables, bracketed `lea` names
    caller locals, and a setup without its pushes names
    nothing. Loader fixups change nothing about the use.
    """
    from tpdecomp.disasm import disassemble
    from tpdecomp.reconstruct import _code_string_uses
    raw = (bytes.fromhex("bf0000") + b"\x0e\x57"
           + bytes.fromhex("bff302") + b"\x0e\x57"
           + bytes.fromhex("bffa58") + b"\x1e\x57"
           + bytes.fromhex("8d7600") + b"\x16\x57"
           + bytes.fromhex("bf0100") + b"\x0e\x56"
           + bytes.fromhex("bf0200"))
    insns = disassemble(raw, 0, set())
    assert _code_string_uses(insns) == {0, 0x2F3}
    assert _code_string_uses(insns[:3]) == {0}
    assert _code_string_uses([]) == set()


def test_pascal_string_runs_admits_anchored_shorts():
    """Reference-backed shorts join without disturbing tables.

    A printable sub-threshold chain (`01 '+' 01 '-'`)
    joins unanchored (tier 1 admits chains); a lone
    single (`03 'tst'`) still needs its anchor, as do
    high-byte shorts; anchored candidates overlapping a
    selected chain lose to it, and NUL-bearing payloads
    never join.
    """
    from tpdecomp.reconstruct import _pascal_string_runs
    blob = bytes.fromhex("012b012d") + bytes(20) + b"\x03tst"
    assert _pascal_string_runs(blob) == [(0, [(0, b"+"), (2, b"-")])]
    got = _pascal_string_runs(blob, anchored_starts={0, 24})
    assert got == [(0, [(0, b"+"), (2, b"-")]),
                   (24, [(24, b"tst")])]
    chain = bytes([10]) + b"a" * 10 + bytes([10]) + b"b" * 10
    assert _pascal_string_runs(chain, anchored_starts={11}) == [
        (0, [(0, b"a" * 10), (11, b"b" * 10)])]
    assert _pascal_string_runs(bytes.fromhex("02ff00"),
                               anchored_starts={0}) == []
    assert _pascal_string_runs(bytes.fromhex("0100"),
                               anchored_starts={0}) == []
    assert _pascal_string_runs(blob, anchored_starts={99}) == [
        (0, [(0, b"+"), (2, b"-")])]
    # Length-0 records (probe E2 in probes/py/emptystr_probe.py:
    # a `''` literal operand pools `db 0`): an anchored `00`
    # byte joins as one empty record; unanchored it stays out,
    # and a code-offset gate on its own byte still vetoes it.
    assert _pascal_string_runs(bytes.fromhex("000d") + b"koniec pliku!",
                               anchored_starts={0}) == [
        (0, [(0, b"")]), (1, [(1, b"koniec pliku!")])]
    assert _pascal_string_runs(bytes.fromhex("000d") + b"koniec pliku!") == [
        (1, [(1, b"koniec pliku!")])]
    assert _pascal_string_runs(bytes.fromhex("00"), anchored_starts={0},
                               code_offsets={0}) == []


def test_partition_ff_tail_declares_open_string():
    """An FF-maxlen copy evidences an open string like a length store.

    A bounded copy with maxlen FF writes the length byte
    exactly like `mov byte [bp-L], imm`, so an lea-used
    FF destination with a clean 256-byte region declares
    `L768: string` (game 17C6:1F45 targets depth 0x300);
    books balance exactly.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _partition_frame_locals
    helpers = {0xA84: HelperShape("str_insert", 10, False, "")}
    body = [Insn(0, bytes.fromhex("8dbe00fd"), "lea",
                 "di, [bp - 0x300]"),
            Insn(4, b"\x16", "push", "ss"),
            Insn(5, b"\x57", "push", "di"),
            Insn(6, bytes.fromhex("b8ff00"), "mov", "ax, 0xff"),
            Insn(9, b"\x50", "push", "ax"),
            Insn(10, b"\x9a\x84\x0a\xae\x1b", "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xA84))]
    got = _partition_frame_locals(body, 0x400, 0, caps={0x300: 0xFF})
    assert got is not None
    decls, locals_map = got
    assert locals_map[0x300] == ("L768", "string")
    assert ("L768", "string", 256) in decls
    assert sum(size for _, _, size in decls) == 0x400


def test_partition_no_phantom_byte_on_adjacent_entries():
    """Adjacent entries ending odd never emit a phantom byte.

    pad_to over an empty range stays silent even when its
    end is odd (two adjacent byte scalars balance exactly
    instead of double-covering the boundary).
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.unit_reconstruct import _partition_frame_locals
    body = [Insn(0, bytes.fromhex("c646ff00"), "mov",
                 "byte ptr [bp - 1], 0"),
            Insn(4, bytes.fromhex("c646fe00"), "mov",
                 "byte ptr [bp - 2], 0")]
    got = _partition_frame_locals(body, 4, 0, caps={})
    assert got is not None
    decls, locals_map = got
    assert locals_map == {1: ("L1", "byte"), 2: ("L2", "byte")}
    assert sum(size for _, _, size in decls) == 4


def test_partition_sized_wins_over_open():
    """Exact sized evidence beats the open candidacy.

    A C6 store plus `lea` use plus a maxlen-9 copy at one
    depth declares `string[9]` (game 17C6 depth 0x918),
    never the 256-byte open form.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.unit_reconstruct import _partition_frame_locals
    body = [Insn(0, bytes.fromhex("c686fafd09"), "mov",
                 "byte ptr [bp - 0x206], 9"),
            Insn(5, bytes.fromhex("8dbefafd"), "lea",
                 "di, [bp - 0x206]")]
    got = _partition_frame_locals(body, 0x300, 0, caps={0x206: 9})
    assert got is not None
    decls, locals_map = got
    assert locals_map[0x206] == ("L518", "string")
    assert ("L518", "string[9]", 10) in decls
    assert sum(size for _, _, size in decls) == 0x300


def test_expr_chain_renders_concat_assign():
    """String-expression chains render as one assignment.

    A concat-def into a scratch temp, an accumulator append,
    and a maxlen assignback (probes Q3 in
    probes/py/strexpr_probe.py) commit as a single
    `Dst := Src + Lit;` flat consuming the whole chain
    range; without the closing assignback everything pools
    as BASM.
    """
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0xA6A: HelperShape("str_copy", 0, False, ""),
               0xAE9: HelperShape("str_append", 0, False, ""),
               0xA84: HelperShape("str_insert", 0, False, "")}
    chain = [Insn(0, bytes.fromhex("8dbe00ff"), "lea",
                  "di, [bp - 0x100]"),
             Insn(4, b"\x16", "push", "ss"),
             Insn(5, b"\x57", "push", "di"),
             Insn(6, bytes.fromhex("bf5000"), "mov", "di, 0x50"),
             Insn(9, b"\x1e", "push", "ds"),
             Insn(10, b"\x57", "push", "di"),
             Insn(11, b"\x9a\x6a\x0a\xae\x1b", "lcall", "x",
                  reloc=True, far_call=(0x1BAE, 0xA6A)),
             Insn(16, bytes.fromhex("bf0000"), "mov", "di, 0"),
             Insn(19, b"\x0e", "push", "cs"),
             Insn(20, b"\x57", "push", "di"),
             Insn(21, b"\x9a\xe9\x0a\xae\x1b", "lcall", "x",
                  reloc=True, far_call=(0x1BAE, 0xAE9)),
             Insn(26, bytes.fromhex("bf5400"), "mov", "di, 0x54"),
             Insn(29, b"\x1e", "push", "ds"),
             Insn(30, b"\x57", "push", "di"),
             Insn(31, bytes.fromhex("b8ff00"), "mov", "ax, 0xff"),
             Insn(34, b"\x50", "push", "ax"),
             Insn(35, b"\x9a\x84\x0a\xae\x1b", "lcall", "x",
                  reloc=True, far_call=(0x1BAE, 0xA84)),
             Insn(40, b"\x90", "nop", "")]
    variables = {0x50: ("G0050", "string"),
                 0x54: ("G0054", "string")}
    ctx = _SpanCtx(helpers, variables, "", {0: b"xy"}, (0,),
                   ((0, 99),), (0,), {}, {}, {}, None, 0, 0, 41,
                   {}, {}, string_caps={0x54: 0xFF})
    shapes = _span_shapes(chain, ctx)
    assert shapes is not None
    assert [v[1] for v in shapes.flats.values()] == [
        ["  G0054 := G0050 + 'xy';"]]
    assert shapes.order == [0]
    bare = _SpanCtx(helpers, variables, "", {0: b"xy"}, (0,),
                    ((0, 99),), (0,), {}, {}, {}, None, 0, 0, 41,
                    {}, {})
    broken = _span_shapes(chain[:15], bare)
    # An unclosed chain stays bytes, and its literal, which no
    # statement names, pools through a dead statement ahead of
    # the span (see _run_pool_lines), so the raw reference still
    # finds its record.
    assert broken is not None and not broken.flats
    assert broken.pool == ["  if False then Write('xy');"]


def test_temp_rows_render_params():
    """Temp-resolved compares and Writes render parameters.

    A `lea`-side str_eq against a recorded temp renders the
    parameter (`if A0 <> 'x' then`); a WriteLn with a temp
    string group renders it as an argument. Both shapes stay
    dormant without the temp entry.
    """
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0x900: HelperShape("str_eq", 0, False, ""),
               0x901: HelperShape("text_write_str", 0, False, ""),
               0x902: HelperShape("text_writeln", 0, False, ""),
               0x903: HelperShape("io_check", 0, False, "")}
    eq = [Insn(0, bytes.fromhex("8dbe00ff"), "lea",
               "di, [bp - 0x100]"),
          Insn(4, b"\x16", "push", "ss"),
          Insn(5, b"\x57", "push", "di"),
          Insn(6, bytes.fromhex("bf0000"), "mov", "di, 0"),
          Insn(9, b"\x0e", "push", "cs"),
          Insn(10, b"\x57", "push", "di"),
          Insn(11, b"\x9a\x5b\x0b\xae\x1b", "lcall", "x",
               reloc=True, far_call=(0x1BAE, 0x900)),
          Insn(16, b"\x75\x02", "jne", "x", branch_target=20),
          Insn(18, b"\x31\xc0", "xor", "ax, ax"),
          Insn(20, b"\x90", "nop", "")]
    ctx = _SpanCtx(helpers, {}, "", {0: b"x"}, (0,), ((0, 99),),
                   (0,), {}, {}, {}, None, 0, 0, 21, {}, {},
                   frame_locals={}, param_temps={256: "A0"})
    shapes = _span_shapes(eq, ctx)
    assert shapes is not None
    assert {k: v[1] for k, v in shapes.conds.items()} == {
        0: "  if A0 = 'x' then"}
    bare = _SpanCtx(helpers, {}, "", {0: b"x"}, (0,), ((0, 99),),
                    (0,), {}, {}, {}, None, 0, 0, 21, {}, {})
    assert _span_shapes(eq, bare) is None
    wr = [Insn(0, bytes.fromhex("bf5200"), "mov", "di, 0x52"),
          Insn(3, b"\x1e", "push", "ds"),
          Insn(4, b"\x57", "push", "di"),
          Insn(5, bytes.fromhex("8dbe00ff"), "lea",
               "di, [bp - 0x100]"),
          Insn(9, b"\x16", "push", "ss"),
          Insn(10, b"\x57", "push", "di"),
          Insn(11, b"\x31\xc0", "xor", "ax, ax"),
          Insn(13, b"\x50", "push", "ax"),
          Insn(14, b"\x9a\xdd\x05\x04\x00", "lcall", "x",
               reloc=True, far_call=(4, 0x901)),
          Insn(19, b"\x9a\x91\x02\x04\x00", "lcall", "x",
               reloc=True, far_call=(4, 0x902)),
          Insn(24, b"\x9a\xf4\x04\x04\x00", "lcall", "x",
               reloc=True, far_call=(4, 0x903))]
    variables = {0x52: ("G0052", "text")}
    ctx = _SpanCtx(helpers, variables, "", {}, (), ((0, 99),),
                   (0,), {}, {}, {}, None, 0, 0, 29, {}, {},
                   frame_locals={}, param_temps={256: "A0"})
    shapes = _span_shapes(wr, ctx)
    assert shapes is not None
    assert [v[1] for v in shapes.flats.values()] == [
        ["  WriteLn(G0052, A0);"]]


def test_param_header_helpers_name_and_declare():
    """Shared parameter header spellings stay canonical.

    A0 names the first declared slot; static-link and
    hidden-result slots never declare; string capacities
    and `var` ride the declaration. Both backends spell
    through these, so headers and uses cannot drift.
    """
    from tpdecomp.reconstruct import (ParamSlot, param_decl_text,
                                      param_slot_name)
    assert param_slot_name(0) == "A0"
    slots = (ParamSlot(6, 2, False, "Word", None, False, False),
             ParamSlot(4, 4, True, "string", None, False, False))
    assert param_decl_text(slots) == "(A0: Word; var A1: string)"
    capped = (ParamSlot(4, 4, False, "string", 20, False, False),)
    assert param_decl_text(capped) == "(A0: string[20])"
    assert param_decl_text(capped, string_aliases={20: "TSTR20"}) == \
        "(A0: TSTR20)"
    hidden = (ParamSlot(4, 2, False, "Word", None, False, False),
              ParamSlot(6, 2, False, "Word", None, True, False),
              ParamSlot(8, 4, False, "string", None, False, True))
    assert param_decl_text(hidden) == "(A0: Word)"
    assert param_decl_text(()) == ""


def test_chain_push_total_peels_chains():
    """Chain-aware push counting resolves split arguments.

    Backward exact-peel to `ret`: pushes count, computes are
    skipped, and calls with known pops are skipped past
    their consumed args (nested calls recursively) instead
    of stopping the walk - so a chain-split argument and
    persisting residue count exactly where the flow-break
    rule undercounts. Unknown calls, jumps, returns, and
    the stream start still stop it; anything short returns
    short. Manual-far synthesis subtracts exactly as before.
    """
    from tpdecomp.disasm import disassemble
    from tpdecomp.reconstruct import _chain_push_total
    # push ax ; push bx ; call (plain site, no pops map)
    seq = list(disassemble(b"\x50\x53\xe8\x00\x00", 0, set()))
    seq[-1].branch_target = 0x100
    assert _chain_push_total(seq, 2, 4) == 4
    assert _chain_push_total(seq, 2, 6) == 4
    # push A1 ; call C ; push A2 ; call B: a zero-pop C
    # leaves A1 for B (chain-split), a popping C consumes
    # it (balanced) - the pops map decides, the walk does
    # not guess.
    split = list(disassemble(b"\x50\xe8\x00\x00\x53\xe8\x00\x00", 0,
                             set()))
    split[1].branch_target = 0x50
    split[3].branch_target = 0x60
    assert _chain_push_total(split, 3, 2, False, {1: 0}.get) == 2
    assert _chain_push_total(split, 3, 4, False, {1: 0}.get) == 4
    assert _chain_push_total(split, 3, 4, False, {1: 2}.get) == 2
    assert _chain_push_total(split, 1, 2, False, {1: 2}.get) == 2
    # unknown middle call stops the walk (today's rule)
    assert _chain_push_total(split, 3, 6, False, {}.get) == 2
    # jump stops it too
    jumped = list(disassemble(b"\x50\xeb\x00\x53\xe8\x00\x00", 0,
                              set()))
    jumped[-1].branch_target = 0x100
    assert _chain_push_total(jumped, 3, 4, False, {1: 0}.get) == 2
    # manual-far synthesis subtracts, residue counts
    synth = list(disassemble(b"\x50\x0e\xe8\x00\x00", 0, set()))
    synth[-1].branch_target = 0x100
    assert _chain_push_total(synth, 2, 2, True, {}.get) == 2
    assert _chain_push_total(synth, 2, 4, True, {}.get) == 2
    assert _chain_push_total(synth, 2, 4, False, {}.get) == 4


def test_tail_ret_parses_shell_tails():
    """Raw tails spell their popped bytes (or nothing).

    `CB`/`C3` pop nothing, `CA`/`C2` pop their immediate;
    shared epilogues and exotic exits stay unknown so the
    chain walk stops there, as before.
    """
    from tpdecomp.unit_reconstruct import _tail_ret
    assert _tail_ret(b"\x5d\xcb") == 0
    assert _tail_ret(b"\x5d\xc3") == 0
    assert _tail_ret(b"\x5d\xca\x0c\x00") == 12
    assert _tail_ret(b"\x5d\xc2\x04\x00") == 4
    assert _tail_ret(b"\xe9\x10\x00") is None
    assert _tail_ret(b"\x5d\xe8\x10\x00") is None


def test_call_push_total_counts_across_computes():
    """Shared push counter walks past arg-setup computes.

    A contiguous-push run undercounts real callers (mul
    chains, cwde, far pointer loads feed pushes), so the
    count runs back to the previous control-flow break; a
    far call's synthesizing `push cs` is not an argument.
    """
    from tpdecomp.reconstruct import _call_push_total
    code = [Insn(0, b"\xF7\x26\x00\x00", "mul", "word ptr [di]"),
            Insn(4, b"\x50", "push", "ax"),
            Insn(5, b"\xBF\x00\x00", "mov", "di, 0"),
            Insn(8, b"\x1E", "push", "ds"),
            Insn(9, b"\x57", "push", "di"),
            Insn(10, b"\xE8\x00\x00", "call", "t")]
    assert _call_push_total(code, 5, False) == 6
    far = [Insn(0, b"\xB8\x04\x00", "mov", "ax, 4"),
           Insn(3, b"\x50", "push", "ax"),
           Insn(4, b"\x0E", "push", "cs"),
           Insn(5, b"\xE8\x00\x00", "call", "t")]
    assert _call_push_total(far, 3, True) == 2
    assert _call_push_total(far, 3, False) == 4


def test_call_push_total_stops_at_frame_head():
    """The shared push counter skips the caller's frame setup.

    A call near its caller's head walks back into `push bp`;
    that word saves the caller's bp, so the count stops at
    `mov bp, sp` (DIGIWARR 0x160b's first 0x128c call counted
    10 for 8 that way and vetoed the recovery).
    """
    from tpdecomp.reconstruct import _call_push_total
    code = [Insn(0, b"\x55", "push", "bp"),
            Insn(1, b"\x89\xE5", "mov", "bp, sp"),
            Insn(3, b"\x6A\x00", "push", "0"),
            Insn(5, b"\x0E", "push", "cs"),
            Insn(6, b"\x57", "push", "di"),
            Insn(7, b"\x55", "push", "bp"),
            Insn(8, b"\xE8\x00\x00", "call", "t")]
    assert _call_push_total(code, 6, False) == 8


def test_word_const_spells_longint_half():
    """A const store to a longint base commits Word(V) := N.

    Probe HALFSTORE: `Word(L) := 1` regenerates exactly
    `mov word ptr [L], 1`, so the row names the pair base
    instead of aborting; an unmodeled high half still
    aborts, leaving the bytes for BASM nowhere - the span
    keeps the OMF path.
    """
    from tpdecomp.unit_reconstruct import _span_shapes, _SpanCtx
    body = [Insn(0x100, bytes.fromhex("c70684000100"), "mov",
                 "word ptr [0x84], 1")]
    ctx = _SpanCtx({}, {0x84: ("G0084", "longint")}, "", {}, (),
                   (), (0x100,), {}, {}, {}, None, -1, 0x100,
                   0x103, {}, {})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x100][1] == ["  Word(G0084) := 1;"]


def test_recover_params_unused_slot_defaults_word():
    """An unaccessed 2-byte slot recovers as an unused Word.

    The slot tiles exactly with nothing read from it, so its
    kind is unobservable; Word is the conservative default
    (slots move bytes, kinds only rename, and pushes still
    validate). Wider holes stay declined.
    """
    from tpdecomp.reconstruct import recover_params
    body = [Insn(0, b"\x8b\x46\x06", "mov",
                 "ax, word ptr [bp + 6]")]
    got, reason = recover_params(body, 4, False, [4], {}, {})
    assert got is not None, reason
    assert [(p.offset, p.size, p.typename) for p in got] == \
        [(6, 2, "Word"), (4, 2, "Word")]
    assert "unused@4" in reason
    got, reason = recover_params([], 4, False, [4], {}, {})
    assert got is None and "unaccessed" in reason


def test_param_cond_spells_boolean_param():
    """A cmp-0 jump on a Boolean param commits an if header.

    The param-aware condition row fires where the numeric
    rows cannot (no variable table names `[bp+N]`): `cmp
    b, 0; je` renders `if A0 then`, `jne` renders `if not`.
    """
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _span_shapes
    slots = (ParamSlot(4, 2, False, "Boolean", None, False, False),)
    body = [Insn(0x100, b"\x80\x7E\x04\x00", "cmp",
                 "byte ptr [bp + 4], 0"),
            Insn(0x104, b"\x74\x03", "je", "0x109"),
            Insn(0x106, b"\xB8\x01\x00", "mov", "ax, 1")]
    body[1].branch_target = 0x109
    ctx = _param_shapes_ctx(slots, entries={0x100: "P0100"})
    ctx = ctx.__class__(**{**ctx.__dict__, "body_start": 0x100,
                           "body_end": 0x109})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.conds[0x100][1] == "  if A0 then"
    body[1] = Insn(0x104, b"\x75\x03", "jne", "0x109")
    body[1].branch_target = 0x109
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.conds[0x100][1] == "  if not A0 then"


def test_param_cond_spells_all_idioms():
    """A param cmp/jcc commits every common idiom with skip polarity.

    Probes PARREL/PARREL2/PARREL3 in probes/py/parrel_probe.py:
    a Word `> 10` skips with jbe, an Integer `<= 10` with jg, a
    Char `> 'm'` with jbe, and equality skips with jne for `=`
    (`if C = 'x'` is `cmp; jne`, never `je`). Negative Integer
    immediates spell signed (`-2` off the imm8 text, `-200` off
    the raw imm16 behind a `0xff38` text); a Word with a signed
    jump stays bytes.
    """
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _span_shapes

    def shapes_for(slots, cmp_raw, cmp_text, jcc_raw, jcc_name):
        body = [Insn(0x100, cmp_raw, "cmp", cmp_text),
                Insn(0x104, jcc_raw, jcc_name, "0x109"),
                Insn(0x106, b"\xB8\x01\x00", "mov", "ax, 1")]
        body[1].branch_target = 0x109
        ctx = _param_shapes_ctx(slots, entries={0x100: "P0100"})
        ctx = ctx.__class__(**{**ctx.__dict__, "body_start": 0x100,
                               "body_end": 0x109})
        shapes = _span_shapes(body, ctx)
        assert shapes is not None
        return shapes

    word = (ParamSlot(12, 2, False, "Word", None, False, False),)
    got = shapes_for(word, b"\x83\x7E\x0C\x0A",
                     "word ptr [bp + 12], 10", b"\x75\x1A",
                     "jne")
    assert got.conds[0x100][1] == "  if A0 = 10 then"
    got = shapes_for(word, b"\x83\x7E\x0C\x0A",
                     "word ptr [bp + 12], 10", b"\x74\x1A",
                     "je")
    assert got.conds[0x100][1] == "  if A0 <> 10 then"
    got = shapes_for(word, b"\x83\x7E\x0C\x0A",
                     "word ptr [bp + 12], 10", b"\x76\x1A",
                     "jbe")
    assert got.conds[0x100][1] == "  if A0 > 10 then"
    got = shapes_for(word, b"\x83\x7E\x0C\x0A",
                     "word ptr [bp + 12], 10", b"\x7F\x1A",
                     "jg")
    assert 0x100 not in got.conds
    char = (ParamSlot(8, 2, False, "Char", None, False, False),)
    got = shapes_for(char, b"\x80\x7E\x08\x78",
                     "byte ptr [bp + 8], 0x78", b"\x75\x1A",
                     "jne")
    assert got.conds[0x100][1] == "  if A0 = 'x' then"
    got = shapes_for(char, b"\x80\x7E\x08\x6D",
                     "byte ptr [bp + 8], 0x6d", b"\x76\x1A",
                     "jbe")
    assert got.conds[0x100][1] == "  if A0 > 'm' then"
    integer = (ParamSlot(8, 2, False, "Integer", None, False, False),)
    got = shapes_for(integer, b"\x83\x7E\x08\xFE",
                     "word ptr [bp + 8], -2", b"\x75\x1A",
                     "jne")
    assert got.conds[0x100][1] == "  if A0 = -2 then"
    got = shapes_for(integer, b"\x81\x7E\x08\x38\xFF",
                     "word ptr [bp + 8], 0xff38", b"\x7F\x1A",
                     "jg")
    assert got.conds[0x100][1] == "  if A0 <= -200 then"


def test_param_call_renders_pushed_literal():
    """A push-then-call to a recovered span commits P(args).

    `mov ax, 5; push ax; call` against an Integer slot
    renders `P0100(5);` through the shared call_with_args
    family; unnameable arguments leave the site for BASM.
    """
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _span_shapes
    slots = (ParamSlot(4, 2, False, "Integer", None, False, False),)
    body = [Insn(0x200, b"\xB8\x05\x00", "mov", "ax, 5"),
            Insn(0x203, b"\x50", "push", "ax"),
            Insn(0x204, b"\xE8\x00\x00", "call", "0x100")]
    body[2].branch_target = 0x100
    ctx = _param_shapes_ctx(slots, spans=(0x100, 0x200),
                            entries={0x100: "P0100"})
    ctx = ctx.__class__(**{**ctx.__dict__, "body_start": 0x200,
                           "body_end": 0x207})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x200][1] == ["  P0100(5);"]


def test_param_arg_caller_local_string():
    """Caller frame locals spell far string args (game 0D57:08E7).

    `lea di, [bp-D] ; push ss ; push di` names a frame-local
    string through the partition (P1F34 takes two caller
    locals); capacities never matter for an address, only
    the kind. Unknown or non-string depths, `mov` plus
    `push ss`, and non-string slots decline.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _param_arg_text
    slot = ParamSlot(6, 4, False, "string", None, False, False)
    lea = [Insn(0, bytes.fromhex("8dbefafb"), "lea",
                 "di, [bp - 0x406]"),
           Insn(4, b"\x16", "push", "ss"),
           Insn(5, b"\x57", "push", "di")]
    assert _param_arg_text(lea, 0, slot, {}, {}, "", [],
                           {0x406: ("L406", "string")}) == "L406"
    assert _param_arg_text(lea, 0, slot, {}, {}, "", [], {}) is None
    assert _param_arg_text(
        lea, 0, slot, {}, {}, "", [],
        {0x406: ("L406", "word")}) is None
    assert _param_arg_text(
        lea, 0, ParamSlot(6, 4, False, "Pointer", None, False,
                          False), {}, {}, "", [],
        {0x406: ("L406", "string")}) == "@L406"
    mov = [Insn(0, bytes.fromhex("bf3412"), "mov", "di, 0x1234"),
           Insn(3, b"\x16", "push", "ss"),
           Insn(4, b"\x57", "push", "di")]
    assert _param_arg_text(mov, 0, slot, {}, {}, "", [],
                           {0x406: ("L406", "string")}) is None


def test_param_arg_var_string_identity():
    """A `var string` actual must itself be an open string.

    Probe varstr_probe.py VS1: passing `string[80]` to `var S:
    string` is Error 26, so a sized global or frame local declines
    and the call stays BASM; an open actual (no evidence) still
    names. Value string slots accept sized actuals.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _param_arg_text
    var_slot = ParamSlot(6, 4, True, "string", None)
    value_slot = ParamSlot(6, 4, False, "string", None)
    lea = [Insn(0, bytes.fromhex("8dbefafb"), "lea",
                "di, [bp - 0x406]"),
           Insn(4, b"\x16", "push", "ss"),
           Insn(5, b"\x57", "push", "di")]
    locals_map = {0x406: ("L406", "string")}
    assert _param_arg_text(lea, 0, var_slot, {}, {}, "", [],
                           locals_map, (), None, {0x406: 0xFF}) == "L406"
    assert _param_arg_text(lea, 0, var_slot, {}, {}, "", [],
                           locals_map, (), None, {0x406: 80}) is None
    assert _param_arg_text(lea, 0, value_slot, {}, {}, "", [],
                           locals_map, (), None, {0x406: 80}) == "L406"
    mov = [Insn(0, bytes.fromhex("bf3412"), "mov", "di, 0x1234"),
           Insn(3, b"\x1e", "push", "ds"),
           Insn(4, b"\x57", "push", "di")]
    names = {0x1234: ("G1234", "string")}
    assert _param_arg_text(mov, 0, var_slot, names, {}, "", [],
                           {}, (), None, {}, {0x1234: 0xFF}) == "G1234"
    assert _param_arg_text(mov, 0, var_slot, names, {}, "", [],
                           {}, (), None, {}, {0x1234: 80}) is None
    assert _param_arg_text(mov, 0, value_slot, names, {}, "", [],
                           {}, (), None, {}, {0x1234: 80}) == "G1234"


def test_param_call_renders_caller_locals():
    """A manual-far call with local args commits P(locals).

    The game 0D57:08E7 shape (`lea` local, `1`, `2`, `lea`
    local, `push cs`, `call`) against string/Word/Byte/
    var-string slots renders `P0100(L406, 1, 2, L406);`
    once the partition names the depth.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _span_shapes
    slots = (ParamSlot(14, 4, False, "string", None, False, False),
             ParamSlot(12, 2, False, "Word", None, False, False),
             ParamSlot(10, 2, False, "Byte", None, False, False),
             ParamSlot(6, 4, True, "string", None, False, False))
    body = [Insn(0x200, bytes.fromhex("8dbefafb"), "lea",
                 "di, [bp - 0x406]"),
            Insn(0x204, b"\x16", "push", "ss"),
            Insn(0x205, b"\x57", "push", "di"),
            Insn(0x206, bytes.fromhex("b80100"), "mov", "ax, 1"),
            Insn(0x209, b"\x50", "push", "ax"),
            Insn(0x20a, bytes.fromhex("b002"), "mov", "al, 2"),
            Insn(0x20c, b"\x50", "push", "ax"),
            Insn(0x20d, bytes.fromhex("8dbefafb"), "lea",
                 "di, [bp - 0x406]"),
            Insn(0x211, b"\x16", "push", "ss"),
            Insn(0x212, b"\x57", "push", "di"),
            Insn(0x213, b"\x0e", "push", "cs"),
            Insn(0x214, bytes.fromhex("e80000"), "call", "0x100")]
    body[-1].branch_target = 0x100
    ctx = _param_shapes_ctx(slots, spans=(0x100, 0x200),
                            entries={0x100: "P0100"})
    ctx = ctx.__class__(**{**ctx.__dict__,
                           "body_start": 0x200, "body_end": 0x217,
                           "frame_locals": {0x406: ("L406", "string")}})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x200][1] == ["  P0100(L406, 1, 2, L406);"]


def test_trim_piece_drops_ret_n():
    """_trim_piece drops a parameterized epilogue like a RET.

    The three `ret N` bytes drop when unreferenced (declared
    parameters regenerate them); a reference into them keeps
    the bytes, as for a shared plain epilogue.
    """
    from tpdecomp.reconstruct import _Line, _trim_piece
    data = b"\x90\x90\x90\x5d\xc2\x02\x00\x90"
    part = [_Line("    ret 2", nbytes=3, span=(4, 7))]
    _trim_piece(data, set(), part, 7, 8, frozenset({7}))
    assert part == []
    part = [_Line("    ret 2", nbytes=3, span=(4, 7))]
    _trim_piece(data, set(), part, 7, 8, frozenset())
    assert len(part) == 1
    part = [_Line("    ret 2", nbytes=3, span=(4, 7))]
    _trim_piece(data, {5}, part, 7, 8, frozenset({7}))
    assert len(part) == 1


def test_trim_piece_drops_last_piece_ret():
    """The last piece's trailing RET drops like any other.

    Code follows the pre-entry in the segment (startup glue
    plus the main block), so an untrimmed final RET shifts
    all of it by the byte TPC appends (DIGIWARR: pre-entry
    ends exactly on span 160Bh's `leave; ret`, and the whole
    main tail ran one byte late).
    """
    from tpdecomp.reconstruct import _Line, _trim_piece
    data = b"\x90\x90\xc9\xc3"
    part = [_Line("    db 0C9h", nbytes=1, span=(2, 3)),
            _Line("    ret", nbytes=1, span=(3, 4))]
    _trim_piece(data, set(), part, 4, 4)
    assert [ln.text for ln in part] == ["    db 0C9h"]
    part = [_Line("    ret", nbytes=1, span=(3, 4))]
    _trim_piece(data, {3}, part, 4, 4)
    assert len(part) == 1


def test_splice_records_param_headers():
    """The splice returns headers for parameterized spans.

    A sized candidate with recovered slots splices and
    records its `(params)` text plus result type keyed by
    span start; a candidate with no recovered slots still
    declines, so zero-parameter wrappers never feed `[bp+N]`.
    """
    from tpdecomp.reconstruct import ParamSlot, _Line, _splice_pre_entry_unit_spans
    from tpdecomp.unit_reconstruct import PreEntrySpan
    data = (b"\x55\x89\xe5\xb8\x04\x00\x9a\x00\x00\x00\x00"
            b"\x83\xec\x04\x90\x90\x5d\xc2\x02\x00")
    end = len(data)
    body = [_Line("    nop", nbytes=1, span=(3, end - 3), stmt=True)]
    group = [_Line("{ head }"), _Line("    push bp", nbytes=1,
                                      span=(0, 1)),
             _Line("    mov bp, sp", nbytes=2, span=(1, 3))] + body
    slots = (ParamSlot(4, 2, False, "Word", None, False, False),)
    candidate = PreEntrySpan(0, end, 0, (), tuple(body), (),
                             True, True, slots)
    groups = [group]
    applied, headers, bases = _splice_pre_entry_unit_spans(
        data, groups, {0: 0}, [candidate])
    assert applied == {0}
    assert headers == {0: ("(A0: Word)", None)}
    assert bases == {0: 0}
    groups = [[_Line("{ head }")] + body]
    applied, headers, bases = _splice_pre_entry_unit_spans(
        data, groups, {0: 0},
        [PreEntrySpan(0, end, 0, (), tuple(body), (), True,
                      True, ())])
    assert applied == set()
    assert headers == {}
    assert bases == {}


def test_splice_resolves_p_calls_into_tpd_piece_calls():
    """P-calls to located spans rewrite to pushes plus TPD calls.

    A `P0023(1);` line over a push-sequence-plus-call span
    becomes the original pushes as BASM plus
    `call TPD_CODE_PREFIX_01` (Kh = 0: the callee piece
    starts at its span): the exact original bytes through
    the callee's own piece, so the candidate applies with
    no dangling reference.
    """
    from tpdecomp.reconstruct import _Line, _splice_pre_entry_unit_spans
    from tpdecomp.unit_reconstruct import PreEntrySpan
    data = bytes(0x10) + bytes.fromhex(
        "5589e5b8010050e80900"  # frame; mov ax,1; push ax; call +9
        "5dc3") + bytes(0x07) + bytes.fromhex(
        "5589e5905dc3")  # callee frame; nop; pop; ret
    end = 0x1C
    call_end = 0x1A
    pline = _Line("  P0023(1);", nbytes=call_end - 0x13,
                  span=(0x13, call_end), stmt=True)
    group = [_Line("{ head }"),
             _Line("    push bp", nbytes=1, span=(0x10, 0x11)),
             _Line("    mov bp, sp", nbytes=2, span=(0x11, 0x13)),
             pline,
             _Line("    pop bp", nbytes=1, span=(0x1A, 0x1B))]
    callee = [_Line("    nop", nbytes=1, span=(0x23, 0x24))]
    groups = [group, callee]
    candidate = PreEntrySpan(0x10, end, 0, (), (pline,), (),
                             False, False, ())
    applied, headers, bases = _splice_pre_entry_unit_spans(
        data, groups, {0x10: 0, 0x23: 1}, [candidate])
    assert applied == {0x10}
    # The procedure enters on its span: the spliced piece's literal
    # run pools ahead of the code (see _splice_pre_entry_unit_spans).
    assert headers == {} and bases == {0: 0x10}
    texts = [line.text for line in groups[0]]
    assert "  P0023(1);" not in texts
    assert "    push ax" in texts
    assert "    call TPD_CODE_PREFIX_01" in texts


def test_splice_declines_dangling_p_calls():
    """Candidates calling unconverted pre-entry spans stay unspliced.

    Bridge wrappers are TPD_CODE_PREFIX_XX: a `Pxxxx(...)`
    line aimed at a located pre-entry span can never link,
    while the same spelling aimed at a unit entry resolves
    through the unit's interface. The group restores
    byte-identically (the splice is all-or-nothing).
    """
    from tpdecomp.reconstruct import ParamSlot, _Line, _splice_pre_entry_unit_spans
    from tpdecomp.unit_reconstruct import PreEntrySpan
    data = (b"\x55\x89\xe5\xb8\x04\x00\x9a\x00\x00\x00\x00"
            b"\x83\xec\x04\x90\x90\x5d\xc2\x02\x00")
    end = len(data)
    head = [_Line("{ head }")]
    body = [_Line("  P0000(1);", nbytes=6, span=(3, 9), stmt=True),
            _Line("    nop", nbytes=1, span=(9, end - 3), stmt=True)]
    group = head + [_Line("    push bp", nbytes=1, span=(0, 1)),
                    _Line("    mov bp, sp", nbytes=2, span=(1, 3))]
    before = list(group)
    slots = (ParamSlot(4, 2, False, "Word", None, False, False),)
    candidate = PreEntrySpan(0, end, 0, (), tuple(body), (),
                             True, True, slots)
    groups = [group]
    applied, headers, bases = _splice_pre_entry_unit_spans(
        data, groups, {0: 0}, [candidate])
    assert applied == set()
    assert headers == {}
    assert [line.text for line in groups[0]] == \
        [line.text for line in before]


def test_splice_splits_fused_shell_chain():
    """A fused enter-head ret-N chain splits and splices in order.

    `_param_cut_ends` never cuts an `enter` head (no header alone
    regenerates its fused allocation), so a chain of them lands in
    one piece. The shell splice cuts them itself: the head member
    splits off and applies, and the next member finds its
    sub-piece through the entry fallback, cascading down the
    chain (DIGIWARR group 2: 0x1a9/0x285/0x2f2/0x601/0x8a3).
    """
    from tpdecomp.reconstruct import _Line, _splice_pre_entry_unit_spans
    from tpdecomp.unit_reconstruct import PreEntrySpan
    first = bytes.fromhex("C8040000") + b"\x90\x90\x90\x90" \
        + bytes.fromhex("C9C20200")
    second = bytes.fromhex("C8020000") + b"\x90\x90" \
        + bytes.fromhex("C9C3")
    data = first + second
    middle, end = len(first), len(data)
    group = [_Line("{ head }", is_comment=True),
             _Line("    enter 4, 0", nbytes=4, span=(0, 4)),
             _Line("    ret 2", nbytes=3, span=(middle - 3, middle)),
             _Line("    enter 2, 0", nbytes=4,
                   span=(middle, middle + 4)),
             _Line("    ret", nbytes=1, span=(end - 1, end))]
    head_a = _Line("  A0 := 1;", nbytes=9, span=(4, middle - 3),
                   stmt=True)
    head_b = _Line("  A0 := 2;", nbytes=3,
                   span=(middle + 4, end - 2), stmt=True)
    cand_a = PreEntrySpan(0, middle, 0, (), (head_a,), (),
                          False, False, (),
                          (False, "(A0: Word)", (), None))
    cand_b = PreEntrySpan(middle, end, middle, (), (head_b,), (),
                          False, False, (),
                          (False, "", (), None))
    groups = [group]
    entries = {0: 0}
    starts = {0: 0}
    applied, headers, bases = _splice_pre_entry_unit_spans(
        data, groups, entries, [cand_a, cand_b], frozenset(), starts)
    assert applied == {0, middle}
    assert len(groups) == 2
    assert headers == {0: ("(A0: Word)", None)}
    assert bases == {0: 0, 1: middle}
    assert [ln.text for ln in groups[0]] == \
        ["{ head }", "  A0 := 1;"]
    assert [ln.text for ln in groups[1]] == ["  A0 := 2;"]


def test_splice_reverts_declined_split():
    """A declined head restores the fused piece byte-identically.

    A label the scan did not declare fails the head below the
    split, so the split reverts (groups, entries and starts
    restore); the later member still declines on the fused
    boundary, so the splice stays all-or-nothing down the
    chain too.
    """
    from tpdecomp.reconstruct import _Line, _splice_pre_entry_unit_spans
    from tpdecomp.unit_reconstruct import PreEntrySpan
    first = bytes.fromhex("C8040000") + b"\x90\x90\x90\x90" \
        + bytes.fromhex("C9C20200")
    second = bytes.fromhex("C8020000") + b"\x90\x90" \
        + bytes.fromhex("C9C3")
    data = first + second
    middle, end = len(first), len(data)
    group = [_Line("{ head }", is_comment=True),
             _Line("    enter 4, 0", nbytes=4, span=(0, 4)),
             _Line("    ret 2", nbytes=3, span=(middle - 3, middle)),
             _Line("    enter 2, 0", nbytes=4,
                   span=(middle, middle + 4)),
             _Line("    ret", nbytes=1, span=(end - 1, end))]
    before = [ln.text for ln in group]
    bad = _Line("L0005: nop", nbytes=1, span=(5, 6), defs=(5,),
                plabel=True)
    head_b = _Line("  A0 := 2;", nbytes=3,
                   span=(middle + 4, end - 2), stmt=True)
    cand_a = PreEntrySpan(0, middle, 0, (), (bad,), (),
                          False, False, (),
                          (False, "(A0: Word)", (), None))
    cand_b = PreEntrySpan(middle, end, middle, (), (head_b,), (),
                          False, False, (),
                          (False, "", (), None))
    groups = [group]
    entries = {0: 0}
    starts = {0: 0}
    applied, headers, bases = _splice_pre_entry_unit_spans(
        data, groups, entries, [cand_a, cand_b], frozenset(), starts)
    assert applied == set()
    assert headers == {}
    assert bases == {}
    assert len(groups) == 1
    assert [ln.text for ln in groups[0]] == before
    assert entries == {0: 0, middle: 0}
    assert starts == {0: 0}


def test_splice_finds_span_inside_piece():
    """A span behind its literal run splices through its piece.

    The piece starts on the run, not the span, so no entry names
    the span head; the containment fallback offers the piece and
    the boundary vets run plus span (DIGIWARR 0xd: the
    "digiwarr.dat" record ahead of the Assign body).
    """
    from tpdecomp.reconstruct import _Line, _splice_pre_entry_unit_spans
    from tpdecomp.unit_reconstruct import PreEntrySpan
    data = b"\x03ABC" + bytes.fromhex("C8020000") + b"\x90\x90" \
        + bytes.fromhex("C9C3")
    group = [_Line("    db 03h, 'ABC'", nbytes=4, span=(0, 4)),
             _Line("    enter 2, 0", nbytes=4, span=(4, 8)),
             _Line("    ret", nbytes=1, span=(11, 12))]
    stmt = _Line("  Assign(f, 'ABC');", nbytes=3, span=(8, 11),
                 stmt=True)
    cand = PreEntrySpan(4, 12, 0, (0,), (stmt,), (),
                        False, False, (),
                        (False, "", (), None))
    groups = [group]
    applied, headers, bases = _splice_pre_entry_unit_spans(
        data, groups, {0: 0}, [cand], frozenset(), {0: 0})
    assert applied == {4}
    assert headers == {}
    assert bases == {0: 4}
    assert [ln.text for ln in groups[0]] == ["  Assign(f, 'ABC');"]


def test_ledger_masked_diffs():
    """Relocation-site words never count; size deltas do."""
    from tpdecomp.ledger import masked_diffs
    assert masked_diffs(b"abcdef", [], b"abcdef", []) == 0
    assert masked_diffs(b"abcdef", [], b"abcXef", []) == 1
    assert masked_diffs(b"abcdef", [3], b"abcXef", []) == 0
    assert masked_diffs(b"abcdef", [], b"abcXef", [3]) == 0
    assert masked_diffs(b"abcdef", [2], b"abc", []) == 3
    assert masked_diffs(b"abc", [], b"abcdef", [4]) == 3


def test_ledger_pairs_bundle_files_to_segments(bombki_bundle):
    """Ledger rows pair every bundle file with its segment, zero diffs.

    The original image stands in as its own rebuild with a MAP
    naming every linked segment at its original paragraph, so
    masking and pairing are measured without DOSBox: main and
    game units pair by bundle name, the doc-only Crt stub by
    its real name, and the demoted System stub pairs with
    nothing - its row keeps the original segment only, while
    the implicit System keeps the link-only row. The filler
    emits no row.
    """
    from tpdecomp.ledger import build_ledger
    from tpdecomp.mapfile import LinkMap
    from tpdecomp.mz import parse_mz
    from tpdecomp.project import reconstruct_bundle
    data = game_data("BOMBKI.EXE")
    bundle = bombki_bundle
    mz = parse_mz(data)
    paras = [start for start, _ in mz.relocation_segment_ranges()]
    names = {0x0000: "Bombki", 0x0F5D: "TPD0F5D", 0x129D: "TPD129D",
             0x1BC4: "TPD1BC4", 0x1C0F: "Crt", 0x1C71: "System"}
    link_map = LinkMap({para: names[para] for para in paras
                        if para in names}, {})
    rows = build_ledger(data, bundle, data, link_map)
    by_file = {row.filename: row for row in rows}
    assert by_file["BOMBKI.PAS"].orig_size == 62928
    assert by_file["BOMBKI.PAS"].linked_para == 0x0000
    assert by_file["TPD0F5D.PAS"].orig_size == 13312
    assert by_file["TPD129D.PAS"].orig_size == 37488
    assert by_file["TPD1BC4.PAS"].orig_size == 1200
    assert by_file["_TPD1C71.PAS"].orig_size == 3456
    assert by_file["_TPD1C71.PAS"].linked_size is None
    assert by_file["_TPD1C71.PAS"].new_relocs == 0
    system = by_file["System"]
    assert system.orig_size is None and system.linked_size == 3456
    assert system.linked_para == 0x1C71
    assert system.orig_relocs is None and system.new_relocs is None
    assert by_file["_TPD1C0F.PAS"].orig_size == 1568
    assert by_file["_TPD1C0F.PAS"].linked_para == 0x1C0F
    assert all(row.content_diffs == 0 for row in rows
               if row.content_diffs is not None)
    assert all(row.linked_size == row.orig_size for row in rows
               if row.linked_size is not None and row.orig_size is not None)
    assert not [row for row in rows if "1D49" in row.filename]


def test_plan_demotion_picks_units_escalates_rest():
    """The verify loop demotes same-size diffing units only.

    A diffing TPDxxxx.PAS unit demotes its helper rows; the
    main program, a minted TPU, a size delta, and a unit
    that still diffs while demoted escalate with notes
    instead of looping. Clean rows plan nothing. Without a
    main filename the main row keeps the old escalation.
    """
    from tpdecomp.ledger import LedgerRow
    from tpdecomp.project import _plan_demotion

    def row(filename, diffs, orig=100, linked=100):
        return LedgerRow(filename, orig, linked, 0, diffs, 0, 0)

    demote, esc = _plan_demotion(
        [row("TPD0BB0.PAS", 100), row("TPD174C.PAS", 0),
         row("TPD19FF.PAS", None)], frozenset())
    assert demote == {0x0BB0} and esc == []
    demote, esc = _plan_demotion([row("TPD0BB0.PAS", 4)],
                                     frozenset({0x0BB0}))
    assert demote == set()
    assert esc == ["TPD0BB0.PAS: 4 diffs while demoted"]
    demote, esc = _plan_demotion(
        [row("DIGIWARR.PAS", 3), row("TPD0C6B.TPU", 5),
         row("TPD0176.PAS", 7, orig=100, linked=104)], frozenset())
    assert demote == set()
    assert esc == ["DIGIWARR.PAS: 3 diffs (no row demote)",
                   "TPD0C6B.TPU: 5 diffs (no row demote)",
                   "TPD0176.PAS: size 100/104"]


def test_plan_demotion_reports_main_without_demoting_it():
    """Main mismatches are reported even when a unit can be retried."""
    from tpdecomp.ledger import LedgerRow
    from tpdecomp.project import _plan_demotion

    def row(filename, diffs, orig=100, linked=100):
        return LedgerRow(filename, orig, linked, 0, diffs, 0, 0)

    for linked in (100, 104):
        demote, esc = _plan_demotion(
            [row("MAIN.PAS", 3, linked=linked), row("TPD0BB0.PAS", 1)],
            frozenset(), "MAIN.PAS")
        assert demote == {0x0BB0}
        assert esc == ["MAIN.PAS: 3 main diffs"]


def test_ledger_marks_link_only_segments(bombki_bundle):
    """Linked CODE segments with no original counterpart get bare rows.

    The stand-in MAP names the System paragraph by its real unit
    and the 1D49h filler as an extra segment; neither pairs with
    a bundle file, so both rows carry no original side - and no
    reloc tally either (a link-only segment has nothing to
    compare against).
    """
    from tpdecomp.ledger import build_ledger
    from tpdecomp.mapfile import LinkMap
    from tpdecomp.mz import parse_mz
    from tpdecomp.project import reconstruct_bundle
    data = game_data("BOMBKI.EXE")
    bundle = bombki_bundle
    mz = parse_mz(data)
    paras = [start for start, _ in mz.relocation_segment_ranges()]
    names = {0x0000: "Bombki", 0x0F5D: "TPD0F5D", 0x129D: "TPD129D",
             0x1BC4: "TPD1BC4", 0x1C0F: "Crt", 0x1C71: "System",
             0x1D49: "Filler"}
    link_map = LinkMap({para: names[para] for para in paras
                        if para in names}, {})
    rows = build_ledger(data, bundle, data, link_map)
    extra = next(row for row in rows if row.filename == "Filler")
    assert extra.orig_size is None and extra.linked_size == 96
    assert extra.linked_para == 0x1D49
    assert extra.orig_relocs is None and extra.new_relocs is None
    system = next(row for row in rows if row.filename == "System")
    assert system.orig_size is None and system.linked_size == 3456
    assert system.linked_para == 0x1C71
    assert system.new_relocs is None


def test_parse_map_keeps_zero_length_code_segments():
    """Zero-length CODE segments ride beside their paragraph owner.

    TPC lists a data-only unit as a zero-length CODE segment at
    the next unit's address; the parser keeps the owning segment
    (layout order pins it) and records the empty name apart, so
    the ledger can still pair the unit's file.
    """
    from tpdecomp.mapfile import parse_map
    text = ("\n Start  Stop   Length Name               Class\n\n"
            " 1BAE0H 1CDCFH 012F0H TPD1BAE            CODE\n"
            " 1CDD0H 1CDD0H 00000H TPDLOW             CODE\n"
            " 1CDD0H 1E0BEH 012EFH System             CODE\n"
            "\n  Address         Publics by Value\n\n"
            " 1CDD:0088       SelectorInc\n")
    link_map = parse_map(text)
    assert link_map.segments == {0x1BAE: "TPD1BAE", 0x1CDD: "System"}
    assert link_map.empty == {"tpdlow": 0x1CDD}
    assert link_map.publics == {(0x1CDD, 0x88): "SelectorInc"}


def test_ledger_gives_data_only_unit_zero_size_row():
    """A zero-length MAP pairing reports size 0 with no comparison.

    TPDLOW.PAS has no original segment and no CODE bytes; its
    row carries the linked size (0) and paragraph from the MAP
    entry while diffs and relocs stay empty - there is nothing
    to compare against, exactly like a link-only segment.
    """
    from tpdecomp.ledger import build_ledger
    from tpdecomp.mapfile import LinkMap
    data = game_data("BOMBKI.EXE")
    bundle = {"TPDLOW.PAS": "unit TPDLOW;\ninterface\n"}
    rows = build_ledger(data, bundle, data,
                        LinkMap({}, {}, {"tpdlow": 0x1CDD}))
    (row,) = [r for r in rows if r.filename == "TPDLOW.PAS"]
    assert row.orig_size is None and row.linked_size == 0
    assert row.linked_para == 0x1CDD
    assert row.content_diffs is None
    assert row.orig_relocs is None and row.new_relocs is None


def test_ledger_emits_shared_paragraph_once():
    """A paragraph shared with a zero-length entry yields one row.

    The empty name pairs its file while the owning segment keeps
    its single unclaimed row - the paragraph is visited once even
    though two names map to it.
    """
    from tpdecomp.ledger import build_ledger
    from tpdecomp.mapfile import LinkMap
    data = game_data("BOMBKI.EXE")
    bundle = {"TPDLOW.PAS": "unit TPDLOW;\ninterface\n"}
    link_map = LinkMap({0x1C71: "System"}, {}, {"tpdlow": 0x1C71})
    rows = build_ledger(data, bundle, data, link_map)
    assert [r.filename for r in rows].count("System") == 1
    low = next(r for r in rows if r.filename == "TPDLOW.PAS")
    assert (low.linked_size, low.linked_para) == (0, 0x1C71)


def test_bundle_table_orders_rows_by_linked_paragraph(capsys):
    """Table rows follow linked-paragraph (actual layout) order.

    A filename that sorts alphabetically first prints later
    when its segment links later; rows without a linked
    paragraph trail alphabetically after every placed row.
    """
    from tpdecomp.cli import _bundle_table
    from tpdecomp.ledger import LedgerRow
    files = {
        "ZETA.PAS": "program Zeta;\nbegin\nend.\n",
        "APD0002.PAS": "unit Apd0002;\ninterface\nimplementation\nend.\n",
        "MPD0001.PAS": "unit Mpd0001;\ninterface\nimplementation\nend.\n",
        "NOLINK.PAS": "unit Nolink;\ninterface\nimplementation\nend.\n",
    }
    rows = [LedgerRow("ZETA.PAS", 100, 100, 0x0002, 0, 1, 1),
            LedgerRow("APD0002.PAS", 100, 100, 0x0003, 0, 1, 1),
            LedgerRow("MPD0001.PAS", 100, 100, 0x0001, 0, 1, 1),
            LedgerRow("NOLINK.PAS", 100, None, None, None, 1, 0)]
    _bundle_table(files, rows, color=False)
    lines = capsys.readouterr().err.splitlines()
    positions = [next(i for i, ln in enumerate(lines) if name in ln)
                 for name in ("MPD0001.PAS", "ZETA.PAS", "APD0002.PAS",
                              "NOLINK.PAS")]
    assert positions == sorted(positions)


def test_alloc_rows_render_pointer_table():
    """`New`/`Dispose` on a table element stay source-level.

    The size word must agree with the pointee extent (a word
    here), the index scales by the table's word factor, and
    the far call names the getmem/freemem fingerprints.
    Mismatched extents or a non-pointer table decline.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0x28A: HelperShape("getmem", 2, True, ""),
               0x29F: HelperShape("freemem", 6, True, "")}
    new = [Insn(0x100, bytes.fromhex("b80400"), "mov", "ax, 4"),
           Insn(0x103, b"\x50", "push", "ax"),
           Insn(0x104, bytes.fromhex("9a8a02ae1b"), "lcall", "x",
                reloc=True, far_call=(0x1BAE, 0x28A)),
           Insn(0x109, bytes.fromhex("8b3e0030"), "mov",
                "di, word ptr [0x3000]"),
           Insn(0x10D, bytes.fromhex("d1e7"), "shl", "di, 1"),
           Insn(0x10F, bytes.fromhex("89854830"), "mov",
                "word ptr [di + 0x3048], ax"),
           Insn(0x113, bytes.fromhex("89954a30"), "mov",
                "word ptr [di + 0x304A], dx")]
    old = [Insn(0x200, bytes.fromhex("8b3e0030"), "mov",
                "di, word ptr [0x3000]"),
           Insn(0x204, bytes.fromhex("d1e7"), "shl", "di, 1"),
           Insn(0x206, bytes.fromhex("ffb54a30"), "push",
                "word ptr [di + 0x304A]"),
           Insn(0x20A, bytes.fromhex("ffb54830"), "push",
                "word ptr [di + 0x3048]"),
           Insn(0x20E, bytes.fromhex("b80400"), "mov", "ax, 4"),
           Insn(0x211, b"\x50", "push", "ax"),
           Insn(0x212, bytes.fromhex("9a9f02ae1b"), "lcall", "x",
                reloc=True, far_call=(0x1BAE, 0x29F))]
    ctx = _SpanCtx(
        helpers, {0x3000: ("L2", "word"),
                  0x3048: ("G3048", "table")},
        "", {}, (), (), (0x100,), {}, {}, {}, 0x1BAE,
        -1, 0x100, 0x220, {}, {},
        table_layouts={0x3048: (4, 2, "pointer", None)},
        pointer_layouts={0x3048: {0: ("word", None),
                                  2: ("word", None)}})
    shapes = _span_shapes(new, ctx)
    assert shapes is not None
    assert shapes.flats[0x100][1] == ["  New(G3048[L2]);"]
    shapes = _span_shapes(old, ctx)
    assert shapes is not None
    assert shapes.flats[0x200][1] == ["  Dispose(G3048[L2]);"]
    narrow = _SpanCtx(
        helpers, ctx.variables, "", {}, (), (), (0x100,), {}, {}, {},
        0x1BAE, -1, 0x100, 0x220, {}, {},
        table_layouts={0x3048: (4, 2, "pointer", None)},
        pointer_layouts={0x3048: {0: ("word", None)}})
    narrow_shapes = _span_shapes(new, narrow)
    assert narrow_shapes is not None and not narrow_shapes.flats


def test_eof_goto_row_renders_frame_text():
    """`if Eof(F) then goto L;` uses the frame Text local.

    The call pair (eof, io_check), `or al, al`, a `je` over the
    near goto, and a target inside the span commit; a non-Text
    depth or a helper mismatch declines.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0xA2F: HelperShape("eof", 4, True, ""),
               0x4F4: HelperShape("io_check", 0, False, "")}
    body = [Insn(0x4979, bytes.fromhex("8dbe00fd"), "lea",
                 "di, [bp - 0x300]"),
            Insn(0x497D, b"\x16", "push", "ss"),
            Insn(0x497E, b"\x57", "push", "di"),
            Insn(0x497F, bytes.fromhex("9a2f0aae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0xA2F)),
            Insn(0x4984, bytes.fromhex("9af404ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x4F4)),
            Insn(0x4989, bytes.fromhex("08c0"), "or", "al, al"),
            Insn(0x498B, bytes.fromhex("7403"), "je", "0x4990",
                 branch_target=0x4990),
            Insn(0x498D, bytes.fromhex("e9c500"), "jmp", "0x4a55",
                 branch_target=0x4A55),
            Insn(0x4990, bytes.fromhex("b80000"), "mov", "ax, 0"),
            Insn(0x4A55, bytes.fromhex("b80000"), "mov", "ax, 0")]
    ctx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x4979,), {}, {}, {}, 0x1BAE,
        -1, 0x4979, 0x4A58, {}, {},
        frame_locals={0x300: ("L768", "text")})
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.gotos[0x4979] == (
        0x4A55, "  if Eof(L768) then goto L4A55;", 0x4990)
    wrong = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x4979,), {}, {}, {}, 0x1BAE,
        -1, 0x4979, 0x4A58, {}, {},
        frame_locals={0x300: ("L768", "string")})
    wrong_shapes = _span_shapes(body, wrong)
    assert wrong_shapes is not None and not wrong_shapes.gotos


def test_assign_file_depth_accepts_dynamic_name():
    """A frame Assign arm types its Text even with a non-literal name.

    The file arm alone (lea, push ss, push reg) plus the
    file_assign core is enough; a foreign helper or a
    non-frame arm declines.
    """
    from tpdecomp.disasm import Insn, assign_file_depth
    from tpdecomp.helpers import HelperShape
    helpers = {0x549: HelperShape("file_assign", 8, False, "")}
    body = [Insn(0x300, bytes.fromhex("8dbe00fd"), "lea",
                 "di, [bp - 0x300]"),
            Insn(0x304, b"\x16", "push", "ss"),
            Insn(0x305, b"\x57", "push", "di"),
            Insn(0x306, bytes.fromhex("8b4606"), "mov",
                 "ax, word ptr [bp + 6]"),
            Insn(0x309, b"\x50", "push", "ax"),
            Insn(0x30A, b"\x50", "push", "ax"),
            Insn(0x30B, bytes.fromhex("9a4905ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x549))]
    assert assign_file_depth(body, 0, helpers) == 0x300
    foreign = dict(helpers)
    foreign[0x549] = HelperShape("io_check", 0, False, "")
    assert assign_file_depth(body, 0, foreign) is None


def test_real_trunc_row_renders_var_param_store():
    """`A := Trunc(Integer(B) / 2.0)` renders through far params.

    The signed load, int-to-real, 2.0 argument triple, divide,
    truncate and LES store commit only with Word/Integer slots.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    helpers = {0x10A3: HelperShape("int_to_real", 0, False, ""),
               0x1095: HelperShape("real_div", 0, False, ""),
               0x10A7: HelperShape("real_trunc", 0, False, "")}
    body = [Insn(0x1CFF, bytes.fromhex("8b465e"), "mov",
                 "ax, word ptr [bp + 0x5e]"),
            Insn(0x1D02, b"\x99", "cdq", ""),
            Insn(0x1D03, bytes.fromhex("9aa310ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x10A3)),
            Insn(0x1D08, bytes.fromhex("b98200"), "mov", "cx, 0x82"),
            Insn(0x1D0B, bytes.fromhex("31f6"), "xor", "si, si"),
            Insn(0x1D0D, bytes.fromhex("31ff"), "xor", "di, di"),
            Insn(0x1D0F, bytes.fromhex("9a9510ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x1095)),
            Insn(0x1D14, bytes.fromhex("9aa710ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x10A7)),
            Insn(0x1D19, bytes.fromhex("c47e36"), "les",
                 "di, ptr [bp + 0x36]"),
            Insn(0x1D1C, bytes.fromhex("268905"), "mov",
                 "word ptr es:[di], ax")]
    slots = (ParamSlot(offset=0x36, size=4, is_var=True,
                       typename="Word", capacity=None, is_link=False,
                       is_result=False),
             ParamSlot(offset=0x5E, size=2, is_var=False,
                       typename="Word", capacity=None, is_link=False,
                       is_result=False))
    ctx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x1CFF,), {}, {}, {}, 0x1BAE,
        -1, 0x1CFF, 0x1D30, {}, {}, slots=slots)
    shapes = _span_shapes(body, ctx)
    assert shapes is not None
    assert shapes.flats[0x1CFF][1] == [
        "  A0 := Trunc(Integer(A1) / 2.0);"]
    real = (ParamSlot(offset=0x36, size=4, is_var=True,
                      typename="Word", capacity=None, is_link=False,
                      is_result=False),
            ParamSlot(offset=0x5E, size=6, is_var=False,
                      typename="Real", capacity=None, is_link=False,
                      is_result=False))
    real_ctx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x1CFF,), {}, {}, {}, 0x1BAE,
        -1, 0x1CFF, 0x1D30, {}, {}, slots=real)
    real_shapes = _span_shapes(body, real_ctx)
    assert real_shapes is not None and not real_shapes.flats


def test_real_fed_numerator_parses_at_conversion():
    """A Random-fed numerator parses at `xor dx, dx` (RNDAR Q01).

    The fed head opens a word call, so `_real_parses` at the
    call yields no candidate: the numerator only parses from
    its own end where the conversion the rows consume begins.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _SpanCtx, _real_parses
    helpers = {0x10C9: HelperShape("random_limit", 2, False, ""),
               0x10A3: HelperShape("int_to_real", 0, False, ""),
               0x1095: HelperShape("real_div", 0, False, ""),
               0x10A7: HelperShape("real_trunc", 0, False, "")}
    body = [Insn(0x1B00, bytes.fromhex("b80900"), "mov",
                 "ax, 9"),
            Insn(0x1B03, b"\x50", "push", "ax"),
            Insn(0x1B04, bytes.fromhex("9ac910ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x10C9)),
            Insn(0x1B09, b"\x40", "inc", "ax"),
            Insn(0x1B0A, b"\x31\xd2", "xor", "dx, dx"),
            Insn(0x1B0C, bytes.fromhex("9aa310ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x10A3)),
            Insn(0x1B11, bytes.fromhex("8b465c"), "mov",
                 "ax, word ptr [bp + 0x5c]"),
            Insn(0x1B14, b"\x99", "cdq", ""),
            Insn(0x1B15, bytes.fromhex("9aa310ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x10A3)),
            Insn(0x1B1A, b"\x59", "pop", "cx"),
            Insn(0x1B1B, b"\x5e", "pop", "si"),
            Insn(0x1B1C, b"\x5f", "pop", "di"),
            Insn(0x1B1D, bytes.fromhex("9a9510ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x1095)),
            Insn(0x1B22, bytes.fromhex("9aa710ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x10A7))]
    slots = (ParamSlot(offset=0x5C, size=2, is_var=False,
                       typename="Word", capacity=None, is_link=False,
                       is_result=False),
             ParamSlot(offset=0x5E, size=2, is_var=False,
                       typename="Word", capacity=None, is_link=False,
                       is_result=False))
    ctx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x1B00,), {}, {}, {}, 0x1BAE,
        -1, 0x1B00, 0x1B30, {}, {}, slots=slots)
    parses = _real_parses(ctx, body, 0)
    assert ("Random(9) + 1", 6, 2) in parses


def test_real_operator_helpers_do_not_type_slots():
    """Register operators never prove a six-byte Real parameter.

    `real_div`/`int_to_real` act on register operands; only a
    slot-moving helper (real_load/real_store) or the three-word
    load/store pattern may type a stack triple Real.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.reconstruct import _classify_real_slot
    body = [Insn(0x100, bytes.fromhex("9aa310ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x10A3)),
            Insn(0x105, bytes.fromhex("9a9510ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x1095))]
    helpers = {0x10A3: HelperShape("int_to_real", 0, False, ""),
               0x1095: HelperShape("real_div", 0, False, "")}
    assert _classify_real_slot(body, 0x56, {}, helpers) is None


def test_indexed_ptr_store_uses_table_counter():
    """A scaled pointer-table field store names the counter.

    The index chain, LES and byte store commit only with a
    carved pointer layout; the chain no longer stays BASM and
    the element does not collapse to index zero.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.unit_reconstruct import _span_shapes
    body = _indexed_ptr_body(
        Insn(0x307, bytes.fromhex("26c6450900"), "mov",
             "byte ptr es:[di + 9], 0"))
    shapes = _span_shapes(body, _indexed_ptr_ctx())
    assert shapes is not None
    assert shapes.flats[0x2FC][1] == ["  G3048[L2]^.F0009 := '';"]


def test_indexed_ptr_store_handles_zero_displacement():
    """`mov es:[di], imm8` (no disp byte) is the same row."""
    from tpdecomp.disasm import Insn
    from tpdecomp.unit_reconstruct import _span_shapes
    body = _indexed_ptr_body(
        Insn(0x307, bytes.fromhex("26c60500"), "mov",
             "byte ptr es:[di], 0"))
    shapes = _span_shapes(body, _indexed_ptr_ctx())
    assert shapes is not None
    assert shapes.flats[0x2FC][1] == ["  G3048[L2]^.F0000 := '';"]


def test_indexed_ptr_store_reads_disp16_frame_counter():
    """Frames deeper than 7Fh load the counter with `8Bh 0BEh`.

    The byte-store row consumes the wide chain, while the table
    sweep stays disp8-only so a chain that merely precedes a
    table LES cannot inflate the inferred element count.
    """
    from tpdecomp.disasm import Insn, sweep_table_uses
    from tpdecomp.unit_reconstruct import _span_shapes
    body = [Insn(0x2FC, bytes.fromhex("8bbeaefc"), "mov",
                 "di, word ptr [bp - 0x352]"),
            Insn(0x300, bytes.fromhex("d1e7"), "shl", "di, 1"),
            Insn(0x302, bytes.fromhex("d1e7"), "shl", "di, 1"),
            Insn(0x304, bytes.fromhex("c4bd4830"), "les",
                 "di, ptr [di + 0x3048]"),
            Insn(0x308, bytes.fromhex("26c6450900"), "mov",
                 "byte ptr es:[di + 9], 0")]
    assert sweep_table_uses(body, "unit") == []
    shapes = _span_shapes(body, _indexed_ptr_ctx(
        frame_locals={0x352: ("L850", "word")}))
    assert shapes is not None
    assert shapes.flats[0x2FC][1] == ["  G3048[L850]^.F0009 := '';"]


def test_byte_evidence_carves_one_byte_cells():
    """A byte-width reference names a one-byte cell in a filler gap.

    The carve has no alignment rule for a byte cell, so a byte
    store at an odd offset still names a cell; a byte note
    inside a cell the record already owns (a string extent) is
    dropped instead of splitting it.
    """
    from tpdecomp.unit_reconstruct import refine_global_items, \
        scrub_var_evidence
    items = [("filler", 0x100, 4), ("word", 0x110, 2)]
    assert refine_global_items(items, {0x101: "byte"}) == [
        ("filler", 0x100, 1), ("byte", 0x101, 1), ("filler", 0x102, 2),
        ("word", 0x110, 2)]
    # A byte note inside a string extent drops (the record owns
    # it), and a byte note on a word cell drops too.
    assert scrub_var_evidence(items, {0x101: "byte"},
                              {0x101}) == {}
    assert scrub_var_evidence(items, {0x110: "byte"}) == {}
    # A wider kind wins over a byte note on the same offset, and
    # a byte note inside the wider cell drops (the cell keeps its
    # width).
    assert refine_global_items(
        [("filler", 0x100, 4)], {0x100: "word", 0x101: "byte"}) == [
            ("word", 0x100, 2), ("filler", 0x102, 2)]


def test_var_word_slot_unsigned_taint():
    """A xor-fed es-load taints its les-linked var slot only.

    Slot-vote adoption (see _select_kind_votes) flips a
    default-Word `var` slot to Integer only when the body
    never reads it unsigned (probe slotread_probe.py W1: a
    Word read is les+mov+xor dx,dx, an Integer one
    les+mov+cwd). The load links to its nearest
    same-register les; clobbers, calls and returns stop
    the walk (probe W2/I2: each les sits adjacent to its
    access), and cwd reads never taint.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.unit_reconstruct import _var_word_slot_unsigned

    def body(*texts):
        return [Insn(n, b"\x90", text.split(" ", 1)[0],
                     text.split(" ", 1)[1]
                     if " " in text else "")
                for n, text in enumerate(texts)]

    xor_read = body("les di, ptr [bp + 6]",
                    "mov ax, word ptr es:[di]",
                    "xor dx, dx")
    assert _var_word_slot_unsigned(xor_read, 6)
    assert not _var_word_slot_unsigned(xor_read, 8)
    cwd_read = body("les di, ptr [bp + 6]",
                    "mov ax, word ptr es:[di]",
                    "cwd")
    assert not _var_word_slot_unsigned(cwd_read, 6)
    stores = body("les di, ptr [bp + 6]",
                  "xor ax, ax",
                  "mov word ptr es:[di], ax")
    assert not _var_word_slot_unsigned(stores, 6)
    # A nearer same-register les supersedes: the load
    # belongs to slot 10, not slot 6.
    superseded = body("les di, ptr [bp + 6]",
                      "les di, ptr [bp + 10]",
                      "mov ax, word ptr es:[di]",
                      "xor dx, dx")
    assert not _var_word_slot_unsigned(superseded, 6)
    assert _var_word_slot_unsigned(superseded, 10)
    # A call between the les and the load breaks the link.
    split = body("les di, ptr [bp + 6]",
                 "lcall 0x1bae, 0x530",
                 "mov ax, word ptr es:[di]",
                 "xor dx, dx")
    assert not _var_word_slot_unsigned(split, 6)


def test_select_kind_votes_split_var_and_slot():
    """Var-votes resolve defaults; slot-votes flip measured Integer.

    A call site passing a global to a mismatching `var`
    slot proves one side (probe varsign_probe.py S1..S4):
    a default-only actual flips to the slot's kind, while
    a measured-Integer actual flips a default-Word slot
    instead (mutual exclusion through the evidence). Main
    pseudo-paragraph slots and conflicts stay out.
    """
    from tpdecomp.project import _select_kind_votes
    items = [("shortint", 0x100, 1), ("integer", 0x200, 2),
             ("integer", 0x202, 2)]
    votes = [("var", 0x100, "byte"),
             ("slot", 0xD57, 0x55CA, 6, "Integer", 0x200),
             ("slot", -1, 0xA803, 6, "Integer", 0x202)]
    var, slot = _select_kind_votes(
        votes, items, {}, {0x200}, set(), {})
    assert var == {0x100: "byte"}
    assert slot == {(0xD57, 0x55CA, 6): "Integer"}
    # Signed evidence on the byte cell drops its var-vote,
    # and a default-only Integer actual drops the slot's.
    var, slot = _select_kind_votes(
        votes, items, {0x100: (1, 0, 0)}, set(), set(), {})
    assert var == {} and slot == {}


def test_param_copy_prologue_drops_for_tpc():
    """The compiler's copy prologue drops so TPC regenerates it.

    The DS/ES setup, the copy and the DS restore vanish from
    the source; the temp depth still names the parameter.
    """
    from tpdecomp.unit_reconstruct import _span_shapes
    body = _param_copy_body()
    shapes = _span_shapes(body, _param_copy_ctx(0x100))
    assert shapes is not None
    # The prologue spans the setup, both copies and the restore.
    assert shapes.dropped == set(range(0, 19))
    assert not shapes.flats


def test_param_copy_outside_body_stays_bytes():
    """A copy that does not open the body keeps its bytes."""
    from tpdecomp.unit_reconstruct import _span_shapes
    body = _param_copy_body()
    shapes = _span_shapes(body, _param_copy_ctx(0x107))
    assert shapes is not None
    assert not shapes.dropped


def _param_copy_capped_word_body():
    """TPC's lone clamped copy prologue in a Word function.

    The `string[8]` temp sits one word below the function
    result temp, so the copy lands at depth 12, not 10.
    """
    from tpdecomp.disasm import Insn
    return [Insn(0x100, bytes.fromhex("8cd3"), "mov", "bx, ss"),
            Insn(0x102, bytes.fromhex("8ec3"), "mov", "es, bx"),
            Insn(0x104, bytes.fromhex("8cdb"), "mov", "bx, ds"),
            Insn(0x106, bytes.fromhex("fc"), "cld", ""),
            Insn(0x107, bytes.fromhex("8d7ef4"), "lea",
                 "di, [bp - 0xc]"),
            Insn(0x10A, bytes.fromhex("c57606"), "lds",
                 "si, ptr [bp + 6]"),
            Insn(0x10D, bytes.fromhex("ac"), "lodsb", ""),
            Insn(0x10E, bytes.fromhex("3c08"), "cmp", "al, 8"),
            Insn(0x110, bytes.fromhex("7202"), "jb", "0x114"),
            Insn(0x112, bytes.fromhex("b008"), "mov", "al, 8"),
            Insn(0x114, bytes.fromhex("aa"), "stosb", ""),
            Insn(0x115, bytes.fromhex("91"), "xchg", "cx, ax"),
            Insn(0x116, bytes.fromhex("30ed"), "xor", "ch, ch"),
            Insn(0x118, bytes.fromhex("f3a4"), "rep movsb", ""),
            Insn(0x11A, bytes.fromhex("8edb"), "mov", "ds, bx"),
            Insn(0x11C, bytes.fromhex("c3"), "ret", "")]


def test_param_copy_capped_word_drops():
    """A clamped copy under a Word result drops for TPC.

    The lone `string[8]` copy of a Word function lands at
    depth 12 (temp plus result word); dropping it lets TPC
    regenerate it from the declaration instead of emitting
    the bytes twice.
    """
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    slots = (ParamSlot(offset=0x06, size=4, is_var=False,
                        typename="string", capacity=8, is_link=False,
                        is_result=False),)
    ctx = _SpanCtx({}, {}, "", {}, (), (), (0x100,), {}, {}, {},
                   0x1BAE, -1, 0x100, 0x11C, slots=slots, sub_sp=0x1AF6,
                   funct="Word")
    shapes = _span_shapes(_param_copy_capped_word_body(), ctx)
    assert shapes is not None
    assert shapes.dropped == set(range(0, 15))
    assert not shapes.flats


def test_counted_loop_lowering_fuses_to_for():
    """`V := A; jmp T; L: inc V; T: S; cmp V, B; jne L` reads as `for`.

    The goto spelling of the loop is two bytes longer (its conditional
    goto lowers to `je over ; jmp L`), so only the `for` statement
    regenerates the original bytes (probes/py/forword_probe.py,
    probes/py/forglobal_probe.py).
    """
    from tpdecomp.reconstruct import _fuse_for_loops
    init = _Line("  G104E := 1;", nbytes=6, stmt=True, span=(0, 6))
    jump = _Line("    jmp L000C", nbytes=2, refs=(12,), span=(6, 8),
                 insn=Insn(6, b"\xEB\x04", "jmp", "0xc", branch_target=12))
    plabel = _Line("  L0008:", defs=(8,), refs=(8,), plabel=True)
    local = _Line("    @L0008:", defs=(8,))
    step = _Line("    inc word ptr [104Eh]", nbytes=4, span=(8, 12),
                 insn=Insn(8, b"\xFF\x06\x4E\x10", "inc",
                           "word ptr [0x104e]"))
    tlabel = _Line("  L000C:", defs=(12,), refs=(12,), plabel=True)
    body = _Line("  B0001 := 7;", nbytes=5, stmt=True, span=(12, 17),
                 defs=(12,))
    test = _Line("  if G104E <> 210 then goto L0008;", nbytes=8, stmt=True,
                 refs=(8,), span=(17, 25))
    tail = _Line("  B0002 := 1;", nbytes=5, stmt=True, span=(25, 30))
    group = [init, jump, plabel, local, step, tlabel, body, test, tail]
    _fuse_for_loops(group)
    assert [line.text for line in group] == [
        "  for G104E := 1 to 210 do begin", "  B0001 := 7;", "  end;",
        "  B0002 := 1;"]
    assert group[0].stmt and group[0].nbytes == 12
    assert group[0].span == (0, 12)
    assert group[1].defs == ()

    # A reference into the body from outside keeps the goto form.
    keep = [_Line(l.text, nbytes=l.nbytes, defs=l.defs, refs=l.refs,
                  insn=l.insn, span=l.span, stmt=l.stmt, plabel=l.plabel)
            for l in (init, jump, plabel, local, step, tlabel, body, test)]
    keep.append(_Line("    jmp L0008", nbytes=2, refs=(8,),
                      insn=Insn(40, b"\xEB\x00", "jmp", "0x8",
                                branch_target=8)))
    _fuse_for_loops(keep)
    assert keep[0].text == "  G104E := 1;"

    # A bound that does not run upward (start >= bound) never fuses.
    flat = [_Line(l.text, nbytes=l.nbytes, defs=l.defs, refs=l.refs,
                  insn=l.insn, span=l.span, stmt=l.stmt, plabel=l.plabel)
            for l in (init, jump, plabel, local, step, tlabel, body, test)]
    flat[7].text = "  if G104E <> 1 then goto L0008;"
    _fuse_for_loops(flat)
    assert flat[0].text == "  G104E := 1;"


def test_predicted_link_order_follows_the_uses_dfs():
    """TPC links units in reverse DFS post-order of the uses graph.

    Interface uses compile first, then implementation uses; a unit
    already in progress is skipped (that is how an implementation-uses
    cycle compiles). Reproduces the OTCHLAN bundle's measured order
    before the fix (TPD17C6 ahead of TPD0D57/TPD13ED).
    """
    from tpdecomp.project import _predicted_link_order
    graph = {"tpd0d57": (["Dos", "Crt"], ["TPD13ED"]),
             "tpd13ed": ([], ["TPD0D57", "Crt"]),
             "tpd17c6": ([], ["TPD0D57", "TPD13ED", "Crt"]),
             "tpd0cfb": ([], ["TPD0D57", "TPD13ED"])}
    main = ["Crt", "Dos", "TPD17C6", "TPD13ED", "TPD0D57", "TPD0CFB"]
    assert _predicted_link_order(main, graph) == [
        "TPD0CFB", "TPD17C6", "TPD0D57", "TPD13ED", "Dos", "Crt"]


def test_link_order_fix_reorders_only_the_misplaced_window():
    """The misplaced units take their own uses slots in link order.

    Each one gains an implementation-uses edge to its successor where
    the graph lacks one, first in the clause so no declared name
    changes owner.
    """
    from tpdecomp.project import _fix_link_order
    code_units = {0xD57: ("TPD0D57", "TPDR0D57"),
                  0x13ED: ("TPD13ED", "TPDR13ED"),
                  0x17C6: ("TPD17C6", "TPDR17C6"),
                  0x1B4C: ("Crt", "TPDR1B4C")}
    units = {
        "TPD0D57.PAS": "unit TPD0D57;\ninterface\nuses Crt;\n"
                       "procedure A;\nimplementation\nuses TPD13ED;\nend.\n",
        "TPD13ED.PAS": "unit TPD13ED;\ninterface\nprocedure B;\n"
                       "implementation\nuses TPD0D57, Crt;\nend.\n",
        "TPD17C6.PAS": "unit TPD17C6;\ninterface\nprocedure C;\n"
                       "implementation\nuses TPD0D57, TPD13ED, Crt;\nend.\n",
    }
    main = "program P;\nuses Crt, TPD17C6, TPD13ED, TPD0D57;\nbegin\nend.\n"
    sources, new_main, changed = _fix_link_order(units, main, code_units, {})
    assert changed
    assert "uses Crt, TPD0D57, TPD13ED, TPD17C6;" in new_main
    assert "implementation\nuses TPD17C6, TPD0D57, Crt;" \
        in sources["TPD13ED.PAS"]
    assert sources["TPD17C6.PAS"] == units["TPD17C6.PAS"]


def test_link_order_fix_slides_past_stock_member():
    """A stock member of the misplaced window needs no source.

    DIGIWARR's window contains demoted Dos: it takes its
    permuted slot in the program's uses clause, and its
    successor edge slides back to the previous sourced unit
    (front-inserted, so the DFS nesting matches). The trial
    prediction still refuses the fix when the slide does
    not reproduce paragraph order.
    """
    from tpdecomp.project import _fix_link_order
    code_units = {0x100: ("TPD0100", "TPDR0100"),
                  0x200: ("TPD0200", "TPDR0200"),
                  0x300: ("TPD0300", "TPDR0300"),
                  0x400: ("TPD0400", "TPDR0400")}
    demoted = {0x300: "Dos"}
    units = {
        "TPD0100.PAS": "unit TPD0100;\ninterface\nprocedure PA;\n"
                       "implementation\nuses TPD0200;\nend.\n",
        "TPD0200.PAS": "unit TPD0200;\ninterface\nprocedure PB;\n"
                       "implementation\nend.\n",
        "TPD0400.PAS": "unit TPD0400;\ninterface\nprocedure PC;\n"
                       "implementation\nuses TPD0200;\nend.\n",
    }
    main = ("program P;\nuses TPD0400, Dos, TPD0200, TPD0100;\n"
            "begin\nend.\n")
    sources, new_main, changed = _fix_link_order(
        units, main, code_units, demoted)
    assert changed
    assert "uses TPD0200, Dos, TPD0400, TPD0100;" in new_main
    assert "implementation\nuses TPD0400, Dos;\n" \
        in sources["TPD0200.PAS"]


def test_random_frame_call_shape():
    """`L := Random(N)` into a frame local parses its limit and store.

    Probe randframe_probe.py RF1 pins the immediate, value
    parameter and global limits, the inc/add addends and the word
    and byte stores. Only the Random helper matches; a user
    function result keeps its own row.
    """
    from tpdecomp.disasm import disassemble, random_frame_call
    from tpdecomp.helpers import HelperShape
    helpers = {0x10C9: HelperShape("random_limit", 2, False, "")}
    imm = bytes.fromhex("b86400509ac910ae1b8946fc")
    insns = disassemble(imm, 0, set())
    assert random_frame_call(insns, 0, helpers) == (
        4, 2, "imm", 0x64, 0, len(imm))
    addend = bytes.fromhex("b80a00509ac910ae1b40050300"
                           "8846fd")
    insns = disassemble(addend, 0, set())
    assert random_frame_call(insns, 0, helpers) == (
        3, 1, "imm", 10, 4, len(addend))
    local = bytes.fromhex("ffb606009ac910ae1b8946fe")
    insns = disassemble(local, 0, set())
    assert random_frame_call(insns, 0, helpers) == (
        2, 2, "local", 6, 0, len(local))
    glob = bytes.fromhex("ff3654009ac910ae1b898600ff")
    insns = disassemble(glob, 0, set())
    assert random_frame_call(insns, 0, helpers) == (
        0x100, 2, "var", 0x54, 0, len(glob))
    other = {0x10C9: HelperShape("randomize", 0, False, "")}
    insns = disassemble(imm, 0, set())
    assert random_frame_call(insns, 0, other) is None


def test_real_literal_shortest_decimal():
    """Six-byte Turbo Reals decode to the literal TPC reads back.

    Encodings banked by probes/py/realarith_probe.py: exponent first,
    then the 40-bit fraction little-endian with the sign in its top
    bit; a zero exponent byte is zero. The shortest decimal inside
    the encoding's half-unit interval wins, so `0.01` comes back
    instead of its exact 40-bit expansion.
    """
    from tpdecomp.unit_reconstruct import _real_literal
    cases = {
        "7a713d0ad723": "0.01",
        "7dcdcccccc4c": "0.1",
        "7e9a9999991999": "0.15",
        "810000000000": "1.0",
        "810000000040": "1.5",
        "8100000000c0": "-1.5",
        "820000000000": "2.0",
        "820000000020": "2.5",
        "840000000020": "10.0",
        "870000000048": "100.0",
        "800000000000": "0.5",
        "000000000000": "0.0",
    }
    for raw, want in cases.items():
        assert _real_literal(bytes.fromhex(raw)) == want


def test_real_parser_reads_leaf_operands():
    """`A0 * A1` parses with both operands as Real parameters.

    TPC loads the left operand into dx:bx:ax and the right one into
    cx:si:di before the block-34 wrapper (probe P01 in
    probes/py/realarith_probe.py); the parser must name both sides.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _SpanCtx, _real_parses
    helpers = {0x108F: HelperShape("real_mul", 0, False, "")}
    body = [Insn(0x100, bytes.fromhex("8b460c"), "mov",
                 "ax, word ptr [bp + 0xc]"),
            Insn(0x103, bytes.fromhex("8b5e0e"), "mov",
                 "bx, word ptr [bp + 0xe]"),
            Insn(0x106, bytes.fromhex("8b5610"), "mov",
                 "dx, word ptr [bp + 0x10]"),
            Insn(0x109, bytes.fromhex("8b4e06"), "mov",
                 "cx, word ptr [bp + 6]"),
            Insn(0x10C, bytes.fromhex("8b7608"), "mov",
                 "si, word ptr [bp + 8]"),
            Insn(0x10F, bytes.fromhex("8b7e0a"), "mov",
                 "di, word ptr [bp + 0xa]"),
            Insn(0x112, bytes.fromhex("9a8f10ae1b"), "lcall", "x",
                 reloc=True, far_call=(0x1BAE, 0x108F))]
    slots = (ParamSlot(offset=0xC, size=6, is_var=False,
                       typename="Real", capacity=None, is_link=False,
                       is_result=False),
             ParamSlot(offset=6, size=6, is_var=False,
                       typename="Real", capacity=None, is_link=False,
                       is_result=False))
    ctx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x100,), {}, {}, {}, 0x1BAE,
        -1, 0x100, 0x120, {}, {}, slots=slots)
    assert ("A0 * A1", 7, 1) in _real_parses(ctx, body, 0)


def test_carved_string_cell_shrinks_to_capacity():
    """An evidenced capacity shaves an open string cell, tiling exact.

    `_carve_string_cells` keeps every following offset in place by
    filling the tail (the declaration shrinks, the layout does not).
    """
    from tpdecomp.unit_reconstruct import _carve_string_cells
    items = [("string", 0x1270, 256), ("filler", 0x1370, 16)]
    carved = _carve_string_cells(items, {0x1270: 70})
    assert carved == [("string", 0x1270, 71),
                      ("filler", 0x12B7, 185),
                      ("filler", 0x1370, 16)]


def test_lea_str_assign_frame_array_source():
    """A scaled frame-array element feeds a bounded copy's source arm.

    `lea_str_assign` takes a `frame_array_arm` plus its
    `push ss ; push di` as a far arm (probe farraydst_probe.py:
    `Copy(A[I], ...)` lowers the element arm like the
    ReadLn/Write shapes). The game PREFIX_04 site converts
    `L332 := L65E[L2]` (a plain pair whose str_insert core
    carries the element source).
    """
    from tpdecomp.disasm import Insn, frame_array_arm, lea_str_assign
    from tpdecomp.helpers import HelperShape
    helpers = {0xA84: HelperShape("str_insert", 10, False, "")}
    arm = [Insn(0x5D2, bytes.fromhex("8a46fe"), "mov",
                "al, byte ptr [bp - 2]"),
           Insn(0x5D5, b"\x30\xe4", "xor", "ah, ah"),
           Insn(0x5D6, bytes.fromhex("ba5100"), "mov", "dx, 0x51"),
           Insn(0x5D9, bytes.fromhex("f7e2"), "mul", "dx"),
           Insn(0x5DB, bytes.fromhex("8bf8"), "mov", "di, ax"),
           Insn(0x5DD, bytes.fromhex("8dbb51f9"), "lea",
                "di, [bp + di - 0x6af]"),
           Insn(0x5E1, b"\x16", "push", "ss"),
           Insn(0x5E2, b"\x57", "push", "di")]
    assert frame_array_arm(arm, 0) == (0x6AF, 0x51, ("local", 2), 6)
    dest = [Insn(0x5E3, bytes.fromhex("8dbeccfe"), "lea",
                 "di, [bp - 0x134]"),
            Insn(0x5E7, b"\x16", "push", "ss"),
            Insn(0x5E8, b"\x57", "push", "di")]
    tail = [Insn(0x5E9, bytes.fromhex("b85000"), "mov", "ax, 0x50"),
            Insn(0x5EC, b"\x50", "push", "ax"),
            Insn(0x5ED, bytes.fromhex("9a840aae1b"), "lcall",
                 "0x1bae, 0xa84", reloc=True, far_call=(0x1BAE, 0xA84))]
    got = lea_str_assign(arm + dest + tail, 0, helpers)
    assert got is not None
    assert got[0] == "farray" and got[2] == "lea"
    assert got[4] == 0x50


def test_table_element_source_assign_shape():
    """A scaled table element feeds a bounded copy's source arm.

    `lea_str_assign` takes the table arm plus its `push ds ;
    push di` as a far source arm in either order (probe
    tablesrc_probe.py S1: `D := Tab[I].Name` lowers dest-first
    under TPC 7.01; the game 0D57 0x167A sites read source
    first). The row names the element through the carved
    record.
    """
    from tpdecomp.disasm import Insn, lea_str_assign, str_table_arm
    from tpdecomp.helpers import HelperShape
    helpers = {0xA84: HelperShape("str_insert", 10, False, "")}
    arm = [Insn(0x1B, bytes.fromhex("8dbefefd"), "lea",
                "di, [bp - 0x202]"),
           Insn(0x1F, b"\x16", "push", "ss"),
           Insn(0x20, b"\x57", "push", "di"),
           Insn(0x21, bytes.fromhex("b86800"), "mov", "ax, 0x68"),
           Insn(0x24, bytes.fromhex("f7a6fefe"), "mul",
                "word ptr [bp - 0x102]"),
           Insn(0x28, bytes.fromhex("8bf8"), "mov", "di, ax"),
           Insn(0x2A, bytes.fromhex("81c7e8ff"), "add",
                "di, 0xffe8"),
           Insn(0x2E, b"\x1e", "push", "ds"),
           Insn(0x2F, b"\x57", "push", "di")]
    assert str_table_arm(arm[3:], 0)[0][1:] == ("local", 258, 0, 104,
                                                0xFFE8)
    tail = [Insn(0x30, bytes.fromhex("b8ff00"), "mov", "ax, 0xff"),
            Insn(0x33, b"\x50", "push", "ax"),
            Insn(0x34, bytes.fromhex("9a840aae1b"), "lcall",
                 "0x1bae, 0xa84", reloc=True, far_call=(0x1BAE, 0xA84))]
    got = lea_str_assign(arm + tail, 0, helpers)
    assert got is not None
    assert got[0] == "lea" and got[2] == "table"
    assert got[4] == 0xFF


def test_pair_compare_sides_evidence_frame_strings():
    """Two-variable compares evidence their local sides.

    `sweep_string_op_depths` harvests `str_pair_cmp` lea
    sides exactly like `str_eq_cmp` literal sides (game
    PREFIX_22 0x910b: `[bp-4Ah]` against `[bp-92h]`
    through str_eq): compared locals hold strings, so the
    partition can declare them.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import sweep_string_op_depths
    helpers = {0xB5B: HelperShape("str_eq", 10, False, "")}
    body = [Insn(0x00, bytes.fromhex("8d7eb6"), "lea",
                 "di, [bp - 0x4a]"),
            Insn(0x03, b"\x16", "push", "ss"),
            Insn(0x04, b"\x57", "push", "di"),
            Insn(0x05, bytes.fromhex("8dbe6eff"), "lea",
                 "di, [bp - 0x92]"),
            Insn(0x09, b"\x16", "push", "ss"),
            Insn(0x0A, b"\x57", "push", "di"),
            Insn(0x0B, bytes.fromhex("9a5b0bae1b"), "lcall",
                 "0x1bae, 0xb5b", reloc=True,
                 far_call=(0x1BAE, 0xB5B)),
            Insn(0x10, bytes.fromhex("7503"), "jne", "0x15",
                 branch_target=0x15)]
    assert sweep_string_op_depths(body, helpers) == {74, 146}


def test_partition_leaves_arg_only_byte_uncarved():
    """Bytes with only call-arg evidence stay bytes.

    A C6-initialized byte passed by address (PREFIX_0A's L2)
    is a compare candidate for nothing: without str_eq side
    evidence the shallow carve declines and the byte keeps
    its scalar declaration.
    """
    from tpdecomp.unit_reconstruct import _partition_frame_locals
    body = [Insn(0x00, bytes.fromhex("c646fe00"), "mov",
                 "byte ptr [bp - 0x2], 0x0"),
            Insn(0x04, bytes.fromhex("8d7efe"), "lea",
                 "di, [bp - 0x2]"),
            Insn(0x07, b"\x16", "push", "ss"),
            Insn(0x08, b"\x57", "push", "di")]
    decls, locals_map = _partition_frame_locals(
        body, 4, 0, op_depths=set(), arg_depths={2})
    assert ("L2", "Byte", 1) in decls
    assert locals_map[2] == ("L2", "byte")
    assert all(kind != "string" for _, kind in locals_map.values())


def _ledger_version(monkeypatch, exe_name, toolchains=None):
    """link_ledger_with_image's picked version (link mocked)."""
    import tpdecomp.emu as emu
    from tpdecomp.ledger import link_ledger_with_image
    installed = {"7.0", "7.01"}
    monkeypatch.setattr(emu, "compiler_dir",
                        lambda v: Path("/fake") if v in installed else None)
    monkeypatch.setattr(emu, "dosbox_cmd", lambda: "/fake/dosbox")
    monkeypatch.setattr(emu, "compile_make", lambda *a, **k: {})
    if toolchains is not None:
        monkeypatch.setattr("tpdecomp.ledger._TOOLCHAINS", toolchains)
    data = game_data(exe_name)
    bundle = {"X.PAS": "program X;\nbegin\nend.\n"}
    _, version, _, _, _ = link_ledger_with_image(data, bundle)
    return version


def test_ledger_prefers_detected_toolchain(monkeypatch):
    """The link uses the binary's own detected toolchain.

    A 7.0-built binary verified with 7.01 codegen can never
    match: the detected build wins under the default order.
    """
    assert _ledger_version(monkeypatch, "DIGIWARR.EXE") == "7.0"
    assert _ledger_version(monkeypatch, "BOMBKI.EXE") == "7.01"


def test_ledger_falls_back_without_detected_toolchain(monkeypatch):
    """Unknown build links with the first installed toolchain."""
    assert _ledger_version(monkeypatch, "OTCHLAN.EXE") == "7.01"


def test_ledger_explicit_toolchains_win(monkeypatch):
    """An explicit toolchain order overrides the detected build."""
    assert _ledger_version(monkeypatch, "DIGIWARR.EXE",
                           toolchains=("7.01",)) == "7.01"


def test_tpu_units_match_bombki_segments(bombki_data):
    """Provided TPUs identify their EXE segments by masked code bytes.

    MONSTRA and SWIAT match whole; PRZEDM matches all but its SMIERC
    block (block 3), dead TPU code the link drops (probe D1).
    """
    from tpdecomp.mz import parse_mz
    from tpdecomp.tpunames import match_tpu_units
    mz = parse_mz(bombki_data)
    #  Ledger-pinned unit extents (paras and linked code sizes).
    units = {p: (p * 16, p * 16 + s) for p, s in
             ((0x0F5D, 13312), (0x129D, 37488), (0x1BC4, 1200))}
    matches = match_tpu_units(bytes(mz.image), mz.reloc_linear(), units,
                              corpus("BOMBKI"))
    assert matches[0x1BC4].unit_name == "MONSTRA"
    assert matches[0x0F5D].unit_name == "SWIAT"
    assert matches[0x129D].unit_name == "PRZEDM"
    assert matches[0x1BC4].coverage == 1.0
    assert matches[0x0F5D].coverage == 1.0
    assert matches[0x129D].coverage > 0.98
    assert 3 not in matches[0x129D].hits
    assert len(matches[0x129D].hits) == 33
    assert len(matches[0x129D].tpu.vars) == 129
    assert len(matches[0x1BC4].tpu.vars) == 21
    assert len(matches[0x0F5D].tpu.vars) == 0
    by_name = {s.name: s for s in matches[0x129D].tpu.vars}
    assert (by_name["DUNQ"].size, by_name["DUNQ"].kind) == (1, "ShortInt")
    assert (by_name["plik"].size, by_name["plik"].kind) == (256, "Text")
    assert by_name["JAKABRON"].size == 256


@pytest.mark.slow
@pytest.mark.extra
def test_tpu_names_apply_to_bombki_bundle(bombki_bundle,
                                          bombki_tpu_bundle):
    """A tpu_dir renames units, procedures, and globals from matched TPUs.

    Units take TPU names (files, headers, uses entries); procedures
    take the names of TPU entries at their offsets; globals take the
    names of TPU variables at their addresses. Unmatched code
    (SMIERC) applies nothing, and the default bundle stays unnamed.
    """
    assert "TPD129D.PAS" in bombki_bundle
    named = bombki_tpu_bundle
    assert "PRZEDM.PAS" in named and "TPD129D.PAS" not in named
    assert "MONSTRA.PAS" in named and "SWIAT.PAS" in named
    assert named["PRZEDM.PAS"].splitlines()[0].startswith(
        "unit PRZEDM; { original paragraph 129Dh }")
    assert "{ TPU symbols from PRZEDM.TPU }" in \
        named["PRZEDM.PAS"].splitlines()[0]
    assert named["MONSTRA.PAS"].splitlines()[0].startswith(
        "unit MONSTRA; { original paragraph 1BC4h }")
    assert named["SWIAT.PAS"].splitlines()[0].startswith(
        "unit SWIAT; { original paragraph 0F5Dh }")
    assert "TPU symbols" not in named["BOMBKI.PAS"]
    assert "{ original paragraph 129Dh }" in named["PRZEDM.PAS"]
    assert "{ original paragraph 1BC4h }" in named["MONSTRA.PAS"]
    assert "{ original paragraph 0F5Dh }" in named["SWIAT.PAS"]
    text = named["PRZEDM.PAS"]
    assert "unit PRZEDM;" in text
    assert "procedure TRAIN;" in text
    assert "P07B5" not in text
    assert "procedure SMIERC" not in text
    assert "unit MONSTRA;" in named["MONSTRA.PAS"]
    assert "procedure WSTEP;" in named["MONSTRA.PAS"]
    assert re.search(r"\bPIESEK\b", named["MONSTRA.PAS"])
    assert re.search(r"\bGRUBAS\b", named["MONSTRA.PAS"])
    assert "var SILNY: Integer;" in named["MONSTRA.PAS"]
    assert "G0664" not in named["MONSTRA.PAS"]
    assert "var MMIECZ, MIECHO2" in named["PRZEDM.PAS"]
    assert "var wpisz: string;" in named["PRZEDM.PAS"]
    assert "G0564" not in named["PRZEDM.PAS"]
    assert re.search(r"\bJAKABRON\b", named["PRZEDM.PAS"])
    assert re.search(r"\bJAKATAR\b", named["PRZEDM.PAS"])
    assert "F0364" not in named["PRZEDM.PAS"]
    assert ", DUNQ: ShortInt;" in named["PRZEDM.PAS"]
    assert "B0262" not in named["PRZEDM.PAS"]
    main = named["BOMBKI.PAS"]
    assert "PRZEDM" in main and "TPD129D" not in main
    assert re.search(r"\bPIESEK\b", main)
    assert "G0664" not in main
    assert re.search(r"\bGRUBAS\b", main)
    assert "G067C" not in main


@pytest.mark.slow
def test_tpu_line_tables_relay_bundle_bodies(bombki_tpu_bundle):
    """A tpu_dir relays unit bodies onto $D+ line tables.

    Procedures whose TPU carries a line-table record come out laid
    out like the original source; the packed multi-statement line
    below is relay-only (the plain engine never packs `begin` with
    two statements, and elide handles singles only).
    """
    named = bombki_tpu_bundle
    assert "    if FUKS < 5 then begin SERCE := MIECHO; " \
        "WriteLn('WYCIAGASZ ZAKRWAWIONE SERCE Z CIALA PSA');" \
        in named["PRZEDM.PAS"]


@pytest.mark.slow
@pytest.mark.extra
def test_tpu_bundle_matches_tpu_layout(bombki_tpu_bundle):
    """A tpu_dir joins vars, orders procs, and spells uses per TPU.

    Interface var sections join per TPU var block (MONSTRA 3,
    PRZEDM 15 with dropped plik emitted, SWIAT none); interface
    procedures order per TPU entry order (SWIAT POKOJ0 first,
    PRZEDM BRANIE first with impl-only KTO/TARCZA/KASETAZYSK
    promoted); uses clauses spell per TPU unit objects with
    original case, file-offset order, and unused units kept
    (MONSTRA `crt`, PRZEDM `crt, monstra, dos`, SWIAT
    `crt, monstra, przedm`, all interface). Layout never moves:
    declaration order and types stay identical; DS comments drop
    in budget mode.
    """
    named = bombki_tpu_bundle
    mon = named["MONSTRA.PAS"].splitlines()
    iface, impl = mon.index("interface"), mon.index("implementation")
    assert sum(1 for l in mon[iface:impl]
               if l.startswith("var ")) == 3
    assert "uses crt;" in mon[iface:impl]
    assert not any(l.startswith("uses ") for l in mon[impl:])
    przed = named["PRZEDM.PAS"].splitlines()
    iface, impl = przed.index("interface"), przed.index("implementation")
    assert sum(1 for l in przed[iface:impl]
               if l.startswith("var ")) == 15
    procs = [l[10:-1] for l in przed[iface:impl]
             if l.startswith("procedure ")]
    assert procs[:3] == ["BRANIE", "UZYWANIE", "PIERDOLY"]
    assert len(procs) == 33
    assert "TARCZA" in procs and "KTO" in procs
    assert "uses crt, monstra, dos;" in przed[iface:impl]
    assert not any(l.startswith("uses ") for l in przed[impl:])
    swiat = named["SWIAT.PAS"].splitlines()
    iface, impl = swiat.index("interface"), swiat.index("implementation")
    sprocs = [l[10:-1] for l in swiat[iface:impl]
              if l.startswith("procedure ")]
    assert sprocs[:2] == ["POKOJ0", "POKOJ1"]
    assert "uses crt, monstra, przedm;" in swiat[iface:impl]
    assert not any(l.startswith("uses ") for l in swiat[impl:])


@pytest.mark.slow
@pytest.mark.extra
def test_link_drops_unreferenced_var_section(bombki_tpu_bundle):
    """Bundle PRZEDM declares dropped plik as source-only.

    The linker drops entirely-unreferenced var sections (probe D4:
    zero stack shift), keeping only unused vars within referenced
    sections (D2/D3). PRZEDM block 13 (plik, Text) links zero
    bytes, but the source still declares it - the rebuild drops
    it again - so the bundle carries it bare (budget mode drops
    the ds comment). The main-owned Text at ds:007Eh stays
    anonymous (no TPU names a main variable).
    """
    from tpdecomp.tpu import reconstruct_unit
    named = bombki_tpu_bundle
    assert "var plik: Text;" in named["PRZEDM.PAS"]
    assert "  G007E: Text; { ds:007Eh }" in named["BOMBKI.PAS"]
    solo = reconstruct_unit(corpus_bytes("BOMBKI", "PRZEDM.TPU"),
                            "PRZEDM.TPU")
    assert "var plik: Text;" in solo


def test_reconstruct_unit_splits_tpu_literals():
    """Standalone TPU output groups vars and converts literals.

    MONSTRA decompiles with uses, three true-typed var sections,
    and a lifted WSTEP spelling its literals as Pascal strings;
    no literal bytes decode as code (`adc byte ptr` garbage is
    gone, and so is the asm-era literal note).
    """
    from tpdecomp.tpu import reconstruct_unit
    data = corpus_bytes("BOMBKI", "MONSTRA.TPU")
    text = reconstruct_unit(data, "MONSTRA.TPU")
    assert "uses crt;" in text
    assert text.count("\nvar ") == 3
    assert "MAXE, JAMNIK" in text and ": Integer;" in text
    assert "555 literal byte(s) before code" not in text
    assert "WriteLn('         |||||| ');" in text
    assert "adc byte ptr" not in text


def test_piece_bare_call_span():
    """A bare spliced-entry call renders as Pascal, splitting its run.

    The caller-side near-call row's bare arm (probe PC1 in
    probes/py/piececall_probe.py): offset 0 into a spliced
    span start with no push behind converts, managing the
    run's delimiters (halves with content keep a block
    each, note-only halves unwrap, no line drops), while
    argument pushes, a label relationship crossing the
    split, Pascal text in either half, and anything but
    offset 0 decline.
    """
    import importlib
    R = importlib.import_module("tpdecomp.reconstruct")

    def code(text, mnemonic, addr, **kw):
        raw = b"\xe8\x00\x00" if mnemonic == "call" else b"\x90\x90"
        return _Line(text, nbytes=len(raw), stmt=True,
                     insn=Insn(addr, raw, mnemonic, ""), **kw)

    asm = _Line("  asm", stmt=True)
    end = _Line("  end;", stmt=True)
    spliced = {0x04E2: 0x04}
    call = code("    call near ptr P04E2", "call", 0x100)

    whole = [asm, call, end]
    lo, hi, news = R._piece_bare_call_span(whole, 1, 0x04, 0x04E2,
                                           0, spliced)
    assert (lo, hi) == (0, 3)
    assert [line.text for line in news] == ["  TPD_CODE_PREFIX_04;"]
    assert news[0].call_to == 0x04 and news[0].nbytes == 3
    head = [asm, call, code("    mov ax, 1", "mov", 0x103), end]
    lo, hi, news = R._piece_bare_call_span(head, 1, 0x04, 0x04E2, 0,
                                           spliced)
    assert (lo, hi) == (0, 4)
    assert [line.text for line in news] == [
        "  TPD_CODE_PREFIX_04;", "  asm", "    mov ax, 1", "  end;"]
    mid = [asm, code("    xor ah, ah", "xor", 0xFE), call,
           code("    mov ax, 1", "mov", 0x103), end]
    lo, hi, news = R._piece_bare_call_span(mid, 2, 0x04, 0x04E2, 0,
                                           spliced)
    assert (lo, hi) == (0, 5)
    assert [line.text for line in news] == [
        "  asm", "    xor ah, ah", "  end;",
        "  TPD_CODE_PREFIX_04;",
        "  asm", "    mov ax, 1", "  end;"]
    pushed = [asm, code("    push ax", "push", 0xFF), call, end]
    assert R._piece_bare_call_span(pushed, 2, 0x04, 0x04E2, 0,
                                   spliced) is None
    crossed = [asm,
               code("    jmp @L0F06", "jmp", 0xF0,
                    refs=(0x0F06,)),
               call, _Line("    @L0F06:", stmt=True), end]
    assert R._piece_bare_call_span(crossed, 2, 0x04, 0x04E2, 0,
                                   spliced) is None
    same_side = [
        asm, code("    je @L5565", "je", 0xF0, refs=(0x5565,)),
        _Line("    @L5565:", stmt=True), call, end]
    lo, hi, news = R._piece_bare_call_span(same_side, 3, 0x04,
                                           0x04E2, 0, spliced)
    assert (lo, hi) == (0, 5)
    assert [line.text for line in news] == [
        "  asm", "    je @L5565", "    @L5565:", "  end;",
        "  TPD_CODE_PREFIX_04;"]
    pascal = [asm, call, _Line("  L1:", stmt=True, plabel=True),
              end]
    assert R._piece_bare_call_span(pascal, 1, 0x04, 0x04E2, 0,
                                   spliced) is None
    tagged = [_Line("  @L0014:", defs=(20,)), call]
    assert R._piece_bare_call_span(tagged, 1, 0x04, 0x04E2, 0,
                                   spliced) is None
    assert R._piece_bare_call_span(whole, 1, 0x04, 0x04E2, 1,
                                   spliced) is None
    assert R._piece_bare_call_span(whole, 1, 0x05, 0x0500, 0,
                                   spliced) is None


def test_make_binary_object_segment_variants():
    """OBJ segment name/alignment variants keep default bytes identical.

    Explicit defaults must reproduce the historical
    BINOBJ-compatible bytes exactly; variants change only
    the LNAMES/SEGDEF pair (see linkplace_probe.py).
    """
    from tpdecomp.omf import make_binary_object
    data = b"\x90\x90\xc3"
    default = make_binary_object(data, "PPROBE")
    explicit = make_binary_object(data, "PPROBE",
                                  segment_name="CODE",
                                  segment_acbp=0x28)
    assert explicit == default
    renamed = make_binary_object(data, "PPROBE",
                                 segment_name="CODEX")
    assert b"\x05CODEX" in renamed
    assert b"\x04CODE\x00" not in renamed.replace(b"\x05CODEX", b"")
    para = make_binary_object(data, "PPROBE", segment_acbp=0x68)
    assert para != default
    assert len(para) == len(default)
    assert b"\x98\x07\x00\x68" in para
    assert b"\x98\x07\x00\x28" not in para


def test_make_binary_object_offset_fixups():
    """Offset fixups keep on-disk bytes and match assembler encoding.

    The FIXUPP bytes equal what a compatible assembler emits
    for `mov ax, offset` (C4) beside `mov ax, seg` (C8),
    ascending by position; segment sites still zero.
    """
    from tpdecomp.omf import make_binary_object
    data = b"\xb8\x0e\x00\xbb\x00\x00"
    obj = make_binary_object(data, "PPROBE",
                             segment_relocations={4: None},
                             offset_relocations={1: None})
    assert b"\xc4\x01\x54\x01\xc8\x04\x54\x01" in obj
    assert b"\xb8\x0e\x00\xbb\x00\x00" in obj
    ext = make_binary_object(data, "PPROBE",
                             offset_relocations={1: "SomeVar"})
    assert b"\xc4\x01\x56\x01" in ext
    assert b"\x07SOMEVAR\x00" in ext
    rel = make_binary_object(b"\xe8\x00\x00\xc3", "PPROBE",
                             relative_relocations={1: "SomeProc"})
    assert b"\x84\x01\x56\x01" in rel
    two = make_binary_object(b"\xb8\x04\x00\xbb\x00\x00\xc3", "PPROBE",
                             data_size=8, data_offsets=[1],
                             data_segments=[4])
    assert b"\x04DATA" in two
    assert b"\x98\x07\x00\x48\x08\x00\x03\x01\x01" in two
    assert b"\xc4\x01\x54\x02\xc8\x04\x54\x02" in two
    assert b"\xb8\x04\x00\xbb\x00\x00\xc3" in two


@pytest.mark.parametrize("site", (0x3FE, 0x3FF, 0x400))
@pytest.mark.parametrize("field,locat", (("data_offsets", 0xC4), ("data_segments", 0xC8)))
def test_make_binary_object_data_fixup_boundary(site, field, locat):
    """A DATA word crossing the chunk end moves whole to the next LEDATA."""
    from tpdecomp.omf import make_binary_object
    obj = make_binary_object(bytes(1030), "PPROBE", **{field: [site]})
    start = {0x3FE: 0, 0x3FF: 0x3FF, 0x400: 0x400}[site]
    ledata = b"\x01" + start.to_bytes(2, "little") + b"\0\0"
    at = site - start
    fixup = bytes((0x9C, 5, 0, locat | at >> 8, at & 0xFF, 0x54, 2))
    assert ledata in obj
    assert obj.count(fixup) == 1
    with pytest.raises(ValueError, match="1024 data bytes"):
        make_binary_object(bytes(1030), "PPROBE", chunk_size=0x401, **{field: [site]})


def _init_call(seg, addr=0x100):
    from tpdecomp.disasm import Insn
    return Insn(addr, bytes.fromhex("9a00000000"), "lcall", "x",
                reloc=True, far_call=(seg, 0xD))


def _frame_pair(addr=0x200):
    from tpdecomp.disasm import Insn
    return [Insn(addr, bytes.fromhex("55"), "push", "bp"),
            Insn(addr + 1, bytes.fromhex("89e5"), "mov", "bp, sp")]


def test_startup_init_order_reads_call_run():
    """The startup run lists init units in call order, System dropped.

    Repeats keep first occurrence (BOMBKI shape: one placed
    unit, Crt, ahead of the main frame).
    """
    from tpdecomp.segments import startup_init_order
    prologue = [_init_call(0x400, 0x100), _init_call(0x300, 0x105),
                _init_call(0x200, 0x10A), _init_call(0x300, 0x10F)]
    prologue += _frame_pair(0x114)
    assert startup_init_order(prologue, 0x400) == [0x300, 0x200]


def test_startup_init_order_declines_non_runs():
    """Body far calls never read as init evidence.

    No relocated System call first, no frame after the run,
    an unrelocated call inside it, or a run to the very end
    all decline, so only the startup shape qualifies.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.segments import startup_init_order
    body = Insn(0x100, bytes.fromhex("b80100"), "mov", "ax, 1")
    assert startup_init_order([body] + _frame_pair(), 0x400) is None
    assert startup_init_order([_init_call(0x400), _init_call(0x300),
                               body], 0x400) is None
    bare = Insn(0x105, bytes.fromhex("9a00000000"), "lcall", "x",
                far_call=(0x300, 0xD))
    assert startup_init_order([_init_call(0x400), bare]
                              + _frame_pair(), 0x400) is None
    assert startup_init_order([_init_call(0x400), _init_call(0x300)],
                              0x400) is None


def _order_split(segs, system=0x400):
    from types import SimpleNamespace
    addr = 0x100
    prologue = [_init_call(system, addr)]
    addr += 5
    for seg in segs:
        prologue.append(_init_call(seg, addr))
        addr += 5
    prologue += _frame_pair(addr)
    return SimpleNamespace(prologue=prologue)


def test_startup_uses_order_adopts_upward_chain():
    """A dependency chain confirms the descending order (BOMBKI shape).

    Lower units use higher ones, the merge emits in scan
    order, and the raw-graph prediction reproduces the map,
    so the evidence adopts exactly the heuristic order.
    """
    from tpdecomp.project import _startup_uses_order
    code_units = {0x300: ("TPD0300", "TPDR0300"),
                  0x200: ("TPD0200", "TPDR0200"),
                  0x100: ("TPD0100", "TPDR0100")}
    deps = {0x300: set(), 0x200: {0x300}, 0x100: {0x200}}
    order = _startup_uses_order(_order_split([0x200]), code_units, {},
                                deps, {}, 0x400)
    assert order == [0x300, 0x200, 0x100]


def test_startup_uses_order_adopts_independent_units():
    """Independent units adopt the descending order (MONSTRAM shape).

    No edges constrain the merge, so scan order stands and
    the edgeless prediction matches the map trivially.
    """
    from tpdecomp.project import _startup_uses_order
    code_units = {0xB0: ("TPD00B0", "TPDR00B0"),
                  0x4E: ("Crt", "TPDR004E"),
                  0x03: ("TPD0003", "TPDR0003")}
    deps = {para: set() for para in code_units}
    order = _startup_uses_order(_order_split([0x4E]), code_units, {},
                                deps, {}, 0x400)
    assert order == [0xB0, 0x4E, 0x03]


def test_startup_uses_order_declines_spurious_placed_edge():
    """An init-contradicted edge declines (DIGIWARR shape).

    The merge ignores edges between placed units (the run
    outranks inference), but the raw-graph prediction still
    sees the edge and mispredicts the map, so the heuristic
    stands. Dropping such unreferenced guest-host edges is
    a separate emission change (TODO section 3).
    """
    from tpdecomp.project import _startup_uses_order
    code_units = {0x300: ("TPD0300", "TPDR0300"),
                  0x200: ("TPD0200", "TPDR0200"),
                  0x100: ("TPD0100", "TPDR0100")}
    deps = {0x300: {0x100}, 0x200: set(), 0x100: set()}
    order = _startup_uses_order(_order_split([0x300, 0x100]),
                                code_units, {}, deps, {}, 0x400)
    assert order is None


def test_startup_uses_order_declines_impl_cycle():
    """A true cycle declines (OTCHLAN shape).

    Full constraints deadlock on the cycle, the interface-only
    retry merges, but the raw-graph prediction (cycle edges
    included) mispredicts the map, so the heuristic stands.
    """
    from tpdecomp.project import _startup_uses_order
    code_units = {0x200: ("TPD0200", "TPDR0200"),
                  0x100: ("TPD0100", "TPDR0100")}
    deps = {0x200: {0x100}, 0x100: {0x200}}
    order = _startup_uses_order(_order_split([]), code_units, {},
                                deps, {0x200: {0x100}}, 0x400)
    assert order is None


def test_startup_uses_order_declines_unmapped_init():
    """An init call outside the members declines at once."""
    from tpdecomp.project import _startup_uses_order
    code_units = {0x200: ("TPD0200", "TPDR0200"),
                  0x100: ("TPD0100", "TPDR0100")}
    deps = {para: set() for para in code_units}
    order = _startup_uses_order(_order_split([0x300]), code_units, {},
                                deps, {}, 0x400)
    assert order is None


def test_bombki_main_uses_follows_evidence_order(bombki_bundle):
    """BOMBKI adopts the evidence order end to end.

    The adoption coincides with the heuristic (descending
    paragraphs, linked System demoted out of the clause;
    raw names, the fixture ships no TPU siblings), so the
    emitted uses line is the proof the evidence path ran
    green on a real input.
    """
    assert "uses Crt, TPD1BC4, TPD129D, TPD0F5D;" in bombki_bundle["BOMBKI.PAS"]


def test_crt_signatures_recover_from_records():
    """CRT proc records decode to the published signatures.

    Params carry (type, passing), functions a result kind;
    names stay unrecovered ($D- keeps none), so emission
    invents them (lengths steer the interface checksum).
    """
    from tpdecomp.tpu import parse_tpu
    t = parse_tpu(corpus_bytes("TP70", "TURBO.TPL", "CRT.TPU"))
    got = {p.name: ([(q.kind, q.passing) for q in p.sig.params],
                    p.sig.result_kind)
           for p in t.procs if p.sig is not None}
    assert got["AssignCrt"] == ([("Text", "var")], "")
    assert got["KeyPressed"] == ([], "Boolean")
    assert got["ReadKey"] == ([], "Char")
    assert got["TextMode"] == ([("Integer", "value")], "")
    assert got["Window"] == ([("Byte", "value")] * 4, "")
    assert got["GotoXY"] == ([("Byte", "value")] * 2, "")
    assert got["WhereX"] == ([], "Byte")
    assert got["TextColor"] == ([("Byte", "value")], "")
    assert got["Delay"] == ([("Word", "value")], "")
    assert got["NoSound"] == ([], "")
    assert len(got) == 20


def test_crt_consts_recover_values_in_order():
    """CRT const records decode to values in decl order.

    Aliases arrive pre-folded (C40 reads 1); the rebuild
    spells literals back (verified by diff).
    """
    from tpdecomp.tpu import parse_tpu
    t = parse_tpu(corpus_bytes("TP70", "TURBO.TPL", "CRT.TPU"))
    assert [(c.name, c.value) for c in t.const_syms] == [
        ("BW40", 0), ("CO40", 1), ("BW80", 2), ("CO80", 3),
        ("Mono", 7), ("Font8x8", 256), ("C40", 1), ("C80", 3),
        ("Black", 0), ("Blue", 1), ("Green", 2), ("Cyan", 3),
        ("Red", 4), ("Magenta", 5), ("Brown", 6), ("LightGray", 7),
        ("DarkGray", 8), ("LightBlue", 9), ("LightGreen", 10),
        ("LightCyan", 11), ("LightRed", 12), ("LightMagenta", 13),
        ("Yellow", 14), ("White", 15), ("Blink", 128)]


def test_crt_file_records_carry_pas_stamp_and_obj_name():
    """The src_name section parses to PAS mtime plus $L names."""
    import datetime
    from tpdecomp.tpu import _file_records, parse_tpu
    data = corpus_bytes("TP70", "TURBO.TPL", "CRT.TPU")
    t = parse_tpu(data)
    assert _file_records(data, t.hdr) == [
        (0x04, "CRT.PAS", datetime.datetime(1992, 8, 8, 17, 0, 26)),
        (0x05, "CRT.OBJ", None)]
    assert t.build_time == datetime.datetime(1992, 8, 8, 17, 0, 26)
    assert t.source_lines == 138
    assert t.debug_info is False


def test_sig_parser_declines_unknown_shapes():
    """Undecodable signatures decline to bare decls, never guess."""
    from tpdecomp.tpu import _parse_const, _parse_sig_70
    good = bytes.fromhex(
        "09 00 20 00 00 00 00 00 00 00 06 0d 04 00 00 00 00 00"
        "00 00 00 00 01 00 2a 01 fc 00 02 00 00")
    assert _parse_sig_70(good, 0, 1, False).params[0].kind == "Integer"
    bad = bytearray(good)
    bad[24] = 0xFF
    assert _parse_sig_70(bytes(bad), 0, 1, False) is None
    bad = bytearray(good)
    bad[28] = 0x09
    assert _parse_sig_70(bytes(bad), 0, 1, False) is None
    bad = bytearray(good)
    bad[26] = 0xFE
    assert _parse_sig_70(bytes(bad), 0, 1, False) is None
    assert _parse_sig_70(good, 0, 1, True) is None
    assert _parse_sig_70(good[:20], 0, 1, False) is None
    assert _parse_const(bytes.fromhex("52 01 fc 00 06 00 00 00"), 0) == 6
    assert _parse_const(bytes.fromhex("52 01 fc 00 ff ff ff ff"), 0) == -1
    assert _parse_const(bytes.fromhex("53 01 fc 00 06 00 00 00"), 0) is None
    assert _parse_const(b"\x52\x01\xfc", 0) is None


def test_crt_mixed_reconstruction_text():
    """CRT renders mixed: sigs, consts, vars, $L, Pascal bodies."""
    from tpdecomp.tpu import reconstruct_unit
    text = reconstruct_unit(corpus_bytes("TP70", "TURBO.TPL", "CRT.TPU"),
                            "CRT.TPU")
    assert text.count("\n") == 138
    assert "procedure AssignCrt(var P1: Text);" in text
    assert "function KeyPressed: Boolean;" in text
    assert "procedure Window(P1, P2, P3, P4: Byte);" in text
    assert "  Blink = 128;" in text
    assert "  WindMax: Word;" in text
    assert "{$L CRT.OBJ}" in text
    assert "procedure P21; external;" in text
    assert "function ReadKey; external;" in text
    assert "procedure P22;\nbegin\n  Halt(255);\nend;" in text
    assert "  P21;\n  AssignCrt(Input);\n  Reset(Input);\n" in text
    assert "imported from $L DATA" in text


def test_crt_unit_objects_synthesize_obj():
    """CRT's OBJ block synthesizes with publics and fixups intact."""
    from tpdecomp.tpu import unit_objects
    objs = unit_objects(corpus_bytes("TP70", "TURBO.TPL", "CRT.TPU"))
    assert sorted(objs) == ["CRT.OBJ"]
    obj = objs["CRT.OBJ"]
    assert b"\x03P21" in obj and b"\x09ASSIGNCRT" in obj
    assert b"\x04DATA" in obj


def test_unit_objects_staging_per_unit():
    """DOS plans multi-object, OVERLAY a pair; PRINTER/MONSTRA none."""
    from tpdecomp.tpu import system_refs_for, unit_objects
    sysrefs = system_refs_for("7.0")
    assert sysrefs is not None
    dos = unit_objects(corpus_bytes("TP70", "TURBO.TPL", "DOS.TPU"))
    assert len(dos) == 19 and "VERS.OBJ" in dos and "SWAP.OBJ" in dos
    assert sorted(unit_objects(
        corpus_bytes("TP70", "TURBO.TPL", "OVERLAY.TPU"))) == [
            "OVEREMS.OBJ", "OVERLAY.OBJ"]
    assert unit_objects(
        corpus_bytes("TP701", "TURBO.TPL", "PRINTER.TPU")) == {}
    assert unit_objects(corpus_bytes("BOMBKI", "MONSTRA.TPU")) == {}
    assert system_refs_for("5.5") is None


def test_lifter_renders_crt_bodies_and_declines():
    """Init/Break lift statement per call; anything else declines."""
    from tpdecomp.tpu import _pascal_sequence, _standins, parse_tpu, \
        system_refs_for
    t = parse_tpu(corpus_bytes("TP70", "TURBO.TPL", "CRT.TPU"))
    sysrefs = system_refs_for("7.0")
    names = {p.entry: p.name for p in t.procs}
    names.update(_standins(t))
    init = t.blocks[1]
    assert _pascal_sequence(t, init.code, init.relocs, names, sysrefs,
                            True)[0] == [
        "P21;", "AssignCrt(Input);", "Reset(Input);",
        "AssignCrt(Output);", "Rewrite(Output);"]
    body = t.blocks[0]
    assert _pascal_sequence(t, body.code, body.relocs, names, sysrefs,
                            False)[0] == ["Halt(255);"]
    assert _pascal_sequence(t, b"\x90\x90\x90", [], names, sysrefs,
                            False) is None
    assert _pascal_sequence(t, bytes.fromhex("55 89 e5 eb 00 5d c3"), [],
                            names, sysrefs, False) is None


def test_provenance_partition_four_units():
    """OBJ-vs-source split follows record bits, not unit names."""
    from tpdecomp.tpu import _partition, _standins, parse_tpu
    cases = {
        ("TP70", "TURBO.TPL", "CRT.TPU"): set(range(1, 22)),
        ("TP70", "TURBO.TPL", "DOS.TPU"): set(range(1, 34)),
        ("TP70", "TURBO.TPL", "OVERLAY.TPU"): set(range(1, 8)),
        ("TP701", "TURBO.TPL", "PRINTER.TPU"): set(),
    }
    for parts, want in cases.items():
        t = parse_tpu(corpus_bytes(*parts))
        got = _partition(t, parts[2], t.proc_by_entry(), _standins(t))
        assert got == want, parts[2]


def test_body_items_ctx_resolution():
    """Slice transfers classify: named, near-ptr, $+N, wrapped."""
    from tpdecomp.tpu import _SliceCtx, Block, Entry, ProcSym, Reloc, \
        SystemRefs, Tpu, body_items
    code = bytes.fromhex(
        "e8 10 00"          # +0 call intra (owner A)
        "e8 00 00"          # +3 call B by reloc (far: near ptr)
        "e8 00 00"          # +6 call C by reloc (near: plain)
        "e9 00 00"          # +9 jmp B by reloc (near ptr)
        "9a 00 00 00 00"    # +12 lcall Halt (System entry 3)
        "9a 00 00 00 00"    # +17 lcall System entry 9 (unmapped)
        "e8 0f 00"          # +22 call B start, no reloc ($+N)
        "e8 11 00"          # +25 call B mid, no reloc ($+N)
        "eb 0a"             # +28 jmp B start, no reloc ($+N)
        "90 90 90 90 90 90 90 90 90 90")  # +30 pad
    assert len(code) == 40
    relocs = [Reloc(11, 0x00, 16, 0, 4), Reloc(11, 0x00, 24, 0, 7),
              Reloc(11, 0x00, 16, 0, 10), Reloc(0, 0x30, 24, 0, 13),
              Reloc(0, 0x30, 72, 0, 18)]
    blk = Block(0, 80, code + bytes(40), relocs, 0)
    procs = [ProcSym("A", 1, 1, 0, True), ProcSym("B", 2, 1, 0, True),
             ProcSym("C", 3, 0, 0, True)]
    t = Tpu(version="7.0", hdr={}, blocks=[blk],
            entries=[Entry(1, 0, 0), Entry(2, 0, 40), Entry(3, 0, 60)],
            procs=procs, units={0: "System", 11: "X"}, consts=b"",
            reloc_count=0, code_offset=0, name="X")
    ctx = _SliceCtx(1, 0, 80, [(0, 1), (40, 2), (60, 3)],
                    {1: "A", 2: "B", 3: "C"},
                    {1: True, 2: True, 3: False},
                    SystemRefs({}, {3: "Halt"}, None, "7.0"))
    items, hf, hc = body_items(t, blk, False, ctx)
    kinds = [(it.kind, it.target or it.text) for it in items
             if it.kind != "insn"]
    assert (hf, hc) == (False, False)
    assert kinds == [("ncall", "B"), ("call", "C"), ("jmp", "B"),
                     ("call", "Halt"),
                     ("far", "System.entry@0048h"),
                     ("relcall", "$+18"), ("relcall", "$+20"),
                     ("reljmp", "$+12")]
    back = bytes.fromhex("e8 c6 ff") + bytes(17)
    blk_b = Block(0, 20, back, [], 0)
    ctx_b = _SliceCtx(3, 60, 80, [(0, 1), (40, 2), (60, 3)],
                      {1: "A", 2: "B", 3: "C"},
                      {1: True, 2: True, 3: False}, None)
    items_b, _, _ = body_items(t, blk_b, False, ctx_b)
    assert items_b[0].kind == "relcall" and items_b[0].text == "$-55"


def test_dos_types_recover_from_records():
    """DOS 0x50 records decode to the 11 interface types.

    Strings carry maxlen, arrays bounds plus element, records
    offset-ordered fields with inline nested types; TextRec
    names a ^TextBuf pointer and a TextBuf field, Registers
    splits into fixed part plus two variant arms.
    """
    from tpdecomp.tpu import parse_tpu
    t = parse_tpu(corpus_bytes("TP70", "TURBO.TPL", "DOS.TPU"))
    got = {ty.name: ty for ty in t.types}
    assert sorted(got) == ["ComStr", "DateTime", "DirStr", "ExtStr",
                            "FileRec", "NameStr", "PathStr",
                            "Registers", "SearchRec", "TextBuf",
                            "TextRec"]
    assert [(got[n].kind, got[n].size) for n in
            ("ComStr", "PathStr", "TextBuf")] == [
                ("string", 128), ("string", 80), ("array", 128)]
    assert got["PathStr"].maxlen == 79
    assert (got["TextBuf"].low, got["TextBuf"].high,
            got["TextBuf"].elem) == (0, 127, "Char")
    assert [(f.name, f.offset, f.spell) for f in
            got["SearchRec"].fields] == [
                ("Fill", 0, "array[1..21] of Byte"),
                ("Attr", 21, "Byte"), ("Time", 22, "LongInt"),
                ("Size", 26, "LongInt"), ("Name", 30, "string[12]")]
    assert [f.name for f in got["DateTime"].fields] == [
        "Year", "Month", "Day", "Hour", "Min", "Sec"]
    assert [(f.name, f.spell) for f in got["TextRec"].fields] == [
        ("Handle", "Word"), ("Mode", "Word"), ("BufSize", "Word"),
        ("Private", "Word"), ("BufPos", "Word"), ("BufEnd", "Word"),
        ("BufPtr", "^TextBuf"), ("OpenFunc", "Pointer"),
        ("InOutFunc", "Pointer"), ("FlushFunc", "Pointer"),
        ("CloseFunc", "Pointer"),
        ("UserData", "array[1..16] of Byte"),
        ("Name", "array[0..79] of Char"), ("Buffer", "TextBuf")]
    reg = got["Registers"]
    assert reg.fixed == []
    assert [[f.name for f in arm] for arm in reg.arms] == [
        ["AX", "BX", "CX", "DX", "BP", "SI", "DI", "DS", "ES",
         "Flags"],
        ["AL", "AH", "BL", "BH", "CL", "CH", "DL", "DH"]]


def test_dos_signatures_resolve_slots():
    """DOS sigs resolve slots, untyped var, and open string.

    Slot values are the referenced 0x50 self-pointer scoped
    to the own unit (probe tputype); tag 0x82 is an untyped
    var param, 0xBA an open string.
    """
    from tpdecomp.tpu import parse_tpu
    t = parse_tpu(corpus_bytes("TP70", "TURBO.TPL", "DOS.TPU"))
    got = {p.name: ([(q.kind, q.passing) for q in p.sig.params],
                    p.sig.result_kind)
           for p in t.procs if p.sig is not None}
    assert len(got) == 33
    assert got["Intr"] == ([("Byte", "value"),
                             ("Registers", "var")], "")
    assert got["MsDos"] == ([("Registers", "var")], "")
    assert got["FindFirst"] == ([("PathStr", "value"),
                                 ("Word", "value"),
                                 ("SearchRec", "var")], "")
    assert got["GetFAttr"] == ([("", "var"), ("Word", "var")], "")
    assert got["FSearch"] == ([("PathStr", "value"),
                               ("string", "value")], "PathStr")
    assert got["FSplit"] == ([("PathStr", "value"),
                              ("DirStr", "var"), ("NameStr", "var"),
                              ("ExtStr", "var")], "")
    assert got["Exec"] == ([("PathStr", "value"),
                            ("ComStr", "value")], "")
    assert got["GetEnv"] == ([("string", "value")], "string")
    assert got["PackTime"] == ([("DateTime", "var"),
                                ("LongInt", "var")], "")


def test_dos_overlay_flag_and_data_scoping():
    """DOS reads $O+ from its header word; DATA rides one OBJ.

    Header word 0x2e bit1 marks overlay units (probe
    tpuoflag; CRT reads clear). Each synthesized OBJ carries
    a DATA SEGDEF only when its own fixups target the DATA
    block, so DOS absorbs exactly one 4-byte var block.
    """
    from tpdecomp.tpu import _plan_external_objects, _standins, \
        parse_tpu, system_refs_for
    t = parse_tpu(corpus_bytes("TP70", "TURBO.TPL", "DOS.TPU"))
    assert t.overlay is True
    c = parse_tpu(corpus_bytes("TP70", "TURBO.TPL", "CRT.TPU"))
    assert c.overlay is False
    specs = _plan_external_objects(
        t, corpus_bytes("TP70", "TURBO.TPL", "DOS.TPU"),
        system_refs_for("7.0"), _standins(t))
    assert specs is not None and len(specs) == 19
    with_data = [s for s in specs if s.data_size]
    assert len(with_data) == 1 and with_data[0].data_size == 4
    assert with_data[0].block == 16


def test_dos_mixed_reconstruction_text():
    """DOS renders types, resolved sigs, $O+, and 19 $L OBJs."""
    from tpdecomp.tpu import reconstruct_unit
    text = reconstruct_unit(corpus_bytes("TP70", "TURBO.TPL", "DOS.TPU"),
                            "DOS.TPU")
    assert text.startswith("{$D-}\n{$O+}\nunit Dos;\ninterface\n")
    assert "  PathStr = string[79];" in text
    assert "  TextBuf = array[0..127] of Char;" in text
    assert "  Registers = record\n    case Integer of\n" in text
    assert "      0: (AX, BX, CX, DX, BP, SI, DI, DS, ES, " in text
    assert "      1: (AL, AH, BL, BH, CL, CH, DL, DH: Byte);" in text
    assert "    BufPtr: ^TextBuf;" in text
    assert "    Buffer: TextBuf;" in text
    assert "procedure Intr(P1: Byte; var P2: Registers);" in text
    assert "procedure GetFAttr(var P1; var P2: Word);" in text
    assert "function FSearch(P1: PathStr; P2: string): PathStr;" \
        in text
    assert text.count("{$L ") == 19
    assert "unrecovered" not in text


def test_overlay_proctype_recovers_signature():
    """OvrReadFunc decodes as function(Word): Integer."""
    from tpdecomp.tpu import parse_tpu
    t = parse_tpu(corpus_bytes("TP70", "TURBO.TPL", "OVERLAY.TPU"))
    assert [(ty.name, ty.kind) for ty in t.types] == [
        ("OvrReadFunc", "proc")]
    sig = t.types[0].sig
    assert (sig.result_kind,
            [(q.kind, q.passing) for q in sig.params]) == (
                "Integer", [("Word", "value")])
    assert [v.name for v in t.vars] == ["OvrReadBuf"]
    assert t.vars[0].kind == "OvrReadFunc"


def test_overlay_consts_name_blocks_and_gaps():
    """Const symbols parse; the stripped block infers from fixups."""
    from tpdecomp.tpu import parse_tpu
    t = parse_tpu(corpus_bytes("TP70", "TURBO.TPL", "OVERLAY.TPU"))
    got = [(c.name, c.block, c.offset, c.size, c.kind, c.value,
            c.inferred) for c in t.tconsts]
    assert got == [
        ("OvrResult", 0, 0, 2, "Integer", 0, False),
        ("OvrEmsPages", 0, 2, 2, "Word", 0, False),
        ("OvrTrapCount", 0, 4, 2, "Word", 0, False),
        ("OvrLoadCount", 0, 6, 2, "Word", 0, False),
        ("OvrFileMode", 0, 8, 1, "Byte", 0, False),
        ("C1_0", 1, 0, 2, "Word", 0, True),
        ("C1_1", 1, 2, 4, "LongInt", 0, True),
    ]


def test_overlay_entry8_lifts_runerror():
    """Entry 8 (mov ax, 0D1h + System entry 2) lifts to RunError."""
    from tpdecomp.sysentries import SYSTEM_ARITY, SYSTEM_ENTRIES
    from tpdecomp.tpu import _pascal_sequence, _sliced_entry, \
        _standins, parse_tpu, system_refs_for
    assert SYSTEM_ENTRIES["7.0"]["RunError"] == 2
    assert SYSTEM_ARITY["7.0"][2] == [("value", "Word")]
    t = parse_tpu(corpus_bytes("TP70", "TURBO.TPL", "OVERLAY.TPU"))
    names = {p.entry: p.name for p in t.procs}
    names.update(_standins(t))
    sb, _ = _sliced_entry(t, 8)
    lifted, _ = _pascal_sequence(t, sb.code, sb.relocs, names,
                                 system_refs_for("7.0"), False)
    assert lifted == ["RunError(209);"]


def test_overlay_objects_split_data_per_obj():
    """Each OBJ absorbs its own DATA block, empty ones included."""
    from tpdecomp.tpu import _plan_external_objects, _standins, \
        parse_tpu, system_refs_for
    data = corpus_bytes("TP70", "TURBO.TPL", "OVERLAY.TPU")
    t = parse_tpu(data)
    specs = _plan_external_objects(t, data, system_refs_for("7.0"),
                                   _standins(t))
    assert specs is not None
    assert [(s.filename, s.block, s.data_size) for s in specs] == [
        ("OVERLAY.OBJ", 1, 0), ("OVEREMS.OBJ", 2, 6)]
    assert specs[0].data_segments == [741]
    assert all(s.built is not None for s in specs)


def test_overlay_mixed_reconstruction_text():
    """OVERLAY renders consts, proctype, $L pair, lifted entry 8."""
    from tpdecomp.tpu import reconstruct_unit
    text = reconstruct_unit(
        corpus_bytes("TP70", "TURBO.TPL", "OVERLAY.TPU"), "OVERLAY.TPU")
    assert "  OvrResult: Integer = 0;" in text
    assert "  OvrReadFunc = function(P1: Word): Integer;" in text
    assert "  OvrReadBuf: OvrReadFunc;" in text
    assert "{$L OVERLAY.OBJ}\n{$L OVEREMS.OBJ}" in text
    assert "procedure OvrInitEMS; external;" in text
    assert "  C1_0: Word = 0;\n  C1_1: LongInt = 0;" in text
    assert "procedure P8;\nbegin\n  RunError(209);\nend;" in text
    assert "unrecovered" not in text
