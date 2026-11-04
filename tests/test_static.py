"""No-emulator tests over checked-in compiler outputs in tests/fixtures/{tp70,tp55}."""
import os
import re
from pathlib import Path

import pytest

from samples import PROGRAMS, UNITS
from tpdecomp import detect, reconstruct
from tpdecomp.detect import detect_build, shift_helper_form, stackcheck_offset
from tpdecomp.cli import main
from tpdecomp.disasm import (Insn, db_note, disassemble, lea_str_arm,
                             lea_str_assign, les_ptr_load,
                             local_cmp_cond, or_chain,
                             param_copy_sequence, ptr_byte_store,
                             ptr_str_assign, ptr_str_source,
                             reset_rewrite_unchecked,
                             str_const_assign, str_eq_cmp, word_const_assign,
                             word_copy, writeln_call, write_mixed_call)
from tpdecomp.helpers import HelperShape, shape_offsets
from tpdecomp.ledger import is_program
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import (_BlockedByFarGoto, _Line, _asm_groups,
                                  _byte_arrays, _byte_cell_names,
                                  _chunk_bounds, _convert_cross_chunk,
                                  _direct_references, _group_metric,
                                  _pascal_string_runs, _piece_entries,
                                  _pre_entry_items,
                                  _pre_entry_listing, _pre_entry_segments,
                                  _procedure_spans, _splice_pre_entry_unit_spans,
                                  _split_chunks,
                                  _var_items, _var_name_map, analyse,
                                  frame_of, normalized_body)
from tpdecomp.tpu import init_body_texts, parse_tpu, unit_body_texts
from tpdecomp.unit_reconstruct import scan_pre_entry_spans

VERS = [("tp70", "7.0"), ("tp55", "5.5")]
FIX = Path(__file__).parent / "fixtures"


def fx(sub, name):
    return (FIX / sub / name).read_bytes()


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
    data = (Path(__file__).parent / name).read_bytes()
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


def test_digiwarr_startup_glue_is_recognised(digiwarr_analysis):
    """DIGIWARR: six unit inits, no stack check, `leave` epilogue.

    The first {$G+} {$S-} program in the corpus. Its startup
    carries one far call per init-bearing uses-unit (Dos, also
    used, has none), the frame has no StackCheck pair, and the
    epilogue tail is the 286 `leave` spelling - all shapes the
    G- S+ corpus programs never exercised
    (probes/py/gplusframe_probe.py).
    """
    _, split, _, _, _ = digiwarr_analysis
    assert split.matched
    assert [i.far_call for i in split.prologue[:7]] == [
        (0x1A34, 0), (0x1A2A, 0x2F), (0x19FF, 0x10F),
        (0x174C, 0x29B1), (0x0C6B, 0xADFE), (0x0BB0, 0xB8F),
        (0x176, 0xA398)]
    assert [i.text for i in split.prologue[7:]] == ["push bp", "mov bp, sp"]
    assert [i.text for i in split.epilogue[:2]] == ["leave", "xor ax, ax"]
    assert split.epilogue[-1].far_call == (0x1A34, 0x116)
    assert split.g_plus and not split.stack_check
    assert len(split.body) == 43 and split.body[0].addr == 0x16C5


def test_digiwarr_unit_inits_traced_at_any_offset(digiwarr_data):
    """Init routines are each unit's last routine, at any offset.

    Two of DIGIWARR's six traced inits are empty `begin end.`
    sections at their segments' tails (0ADFEh, 0A398h): no
    offset bound separates an init from an ordinary entry, so
    tracing is purely structural (pre-frame startup calls).
    """
    from tpdecomp.segments import unit_init_entries
    assert unit_init_entries(digiwarr_data) == {
        0x1A34: 0, 0x1A2A: 0x2F, 0x19FF: 0x10F, 0x174C: 0x29B1,
        0x0C6B: 0xADFE, 0x0BB0: 0xB8F, 0x176: 0xA398}


def test_digiwarr_spans_and_enter_frames(digiwarr_analysis):
    """{$G+} spans locate through `enter` heads and `leave` tails.

    Twelve spans tile the main pre-entry between its string
    runs; the first is `enter 82h,0`-headed, so frame_of reads
    its locals size from the enter immediate.
    """
    _, split, _, _, relocs = digiwarr_analysis
    spans = _procedure_spans(split.pre_entry)
    assert spans == [
        (0xD, 0x117), (0x133, 0x1A9), (0x1A9, 0x285),
        (0x285, 0x2EB), (0x2F2, 0x5FA), (0x601, 0x7DB),
        (0x8A3, 0xF0B), (0xF18, 0x111B), (0x1128, 0x1195),
        (0x1195, 0x128C), (0x128C, 0x12F7), (0x160B, 0x169F)]
    assert split.pre_entry[0xD:0x11] == b"\xc8\x82\x00\x00"
    frame = frame_of(disassemble(split.pre_entry[0xD:0x117], 0xD,
                                 set(relocs)))
    assert frame.size == 0x82
    # A push-bp head with a `leave` tail (zero-local {$G+} form).
    tail = disassemble(split.pre_entry[0x160B:0x169F], 0x160B,
                       set(relocs))
    assert tail[0].text == "push bp" and tail[-2].text == "leave"


def test_digiwarr_interrupt_handler_splits_span(digiwarr_data):
    """An `iret` closes the handler span before P28B0.

    TPD174C's interrupt routine opens with TPC's register
    saves at 0x27F9, then its frame at 0x2801, restores the
    registers, and ends in `iret`; entry 0x28B0 starts the
    next routine. The span locator must keep that whole
    compiler-measured interrupt block and stop at its
    boundary instead of merging through it (otherwise the
    P28B0 entry blocks the whole unit at the entries gate).
    """
    from tpdecomp.segments import analyse_unit
    analysis = analyse_unit(digiwarr_data, 0x174C)
    assert (0x27F9, 0x28B0) in analysis.spans
    assert (0x28B0, 0x28F4) in analysis.spans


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


def test_digiwarr_unit_refs_survive_degenerate_span(digiwarr_data):
    """A frameless-middle span does not blank a unit's data refs.

    TPD19FF's 5-byte init tail trims to an empty middle; the old
    code failed the whole unit's reference sweep on it, so the
    var carve never saw 19FF consume 1A2A's 0xC826 cell and the
    emitted `TPD1A2A.BC826` reference linked with no uses edge
    (Error 3). Empty middles carry no references by definition.
    """
    from tpdecomp.unit_reconstruct import unit_data_refs
    refs = unit_data_refs(digiwarr_data, 0x19FF)
    assert refs is not None and 0xC826 in refs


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


def test_digiwarr_trivial_cross_call_renders_qualified(digiwarr_bundle):
    """Custom cross-unit trivial calls render Unit-qualified.

    0176:8E8A's bare `lcall 0xbb0, 0` must spell
    `TPD0BB0.P0000;`: the bare entry name collides with
    0176's own 3-parameter P0000 (Error 88 and a wrong
    target), while the qualified form resolves through the
    wrapper's uses clause to the truly argless callee.
    """
    text = digiwarr_bundle["TPD0176.PAS"]
    assert "  TPD0BB0.P0000;" in text
    assert re.search(r"^  P0000;$", text, re.M) is None


def test_digiwarr_byte_copies_render(digiwarr_bundle):
    """Byte-width copies render as assignments (probe WC2).

    The `mov al, [src]` plus `mov [dst], al` pair reads
    through the byte-copy row in main, unit, and chunk
    renderers alike: three DIGIWARR sites fold (two in
    TPD174C.PAS, one splitting a main-file asm block).
    """
    main = digiwarr_bundle["DIGIWARR.PAS"]
    assert "  TPD0176.B85FA := TPD0176.B04A6;" in main.splitlines()
    unit = digiwarr_bundle["TPD174C.PAS"]
    assert "  TPD0176.BA7A6 := TPD0176.B8657;" in unit.splitlines()
    assert "  TPD0176.BC816 := TPD0176.B8656;" in unit.splitlines()
    assert "mov byte ptr [85FAh], al" not in main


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


def test_kept_system_refs_ratchet(digiwarr_bundle):
    """Raw kept-System call sites only ever shrink.

    Every `call TPDR1A34 + xxxx` is a call into the kept
    verbatim System segment; converting its site to Pascal
    lets TPC emit the call against implicit System itself,
    which pulls the same stock blocks the original link
    held. Converted calls bind the right offset only once
    the converted demand reproduces the original block set
    (a partial demand links a shifted layout and misbinds),
    so the count below must never grow; at zero the segment
    stays linked for its unconvertible data references while
    every call site binds stock. Baseline 2026-11-03:
    DIGIWARR.PAS 157, TPD0176.PAS 88, TPD0BB0.PAS 7,
    TPD174C.PAS 80, TPD1A2A.PAS 7 (339 total; the IOResult
    check row converted 0176's 11 and 0BB0's 18 tails, the
    untyped file rows 0176's 10, 0BB0's 15, and 174C's 5,
    the const-seek row 0176's 3, 0BB0's 7, and 174C's 1,
    the block rows 0176's 3, 0BB0's 7, and 174C's 1, the
    Move/FillChar rows 0BB0's 3, the IOResult near/zero
    rows 0176's 1 and 174C's 6).
    """
    counts = {}
    for fn in ("DIGIWARR.PAS", "TPD0176.PAS", "TPD0BB0.PAS",
               "TPD174C.PAS", "TPD1A2A.PAS"):
        counts[fn] = digiwarr_bundle[fn].count("call TPDR1A34")
    assert counts["DIGIWARR.PAS"] <= 157
    assert counts["TPD0176.PAS"] <= 88
    assert counts["TPD0BB0.PAS"] <= 7
    assert counts["TPD174C.PAS"] <= 80
    assert counts["TPD1A2A.PAS"] <= 7
    assert sum(counts.values()) <= 339


def test_ioresult_check_converts(digiwarr_bundle):
    """`if IOResult <> 0 then Name(N);` converts from the check tail.

    probes/py/ioresult_probe.py IOR1/IOR2: the IOResult
    read-and-clear call, `or ax, ax`, a short forward `je`,
    one pushed word constant, and the cross-unit far error
    call. 0BB0's 18 tails all convert; 0176 converts 11 of
    13 through this row (the if-zero row takes one more;
    the nested static-link error call keeps its shape).
    """
    text = digiwarr_bundle["TPD0BB0.PAS"]
    assert "  if IOResult <> 0 then P0214(1);" in text
    assert "call TPDR1A34 + 04EDh" not in text
    text = digiwarr_bundle["TPD0176.PAS"]
    assert text.count("if IOResult <> 0 then P0214(") == 11
    assert text.count("call TPDR1A34 + 04EDh") == 1


def test_harvested_params_win_over_unanimous(digiwarr_bundle):
    """Harvested callee-body params beat the unanimous 1-word guess.

    0C6B's P0214, P0313, and P0000_U0C6B read their word
    slot as a byte (`mov al, [bp+6]`), so the harvest
    sharpens their bare externals to `(A0: Byte)` and the
    unanimous publication stands down (it skips harvested
    entries); probe PAB proves `push imm` call sites
    regen identically under either spelling, and the main
    folds against the Byte entries (hot cross-unit
    callees survive the main_ifaces zeroing). Multi-slot
    recoveries spell out too, while entries with no
    recovery keep the bare spelling.
    """
    text = digiwarr_bundle["TPD0C6B.PAS"]
    assert "procedure P0214(A0: Byte); far;" in text
    assert "procedure P0313(A0: Byte); far;" in text
    assert "procedure P0000_U0C6B(A0: Byte); far;" in text
    assert ("procedure P03A0(A0: Word; A1: Word; A2: Integer; "
            "A3: Integer); far;") in text
    assert "procedure P0422(A0: Integer); far;" in text
    assert "procedure P044B(A0: Pointer); far;" in text
    assert "procedure P0104; far;" in text
    assert "procedure P04CB; far;" in text


def test_trivial_push_imm_args(digiwarr_bundle):
    """Trivial calls spell push-immediate word arguments.

    probes PAC/PAD in probes/py/gpluspush_probe.py: under
    {$G+} a word constant actual rides one push-imm, and
    the unanimous-arity publication gives the parked callee
    a matching declaration, so no bare call against a
    sharpened entry survives in converted code.
    """
    main = digiwarr_bundle["DIGIWARR.PAS"]
    assert "P0214(3)" in main
    assert re.search(r"^  P0214;$", main, re.M) is None
    assert re.search(r"^  P0313;$", main, re.M) is None
    assert digiwarr_bundle["TPD0BB0.PAS"].count("P0313(") == 5


def test_digiwarr_decompiles_with_pieces(digiwarr_bundle):
    """DIGIWARR's main file: glue peeled, code as code, pieced.

    The bundle main carries no glue warning, states the
    recovered {$G+}/{$S-} directives, splits its pre-entry
    spans into procedure pieces (its span-bearing pre-entry
    takes the piece path despite fitting one statement part),
    and classifies no code bytes as unclassified/string data.
    """
    text = digiwarr_bundle["DIGIWARR.PAS"]
    assert "WARNING: compiler glue" not in text
    assert "unclassified" not in text
    assert "{$G+}" in text and "{$S-}" in text
    assert "procedure TPD_CODE_PREFIX_00;" in text
    assert "possible Pascal short string" not in text


def test_digiwarr_obj_ds_fixup_uses_input_carrier(digiwarr_bundle):
    """Linked-OBJ ds loads fix up without a low unit.

    DIGIWARR builds no low typed-constant unit, so the two
    `mov dx, <ds>` words in TPD1A34.OBJ (offsets 1 and
    0x11B) zero out and ride an EXTDEF naming System's
    Input (always linked, always data-resident) instead of
    keeping the original paragraph (probes/py/dsfixup_probe.py
    INPUT case; the link lands 7/7 relocs there).
    """
    obj = bytes(digiwarr_bundle["TPD1A34.OBJ"])
    assert b"\x05INPUT" in obj
    assert "TPDLOW.PAS" not in digiwarr_bundle


def test_digiwarr_init_spans_become_init_sections(digiwarr_bundle):
    """Traced init spans emit as initialization sections.

    A unit's startup-called tail span is its `begin...end.`
    section body (probes/py/initsec_probe.py: TPC frames a
    section exactly like these spans and calls entry 0 from
    the program startup glue). Emitted as a procedure the
    body is unreferenced and the smart linker drops it (in
    TPD1A2A the segment's only span, in TPD0BB0 the span plus
    the private body only it calls); as the section, the
    startup call and the tail placement regenerate.
    """
    unit = digiwarr_bundle["TPD1A2A.PAS"]
    assert "procedure P002F" not in unit
    assert unit.endswith("end.\n") or "end." in unit[-8:]
    assert "\nbegin\n" in unit
    unit = digiwarr_bundle["TPD19FF.PAS"]
    assert "procedure P010F" not in unit
    assert unit.rstrip().endswith("begin\nend.")
    unit = digiwarr_bundle["TPD0BB0.PAS"]
    assert "procedure P0B8F" not in unit
    assert "call near ptr P00DB" in unit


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


def test_digiwarr_data_base_pad(digiwarr_bundle):
    """DIGIWARR's record host declares the ds:0050h pad word.

    No emitted DIGIWARR source performs a live Read/Write
    (stdio transfers stay BASM helper calls), so TPC would
    link the synthetic record at ds:0050h, 2 bytes below
    every measured cell. The owner whose block opens at
    0052h re-renders with the pad (bundle MAP: all 221
    name-encoded cells land on their offsets). The host is
    0176 now that it decodes (0BB0 while parked).
    """
    unit = digiwarr_bundle["TPD0176.PAS"]
    assert "  P0050: Word;" in unit
    assert unit.index("P0050: Word;") < unit.index("F0052:")


def test_digiwarr_verbatim_wrappers_mark_init_entry(digiwarr_bundle):
    """Verbatim units mark their init public for TPU minting.

    A source-level init section would shift the OBJ segment
    (+16 hop), so the wrapper carries the marker the link
    ledger repoints the compiled TPU's entry 0 from; the
    traced init offsets (A398h, ADFEh) name exactly these
    publics. Decoded units carry a real init section
    instead of the marker (174C; 0176 now that it decodes,
    with an empty section for its empty init).
    """
    assert "{ tpdecomp init-entry: PADFE }" in digiwarr_bundle[
        "TPD0C6B.PAS"]
    for name in ("TPD174C.PAS", "TPD0176.PAS"):
        unit = digiwarr_bundle[name]
        assert "{ tpdecomp init-entry:" not in unit
        assert "\nbegin\n" in unit and unit.rstrip().endswith("end.")


def test_digiwarr_link_order_is_paragraph_order(digiwarr_bundle):
    """Units link in original paragraph order, Dos included.

    TPC emits the startup init calls in reverse link order,
    so segment order shows up byte-for-byte in the main
    program's glue. The misplaced window contains demoted
    Dos (no bundle source): its successor edge slides to
    TPD19FF, the previous sourced unit. 0176 decodes, so it
    leaves the trailing parked slot for its link slot
    (second) and hosts the cells 19FF names.
    """
    assert ("uses TPD1A34, TPD0176, TPD0BB0, TPD0C6B, TPD174C, "
            "TPD19FF, Dos, TPD1A2A;") in digiwarr_bundle[
                "DIGIWARR.PAS"]
    assert "uses TPD1A2A, Dos, TPD0176;" in digiwarr_bundle[
        "TPD19FF.PAS"]


def test_digiwarr_var_model_survives_odd_word_field(digiwarr_data,
                                                    digiwarr_analysis):
    """An odd-offset word access is a packed record field.

    DIGIWARR's main loads/stores a word at ds:04A7h (inside
    the Registers-shaped block at ds:0492h passed to Intr).
    TPC even-aligns standalone Word vars but packs record
    fields (probes/py/oddword_probe.py), so the odd access
    models as byte-run evidence: the var model stands, no
    Word cell claims the odd offset, and its bytes tile as
    byte content a later record carve can name.
    """
    from tpdecomp.reconstruct import _var_items
    _, split, _, _, relocs = digiwarr_analysis
    items = _var_items(digiwarr_data, split, relocs)
    assert items is not None
    assert not any(off == 0x4A7 and kind in ("word", "integer")
                   for kind, off, _ in items)
    covered = set()
    for _, off, size in items:
        covered.update(range(off, off + size))
    assert {0x4A6, 0x4A7, 0x4A8} <= covered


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


@pytest.mark.parametrize("name,needle", [
    ("BOMBKI.EXE", "WriteLn('NOSISZ ZE SOBA:');"),
    # The record pools through a dead statement since main
    # procedures render through the unit renderer.
    ("OTCHLAN.EXE", "if False then Write('****');"),
])
def test_large_executable_pre_entry_data_is_compiled_and_wrapped(
        name, needle, bombki_text, otchlan_text):
    text = bombki_text if name == "BOMBKI.EXE" else otchlan_text
    assert needle in text
    if name == "OTCHLAN.EXE":
        assert "0FFh" in text  # high byte encoded as numeric
    # TPC 7.0 rejects source lines over 127 chars (Error 11;
    # probe LL: 127 compiles, 128 does not); the unit renderer's
    # statements use the whole width (_STATEMENT_CAP), and the
    # pre-entry listing wraps at 120.
    for line in text.splitlines():
        assert len(line) <= 127, line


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
    assert "gv: array[0..1] of byte;" in text and "tc: array[0..3] of byte = (1,2,3,4);" in text


@pytest.mark.parametrize("sub,ver", VERS)
def test_unit_reconstruction_shape(sub, ver):
    text = reconstruct(fx(sub, "UNIT4.TPU"), "UNIT4.TPU")
    low = text.lower()
    assert "unit unit4;" in low and "procedure outer;" in low
    assert "procedure inner; forward;" in low                      # implementation-only routine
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
    """Bundle is the default: bare input and mixed modes fail loudly."""
    from tpdecomp.cli import main
    p = tmp_path / "x.exe"
    p.write_bytes(fx("tp70", "HELLO.EXE"))
    with pytest.raises(SystemExit):
        main([str(p)])
    with pytest.raises(SystemExit):
        main([str(p), "--only-main", "--project-dir",
              str(tmp_path / "bundle")])
    with pytest.raises(SystemExit):
        main([str(p), "-o", str(tmp_path / "x.pas")])
    assert main([str(p), "--only-main",
                 "-o", str(tmp_path / "x.pas")]) == 0
    assert (tmp_path / "x.pas").read_text().startswith("{ tpdecomp:")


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
def test_unit_span_census_reports_progress():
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
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    census: dict = {}
    reconstruct_bundle(data, "BOMBKI.EXE", census=census)
    assert census["TPD0F5D.PAS"][2] is None
    assert census["TPD0F5D.PAS"][0] == census["TPD0F5D.PAS"][1]
    assert census["TPD129D.PAS"][2] is None
    assert census["TPD129D.PAS"][0] == census["TPD129D.PAS"][1]
    other = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    census = {}
    reconstruct_bundle(other, "OTCHLAN.EXE", census=census)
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


def test_parked_wrappers_carry_audit_reconstruction():
    """The demand units compile; none stays OBJ-backed.

    13ED (15/15) compiles: its host edge rides the
    implementation section, so the pair builds (probe
    probes/py/hostcycle_probe.py). 0D57 (49/49) and 17C6
    (11/11) compile too: the guests' byte accesses name
    cells in the host's record, and the low string tables
    come from the shared low unit (TPDLOW) instead of a
    local absolute view.
    """
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    census: dict = {}
    bundle = reconstruct_bundle(data, "OTCHLAN.EXE", census=census)
    for name, converted, total in (("TPD0D57.PAS", 49, 49),
                                   ("TPD13ED.PAS", 15, 15),
                                   ("TPD17C6.PAS", 11, 11)):
        src = bundle[name]
        assert "Full reconstruction parked" not in src
        assert "Partial reconstruction" not in src
        assert census[name] == (converted, total, None)
    src = bundle["TPD13ED.PAS"]
    assert "procedure P16CF(A0: Byte;" in src
    assert "A22: Pointer" in src
    assert "A29: Pointer" in src
    # The host edge rides the implementation section: the
    # interface stays free of it, which keeps the uses graph
    # acyclic for the compiler.
    uses_lines = [line for line in src.splitlines()
                  if line.strip().lower().startswith("uses")]
    assert any("TPD0D57" in line for line in uses_lines)
    interface_end = src.index("\nimplementation")
    assert not any("TPD0D57" in line for line
                   in src[:interface_end].splitlines()
                   if line.strip().lower().startswith("uses"))
    assert "Partial reconstruction" not in bundle["TPD0CFB.PAS"]
    # The low tables live in the shared low unit, so no guest
    # spells them as a local absolute view any more.
    for name in ("TPD0D57.PAS", "TPD17C6.PAS"):
        assert "absolute $0000:" not in bundle[name]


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
    p = Path(__file__).parent / "BOMBKI.EXE"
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
    a complete unit TPC 7.01 accepts (verified via dosbox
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


def test_manual_far_renders_push_cs_plus_near_call(bombki_bundle):
    """Same-segment calls assemble near by site, never by callee.

    129D's manual-far sites (`push cs` plus a near call into
    the far `P44A6`) render as BASM `push cs` plus Pascal
    `P44A6;`: TPC encodes same-segment calls near (E8) by
    call-site form - the callee's far directive shapes only
    its own epilogue - so the original bytes reproduce
    exactly with no `db` workaround (a `db $0E` here would
    also blind the near-call row and cost Pascal lines).
    """
    pas = bombki_bundle["TPD129D.PAS"]
    assert "\n  P44A6;\n" in pas
    assert "db $0E" not in pas


def test_bundle_code_ratio_pins(bombki_bundle):
    """Per-unit decompiled/asm counts for the BOMBKI bundle.

    The main program is almost entirely BASM blocks; the
    source-emitted title unit is mostly Pascal; stubs carry no
    code at all. These pins move with conversion progress; asm
    also grows where far-goto feedback dissolves conversions no
    part can carry (each dissolved exit trades one Pascal line
    for its assembler bytes), and `_elide_begin_end` deletes
    single-statement begin-end blocks outright. Nested-`if` to `and`
    fusion drops Pascal lines only (each fusion removes the
    inner header/begin/end trio, metric carried so splits hold);
    label-sharing goto pairs fuse the same way, chunk-cond
    literals hoist without db copies (asm shrinks with the
    records), and checked statement pieces drop the regenerated
    `pop bp` line. The 872Eh or-of-ands compound if replaces a
    disjunct goto ladder with one multi-line header (its guard
    jumps and their asm blocks disappear), and the mixed far/near
    `and` heads (BOMBKI 29C1h/2A5Eh/7826h) fold their guard
    ladders the same way (probes MX1/MX2 in
    probes/py/vn_mxchain_probe.py), and the level-up body's two
    subtraction assignments render naturally (probes SB1/SB2/
    SB5/SB8 in probes/py/vn_subprobe.py), including the scaled
    difference in the body (probes WT1-WT3 in
    probes/py/vn_wordmul_probe.py), exit-targeted jumps
    read `Exit` (probes in probes/py/exit*_probe.py), the
    string heads folding their begin-end bodies into early exits,
    and single-statement bodies drop their begin-end block and
    the default `same-line` layout joins the statement onto its
    header ([output] elide_begin_end, probe COSTBEGIN - Pascal
    lines only). The main block is one inline statement part (the
    body merges under the measured body cap, see
    reconstruct._BODY_TARGET), so its counted lines include the
    whole body; the far-jump tails that must stay data keep their
    asm lines.
    """
    from tpdecomp.project import reconstruct_bundle
    from tpdecomp.reconstruct import code_ratio
    bundle = bombki_bundle
    # 2274/0 since the far repeat-or closes the
    # POL-ELF race loop (probe SRPFAR in
    # probes/py/strrepeat_probe.py); 2277/0 before,
    # when the far string-if inversion folded the 16
    # db transfers.
    assert code_ratio(bundle["BOMBKI.PAS"]) == (2274, 0)
    assert code_ratio(bundle["TPD0F5D.PAS"]) == (561, 0)
    # 2456 (was 2457): the 0263h gap models as implicit
    # alignment padding once the main string-if
    # inversions land (see test_typing_defaults...).
    assert code_ratio(bundle["TPD129D.PAS"]) == (2456, 0)
    assert code_ratio(bundle["TPD1BC4.PAS"]) == (71, 0)
    assert code_ratio(bundle["_TPD1C0F.PAS"]) == (24, 0)
    assert code_ratio(bundle["_TPD1C71.PAS"]) == (8, 0)


def test_detect_build_matches_sample_exes():
    bombki = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    assert stackcheck_offset(bombki) == 0x2CD
    assert shift_helper_form(bombki) == "7.01"
    assert detect_build(bombki) == "7.01"
    otchlan = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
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
    import dosbox
    import tpdecomp.toolchain as toolchain
    if dosbox.dosbox_cmd() is None:
        pytest.skip("DOSBox-X unavailable")
    fake = tmp_path / "tp70x"
    fake.mkdir()
    (fake / "TPC.EXE").write_bytes(b"tampered")
    monkeypatch.setenv("TP70_DIR", str(fake))
    monkeypatch.setattr(toolchain, "expected_hashes",
                        lambda: {str(fake / "TPC.EXE"): "0" * 64})
    with pytest.raises(ValueError, match="recorded SHA"):
        dosbox.compile_all("7.0", {"X": "program X;\nbegin\nend.\n"})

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
    assert pieces[1][0].is_comment
    assert "label in another asm statement" in pieces[1][0].text
    assert "".join(line.text for line in pieces[1][1:]) == "    db 74h, 00h"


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
    assert pieces[2][0].is_comment
    assert "label in another asm statement" in pieces[2][0].text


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
    # farther out) stays assembled: a bare swap would strand
    # Pascal inside assembler bytes.
    mid = [_Line("  asm", stmt=True),
           _Line("    nop", nbytes=1, stmt=True,
                 insn=Insn(19, b"\x90", "nop", "")),
           _Line("    call near ptr P0000", nbytes=3, stmt=True,
                 insn=call, span=(20, 23)),
           _Line("  end;", stmt=True)]
    pieces = [[same], mid]
    _convert_cross_chunk(pieces, {}, {}, {0: 0})
    assert pieces[1][2].text == "    call TPD_CODE_PREFIX_00"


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


@pytest.mark.parametrize("name", ["BOMBKI.EXE", "OTCHLAN.EXE"])
@pytest.mark.slow
def test_large_executable_chunk_procedures_fit_metric(name):
    data = (Path(__file__).parent / name).read_bytes()
    text = reconstruct(data, name)
    headers = {"BOMBKI.EXE": "procedure TPD_CODE_PREFIX_00;",
               "OTCHLAN.EXE":
                   "procedure TPD_CODE_PREFIX_00(const A0: string);"}
    assert headers[name] in text
    pre, body, _, _ = _asm_groups(data)
    assert pre
    for group in pre + body:
        assert _group_metric(group) < 32700


@pytest.mark.parametrize("name, markers, begin", [
    ("BOMBKI.EXE", 22, [3, 10, 19]),
    # 30 pieces since the recovered `ret N` spans cut their own
    # (see _param_cut_ends); the main body reaches four of them.
    ("OTCHLAN.EXE", 4, [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14,
                        16, 17, 18, 19, 20, 21, 22, 23, 24, 27, 28,
                        29]),
])
def test_body_calls_cover_pieces_and_begin_calls_the_rest(name, markers,
                                                          begin):
    """Every piece is referenced: a body call keeps it alive.

    TPC drops an unreferenced `assembler;` procedure (probe,
    keep_probe, docs/analysis-log.md 2026-10-04), while each extra
    `begin` call adds 3 bytes to the main block - enough of them
    push the paragraph after it out of alignment and change every
    bundled segment's relocated words. So a main-block call to a
    piece's entry is emitted as a real call, byte-neutral against
    the `db` form it replaces (see _piece_entries; the const run a
    piece leads with is skipped by a `+ Kh` offset), and `begin`
    only calls the pieces nothing else reaches.
    """
    data = (Path(__file__).parent / name).read_bytes()
    pre, body, _, _ = _asm_groups(data)
    called = {line.call_to for group in body for line in group
              if line.call_to is not None}
    # pieces are entered by their own code only: a marker there
    # would insert a call into the byte-exact pre-entry
    assert not [line.call_to for group in pre for line in group
                if line.call_to is not None]
    assert sum(1 for group in body for line in group
               if line.call_to is not None) == markers
    assert all(line.nbytes == 3 for group in body for line in group
               if line.call_to is not None)
    assert [i for i in range(len(pre)) if i not in called] == begin
    assert len(called | set(begin)) == len(pre)   # full coverage


@pytest.mark.slow
def test_far_names_name_system_calls():
    """System routine names are comments only (library render).

    reconstruct() alone, without the bundle's unit models: the names
    annotate far transfers and change no code.
    """
    from tpdecomp.tpu import SystemSymbols
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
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
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    pre, body, _, _ = R._asm_groups_once(data)
    assert pre and len(body) == 1
    calls.clear()
    monkeypatch.setattr(R, "_procedure_spans", lambda *a, **k: [])
    with pytest.raises(_BlockedByFarGoto):
        R._asm_groups_once(data)


def test_body_word_stores_become_pascal_statements(bombki_text, bombki_analysis):
    """BOMBKI body: numeric word stores convert, names and signs exact.

    Every body C7 06 site with a word-typed global becomes
    `Gxxxx := N;` (Integer targets render high-bit values
    negative); without var names nothing converts. Pre-entry
    stores convert in plain pieces the same way and in chunks
    through the merged trivial-shape family (item 4). Stores nested
    in committed chunk-`if` bodies also render - the chunk's
    straight-line check vetted the body, so plain shapes
    re-arm there (BOMBKI's ladder stores `G0062 := 10..16;`).
    Zero assignments (`xor ax, ax` plus store) add more
    numeric-valued lines; wider arithmetic carries variable
    right-hand sides and is pinned with its own family test.
    """
    import re
    from tpdecomp.reconstruct import _body_items
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, _, _, _ = bombki_analysis
    plain = _body_items(split, {}, None, None, None, None, None)
    assert not [line for line in plain if line.stmt]
    text = bombki_text
    # A same-line body join can move a store onto its header
    # (`... then Gxxxx := N;`), so match the statement wherever
    # it starts.
    found = re.findall(
        r"(?:^\s+|then |else |do |:\s*)(G[0-9A-F]+) := (.+);$",
        text, re.M)
    words = [(name, value) for name, value in found
             if re.fullmatch(r"-?\d+", value)]
    # 231 since the main procedures render through the unit renderer.
    assert len(words) == 231
    assert ("G01D6", "11") in words
    assert ("G017E", "-10") in words
    assert ("G0066", "500") in words
    assert ("G0062", "10") in words
    assert ("G0564", "'PAMIETAJ'") in found
    assert sum(1 for name, _ in words if name == "G01D6") == 91


def test_narrow_write_shapes_are_write_stmt_subset(bombki_analysis):
    """Stage 8 convergence: narrow scanners match a strict subset.

    Every writeln_call/write_mixed_call hit on the body is a
    write_stmt hit with identical length, groups, and
    writeln flag, so the main-body cascade runs one shared
    scan (units already do). Pre-entry keeps its own
    scanners until stage 11.
    """
    from tpdecomp.disasm import write_stmt
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, pre_relocs = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    body = split.body
    narrow = mixed = 0
    for n in range(len(body)):
        if body[n].reloc:
            continue
        got = writeln_call(body, n, helpers)
        if got is not None:
            narrow += 1
            file_off, literal, length = got
            shared = write_stmt(body, n, helpers)
            assert shared is not None and shared[3] == length
            assert tuple((g[0], g[2]) for g in shared[1]) == (("str", literal),)
            assert shared[2] is True
        got = write_mixed_call(body, n, helpers)
        if got is not None:
            mixed += 1
            file_off, long1, lit, long2, char, length = got
            shared = write_stmt(body, n, helpers)
            assert shared is not None and shared[3] == length
            assert tuple((g[0], g[2] if g[0] == "str" else g[1])
                         for g in shared[1]) == (
                             ("long", long1), ("str", lit),
                             ("long", long2), ("char", char))
            assert all(g[2] == 0 for g in shared[1] if g[0] == "long")
            assert shared[2] is False
    assert (narrow, mixed) == (230, 29)


def test_pre_entry_narrow_writes_are_write_stmt_subset(bombki_analysis):
    """Stage 11: pre-entry narrow shapes match the shared grammar.

    The pre-entry scan/commit core stays backend-specific
    (gaps plus literal records and hoisting are its layout),
    but its narrow scanners recognize nothing the shared
    write_stmt grammar does not cover, so future pattern
    work meets one shape catalog, not three dialects.
    """
    from tpdecomp.disasm import write_stmt
    from tpdecomp.reconstruct import _pre_entry_segments
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, pre_relocs = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    segments, gaps, code_insns = _pre_entry_segments(split.pre_entry,
                                                     pre_relocs)
    narrow = mixed = missed = 0
    for start, insns in sorted(code_insns.items()):
        if gaps[start][1] != "code":
            continue
        for n in range(len(insns)):
            got = writeln_call(insns, n, helpers)
            if got is not None:
                narrow += 1
                shared = write_stmt(insns, n, helpers)
                if shared is None or shared[3] != got[2]:
                    missed += 1
            got = write_mixed_call(insns, n, helpers)
            if got is not None:
                mixed += 1
                shared = write_stmt(insns, n, helpers)
                if shared is None or shared[3] != got[5]:
                    missed += 1
    assert (narrow, mixed, missed) == (230, 16, 0)


def _pre_entry_unit_scan(data, analysis):
    """The pseudo-unit pre-entry scan, driven exactly as the
    gated bundle driver drives it (relocation-delimited
    code_units, main-body literals protected from bridge
    ownership).  Returns the PreEntryScan."""
    _, split, system_seg, _, relocs = analysis
    mz = parse_mz(data)
    bounds = dict(mz.relocation_segment_ranges())
    referenced = set()
    for segment, offset in mz.relocs:
        site = segment * 16 + offset
        if site + 2 <= len(mz.image):
            target = mz.word(site)
            if site >= 3 and mz.image[site - 3] == 0x9A:
                referenced.add(target)
            elif target > mz.cs:
                referenced.add(target)
    code_units = {}
    for start_para, _ in bounds.items():
        if start_para == mz.cs or start_para not in referenced:
            continue
        code_units[start_para] = (f"TPD{start_para:04X}",
                                  f"TPDR{start_para:04X}")
    var_items = _var_items(data, split, relocs)
    var_names = _var_name_map(var_items, None)
    var_names.update({offset: name for offset, name
                      in _byte_cell_names(var_items).items()
                      if offset not in var_names})
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    return scan_pre_entry_spans(
        split.pre_entry, relocs, helpers, var_names,
        _byte_arrays(var_items, ""), system_seg, split.body,
        code_units=code_units,
        unit_entries={para: {} for para in code_units},
        protected_literals=_direct_references(split.body))


@pytest.mark.parametrize("name,hinted,converted,rejected", [
    # Since the bridge runs the unit path's own per-span conversion
    # (convert_span: frame books, soft-abort retry) and spans pool
    # their literal runs through dead statements (_run_pool_lines).
    ("BOMBKI.EXE", 19,
     [0x073C, 0x16EF, 0x1C2A, 0x2396, 0x2BA1, 0x36F4, 0x39BE, 0x3E8E,
      0x43A5, 0x4ADD, 0x4F53, 0x51C3, 0x548A, 0x571E, 0x5923, 0x5C36,
      0x68BC, 0x7D80, 0x872E],
     set()),
    # Whole-shell conversion (near frames rebuilt from header and
    # locals, probes/py/nearframe_probe.py) adds the spans whose only
    # shapes needed their locals named. Protected runs whose live
    # statements cover the run re-pool it natively (OTCHLAN 13E0,
    # BOMBKI 073C), so no span declines on ownership anymore.
    ("OTCHLAN.EXE", 39,
     [0x0005, 0x00B1, 0x013A, 0x0399, 0x04E2, 0x095B, 0x0A41, 0x130D,
      0x13E0, 0x14DE, 0x1AD5, 0x2440, 0x288C, 0x30E2, 0x3255, 0x35D2,
      0x389D, 0x396E, 0x3D40, 0x3EED, 0x40B0, 0x486F, 0x4919, 0x4CBD,
      0x6B23, 0x76D7, 0x7A33, 0x7D85, 0x7E85, 0x7F44, 0x8172, 0x899E,
      0x8BBA, 0x8DE0, 0x9029, 0x92BA, 0x9537, 0x9B08, 0xA803],
     set()),
])
def test_pre_entry_unit_scan_pins(name, hinted, converted,
                                  rejected, bombki_analysis,
                                  otchlan_analysis):
    """Pseudo-unit scan coverage of the pre-entry region.

    The unit scanner/renderer, run over a near-procedure
    view of the pre-entry region (the experimental bridge
    behind TPDECOMP_MAIN_PROCS_AS_UNITS): entry hints are direct
    near calls into framed spans; ten of BOMBKI's fourteen
    converted spans are already plain-converted by the main
    path through the same shared recognizers. OTCHLAN's 21
    ret-N spans admit through shared parameter recovery
    (recover_pre_entry_params) and meet the same shape path
    as plain spans - 15 decline in shapes, 5 on run tiling,
    1 with no native shape; the OTCHLAN-RTL WriteLn/io_check
    fingerprints convert parameterized 2440 (Integer) plus
    plain 396E alongside [0x095B, 0x3EED], the param-copy drop converts 0x4919 (its value-string param copies via the V1/V2 prologue, so its WriteLn renders the parameter), while applied
    output still gates on splice headers (see
    _splice_applied). Pins the experiment's Step 2/3
    measurement.
    """
    data = (Path(__file__).parent / name).read_bytes()
    analysis = (bombki_analysis if name == "BOMBKI.EXE"
                else otchlan_analysis)
    scan = _pre_entry_unit_scan(data, analysis)
    assert len(scan.entries) == hinted
    assert [span.start for span in scan.spans] == converted
    tally = {}
    for _, reason in scan.rejected:
        tally[reason] = tally.get(reason, 0) + 1
    assert set(tally.items()) == rejected
    assert len(scan.rejected) == hinted - len(converted)


def _splice_applied(data, analysis):
    """The pseudo-unit splice's applied set, driven exactly as the
    gated bundle driver drives it: the flag-off pieces (post-plain,
    pre-splice) supply the wrapper groups and their entry map, the
    scan supplies the candidates, and _splice_pre_entry_unit_spans
    returns the span starts it rewrote.  Plain spans keep no entry
    once _mark_plain dropped their frames, but the splice declines
    them anyway (their epilogue is gone), so the post-plain entry
    map yields the same applied set as the driver's pre-plain one.
    """
    _, split, system_seg, _, relocs = analysis
    mz = parse_mz(data)
    bounds = dict(mz.relocation_segment_ranges())
    referenced = set()
    for segment, offset in mz.relocs:
        site = segment * 16 + offset
        if site + 2 <= len(mz.image):
            target = mz.word(site)
            if site >= 3 and mz.image[site - 3] == 0x9A:
                referenced.add(target)
            elif target > mz.cs:
                referenced.add(target)
    code_units = {}
    for start_para, _ in bounds.items():
        if start_para == mz.cs or start_para not in referenced:
            continue
        code_units[start_para] = (f"TPD{start_para:04X}",
                                      f"TPDR{start_para:04X}")
    var_items = _var_items(data, split, relocs)
    var_names = _var_name_map(var_items, None)
    var_names.update({offset: name for offset, name
                      in _byte_cell_names(var_items).items()
                      if offset not in var_names})
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    # The flag-off pieces: the main-only rows alone.
    saved = os.environ.get("TPDECOMP_MAIN_PROCS_AS_UNITS")
    os.environ["TPDECOMP_MAIN_PROCS_AS_UNITS"] = "0"
    try:
        pre_groups, _, _, _ = _asm_groups(
            data, code_units, None, var_names, None, None, None,
            _byte_arrays(var_items, ""))
    finally:
        if saved is None:
            os.environ.pop("TPDECOMP_MAIN_PROCS_AS_UNITS", None)
        else:
            os.environ["TPDECOMP_MAIN_PROCS_AS_UNITS"] = saved
    entries, _ = _piece_entries(pre_groups)
    scan = scan_pre_entry_spans(
        split.pre_entry, relocs, helpers, var_names,
        _byte_arrays(var_items, ""), system_seg, split.body,
        code_units=code_units,
        unit_entries={para: {} for para in code_units},
        protected_literals=_direct_references(split.body))
    applied, _, _ = _splice_pre_entry_unit_spans(
        split.pre_entry, pre_groups, entries, scan.spans)
    return applied


@pytest.mark.slow
def test_bundle_resolves_p_calls():
    """End-to-end P-call resolution through the bundle driver.

    396E's `P30E2` sites resolve into piece calls (see
    test_splice_resolves_p_calls_into_tpd_piece_calls): no
    `P30E2(` reference survives. 30E2's span is spliced whole
    (PREFIX_0D), so its six callers name the Boolean procedure
    directly and no `+ 31h` offset survives. Slow: full
    reconstruct_bundle without linking.
    """
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    bundle = reconstruct_bundle(data, "OTCHLAN.EXE")
    text = bundle["OTCHLAN.PAS"]
    text = text.decode("latin1") if isinstance(text, bytes) else text
    assert "P30E2(" not in text
    assert not re.findall(
        r"call TPD_CODE_PREFIX_[0-9A-F]{2} \+ 31h", text)
    assert "procedure TPD_CODE_PREFIX_0D(A0: Boolean);" in text
    assert len(re.findall(r"TPD_CODE_PREFIX_0D\(", text)) >= 6

def test_pre_entry_splice_applies_boundary_relaxed_spans(
        bombki_analysis):
    """The splice boundary check tolerates a folded run head.

    BOMBKI's 16EF and 5C36 both have their literal-run head
    already consumed by the main path's own statements (16EF's
    WriteLn eats records 1406-144F; 5C36's piece starts at
    5B37 against run start 5A8D), so an exact-ownership check
    declined them.  Rejecting only a piece that starts before
    its run lets both through alongside the zero-record 1C2A
    and 43A5.  Whole-shell spans whose head frame the default
    route dropped (55 89 E5) resolve through the piece starting
    up to three bytes past the span entry, so 39BE 3E8E 4ADD
    4F53 51C3 548A 571E 5923 and 68BC splice too, and the
    owned-run negotiation admits 073C once its live
    statements cover the protected run.  All link
    byte-safe through the bundle gate (BOMBKI byte-perfect);
    this pins the applied set, the gate pins the bytes."""
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    # The convergence ratchet (_splice_cost) admits a span only
    # when the unit renderer leaves no more raw System calls or BASM
    # than the default route's lines.
    assert _splice_applied(data, bombki_analysis) == {
        0x073C, 0x16EF, 0x1C2A, 0x2396, 0x2BA1, 0x39BE, 0x3E8E,
        0x43A5, 0x4ADD, 0x4F53, 0x51C3, 0x548A, 0x571E, 0x5923,
        0x5C36, 0x68BC, 0x7D80, 0x872E}


def test_writeln_call_shape_recognised(bombki_analysis):
    """`WriteLn(Text, 'literal')` sites: 230 in BOMBKI, 28 bytes each.

    The shape is the argument sequence plus three far calls identified
    by helper fingerprint (WriteStr, WriteLn terminator, IOResult), so
    the offsets moving per program does not matter. Every site's
    literal must name a string record of the same pre-entry run for
    the piece to convert (that is TPC's literal hoisting).
    """
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, pre_relocs = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    segments, gaps, code_insns = _pre_entry_segments(split.pre_entry,
                                                    pre_relocs)
    records = {s for kind, s, _, _ in segments if kind == "string"}
    sites = []
    for start, insns in sorted(code_insns.items()):
        if gaps[start][1] != "code":
            continue
        for n in range(len(insns)):
            got = writeln_call(insns, n, helpers)
            if got is not None:
                sites.append((insns[n].addr,) + got)
    assert len(sites) == 230
    assert {site[3] for site in sites} == {28}
    assert sum(1 for site in sites if site[2] in records) == 230
    assert all(site[1] <= 0x800 for site in sites)      # data-segment file
    # Piece 0Bh: six sites, one literal, the run's only record.
    piece = [(addr, file_off, lit) for addr, file_off, lit, _ in sites
             if 0x51C3 <= addr < 0x534B]
    assert piece == [(addr, 0x7A2, 0x5186) for addr in
                     (0x51E3, 0x5220, 0x525D, 0x529A, 0x52DE, 0x5322)]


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


def test_write_stmt_general_shapes(bombki_analysis):
    """Compositional Write/WriteLn over argument lists of any length.

    The game links arities from one bare long to a twelve-argument
    monster; per-arity recognizers cannot cover them. `write_stmt`
    parses file setup, value groups (string literal/variable, long
    variable/computed, char immediate), and the closer-or-terminator
    tail in one forward pass. Probes W5 (long/char arms), W678
    (bare long, true string pair, string variable), and W0
    (length-1 literal is a char) prove each group kind; the
    combinations reuse the same codegen additively.
    """
    from tpdecomp.disasm import write_stmt, writeln_call, write_mixed_call
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, _ = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    body = list(split.body)
    sites = []
    for n in range(len(body)):
        got = write_stmt(body, n, helpers)
        if got is not None:
            sites.append((body[n].addr,) + got)
    # Old recognizers are exact subsets: same addresses, same lengths.
    old_singles = {body[n].addr
                   for n in range(len(body))
                   if writeln_call(body, n, helpers) is not None}
    new_singles = {addr for addr, _, groups, ln, length in sites
                   if tuple(g[0] for g in groups) == ("str",) and ln}
    assert new_singles == old_singles
    assert len(new_singles) == 230
    assert {length for addr, _, _, _, length in sites
            if addr in new_singles} == {28}
    old_mixed = {body[n].addr
                 for n in range(len(body))
                 if write_mixed_call(body, n, helpers) is not None}
    new_mixed = {addr for addr, _, groups, ln, length in sites
                 if tuple(g[0] for g in groups) == ("long", "str", "long", "char")
                 and not ln}
    assert new_mixed == old_mixed
    assert len(new_mixed) == 29
    # A bare terminator (no value group) is the file setup
    # followed directly by the tail: `WriteLn(T)` and the
    # implicit `WriteLn;` compile identically (probe WB in
    # probes/py/writebare_probe.py).
    noargs = list(disassemble(bytes.fromhex("bfa2071e57")
                              + bytes.fromhex("9add05711c9a9102711c"), 0, set()))
    assert write_stmt(noargs, 0, helpers) == (0x7A2, (), True, 15)
    # Unsigned word and byte groups: zero-extension through
    # `xor dx, dx` into the long core (probes W9/WB in
    # probes/py/writebare_probe.py).
    shapes = {0x9EC: HelperShape("text_write_long", 8, True, ""),
              0x840: HelperShape("text_writeln", 4, True, ""),
              0x4F4: HelperShape("io_check", 0, False, "")}
    word = list(disassemble(
        bytes.fromhex("bf025a1e57") + bytes.fromhex("a18458")
        + bytes.fromhex("31d2525031c050")
        + bytes.fromhex("9aec0900009a400800009af4040000"), 0, set()))
    assert write_stmt(word, 0, shapes) == (
        0x5A02, (("wordlong", 0x5884, 0),), True, 30)
    byte = list(disassemble(
        bytes.fromhex("bf025a1e57") + bytes.fromhex("a0d800")
        + bytes.fromhex("30e431d2525031c050")
        + bytes.fromhex("9aec0900009a400800009af4040000"), 0, set()))
    assert write_stmt(byte, 0, shapes) == (
        0x5A02, (("bytelong", "global", 0xD8, 0),), True, 32)
    # Rejected: a relocated setup word is not the plain sequence.
    moved = list(disassemble(bytes.fromhex("bfa2071e57bf00000e5731c050")
                             + bytes.fromhex("9a0107711c9add05711c9a9102711c"),
                             0, {0}))
    assert write_stmt(moved, 0, helpers) is None
    # Rejected: closer where the Ln tail belongs and vice versa.
    shapes = {0x701: HelperShape("text_write_str", 6, True, ""),
              0x5DD: HelperShape("text_writeln", 4, True, ""),
              0x5FE: HelperShape("text_write_close", 4, True, ""),
              0x291: HelperShape("io_check", 0, False, "")}
    call = lambda off: b"\x9a" + off.to_bytes(2, "little") + b"\x71\x1c"  # noqa: E731
    base = bytes.fromhex("bfa2071e57bf00000e5731c050")
    # A single string with the closer tail is a valid Write (non-Ln).
    assert write_stmt(list(disassemble(base + call(0x701) + call(0x5FE)
                                       + call(0x291), 0, set())),
                      0, shapes) == (0x7A2, (("str", "cs", 0),), False, 28)
    assert write_stmt(list(disassemble(base + call(0x701) + call(0x5DD)
                                       + call(0x291), 0, set())),
                      0, shapes) == (0x7A2, (("str", "cs", 0),), True, 28)
    # Truncated tails (missing IOResult) match nothing.
    assert write_stmt(list(disassemble(base + call(0x701) + call(0x5DD),
                                       0, set())), 0, shapes) is None
    assert write_stmt(list(disassemble(base + call(0x701) + call(0x5FE),
                                       0, set())), 0, shapes) is None


def test_write_stmt_width_and_computed_shapes(bombki_analysis):
    """Explicit widths and Integer-arithmetic long values.

    Probes WWIDE (probes/py/wwide_probe.py) prove each shape:
    `Write(f, I:10)` keeps `mov ax, imm16` for the width,
    `A - B` is mov/sub, `(A - B) * N` adds `mov dx, N ; mul
    dx` under the same `cdq` tail, and `A * 2` is `shl ax, 1`.
    Unprobed spellings (`shl ax, 2`, register subtractands)
    fall back to the opaque long* form. BOMBKI carries all
    four probed shapes live (one sub, one mul, one shl, one
    const-sub); BOMBKI's `cbw` byte sites convert through the
    ShortInt-cast spelling (probe CBWCAST).
    """
    from tpdecomp.disasm import write_stmt
    from tpdecomp.helpers import HelperShape
    shapes = {0x789: HelperShape("text_write_long", 6, True, ""),
              0x5DD: HelperShape("text_writeln", 4, True, ""),
              0x5FE: HelperShape("text_write_close", 4, True, ""),
              0x291: HelperShape("io_check", 0, False, ""),
              0x7BD: HelperShape("long_mul", 0, False, ""),
              0xBE4: HelperShape("random_limit", 2, False, "")}
    call = lambda off: b"\x9a" + off.to_bytes(2, "little") + b"\x71\x1c"  # noqa: E731
    setup = bytes.fromhex("bfa2071e57")
    tail = call(0x789) + call(0x5FE) + call(0x291)

    def run(hexs):
        insns = list(disassemble(setup + bytes.fromhex(hexs) + tail,
                                 0, set()))
        return write_stmt(insns, 0, shapes)

    # Explicit width flows through; default stays zero.
    assert run("a11a02" "995250" "b80a0050")[1] == \
        (("long", 0x21A, 10),)
    assert run("a11a02" "995250" "31c050")[1] == (("long", 0x21A, 0),)
    # Sub with each probed operand side; register form falls back.
    assert run("a18201" "2b066200" "99525031c050")[1] == \
        (("sub", ("mem", 0x182), ("mem", 0x62), 0),)
    assert run("b81900" "2b069001" "99525031c050")[1] == \
        (("sub", ("imm", 0x19), ("mem", 0x190), 0),)
    assert run("a18201" "2bc8" "99525031c050")[1][0][0] == "long*"
    # Mul wraps the sub pair; shl is times-two only.
    assert run("a18201" "2b066200" "ba0a00f7e2" "99525031c050")[1] == \
        (("mul", ("mem", 0x182), ("mem", 0x62), 10, 0),)
    assert run("a18c01" "d1e0" "99525031c050")[1] == \
        (("shl", 0x18C, 0),)
    assert run("a18c01" "c1e002" "99525031c050")[1][0][0] == "long*"
    # Additive values (probe WWIDE2): mem-plus-mem, immediates in
    # TPC's own encoding (ax-reg adds/subs take imm16 on both
    # toolchains), times-four, plus-two, and the add-then-shift combo.
    assert run("a19c01" "03069c01" "99525031c050")[1] == \
        (("add", ("mem", 0x19C), ("mem", 0x19C), 0),)
    assert run("a15201" "83c00c" "99525031c050")[1] == \
        (("add", ("mem", 0x152), ("imm", 12), 0),)
    assert run("a15201" "2d9600" "99525031c050")[1] == \
        (("sub", ("mem", 0x152), ("imm", 150), 0),)
    assert run("a18e01" "83e818" "99525031c050")[1] == \
        (("sub", ("mem", 0x18E), ("imm", 24), 0),)
    assert run("a1ac01" "d1e0d1e0" "99525031c050")[1] == \
        (("shl4", 0x1AC, 0),)
    assert run("a18c01" "4040" "99525031c050")[1] == \
        (("inc2", 0x18C, 0),)
    assert run("a19c01" "050028" "d1e0d1e0" "99525031c050")[1] == \
        (("add4", ("mem", 0x19C), ("imm", 0x2800), 0),)
    # Small-value imm16 forms parse (both toolchains emit
    # imm16 for ax-reg adds/subs: probes ADDENC and the WWIDE2
    # rerun refute the older imm8-only reading).
    assert run("a19001" "050c00" "99525031c050")[1] == \
        (("add", ("mem", 0x190), ("imm", 12), 0),)
    assert run("a18e01" "2d1800" "99525031c050")[1] == \
        (("sub", ("mem", 0x18E), ("imm", 24), 0),)
    # Div-1 folding, long-mul, and random-minus values (probes
    # MULHUNT/LONGMUL/MONSTR): the fold keeps a vestigial cwd,
    # Integer-times-LongInt calls its core, Random-minus threads
    # the call interior with set-bit forms.
    assert run("b80a00" "f7267000" "99525031c050")[1] == \
        (("div1", ("imm", 10), ("mem", 0x70), 0),)
    assert run("a18c01" "99" "8b0e1a02" "8b1e1c02" "9abd07711c"
               "5250" "31c050")[1] == \
        (("lmul", 0x18C, 0x21A, 0),)
    assert run("a17000" "d1e0" "50" "9ae40b711c"
               "31d2" "8bc8" "8bda" "b81400" "f7267000" "99"
               "2bc1" "1bd3" "5250" "31c050")[1] == \
        (("randsub", 0x70, 20, 0),)
    # Live BOMBKI sites hit with identical structure.
    from tpdecomp.mz import parse_mz
    from tpdecomp.helpers import shape_offsets
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, _ = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    body = list(split.body)
    by_addr = {}
    for n in range(len(body)):
        got = write_stmt(body, n, helpers)
        if got is not None:
            by_addr[body[n].addr] = got[1]
    assert [g[0] for g in by_addr[0xB102]] == ["str", "sub", "str"]
    assert [g[0] for g in by_addr[0xB13D]] == ["str", "mul", "str"]
    assert [g[0] for g in by_addr[0xCE50]] == ["str", "sub", "char"]
    assert [g[0] for g in by_addr[0xF03E]] == ["str", "shl", "str"]


def test_body_computed_writes_render_expressions(bombki_bundle):
    """The four computed statements spell their arithmetic.

    Each renders the WWIDE-probed spelling (sub, mul with the
    cdq quirk, shl times-two, const-minus-variable) against
    Integer variables, so the 20 raw helper lines drop while
    the bundle gate holds the bytes.
    """
    bundle = bombki_bundle
    main = bundle["BOMBKI.PAS"]
    assert "G0182 - G0062, ' ZA DUZO" in main
    assert "(G0182 - G0062) * 10, '% ENERGI" in main
    assert "25 - G0190" in main
    assert "G018C * 2" in main


def test_str_const_assign_shape_recognised(bombki_bundle, bombki_analysis):
    """`S := 'literal'` sites: 2 in BOMBKI, 19 bytes each.

    The shape is the (literal, variable, maxlen) argument sequence plus
    one far call identified by helper fingerprint (bounded string
    copy), so the offset moving per program does not matter. Probe
    ASGSTR proves the skeleton; probe MIXU proves the assign literal
    hoists in first-use order with WriteLn literals. Both BOMBKI sites
    target the known string variable at ds:0564h.
    """
    shape = [Insn(0, bytes.fromhex("bfeb36"), "mov", "di, 0x36eb"),
             Insn(3, b"\x0e", "push", "cs"),
             Insn(4, b"\x57", "push", "di"),
             Insn(5, bytes.fromhex("bf6405"), "mov", "di, 0x564"),
             Insn(8, b"\x1e", "push", "ds"),
             Insn(9, b"\x57", "push", "di"),
             Insn(10, bytes.fromhex("b8ff00"), "mov", "ax, 0xff"),
             Insn(13, b"\x50", "push", "ax"),
             Insn(14, b"\x9a" + (0x900).to_bytes(2, "little") + b"\x71\x1c",
                  "lcall", "0x1c71, 0x900", reloc=True,
                  far_call=(0x1C71, 0x900))]
    helpers = {0x900: HelperShape("str_insert", 0, False, "")}
    assert str_const_assign(shape, 0, helpers) == (0x0564, 0x36EB, 0xFF, 19)
    # A non-FF maxlen reports back for the callers to decline (probe
    # MAXLEN: a sized destination or an Insert through another core).
    narrow = list(shape)
    narrow[6] = Insn(10, bytes.fromhex("b86400"), "mov", "ax, 0x64")
    assert str_const_assign(narrow, 0, helpers) == (0x0564, 0x36EB, 0x64, 19)
    # No helper at all, and a wrong helper: not a call site.
    assert str_const_assign(shape, 0, {}) is None
    wrong = {0x900: HelperShape("text_writeln", 0, False, "")}
    assert str_const_assign(shape, 0, wrong) is None
    # Truncated run, and a shifted window.
    assert str_const_assign(shape[:-1], 0, helpers) is None
    assert str_const_assign(shape, 1, helpers) is None
    # A relocated argument instruction is not the plain sequence.
    moved = list(shape)
    moved[3] = Insn(5, bytes.fromhex("bf6405"), "mov", "di, 0x564",
                    reloc=True)
    assert str_const_assign(moved, 0, helpers) is None
    # BOMBKI-anchored: both sites name string records into G0564.
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, pre_relocs = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    real_helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    segments, gaps, code_insns = _pre_entry_segments(split.pre_entry,
                                                    pre_relocs)
    records = {s for kind, s, _, _ in segments if kind == "string"}
    sites = []
    for start, insns in sorted(code_insns.items()):
        if gaps[start][1] != "code":
            continue
        for n in range(len(insns)):
            got = str_const_assign(insns, n, real_helpers)
            if got is not None:
                sites.append((insns[n].addr,) + got)
    assert sites == [(0x2BAB, 0x0564, 0x2B75, 0xFF, 19),
                     (0x381F, 0x0564, 0x36EB, 0xFF, 19)]
    assert all(lit in records for _, _, lit, _, _ in sites)
    # The bundle declares the cell in the unit that owns it.
    assert "  G0564: string; { ds:0564h }" in bombki_bundle["TPD129D.PAS"]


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


def test_ptr_str_assign_through_pointer():
    """`P^.F := 'literal'`: literal arm plus far destination.

    Probes N1/N3/Q1 in probes/py/les3_probe.py and
    probes/py/nfull_dump.py: the Insert-assign with the
    destination arriving via `les` (`push es` instead of
    `push ds`). OTCHLAN-anchored: 0D57's four record-field
    assigns name pointers 0x304C/0x3050 with unanimous
    capacities (string[8] at 0, string[28] at 9).
    """
    helpers = {0x716: HelperShape("str_insert", 0, False, "")}
    shape = [Insn(0, bytes.fromhex("bf0000"), "mov", "di, 0"),
             Insn(3, b"\x0e", "push", "cs"),
             Insn(4, b"\x57", "push", "di"),
             Insn(5, bytes.fromhex("c43e5000"), "les", "di, [0x50]"),
             Insn(9, bytes.fromhex("81c70100"), "add", "di, 1"),
             Insn(13, b"\x06", "push", "es"),
             Insn(14, b"\x57", "push", "di"),
             Insn(15, bytes.fromhex("b81c00"), "mov", "ax, 0x1c"),
             Insn(18, b"\x50", "push", "ax"),
             Insn(19, b"\x9a\x16\x07\x07\x00", "lcall", "7, 0x716",
                  reloc=True, far_call=(7, 0x716))]
    assert ptr_str_assign(shape, 0, helpers) == (0x50, 1, 0, 0x1C, 24)
    assert ptr_str_assign(shape, 1, helpers) is None
    assert ptr_str_assign(shape[:-1], 0, helpers) is None
    assert ptr_str_assign(shape, 0, {}) is None
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    from tpdecomp.segments import analyse_unit
    analysis = analyse_unit(data, 0xD57)
    mz = parse_mz(data)
    base = 0xD57 * 16
    seg = bytes(mz.image[base:base + analysis.size])
    bounds = dict(mz.relocation_segment_ranges())
    real_helpers = shape_offsets(mz.image[0x1BAE * 16:bounds[0x1BAE] * 16])
    insns = disassemble(seg[0x15F:0x535], 0x15F, set())
    by_addr = {ins.addr: n for n, ins in enumerate(insns)}
    assert ptr_str_assign(insns, by_addr[0x321],
                          real_helpers) == (0x304C, 9, 0xD3, 28, 24)
    assert ptr_str_assign(insns, by_addr[0x339],
                          real_helpers) == (0x304C, 0, 0xDA, 8, 20)
    assert ptr_str_assign(insns, by_addr[0x34D],
                          real_helpers) == (0x3050, 9, 0xE1, 28, 24)
    assert ptr_str_assign(insns, by_addr[0x365],
                          real_helpers) == (0x3050, 0, 0xE5, 8, 20)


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


def test_pointer_layouts_and_string_caps_0d57():
    """0D57's pointer and capacity evidence is unanimous.

    Twelve pointers evidence through absolute `les` loads;
    every access agrees (string[8] at field 0, string[28] at
    9 - the four game assigns); string capacities evidence
    from bounded-copy destinations (0x16E2 at 100, a block
    of string[100] config siblings).
    """
    from tpdecomp.reconstruct import analyse
    from tpdecomp.unit_reconstruct import (sweep_pointer_fields,
                                           sweep_string_capacities)
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    art, split, _, _, _ = analyse(data)
    layouts = sweep_pointer_fields(data, [0xD57], list(split.body))
    assert layouts[0x304C] == {0: ("string", 8), 9: ("string", 28)}
    assert layouts[0x3050] == {0: ("string", 8), 9: ("string", 28)}
    caps = sweep_string_capacities(data, [0xD57], list(split.body))
    assert caps[0x16E2] == 100
    assert caps[0x174A] == 100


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


def test_lea_str_arm_and_assign_shapes():
    """Frame-tier string arms and assigns (game 0D57/13ED sites).

    `lea di, [bp-D]` plus `push ss` plus `push di` addresses
    a frame string; two arms plus maxlen plus the
    bounded-copy call assign through it (game sites
    0D57:14C6/1840, 13ED:2C2A - the first arm reads as the
    source, the second as the destination, probe T2 in
    probes/py/strstmt_probe.py for the order).
    """
    arm = [Insn(0, bytes.fromhex("8dbe00ff"), "lea",
                "di, [bp - 0x100]"),
           Insn(4, b"\x16", "push", "ss"),
           Insn(5, b"\x57", "push", "di")]
    assert lea_str_arm(arm, 0) == (0x100, 6)
    assert lea_str_arm(arm, 1) is None
    helpers = {0xA84: HelperShape("str_insert", 0, False, "")}
    shape = [Insn(0, bytes.fromhex("bf0000"), "mov", "di, 0"),
             Insn(3, b"\x0e", "push", "cs"),
             Insn(4, b"\x57", "push", "di")] + arm + [
             Insn(12, bytes.fromhex("b8ff00"), "mov", "ax, 0xff"),
             Insn(15, b"\x50", "push", "ax"),
             Insn(16, b"\x9a\x84\x0a\xae\x1b", "lcall",
                  "0x1bae, 0xa84", reloc=True,
                  far_call=(0x1BAE, 0xA84))]
    assert lea_str_assign(shape, 0, helpers) == (
        "lit", 0, "lea", 0x100, 0xFF, 20)
    assert lea_str_assign(shape, 1, helpers) is None
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    from tpdecomp.segments import analyse_unit
    analysis = analyse_unit(data, 0xD57)
    mz = parse_mz(data)
    base = 0xD57 * 16
    seg = bytes(mz.image[base:base + analysis.size])
    bounds = dict(mz.relocation_segment_ranges())
    real_helpers = shape_offsets(mz.image[0x1BAE * 16:bounds[0x1BAE] * 16])
    spans = {s: disassemble(seg[s:e], s, set())
             for s, e in analysis.spans}
    start = next(s for s in spans if 0x14C6 in
                 {i.addr for i in spans[s]})
    flat = spans[start]
    at = {i.addr: n for n, i in enumerate(flat)}
    assert lea_str_assign(flat, at[0x14C6], real_helpers) == (
        "lit", 5204, "lea", 768, 0xFF, 20)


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


def test_param_copy_sequence_drops():
    """Value-string param copies (probes V1/V2/V9/W9, game 13ED:365B).

    `lea` plus `lds` plus the length-first block move drops
    - TPC regenerates it from the parameter declaration -
    naming (param offset, temp depth) for temp references.
    Temp slots pack in parameter order with true sizes, so
    unaligned depths name their quotient slot (game
    13ED:365B copies to 0x102/0x202). A `string[N]` copy
    clamps the length first (probe STRCAP); the clamp value
    must match on both sides or the shape declines. The
    reloc veto covers only the matched variant's own
    instructions: a relocated body instruction trailing an
    open copy (game 0BB0 P0771's last copy before a far
    call) still matches, while one inside the copy declines.
    """
    seq = [Insn(0, bytes.fromhex("8dbe00ff"), "lea",
                "di, [bp - 0x100]"),
           Insn(4, bytes.fromhex("c5760e"), "lds",
                "si, [bp + 0xe]"),
           Insn(7, b"\xac", "lodsb", "al"),
           Insn(8, b"\xaa", "stosb", "al"),
           Insn(9, b"\x91", "xchg", "cx, ax"),
           Insn(10, b"\x30\xed", "xor", "ch, ch"),
           Insn(12, b"\xf3\xa4", "rep movsb", "")]
    assert param_copy_sequence(seq, 0) == (14, 0x100, 14, 7, None)
    assert param_copy_sequence(seq, 1) is None
    shifted = [Insn(0, bytes.fromhex("8dbefefe"), "lea",
                    "di, [bp - 0x102]")] + seq[1:]
    assert param_copy_sequence(shifted, 0) == (14, 0x102, 14, 7, None)
    clamped = [Insn(0, bytes.fromhex("8d7ef2"), "lea",
                    "di, [bp - 0xe]"),
               Insn(3, bytes.fromhex("c5760a"), "lds",
                    "si, [bp + 0xa]"),
               Insn(6, b"\xac", "lodsb", "al"),
               Insn(7, b"\x3c\x0c", "cmp", "al, 0xc"),
               Insn(9, b"\x72\x02", "jb", "0xd"),
               Insn(11, b"\xb0\x0c", "mov", "al, 0xc"),
               Insn(13, b"\xaa", "stosb", "al"),
               Insn(14, b"\x91", "xchg", "cx, ax"),
               Insn(15, b"\x30\xed", "xor", "ch, ch"),
               Insn(17, b"\xf3\xa4", "rep movsb", "")]
    assert param_copy_sequence(clamped, 0) == (10, 0xe, 19, 10, 12)
    assert param_copy_sequence(clamped, 1) is None
    mismatched = list(clamped)
    mismatched[5] = Insn(11, b"\xb0\x0d", "mov", "al, 0xd")
    assert param_copy_sequence(mismatched, 0) is None
    trailed = list(seq) + [
        Insn(14, b"\x8e\xdb", "mov", "ds, bx"),
        Insn(16, bytes.fromhex("6800fa"), "push", "0xfa00"),
        Insn(19, bytes.fromhex("9a8a02341a"), "lcall",
             "0x1a34, 0x28a", reloc=True)]
    assert param_copy_sequence(trailed, 0) == (14, 0x100, 14, 7, None)
    poisoned = list(seq)
    poisoned[3] = Insn(8, b"\xaa", "stosb", "al", reloc=True)
    assert param_copy_sequence(poisoned, 0) is None
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    from tpdecomp.segments import analyse_unit
    analysis = analyse_unit(data, 0xD57)
    mz = parse_mz(data)
    base = 0xD57 * 16
    seg = bytes(mz.image[base:base + analysis.size])
    insns = disassemble(seg[0x573:0x6C5], 0x573, set())
    at = {i.addr: n for n, i in enumerate(insns)}
    assert param_copy_sequence(insns, at[0x589]) == (14, 0x100, 14,
                                                    7, None)
    assert param_copy_sequence(insns, at[0x597]) == (10, 0x200, 14,
                                                    7, None)
    analysis13 = analyse_unit(data, 0x13ED)
    base13 = 0x13ED * 16
    seg13 = bytes(mz.image[base13:base13 + analysis13.size])
    insns13 = disassemble(seg13[0x365B:0x3680], 0x365B, set())
    assert param_copy_sequence(insns13, 0) == (10, 0x102, 14, 7, None)


def test_sweep_frame_caps_and_sized_partition():
    """Sized frame strings from lea-destination maxlens.

    A bounded copy into a frame destination evidences a
    sized local with the copy's capacity (game 0D57:52C6
    names string[12] at depth 16); the partition declares
    it with Byte fillers around, and the books balance.
    """
    from tpdecomp.segments import analyse_unit
    from tpdecomp.unit_reconstruct import (_partition_frame_locals,
                                           sweep_frame_caps)
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    analysis = analyse_unit(data, 0xD57)
    mz = parse_mz(data)
    base = 0xD57 * 16
    seg = bytes(mz.image[base:base + analysis.size])
    spans = {s: disassemble(seg[s:e], s, set())
             for s, e in analysis.spans}
    start = next(s for s in spans if 0x52C6 in
                 {i.addr for i in spans[s]})
    _mz = parse_mz(data)
    _bounds = dict(_mz.relocation_segment_ranges())
    _helpers = shape_offsets(_mz.image[0x1BAE * 16:_bounds[0x1BAE] * 16])
    caps = sweep_frame_caps(spans[start], _helpers)
    assert caps.get(16) == 12
    body = [i for i in spans[start]
            if 0x52C0 <= i.addr < 0x5420]
    decls, _ = _partition_frame_locals(body, 0x200, 0, caps=caps)
    assert ("L16", "string[12]", 13) in decls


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


def test_reset_rewrite_unchecked_shape():
    """Unchecked Reset/Rewrite opens (probe J1, game 1B4C init).

    The `{$I-}` spelling omits the io_check call: argument
    setup plus the fingerprinted open core names the file.
    Anything else - relocated setup, other callees - stays
    out.
    """
    from tpdecomp.disasm import reset_rewrite_unchecked
    helpers = {0x369: HelperShape("file_open_rewrite", 0, False, ""),
               0x364: HelperShape("file_open_reset", 0, False, "")}
    shape = [Insn(0, bytes.fromhex("bf5000"), "mov", "di, 0x50"),
             Insn(3, b"\x1e", "push", "ds"),
             Insn(4, b"\x57", "push", "di"),
             Insn(5, b"\x9a\x69\x03\x04\x00", "lcall", "x",
                  reloc=True, far_call=(4, 0x369))]
    assert reset_rewrite_unchecked(shape, 0, helpers) == (0x50, True, 10)
    assert reset_rewrite_unchecked(shape, 1, helpers) is None
    assert reset_rewrite_unchecked(shape, 0, {}) is None
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    mz = parse_mz(data)
    seg = bytes(mz.image[0x1B4C * 16:0x1B4C * 16 + 1568])
    bounds = dict(mz.relocation_segment_ranges())
    real_helpers = shape_offsets(
        mz.image[0x1BAE * 16:bounds[0x1BAE] * 16])
    insns = disassemble(seg, 0, set())
    at = {i.addr: n for n, i in enumerate(insns)}
    assert reset_rewrite_unchecked(
        insns, at[0x1C], real_helpers) == (0x5902, False, 10)
    assert reset_rewrite_unchecked(
        insns, at[0x2F], real_helpers) == (0x5A02, True, 10)


def test_standard_pair_drops_even_when_the_crt_opens_it():
    """The runtime's Input/Output pair leaves the record.

    OTCHLAN's Crt init opens both cells through unchecked cores,
    and the application's Read/Write statements push them as file
    operands. They are the System's own Input/Output (the stock
    var symbols put the pair one Text stride apart), so the
    measured pair drops from the declarations and the calls render
    implicitly: 13ED carries no Text declaration and its WriteLn
    names no file.
    """
    from tpdecomp.project import reconstruct_bundle
    from tpdecomp.reconstruct import STANDARD_FILES
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    bundle = reconstruct_bundle(data, "OTCHLAN.EXE")
    assert STANDARD_FILES == {0x5902, 0x5A02}
    src = bundle["TPD13ED.PAS"]
    assert "  G5902: Text;" not in src.splitlines()
    assert "  G5A02: Text;" not in src.splitlines()
    assert "WriteLn(G5A02" not in src
    assert "WriteLn('Nie starcza ci many.');" in src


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


def test_data_tables_declare_exact_arrays():
    """0x457B declares array[0..10] of string[30] (game 17C6).

    Bases, strides, and unanimous element evidence sweep
    from index uses; loop bounds count 0-based; extents
    tile exactly or decline. The declaration renders the
    measured array; rows decline without a layout.
    """
    from tpdecomp.reconstruct import analyse
    from tpdecomp.unit_reconstruct import (_carve_table_cells,
                                           _global_record,
                                           sweep_data_tables)
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    art, split, _, _, _ = analyse(data)
    tables = sweep_data_tables(data, [0x17C6], list(split.body))
    assert tables[0x457B] == (11, 31, "string", 30)
    from tpdecomp.reconstruct import _var_items
    _, _, _, _, pre_relocs = analyse(data)
    items = _var_items(data, split, pre_relocs)
    carved = _carve_table_cells(items, tables, {})
    assert ("table", 0x457B, 341) in carved
    packed, names, _ = _global_record(
        carved, table_layouts=tables)
    assert names[0x457B] == ("G457B", "table")
    # 0x457B is odd, so the table overlays a one-byte anchor plus
    # a byte run; TPC word-aligns a direct declaration.
    assert "  F457B: ShortInt;" in packed
    assert "  F457C: array[0..339] of Byte;" in packed
    assert ("  G457B: array[0..10] of string[30] "
            "absolute F457B;") in packed
    assert _global_record(
        [("table", 0x300, 341)], base=0x300,
        table_layouts={}) is None


def test_indexed_assign_through_scaled_index():
    """`T[I] := 'lit'` (probe W1, game 17C6:0320).

    Literal arm, `mov al ; xor ; mov dx,K ; mul ;
    mov di,ax` index chain, explicit `add di,BASE`,
    near destination, maxlen, bounded-copy call. The row
    renders through the table layout and the counter.
    """
    helpers = {0xA84: HelperShape("str_insert", 0, False, "")}
    from tpdecomp.disasm import indexed_str_assign
    shape = [Insn(0, bytes.fromhex("bf0000"), "mov", "di, 0"),
             Insn(3, b"\x0e", "push", "cs"),
             Insn(4, b"\x57", "push", "di"),
             Insn(5, bytes.fromhex("8a86fffe"), "mov",
                  "al, [bp - 0x101]"),
             Insn(9, bytes.fromhex("30e4"), "xor", "ah, ah"),
             Insn(11, bytes.fromhex("ba1f00"), "mov", "dx, 0x1f"),
             Insn(14, bytes.fromhex("f7e2"), "mul", "dx"),
             Insn(16, bytes.fromhex("8bf8"), "mov", "di, ax"),
             Insn(18, bytes.fromhex("81c77b45"), "add",
                  "di, 0x457b"),
             Insn(22, b"\x1e", "push", "ds"),
             Insn(23, b"\x57", "push", "di"),
             Insn(24, bytes.fromhex("b81e00"), "mov", "ax, 0x1e"),
             Insn(27, b"\x50", "push", "ax"),
             Insn(28, b"\x9a\x84\x0a\xae\x1b", "lcall", "x",
                  reloc=True, far_call=(0x1BAE, 0xA84))]
    assert indexed_str_assign(shape, 0, helpers) == (
        0, ("local", 0x101), 0x1F, 0x457B, 0x1E, 33)
    assert indexed_str_assign(shape, 1, helpers) is None
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    from tpdecomp.segments import analyse_unit
    analysis = analyse_unit(data, 0x17C6)
    mz = parse_mz(data)
    base = 0x17C6 * 16
    seg = bytes(mz.image[base:base + analysis.size])
    bounds = dict(mz.relocation_segment_ranges())
    real_helpers = shape_offsets(mz.image[0x1BAE * 16:bounds[0x1BAE] * 16])
    insns = disassemble(seg[0x2C6:0x386], 0x2C6, set())
    at = {i.addr: n for n, i in enumerate(insns)}
    assert indexed_str_assign(insns, at[0x320], real_helpers) == (
        0x2C2, ("local", 0x101), 0x1F, 0x457B, 0x1E, 33)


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


def test_record_tables_fold_to_actual_base():
    """A folded 1-based record table keeps its proven table.

    0x46C1 clusters mixed word/string evidence at stride
    15, but its first element lands inside the gate-proven
    0x457B string table. The cluster tiles at the folded
    code address, yet the table's coverage forces the
    shifted base: the sweep declares the actual 0x46D0
    record array (210 elements, abutting the string table)
    and leaves 0x457B intact. Main's 0x58CA table is the
    shl-indexed two-word record array (probe W4): the loop
    bound local to its uses is 8, so nine elements, not the
    unrelated global counter maximum. Rows decline without
    a layout instead of guessing shapes.
    """
    from tpdecomp.reconstruct import analyse
    from tpdecomp.unit_reconstruct import (sweep_data_tables,
                                           sweep_record_tables)
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    art, split, _, _, _ = analyse(data)
    tables = sweep_data_tables(data, [0x17C6], list(split.body))
    assert tables[0x457B] == (11, 31, "string", 30)
    # The main's 0x1229 table takes its own loop's bound (5), not
    # the unrelated G00DA maximum of 40 (see _loop_bound_after).
    assert tables[0x1229] == (6, 71, "string", 70)
    records = sweep_record_tables(data, [0x17C6], list(split.body),
                                  tables)
    assert 0x46C1 not in records
    assert records == {
        0x58CA: (9, 4, ((0, "word", None), (2, "word", None))),
        0x46D0: (210, 15, ((0, "word", None), (2, "word", None),
                           (4, "word", None), (6, "string", 8))),
        # The main's 0x1229 folded string table (G00DA, bound 5)
        # shifts to its actual base 0x1270 and declares as a
        # one-field record array (see the folded-string rule).
        0x1270: (5, 71, ((0, "string", 70),))}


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
    sites). Only the signed (`cdq`) form converts.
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
    assert str_num_call(unsigned, 0, helpers) is None


def test_str_num_call_matches_game_sites():
    """Game 17C6 Str sites match (15D4 word-local, 2F8B cbw)."""
    from tpdecomp.disasm import disassemble, str_num_call
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import analyse
    from tpdecomp.segments import analyse_unit
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    art, _, system_seg, _, _ = analyse(data)
    mz = parse_mz(data)
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    analysis = analyse_unit(data, 0x17C6)
    base = 0x17C6 * 16
    seg = bytes(mz.image[base:base + analysis.size])
    insns = disassemble(seg[0x1570:0x180A], 0x1570, set())
    at = {i.addr: n for n, i in enumerate(insns)}
    got = str_num_call(insns, at[0x15D4], helpers)
    assert got is not None
    assert got[0] == ("mem", False, "local", 0x302, 2)
    assert got[1] == ("lea", 0x300) and got[2] == 0xFF
    insns = disassemble(seg[0x2EF6:0x367D], 0x2EF6, set())
    at = {i.addr: n for n, i in enumerate(insns)}
    got = str_num_call(insns, at[0x2F74], helpers)
    assert got is not None
    assert got[0] == ("mem", False, "local", 0x201, 1)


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


def test_str_num_renders_param_values(otchlan_bundle):
    """A value parameter feeds Str without a local copy.

    TPD_CODE_PREFIX_17 pushes its Byte A0 through
    `xor dx, dx`; 0D57:P6846/P6912 push Word parameters the same
    way. The row matches the slot type against the unsigned
    reading and renders `Str(A0, L1838)` / `Str(A1, L256)`.
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    host = otchlan_bundle["TPD0D57.PAS"]
    assert "  Str(A0, L1838);" in main
    assert "  Str(A0, L258);" in host
    assert "  Str(A1, L256);" in host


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


def test_readln_local_call_shape():
    """`ReadLn(F, local)` argument shape (probes RL1/RL2, game 0D57:20C9).
    Global file setup, `lea` dest arm, maxlen (0xFF open,
    the capacity for `string[N]`), and the read triple.
    Global dests belong to readln_call; positive
    displacements, relocated setups, and foreign triples
    decline.
    """
    from tpdecomp.disasm import Insn, readln_local_call
    helpers = {0x635: HelperShape("text_read_str", 10, False, ""),
               0x59D: HelperShape("text_readln", 6, False, ""),
               0x291: HelperShape("io_check", 0, False, "")}
    shape = [Insn(0, bytes.fromhex("bf5200"), "mov", "di, 0x52"),
             Insn(3, b"\x1e", "push", "ds"),
             Insn(4, b"\x57", "push", "di"),
             Insn(5, bytes.fromhex("8dbe00ff"), "lea",
                  "di, [bp - 0x100]"),
             Insn(9, b"\x16", "push", "ss"),
             Insn(10, b"\x57", "push", "di"),
             Insn(11, bytes.fromhex("b8ff00"), "mov", "ax, 0xff"),
             Insn(14, b"\x50", "push", "ax"),
             Insn(15, b"\x9a\x35\x06\x05\x00", "lcall", "x",
                  reloc=True, far_call=(5, 0x635)),
             Insn(20, b"\x9a\x9d\x05\x05\x00", "lcall", "x",
                  reloc=True, far_call=(5, 0x59D)),
             Insn(25, b"\x9a\x91\x02\x05\x00", "lcall", "x",
                  reloc=True, far_call=(5, 0x291))]
    assert readln_local_call(shape, 0, helpers) == (0x52, 0x100, 0xFF, 30)
    assert readln_local_call(shape[3:], 0, helpers) is None
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    from tpdecomp.disasm import disassemble
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import analyse
    from tpdecomp.segments import analyse_unit
    art, split, system_seg, _, _ = analyse(data)
    mz = parse_mz(data)
    bounds = dict(mz.relocation_segment_ranges())
    real_helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    analysis = analyse_unit(data, 0xD57)
    mz = parse_mz(data)
    base = 0xD57 * 16
    seg = bytes(mz.image[base:base + analysis.size])
    insns = disassemble(seg[0x1F34:0x22FD], 0x1F34, set())
    at = {i.addr: n for n, i in enumerate(insns)}
    got = readln_local_call(insns, at[0x20C9], real_helpers)
    assert got is not None
    assert got[:3] == (0x2B32, 0x306, 0xFF)
    from tpdecomp.unit_reconstruct import sweep_file_offsets
    offs = sweep_file_offsets(data, [0xD57], list(split.body))
    assert 0x2B32 in offs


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


def test_frame_array_arm_shape():
    """A scaled frame string-array element address parses.

    Probe framearray_probe.py: `A[i]` in a frame lowers to the
    index load, its byte widening, the stride constant, `mul`,
    `mov di, ax` and the folded `lea di, [bp+di-D]`. A 1-based
    source array folds one stride into D, so the parser returns
    the displacement as stored plus the index descriptor.
    """
    from tpdecomp.disasm import Insn, frame_array_arm
    body = [Insn(0x300, bytes.fromhex("8a46fe"), "mov",
                 "al, byte ptr [bp - 2]"),
            Insn(0x303, b"\x30\xe4", "xor", "ah, ah"),
            Insn(0x305, bytes.fromhex("ba5100"), "mov", "dx, 0x51"),
            Insn(0x308, bytes.fromhex("f7e2"), "mul", "dx"),
            Insn(0x30A, bytes.fromhex("8bf8"), "mov", "di, ax"),
            Insn(0x30C, bytes.fromhex("8dbb51f9"), "lea",
                 "di, [bp + di - 0x6af]")]
    assert frame_array_arm(body, 0) == (0x6AF, 0x51, ("local", 2), 6)
    # The word-index spelling skips the widening.
    assert frame_array_arm(body[1:], 0) is None
    # A global counter names its data offset.
    body[0] = Insn(0x300, bytes.fromhex("a0da00"), "mov",
                   "al, byte ptr [0xda]")
    assert frame_array_arm(body, 0) == (0x6AF, 0x51, ("global", 0xDA), 6)
    # The game's 04E2:05BD arm: two arrays, `string[80]` (stride
    # 81) and `string[8]` (stride 9).
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    from tpdecomp.disasm import disassemble
    from tpdecomp.reconstruct import analyse
    _, split, _, _, pre = analyse(data)
    insns = list(disassemble(split.pre_entry[0x4E2:0x921], 0x4E2, pre))
    at = {i.addr: n for n, i in enumerate(insns)}
    assert frame_array_arm(insns, at[0x5BD]) == (0x6AF, 81, ("local", 2), 6)
    assert frame_array_arm(insns, at[0x74F]) == (0x69B, 9, ("local", 4), 6)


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


def test_read_dests_evidence_capacities():
    """Read destinations evidence capacities like copies do.

    A global ReadLn dest carries its maxlen into
    string_caps and a frame one into frame_caps (game
    0x2E3A opens at FF); conflicts decline as before.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.unit_reconstruct import (sweep_frame_caps,
                                           sweep_string_capacities)
    helpers = {0x635: HelperShape("text_read_str", 10, False, ""),
               0x59D: HelperShape("text_readln", 6, False, ""),
               0x291: HelperShape("io_check", 0, False, "")}
    arm = [Insn(0, bytes.fromhex("bf0200"), "mov", "di, 2"),
           Insn(3, b"\x1e", "push", "ds"),
           Insn(4, b"\x57", "push", "di")]
    dst = [Insn(5, bytes.fromhex("8dbefdfd"), "lea",
                "di, [bp - 0x203]"),
           Insn(9, b"\x16", "push", "ss"),
           Insn(10, b"\x57", "push", "di"),
           Insn(11, bytes.fromhex("b80a00"), "mov", "ax, 0xa"),
           Insn(14, b"\x50", "push", "ax"),
           Insn(15, b"\x9a\x35\x06\x05\x00", "lcall", "x",
                reloc=True, far_call=(5, 0x635)),
           Insn(20, b"\x9a\x9d\x05\x05\x00", "lcall", "x",
                reloc=True, far_call=(5, 0x59D)),
           Insn(25, b"\x9a\x91\x02\x05\x00", "lcall", "x",
                reloc=True, far_call=(5, 0x291))]
    body = arm + dst
    assert sweep_frame_caps(body, helpers) == {0x203: 0xA}
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    from tpdecomp.reconstruct import analyse
    art, split, _, _, _ = analyse(data)
    caps = sweep_string_capacities(data, [0xD57], list(split.body))
    assert caps.get(0x2E3A) == 0xFF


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


def test_frame_text_partition():
    """Frame Text variables from Assign file arms.

    A frame Assign file arm evidences a Text local at its
    depth (game 13ED:3905 names L258 at 0x102); the
    partition declares it with balanced books, and string
    overlaps degrade it to pad.
    """
    from tpdecomp.segments import analyse_unit
    from tpdecomp.unit_reconstruct import (_partition_frame_locals,
                                           sweep_frame_files)
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    analysis = analyse_unit(data, 0x13ED)
    mz = parse_mz(data)
    base = 0x13ED * 16
    seg = bytes(mz.image[base:base + analysis.size])
    spans = {s: disassemble(seg[s:e], s, set())
             for s, e in analysis.spans}
    start = next(s for s in spans if 0x390B in
                 {i.addr for i in spans[s]})
    _mz = parse_mz(data)
    _bounds = dict(_mz.relocation_segment_ranges())
    _helpers = shape_offsets(_mz.image[0x1BAE * 16:_bounds[0x1BAE] * 16])
    files = sweep_frame_files(spans[start], _helpers)
    assert files == {0x102}
    body = [i for i in spans[start]
            if 0x3905 <= i.addr < 0x3A15]
    decls, locals_map = _partition_frame_locals(
        body, 0x302, 0, file_depths=files)
    assert ("L258", "Text", 256) in decls
    assert locals_map[0x102] == ("L258", "text")
    assert sum(size for _, _, size in decls) == 0x302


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


def test_frame_text_partition():
    """Frame Text variables from Assign file arms.

    A frame Assign file arm evidences a Text local at its
    depth (game 13ED:3905 names L258 at 0x102); the
    partition declares it with balanced books, and string
    overlaps degrade it to pad.
    """
    from tpdecomp.segments import analyse_unit
    from tpdecomp.unit_reconstruct import (_partition_frame_locals,
                                           sweep_frame_files)
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    analysis = analyse_unit(data, 0x13ED)
    mz = parse_mz(data)
    base = 0x13ED * 16
    seg = bytes(mz.image[base:base + analysis.size])
    spans = {s: disassemble(seg[s:e], s, set())
             for s, e in analysis.spans}
    start = next(s for s in spans if 0x390B in
                 {i.addr for i in spans[s]})
    _mz = parse_mz(data)
    _bounds = dict(_mz.relocation_segment_ranges())
    _helpers = shape_offsets(_mz.image[0x1BAE * 16:_bounds[0x1BAE] * 16])
    files = sweep_frame_files(spans[start], _helpers)
    assert files == {0x102}
    body = [i for i in spans[start]
            if 0x3905 <= i.addr < 0x3A15]
    decls, locals_map = _partition_frame_locals(
        body, 0x302, 0, file_depths=files)
    assert ("L258", "Text", 256) in decls
    assert locals_map[0x102] == ("L258", "text")
    assert sum(size for _, _, size in decls) == 0x302


def test_frame_untyped_partition():
    """Frame untyped-file variables from family-called arms.

    A family-called file arm evidences a 128-byte local at
    its depth (0BB0 span 0x346 names L1536 and L1666); the
    partition declares them with balanced books.
    """
    from tpdecomp.segments import analyse_unit
    from tpdecomp.unit_reconstruct import (_partition_frame_locals,
                                           sweep_frame_untyped)
    data = (Path(__file__).parent / "DIGIWARR.EXE").read_bytes()
    analysis = analyse_unit(data, 0xBB0)
    mz = parse_mz(data)
    base = 0xBB0 * 16
    seg = bytes(mz.image[base:base + analysis.size])
    spans = {s: disassemble(seg[s:e], s, set())
             for s, e in analysis.spans}
    start = next(s for s in spans if 0x389 in
                 {i.addr for i in spans[s]})
    assert start == 0x346
    _mz = parse_mz(data)
    _bounds = dict(_mz.relocation_segment_ranges())
    _helpers = shape_offsets(
        _mz.image[0x1A34 * 16:_bounds[0x1A34] * 16])
    files = sweep_frame_untyped(list(spans[start]), _helpers)
    assert files == {1536, 1666}
    decls, locals_map = _partition_frame_locals(
        list(spans[start]), 0x682, 0, untyped_depths=files)
    assert ("L1536", "file", 128) in decls
    assert ("L1666", "file", 128) in decls
    assert locals_map[1536] == ("L1536", "file")
    assert locals_map[1666] == ("L1666", "file")
    assert sum(size for _, _, size in decls) == 0x682


def test_sweep_untyped_offsets_globals():
    """Untyped-family arms evidence 128-byte data variables.

    Scope-tagged family calls name their globals; the text
    global (pre-opened `Output`) stays out, and no offset
    is claimed by both file sweeps.
    """
    from tpdecomp.reconstruct import analyse
    from tpdecomp.unit_reconstruct import (sweep_file_offsets,
                                           sweep_untyped_offsets)
    data = (Path(__file__).parent / "DIGIWARR.EXE").read_bytes()
    _, split, _, _, _ = analyse(data)
    paras = [0x176, 0xBB0, 0x174C]
    offs = sweep_untyped_offsets(data, paras, list(split.body))
    assert {0x4C4, 0x8600, 0xC612} <= offs
    assert 0xC92A not in offs
    text = sweep_file_offsets(data, paras, list(split.body))
    assert not (offs & text)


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


def test_untyped_text_spans_disjoint():
    """No span claims one depth for both file kinds.

    The conflict rule (see convert_span) never fires on the
    observed spans: text and untyped evidence stay disjoint,
    so every evidenced depth declares exactly one kind.
    """
    from tpdecomp.segments import analyse_unit
    from tpdecomp.unit_reconstruct import (sweep_frame_files,
                                           sweep_frame_untyped)
    data = (Path(__file__).parent / "DIGIWARR.EXE").read_bytes()
    mz = parse_mz(data)
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        mz.image[0x1A34 * 16:bounds[0x1A34] * 16])
    for para in (0x176, 0xBB0, 0x174C):
        analysis = analyse_unit(data, para)
        base = para * 16
        seg = bytes(mz.image[base:base + analysis.size])
        for start, end in analysis.spans:
            body = list(disassemble(seg[start:end], start, set()))
            text = sweep_frame_files(body, helpers)
            untyped = sweep_frame_untyped(body, helpers)
            assert not (text & untyped), (hex(para), hex(start))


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
    `Reset(L128, 1);` and records `{$I-}` (the unchecked
    core regenerates only with I/O checking off).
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
    assert shapes.flats[0x300][1] == ["  Reset(L128, 1);"]
    assert ctx.i_minus == [True]


def test_untyped_close_renders_frame_file():
    """A `Close(f)` site with a frame file commits.

    Frame `file` plus the untyped close core renders
    `Close(L128);` and records `{$I-}`; the checked Text
    spelling records nothing (ambient `{$I+}` regenerates
    it).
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
    assert shapes.flats[0x300][1] == ["  Close(L128);"]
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
    records `{$I-}` (checked and unchecked entries
    differ); a text-assign twin records nothing.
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
    assert ctx.i_minus == [True]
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


def test_untyped_file_rows_convert(digiwarr_bundle):
    """Assigned/opened/closed frame files render as Pascal.

    The untyped rows convert literal-name assigns,
    sized-unchecked opens, and unchecked closes through
    declared `file` locals; converting units carry
    `{$I-}` so TPC regenerates the unchecked cores.
    """
    text = digiwarr_bundle["TPD0176.PAS"]
    assert "  Assign(L128, 'digiwarr.dat');" in text
    assert "  Reset(L128, 1);" in text
    assert "  Close(L128);" in text
    assert "  Seek(L128, 0);" in text
    assert "{$I-}" in text
    other = digiwarr_bundle["TPD0BB0.PAS"]
    assert "  Close(L1666);" in other
    assert "  Seek(L1666, 518144);" in other
    assert "{$I-}" in other
    assert "{$I-}" in digiwarr_bundle["TPD174C.PAS"]
    assert "  Seek(TPD0176.GC612, 1165824);" in \
        digiwarr_bundle["TPD174C.PAS"]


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
    `Seek(L128, 3);` and records `{$I-}`; text files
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
    assert shapes.flats[0x300][1] == ["  Seek(L128, 3);"]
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


def test_sweep_frame_bufs_pairs_recsize():
    """Frame block buffers pair count times record size.

    Paired sized opens size each frame `lea` buffer, `les`
    buffers name Pointer depths, and result arms name
    words; unpaired block calls pair nothing.
    """
    from tpdecomp.disasm import Insn
    from tpdecomp.helpers import HelperShape
    from tpdecomp.segments import analyse_unit
    from tpdecomp.unit_reconstruct import sweep_frame_bufs
    data = (Path(__file__).parent / "DIGIWARR.EXE").read_bytes()
    mz = parse_mz(data)
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        mz.image[0x1A34 * 16:bounds[0x1A34] * 16])

    def body_for(para, span):
        analysis = analyse_unit(data, para)
        base = para * 16
        seg = bytes(mz.image[base:base + analysis.size])
        end = next(e for s, e in analysis.spans if s == span)
        return list(disassemble(seg[span:end], span, set()))

    assert sweep_frame_bufs(body_for(0x176, 0x9FE5),
                            helpers) == ({904: 768}, {132}, set())
    assert sweep_frame_bufs(body_for(0xBB0, 0x346),
                            helpers) == ({768: 768}, set(), set())
    assert sweep_frame_bufs(body_for(0xBB0, 0x771),
                            helpers) == ({1668: 768}, {900},
                                         set())
    assert sweep_frame_bufs(body_for(0x174C, 0x68B),
                            helpers) == ({}, set(), {2})
    # A block call without a paired sized open pairs no
    # extent, and conflicting sizes pair nothing either.
    tiny_helpers = {0xB00: HelperShape("file_block_read", 14,
                                       False, ""),
                    0xA15: HelperShape("file_open_reset_untyped",
                                       6, True, "")}
    arm = [Insn(0x300, bytes.fromhex("8dbe80ff"), "lea",
                "di, [bp - 0x80]"),
           Insn(0x304, bytes.fromhex("16"), "push", "ss"),
           Insn(0x305, bytes.fromhex("57"), "push", "di")]
    buf = [Insn(0x306, bytes.fromhex("8dbe00fe"), "lea",
                "di, [bp - 0x200]"),
           Insn(0x30A, bytes.fromhex("16"), "push", "ss"),
           Insn(0x30B, bytes.fromhex("57"), "push", "di")]
    tail = [Insn(0x30C, bytes.fromhex("6a64"), "push",
                 "push 100"),
            Insn(0x30E, bytes.fromhex("31c0"), "xor",
                 "xor ax, ax"),
            Insn(0x310, bytes.fromhex("50"), "push", "push ax"),
            Insn(0x311, bytes.fromhex("50"), "push", "push ax"),
            Insn(0x312, bytes.fromhex("9a000b341a"), "lcall", "x",
                 reloc=True, far_call=(0x1A34, 0xB00))]
    assert sweep_frame_bufs(arm + buf + tail,
                            tiny_helpers) == ({}, set(), set())
    def sized(size):
        return arm + [
            Insn(0x320, bytes.fromhex(size), "push", "push size"),
            Insn(0x322, bytes.fromhex("9a150a341a"), "lcall", "x",
                 reloc=True, far_call=(0x1A34, 0xA15))]
    assert sweep_frame_bufs(sized("6a01") + arm + buf + tail,
                            tiny_helpers) == ({512: 100}, set(),
                                              set())
    both = sized("6a01") + sized("6a02") + arm + buf + tail
    assert sweep_frame_bufs(both, tiny_helpers) == ({}, set(),
                                                    set())


def test_frame_buf_partition():
    """Frame block buffers declare count-times-recsize arrays.

    A paired `lea` buffer carves its extent from the pads
    with balanced books; a bare call-argument address at
    the same depth yields to the parsed shape, while the
    twin without the buffer keeps its string.
    """
    from tpdecomp.segments import analyse_unit
    from tpdecomp.unit_reconstruct import _partition_frame_locals
    data = (Path(__file__).parent / "DIGIWARR.EXE").read_bytes()
    analysis = analyse_unit(data, 0xBB0)
    mz = parse_mz(data)
    base = 0xBB0 * 16
    seg = bytes(mz.image[base:base + analysis.size])
    spans = {s: disassemble(seg[s:e], s, set())
             for s, e in analysis.spans}
    decls, locals_map = _partition_frame_locals(
        list(spans[0x346]), 0x682, 0, untyped_depths={1536, 1666},
        buf_depths={768: 768})
    assert ("L768", "array[0..767] of Byte", 768) in decls
    assert locals_map[768] == ("L768", "buf")
    assert sum(size for _, _, size in decls) == 0x682
    decls, locals_map = _partition_frame_locals(
        list(spans[0x771]), 2438, 0, untyped_depths={896},
        arg_depths={1668}, buf_depths={1668: 768},
        ptr_depths={900})
    assert ("L1668", "array[0..767] of Byte", 768) in decls
    assert locals_map[1668] == ("L1668", "buf")
    assert ("L900", "Pointer", 4) in decls
    assert locals_map[900] == ("L900", "pointer")
    assert 898 not in locals_map
    assert sum(size for _, _, size in decls) == 2438
    twin, twin_map = _partition_frame_locals(
        list(spans[0x771]), 2438, 0, untyped_depths={896},
        arg_depths={1668})
    assert ("L1668", "string", 256) in twin
    assert twin_map[900] == ("L900", "word")


def test_sweep_buf_offsets_globals():
    """Global block buffers evidence arrays and pointers.

    Scope-tagged block calls pair the shared data buffer
    at the maximal count times record size and the global
    les buffer as a Pointer; the FillChar destination
    adds its own les Pointer.
    """
    from tpdecomp.reconstruct import analyse
    from tpdecomp.unit_reconstruct import sweep_buf_offsets
    data = (Path(__file__).parent / "DIGIWARR.EXE").read_bytes()
    _, split, _, _, _ = analyse(data)
    bufs, ptrs = sweep_buf_offsets(data, [0x176, 0xBB0, 0x174C],
                                   list(split.body))
    assert bufs == {0x4DA: 25600}
    assert ptrs == {0x3BC, 0xC60A}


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
    record `{$I-}` (the unchecked cores regenerate only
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
    assert shapes.flats[0x300][1] == \
        ["  BlockRead(L128, L904, 768);"]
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
        ["  BlockWrite(L128, B04DA, 768);"]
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
        ["  BlockRead(L128, L132^, 100, L2);"]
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
        ["  BlockRead(L128, GC60A^, 768);"]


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
    assert shapes.flats[0x300][1] == \
        ["  BlockRead(L128, Ptr($A000, 0)^, 64000);"]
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
        ["  BlockRead(L128, Mem[$A000:0], 64000);"]
    text_ctx = _SpanCtx(
        helpers, {}, "", {}, (), (), (0x300,), {}, {}, {}, None,
        -1, 0x300, 0x320, {}, {},
        frame_locals={128: ("L128", "text")})
    assert _span_shapes(arm + buf + tail, text_ctx) is None


def test_block_file_rows_convert(digiwarr_bundle):
    """Block transfers through declared buffers render as Pascal.

    Frame and global buffers, les dereferences, video
    pointers, and the 4-form result convert; computed
    buffers and counts stay BASM.
    """
    text = digiwarr_bundle["TPD0176.PAS"]
    assert "  BlockRead(L128, L132^, 64000);" in text
    assert "  BlockRead(L128, B04DA, 9600);" in text
    assert "  BlockRead(L128, L904, 768);" in text
    other = digiwarr_bundle["TPD0BB0.PAS"]
    assert "  BlockRead(L1666, Ptr($A000, 0)^, 64000);" in other
    assert "  BlockRead(L1666, L768, 768);" in other
    assert "  BlockRead(L896, L900^, 64000);" in other
    assert "  BlockRead(L896, L1668, 768);" in other
    assert "  BlockRead(L896, TPD0176.B04DA, 25600);" in other
    assert "  BlockRead(L1664, Ptr($A000, 0)^, 64000);" in other
    assert "  BlockRead(L1664, L768, 768);" in other
    assert "  BlockRead(L140, TPD0176.GC60A^, 40000, L2);" in \
        digiwarr_bundle["TPD174C.PAS"]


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
    decimal counts and values; memory intrinsics record
    no `{$I-}`.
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


def test_move_fillchar_rows_convert(digiwarr_bundle):
    """Move/FillChar through declared buffers render as Pascal.

    The video-memory Move, the global-pointer FillChar,
    and the video FillChar convert; computed buffers
    stay BASM.
    """
    other = digiwarr_bundle["TPD0BB0.PAS"]
    assert "  Move(L900^, Ptr($A000, 0)^, 64000);" in other
    assert "  FillChar(TPD0176.G03BC^, 4092, 128);" in other
    assert "  FillChar(Ptr($A000, 0)^, 64000, 0);" in other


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


def test_ioresult_near_zero_rows_convert(digiwarr_bundle):
    """Near and if-zero IOResult checks render as Pascal.

    The six same-unit error calls spell their Boolean
    slot, the inverted check opens its block over the
    retry loop, and the nested static-link call stays
    BASM (no nesting model names the caller's frame).
    """
    other = digiwarr_bundle["TPD174C.PAS"]
    assert other.count(
        "  if IOResult <> 0 then P064B(True);") == 3
    assert other.count(
        "  if IOResult <> 0 then P064B(False);") == 3
    text = digiwarr_bundle["TPD0176.PAS"]
    assert "  if IOResult = 0 then begin" in text
    assert "    push bp\n    call near ptr P08B4" in text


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


def test_callarg_depths_evidence_strings():
    """Call-argument depths evidence strings (game 0D57:5CAA).

    A `lea` far arm of a parsed call evidences a string
    local at its depth; global and constant arms stay out,
    and unparseable sequences contribute nothing.
    """
    from tpdecomp.segments import analyse_unit
    from tpdecomp.unit_reconstruct import sweep_callarg_strings
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    analysis = analyse_unit(data, 0xD57)
    mz = parse_mz(data)
    base = 0xD57 * 16
    seg = bytes(mz.image[base:base + analysis.size])
    spans = {s: disassemble(seg[s:e], s, set())
             for s, e in analysis.spans}
    start = next(s for s in spans if 0x5CAA in
                 {i.addr for i in spans[s]})
    rets = {0x47F5: 10}
    all_starts = {s for s, _ in analysis.spans}
    got = sweep_callarg_strings(spans[start], all_starts, rets, 0xD57)
    assert 0x204 in got
    assert sweep_callarg_strings(spans[start], set(), {}, 0xD57) == set()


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


@pytest.mark.slow
def test_p66a7_declares_word_function():
    """OTCHLAN 0D57:66A7 declares `function P66A7(A0: Word): Word`.

    Structural signature: one Word param (retf 2), AX loaded
    from a computed local at teardown, callers using AX as a
    Word value. The declaration and the unit-side callee
    result row render `W := P66A7(N) + C` (probe SIGCALL in
    probes/py/sigcall_probe.py). Full bundle build (census
    mode skips param recovery).
    """
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    bundle = reconstruct_bundle(data, "OTCHLAN.EXE", census={})
    assert "function P66A7(A0: Word): Word;" in \
        bundle["TPD0D57.PAS"]
    assert "G31DC := P66A7(7) + 80;" in \
        bundle["TPD0D57.PAS"]


@pytest.mark.slow
def test_unit_string_chain_game_sites():
    """OTCHLAN 0D57 chains with call results, tables, and scratch reuse.

    0D57:5A1A copies G15DA to a temp, calls the string
    function P6912 at 5A35 on a Word, appends `;`, and
    assigns back; 0D57:1F43 copies a literal, appends the
    scaled `G457B` element, and inserts into A0; 0D57:22FD
    reuses one scratch slot across Copy result arms with
    computed pointer sources and sibling chains. Call
    results and table elements are chain operands, and a
    Copy result arm counts as a scratch redefinition, so
    the audit source names the chains instead of leaving
    them BASM and stranding their literals. The parked
    13ED:3466 callee publishes its recovered
    `(string; var Byte; var Byte)` interface, so 0D57
    calls it with the literal and two local flags; 0D57:0C13
    writes Word function results through the long core, and
    6779's loop-separated result reload declares it a Word
    function.
    """
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    bundle = reconstruct_bundle(data, "OTCHLAN.EXE", census={})
    text = bundle["TPD0D57.PAS"]
    assert "function P6912(A1: Word): string;" in text
    assert ("G15DA := Concat(G15DA, "
            "P6912(L1026), ';');") in text
    assert "G457B[L1038 - 200]" in text
    assert "L824 := P6912(" in text
    assert ("G14DA := Concat(G14DA, "
            "P6912(L776), ';');") in text
    assert ("TPD13ED.P3466('targowanie', "
            "L1572, L1573);") in text
    assert ("procedure P3466(A0: string; var A1: Byte; "
            "var A2: Byte);") in bundle["TPD13ED.PAS"]
    assert "function P6779(A0: Word; A1: Byte): Word;" in text
    # The measured standard pair renders implicitly.
    assert ("WriteLn('[', "
            "P6779(L260, 1)") in text
    # The 63F9 C-chain threads a char through its own scratch
    # temp (probe C1 in probes/py/concatchain_probe.py), so it
    # renders with the spelling matching the temp geometry.
    assert "  L266 := Concat(L266, A0[L278]);" in text
    # Table-source and table-dest assigns resolve through the
    # carved layouts (17C6's message and record tables).
    assert "  G457B[L257] := L770;" in bundle["TPD17C6.PAS"]
    # 13ED's 40-element record table declares naturally 1-based
    # at ds:31EA (the code's own element numbering), so indexed
    # arms use the index unchanged.
    assert "G31EA: array[1..40] of T31EA;" in bundle["TPD0D57.PAS"]
    assert "G31EA[L257].F0002" in bundle["TPD13ED.PAS"]
    assert "G31EA[L259].F0002" in bundle["TPD13ED.PAS"]
    assert ("G31EA[1].F0002 := 'miecze';"
            in bundle["TPD13ED.PAS"])
    assert "G31EA[L1].F0001" in bundle["TPD13ED.PAS"]


@pytest.mark.slow
def test_55ca_pointer_table_and_far_params():
    """OTCHLAN 0D57:55CA walks a 101-element far-pointer table.

    The pointer array at ds:3048h is carved as one table (its
    individual pointer cells stay superseded), the pointee
    record type is emitted for its `^T304C` element, and the
    span names indexed fields, empty-string clears, far var
    parameter stores, and string-expression call arguments.
    Probe PT1/PT2 in probes/py/ptrfield_probe.py compile the
    same source shapes. The unit converts whole but stays
    OBJ-backed on its absolute data view.
    """
    from pathlib import Path
    from tpdecomp.project import reconstruct_bundle
    from tpdecomp.unit_reconstruct import sweep_data_tables
    data = Path(__file__).parent.joinpath("OTCHLAN.EXE").read_bytes()
    bundle = reconstruct_bundle(data, "OTCHLAN.EXE", census={})
    text = bundle["TPD0D57.PAS"]
    host = bundle["TPD0D57.PAS"]
    assert "G3048: array[0..100] of ^T304C;" in host
    assert "T304C = record" in host
    assert "procedure P55CA(A0: string; var A1: Byte; " \
        "var A2: Word);" in text
    assert ("G3048[G31E4]^.F0000 := "
            "L802;") in text
    assert ("G3048[G31E4]^.F0009 := "
            "Concat(G3048[G31E4]^.F0009, "
            "P6912(G31DC), ';');") in text
    assert "P1A17('wstep' + L286);" in text
    assert ("P1F34(P6912(G31DC), 1, 1, "
            "L1058);") in text
    assert "A1 := P66A7(30) + 50;" in text
    assert "A2 := P66A7(20) + 20;" in text
    assert "A1 := '';" in text
    assert "A3 := '';" in text
    assert "WriteLn('Zdobywasz ', A1, " \
        "' punkty doswiadczenia');" in text
    tables = sweep_data_tables(data, [0xD57], [])
    assert tables[0x3048] == (101, 4, "pointer", None)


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


@pytest.mark.slow
def test_boolean_call_condition_game_sites():
    """OTCHLAN 17C6:273F conditions call the Boolean function P3645.

    The second site passes the scaled `G457B[L514 - 200]`
    table element as the second string argument, and both
    sites test the AX result with `or al, al ; je`. The
    Boolean call-condition row plus the shared scaled-table
    argument arm render the source; probe BCT in
    probes/py/boolcall_probe.py reproduces the call, table
    setup, and result test. The unit now converts whole (the
    complete source is parked in the OBJ-backed audit comment).
    """
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    bundle = reconstruct_bundle(data, "OTCHLAN.EXE", census={})
    text = bundle["TPD17C6.PAS"]
    assert "Partial reconstruction" not in text
    assert ("if TPD13ED.P3645('a', "
            "G457B[L514 - 200]) then begin" in text)
    assert ("if not TPD13ED.P3645('w', L768) then begin"
            in text)


@pytest.mark.slow
def test_folded_record_table_game_site():
    """OTCHLAN 17C6:0721 uses the 0x46D0 record table.

    The initialization loop and direct field writes address
    the table from its own lower bound, so the sweep declares
    the 210-element array naturally 1-based at 0x46D0 and the
    scaled/direct record rows name its fields unchanged. Text
    writes come through the direct string row and the scaled
    record-string row; word constants use the record field
    row. Probe R3 in probes/py/recordfold_probe.py pins the
    1-based 15-byte record lowering. The span converts and
    the unit converts whole (parked full on its absolute data
    view).
    """
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    bundle = reconstruct_bundle(data, "OTCHLAN.EXE", census={})
    text = bundle["TPD17C6.PAS"]
    assert "Partial reconstruction" not in text
    assert "G46D0[L1].F0006 := 'ks332;';" in text
    assert "G46D0[1].F0002 := 4;" in text
    assert "G46D0[1].F0006 := 'ky348;';" in text
    assert "G46D0[67].F0004 := 70;" in text
    host = bundle["TPD0D57.PAS"]
    assert "G46D0: array[1..210] of T46D0;" in host
    assert "F0006: string[8];" in host
    assert "G4966: Integer;" not in host
    main = bundle["OTCHLAN.PAS"]
    assert ("G46D0[45].F0002 := "
            "G58AC + 1;") in main


@pytest.mark.slow
def test_unit_1ad0_expression_chain_game_site():
    """OTCHLAN 17C6:1AD0 converts whole and compiles.

    The span builds a keyboard map string from three linked
    byte tables, the two counters and the 5870h cursor, then
    compares and rewrites scaled 0x46D0 record strings. The
    low tables now come from the shared low unit, so the chain
    renders `TPDLOW.Low.K0000[...]` and `TPDLOW.Low.K005B[G5870]`
    instead of a unit-local absolute alias; the host-gap 5870h
    cursor is a real owner-side Word in the host record. Probe
    EXPR9 in probes/py/strexpr_probe.py pins the three-arm
    chain lowering.
    """
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    census: dict = {}
    bundle = reconstruct_bundle(data, "OTCHLAN.EXE", census=census)
    assert census["TPD17C6.PAS"] == (11, 11, None)
    text = bundle["TPD17C6.PAS"]
    assert "Full reconstruction parked" not in text
    assert "absolute $0000:" not in text
    assert "TPDLOW" in text
    assert "W5870" not in text
    assert "G5870 := G5870 + 1;" in text
    assert ("G46D0[L1281].F0006 := "
            "TPDLOW.Low.K0000[G586A] + TPDLOW.Low.K002E[G586C] + "
            "L1024 + TPDLOW.Low.K005B[G5870] + ';';") in text
    assert ("if G46D0[L1281].F0006 = 'le345;' then begin"
            in text)
    assert ("G46D0[L1281].F0006 := 'ld345;';" in text)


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


def test_word_refinement_declares_index():
    """Refined words declare index variables (game 0D57:0x31E4).

    Unit-evidenced words survive the scrub and carve
    exact cells from covering filler, so the host
    declares the shared index; init-only stores never
    evidence.
    """
    from tpdecomp.reconstruct import analyse, _var_items
    from tpdecomp.unit_reconstruct import (
        refine_global_items, scrub_var_evidence, unit_var_evidence)
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    art, split, _, _, pre = analyse(data)
    items = _var_items(data, split, pre)
    merged = {}
    for para in (0xD57, 0x13ED, 0x17C6):
        for off, kind in (unit_var_evidence(data, para) or {}).items():
            if kind == "integer" or off not in merged:
                merged[off] = kind
    assert merged.get(0x31E4) == "word"
    assert merged.get(0x1747) == "word"
    clean = scrub_var_evidence(items, merged)
    assert clean.get(0x31E4) == "word"
    assert 0x1747 not in clean
    refined = refine_global_items(items, clean)
    assert refined is not None
    assert ("word", 0x31E4, 2) in refined
    assert ("word", 0x586A, 2) in refined


def test_word_refinement_declares_shared():
    """Generic word evidence declares shared Integer cells once.

    The shared index and counters carry only the generic
    2-byte shape (stores/copies); no airtight unsigned use
    forces Word, so the host declares Integers (guests
    qualify); the decl, not any single row, is the slice's
    contract - parked bodies keep pooling where their other
    gates fail. The host is 0D57: the guests' byte accesses
    name cells it owns, so it hosts the shared record.
    """
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    census = {}
    bundle = reconstruct_bundle(data, "OTCHLAN.EXE", census=census)
    src = bundle["TPD0D57.PAS"]
    assert "  G31E4: Integer;" in src
    assert "  G586A: Integer;" in src
    assert "  G586C: Integer;" in src


def test_str_eq_cmp_shape_recognised(bombki_analysis):
    """String equality compares: 160 in BOMBKI, setup plus jcc each.

    The shape is the (variable, literal) argument sequence, one far
    call identified by helper fingerprint (equality), and the
    immediately following je/jne consuming the flags - no other
    instruction may intervene. Span16's command dispatch is 68 such
    sites naming 12 of the 13 records its WriteLn shapes leave
    uncovered (the thirteenth, 5FBDh, goes through a Write-arity
    shape with width words instead).
    """
    shape = [Insn(0, bytes.fromhex("bf6405"), "mov", "di, 0x564"),
             Insn(3, b"\x1e", "push", "ds"),
             Insn(4, b"\x57", "push", "di"),
             Insn(5, bytes.fromhex("bfc05f"), "mov", "di, 0x5fc0"),
             Insn(8, b"\x0e", "push", "cs"),
             Insn(9, b"\x57", "push", "di"),
             Insn(10, b"\x9a" + (0x9D7).to_bytes(2, "little") + b"\x71\x1c",
                  "lcall", "0x1c71, 0x9d7", reloc=True,
                  far_call=(0x1C71, 0x9D7)),
             Insn(15, b"\x75\x05", "jne", "0x1c", branch_target=0x1C)]
    helpers = {0x9D7: HelperShape("str_eq", 0, False, "")}
    assert str_eq_cmp(shape, 0, helpers) == (0x0564, 0x5FC0, 0x1C, 17, "=")
    jeshaped = list(shape)
    jeshaped[-1] = Insn(15, b"\x74\x05", "je", "0x1c", branch_target=0x1C)
    assert str_eq_cmp(jeshaped, 0, helpers) == (0x0564, 0x5FC0, 0x1C, 17, "<>")
    # No helper, and a wrong helper: not a compare.
    assert str_eq_cmp(shape, 0, {}) is None
    wrong = {0x9D7: HelperShape("text_writeln", 0, False, "")}
    assert str_eq_cmp(shape, 0, wrong) is None
    # Truncated run, a shifted window, and a relocated setup word.
    assert str_eq_cmp(shape[:-1], 0, helpers) is None
    assert str_eq_cmp(shape, 1, helpers) is None
    moved = list(shape)
    moved[0] = Insn(0, bytes.fromhex("bf6405"), "mov", "di, 0x564",
                    reloc=True)
    assert str_eq_cmp(moved, 0, helpers) is None
    # A non-jcc follower is not the shape (flags need their jump).
    nojump = list(shape)
    nojump[-1] = Insn(15, b"\x90", "nop", "")
    assert str_eq_cmp(nojump, 0, helpers) is None


    # BOMBKI-anchored: 160 sites, all followed by their jump; span16
    # holds 68 naming 12 of the 13 records its WriteLn shapes leave
    # uncovered (5FBD '%.' goes through the Write-arity shape with
    # width words via helper 0789h instead).
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, pre_relocs = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    real_helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    segments, gaps, code_insns = _pre_entry_segments(split.pre_entry,
                                                    pre_relocs)
    sites = []
    for start, insns in sorted(code_insns.items()):
        if gaps[start][1] != "code":
            continue
        for n in range(len(insns)):
            got = str_eq_cmp(insns, n, real_helpers)
            if got is not None:
                sites.append((insns[n].addr,) + got)
    assert len(sites) == 160
    assert sum(1 for _, _, _, target, _, _ in sites
               if target is not None) == 160
    span16 = [site for site in sites if 0x68BC <= site[0] < 0x7D6B]
    assert len(span16) == 68
    assert {var for _, var, _, _, _, _ in span16} == {0x0564}
    uncovered = {0x5FC0, 0x5FC5, 0x600D, 0x6015, 0x601C,
                 0x6023, 0x602C, 0x6033, 0x6390, 0x6438, 0x653B, 0x664E}
    assert uncovered <= {lit for _, _, lit, _, _, _ in span16}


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


def test_write_mixed_call_shape_recognised(bombki_analysis):
    """One Write arity: (Long, String, Long, Char), 16 sites, 67 bytes.

    The shape is the file setup, two Integer-promoted longs, one
    code-segment literal, and one char immediate feeding the Write-Long,
    Write-Str, Write-Char arms plus the Write closer and IOResult, each
    gated by helper fingerprint. Probe W5 proves the skeleton; all 16
    BOMBKI sites share identical variables (file 07A2h, longs 019Ch
    and 01D4h) and the '>' char, differing only in the literal - twelve
    naming span16's 5FBDh plus one each in four earlier runs.
    """
    shape = [Insn(0, bytes.fromhex("bfa207"), "mov", "di, 0x7a2"),
             Insn(3, b"\x1e", "push", "ds"),
             Insn(4, b"\x57", "push", "di"),
             Insn(5, bytes.fromhex("a19c01"), "mov", "ax, [0x19c]"),
             Insn(8, b"\x99", "cdq", ""),
             Insn(9, b"\x52", "push", "dx"),
             Insn(10, b"\x50", "push", "ax"),
             Insn(11, b"\x31\xc0", "xor", "ax, ax"),
             Insn(13, b"\x50", "push", "ax"),
             Insn(14, b"\x9a" + (0x789).to_bytes(2, "little") + b"\x71\x1c",
                  "lcall", "0x1c71, 0x789", reloc=True,
                  far_call=(0x1C71, 0x789)),
             Insn(19, bytes.fromhex("bfbd5f"), "mov", "di, 0x5fbd"),
             Insn(22, b"\x0e", "push", "cs"),
             Insn(23, b"\x57", "push", "di"),
             Insn(24, b"\x31\xc0", "xor", "ax, ax"),
             Insn(26, b"\x50", "push", "ax"),
             Insn(27, b"\x9a" + (0x701).to_bytes(2, "little") + b"\x71\x1c",
                  "lcall", "0x1c71, 0x701", reloc=True,
                  far_call=(0x1C71, 0x701)),
             Insn(32, bytes.fromhex("a1d401"), "mov", "ax, [0x1d4]"),
             Insn(35, b"\x99", "cdq", ""),
             Insn(36, b"\x52", "push", "dx"),
             Insn(37, b"\x50", "push", "ax"),
             Insn(38, b"\x31\xc0", "xor", "ax, ax"),
             Insn(40, b"\x50", "push", "ax"),
             Insn(41, b"\x9a" + (0x789).to_bytes(2, "little") + b"\x71\x1c",
                  "lcall", "0x1c71, 0x789", reloc=True,
                  far_call=(0x1C71, 0x789)),
             Insn(46, bytes.fromhex("b03e"), "mov", "al, 0x3e"),
             Insn(48, b"\x50", "push", "ax"),
             Insn(49, b"\x31\xc0", "xor", "ax, ax"),
             Insn(51, b"\x50", "push", "ax"),
             Insn(52, b"\x9a" + (0x67B).to_bytes(2, "little") + b"\x71\x1c",
                  "lcall", "0x1c71, 0x67b", reloc=True,
                  far_call=(0x1C71, 0x67B)),
             Insn(57, b"\x9a" + (0x5FE).to_bytes(2, "little") + b"\x71\x1c",
                  "lcall", "0x1c71, 0x5fe", reloc=True,
                  far_call=(0x1C71, 0x5FE)),
             Insn(62, b"\x9a" + (0x291).to_bytes(2, "little") + b"\x71\x1c",
                  "lcall", "0x1c71, 0x291", reloc=True,
                  far_call=(0x1C71, 0x291))]
    helpers = {0x789: HelperShape("text_write_long", 0, True, ""),
               0x701: HelperShape("text_write_str", 0, True, ""),
               0x67B: HelperShape("text_write_char", 0, True, ""),
               0x5FE: HelperShape("text_write_close", 0, True, ""),
               0x291: HelperShape("io_check", 0, False, "")}
    assert write_mixed_call(shape, 0, helpers) == \
        (0x07A2, 0x019C, 0x5FBD, 0x01D4, 0x3E, 67)
    # No helpers, and a wrong arm: not the shape.
    assert write_mixed_call(shape, 0, {}) is None
    wrong = dict(helpers)
    wrong[0x67B] = HelperShape("text_writeln", 0, True, "")
    assert write_mixed_call(shape, 0, wrong) is None
    # Truncated run, a shifted window, a relocated setup word.
    assert write_mixed_call(shape[:-1], 0, helpers) is None
    assert write_mixed_call(shape, 1, helpers) is None
    moved = list(shape)
    moved[3] = Insn(5, bytes.fromhex("a19c01"), "mov", "ax, [0x19c]",
                    reloc=True)
    assert write_mixed_call(moved, 0, helpers) is None
    # BOMBKI-anchored: 16 identical-argument sites at 67 bytes.
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, pre_relocs = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    real_helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    segments, gaps, code_insns = _pre_entry_segments(split.pre_entry,
                                                    pre_relocs)
    records = {s for kind, s, _, _ in segments if kind == "string"}
    sites = []
    for start, insns in sorted(code_insns.items()):
        if gaps[start][1] != "code":
            continue
        for n in range(len(insns)):
            got = write_mixed_call(insns, n, real_helpers)
            if got is not None:
                sites.append((insns[n].addr,) + got)
    assert len(sites) == 16
    assert {(s[1], s[2], s[4], s[5], s[6]) for s in sites} == \
        {(0x07A2, 0x019C, 0x01D4, 0x3E, 67)}
    assert {s[3] for s in sites} == \
        {0x53DB, 0x56D6, 0x58C8, 0x5B34, 0x5FBD}
    assert all(lit in records for _, _, _, lit, _, _, _ in sites)


def test_pascal_string_literal_escapes_shortstring_bytes():
    """Native Pascal literals keep quotes and arbitrary bytes exact."""
    from tpdecomp.reconstruct import _pas_string_literal
    assert _pas_string_literal(b"plain 'text'") == "'plain ''text'''"
    assert _pas_string_literal(b"A\x01B\x80\xff") == "'A'#1'B'#128#255"
    assert _pas_string_literal(b"") == "''"


def test_plain_span16_converts_ifs(bombki_text):
    """Span16 68BCh: conditions plus bodies go native together.

    Ten spans are plain now; span16 contributes 51 WriteLn, 12 mixed
    Write, and 68 conditions (106 `=` to 6 `<>` overall). Its 64-record
    run leaves the db listing, including the twelve 5FBDh uses of the
    mixed Write shape; span04's 2B75h record hoists for the Insert
    statement, and 27 WYJSCIE dispatch gotos convert.
    """
    import re
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    text = bombki_text
    # The default `same-line` join can put a call on its `if ...
    # then` header, so count the statement anywhere.
    assert len(re.findall(r"\bWriteLn\(", text)) == 615
    # 106 pre-entry plus body then-block compares plus 27
    # `WYJSCIE ... goto LF5C2` dispatch (stale goto indexes
    # once dissolved them all; re-resolved by site, the late
    # tails fit); `<>` rows stay on the body's raw far-jump tails. Fused `and`
    # headers keep every condition text once, so tallies count
    # occurrences in non-or `if` lines, not line heads.
    if_lines = [line for line in text.splitlines()
                if re.match(r"^\s*if ", line) and " or " not in line]
    # Near `and`-chain heads (BOMKI 291Ch and siblings, then the
    # plain pieces' 3E8Eh/4F53h/548Ah/68BCh heads): the natural
    # wrapper replaces each `if <> there goto join;` row and its
    # db transfer, so the `G0564 = '` heads now include the
    # converted sites while their `<>` rows fold in; exit-targeted
    # rows read as early exits (`if G0564 = 'x' then Exit;`, 13 of
    # them). The body's far-jump tails inverted to
    # affirmative ifs (see the inversion row), so the
    # tallies below count the converted sites as `=`.
    # 337/0 since the far repeat-or closes the
    # POL-ELF race loop (the 5-leg and-chain and the
    # goto read as one `until` or instead); 337/6
    # before, when the far string-if inversion folded
    # the 16 db transfers.
    assert sum(line.count("G0564 = '") for line in if_lines) == 337
    assert sum(line.count("G0564 <> '") for line in if_lines) == 0
    assert text.count(
        "  Write(G019C, '%.', G01D4, '>');") == 45
    assert "string at 5FBDh" not in text
    assert "{ code-referenced Pascal short string at 2B75h }" not in text
    assert "  G0564 := 'JA';" in text.splitlines()


def test_plain_span05_converts_writeln_and_assign(bombki_text):
    """Span05 36F4h: seven WriteLn plus one string assignment go native.

    The run's eight records regenerate in first-use order across both
    statement kinds, so the piece becomes a plain procedure and its
    records leave the db listing (span04's 2B75h record hoists for
    the Insert statement).
    """
    import re
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    text = bombki_text
    assert text.count("  G0564 := 'PAMIETAJ';") == 1
    assert text.count("  G0564 := 'ZDOLNOSCI';") == 1
    # The default `same-line` join can put a call on its `if ...
    # then` header, so count the statement anywhere.
    assert len(re.findall(r"\bWriteLn\(", text)) == 615
    assert "string at 36EBh" not in text
    assert "string at 356Fh" not in text
    assert "{ code-referenced Pascal short string at 2B75h }" not in text


def test_data_base_pad_covers_hidden_file_io(bombki_text, otchlan_text):
    """TPC uses ds:0050h with transfers hidden in asm, ds:0052h with them.

    The var model claims ds:0052h (true for the original, whose file
    I/O is visible Pascal). With no transfer statement in the
    emitted code a 2-byte pad variable opens the section so named
    references land on their claimed offsets; only Read/Write
    transfers reserve the two bytes (probes
    build/tmp/base{,2,3}_probe.py - Assign/Reset/Rewrite/Close/
    Append/Erase/Rename stay at ds:0050h). The plain-procedure
    pieces make transfers visible for real (six WriteLn statements
    in piece 0Bh), so the pad is no longer emitted and the base is
    native - the same offsets either way. OTCHLAN's transfers
    used to stay hidden (three Assigns do not count), so its
    pad stood first; the OTCHLAN-RTL WriteLn/io_check
    fingerprints make its WriteLn transfers visible,
    dropping its pad the same way while every offset holds.
    """
    from tpdecomp.reconstruct import _Line, _visible_file_io
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    text = bombki_text
    assert "P0050" not in text              # pad gone: transfers visible
    assert "  G0052: Integer; { ds:0052h }" in text
    assert "WriteLn('" in text                # the visible transfers
    assert text.count("WriteLn('###################!!!CHECKPOINT!!!"
                      "#########################');") == 6
    piece_start = text.index("procedure TPD_CODE_PREFIX_0B;")
    piece_end = text.index("procedure TPD_CODE_PREFIX_0C;", piece_start)
    piece = text[piece_start:piece_end]
    head = piece.splitlines()[:2]
    # Structured since the unit renderer takes the piece: no labels.
    assert head == ["procedure TPD_CODE_PREFIX_0B;", "begin"]
    assert "assembler;" not in piece
    assert "code-referenced Pascal short string at 5186h" not in text
    assert max(len(line) for line in text.splitlines()
               if line.startswith("  WriteLn(")) <= 120
    assert "P0050" not in otchlan_text     # pad gone: the OTCHLAN-RTL
    # WriteLn/io_check fingerprints; the measured standard pair
    # (5902h/5A02h) renders implicitly, so no file operand is named.
    assert "WriteLn('" in otchlan_text
    assert "WriteLn(G5A02" not in otchlan_text
    # (G00C4 is a System.RandSeed view in the host unit, see
    # test_otchlan_host_aliases_the_system_randseed_cells.)
    assert not _visible_file_io([], [[_Line("  G01D6 := 11;", stmt=True)]])
    assert _visible_file_io([], [[_Line("  Writeln(T, S);", stmt=True)]])
    assert not _visible_file_io(
        [], [[_Line("  Assign(G2D3A, 'book.dat');", stmt=True)]])


def test_packed_pushes_withdraw_instead_of_failing_model(otchlan_analysis):
    """Conflicting 256-byte claims withdraw; the model survives.

    OTCHLAN pushes 62 distinct pointer addresses, many one byte
    apart (short strings and byte variables, not isolated
    256-byte blocks): the old all-or-nothing layout returned
    None on the first inner reference, starving every converter
    (main sat at 46 Pascal lines). Withdrawn claims stay
    modeled through their word/byte refs; isolated blocks keep
    their kinds, and only load-backed pairs join (the
    load-backed 0x58A8 pair covers its push-only 0x58AA
    rival; push-only 0x5884/0x5886 stay Integers - the
    program reads [5884] widened through cwd, an Integer
    use no LongInt reproduces). Compare-evidenced short
    strings still claim
    a reference-bounded string (0x216, 0x1B0), and Write-arm
    evidence keeps files files (0x5A02 is text).
    """
    from tpdecomp.reconstruct import _var_items
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    _, split, _, _, pre_relocs = otchlan_analysis
    items = _var_items(data, split, pre_relocs)
    assert items is not None
    # 180 since bounded-copy maxlens carve sized strings: the
    # 02E2h/02E6h/02EAh/02F2h string[3] cells plus the 100-cap
    # shrinks of 0142h/01B0h (was 173; see _element_refs for
    # the element-access rule): 00DCh/0142h/0C38h/0D38h stay
    # strings.
    assert len(items) == 180
    model = {off: kind for kind, off, _ in items}
    assert model[0x00DC] == "string" and model[0x0142] == "string"
    assert model[0x0C38] == "string" and model[0x0D38] == "string"
    assert model[0x5A02] == "text"
    assert model[0x0216] == "string"
    assert model[0x01B0] == "string"
    assert model[0x01AE] == "word"
    assert model[0x1256] == "longint"
    assert model[0x58A8] == "longint"
    assert 0x58AA not in model
    assert model[0x5884] == "integer"
    assert model[0x5886] == "integer"


def test_unreferenced_gap_fillers_use_common_scalar_types(bombki_text):
    """Common-size gaps use frequent scalar spellings, not inferred semantics."""
    from tpdecomp.data_layout import gap_filler_type
    from tpdecomp.reconstruct import _emit_var_section
    from tpdecomp.unit_reconstruct import _global_record

    assert {size: gap_filler_type(size) for size in
            (1, 2, 3, 4, 6, 8, 10, 12)} == {
                1: "ShortInt", 2: "Integer", 3: None, 4: "LongInt",
                6: "Real", 8: "Double", 10: "Extended", 12: None}

    section = _emit_var_section([
        ("filler", 0x52, 1), ("filler", 0x54, 2),
        ("filler", 0x56, 4), ("filler", 0x5A, 3),
    ])
    assert "F0052: ShortInt;" in section
    assert "F0054: Integer;" in section
    assert "F0056: LongInt;" in section
    assert "F005A: array[0..2] of Byte;" in section
    assert ("F names mark unreferenced gaps; their types are layout-only\n"
            "    placeholders, not recovered declarations.") in section

    unaligned = _emit_var_section([("filler", 0x52, 1),
                                   ("filler", 0x53, 2)])
    assert "F0053: ShortInt;" in unaligned
    assert "F0054: array[0..0] of Byte;" in unaligned

    packed, names, size = _global_record([
        ("filler", 0x52, 1), ("filler", 0x53, 2),
        ("filler", 0x55, 4), ("filler", 0x59, 3),
    ], base=0x52)
    assert packed == ["  F0052: ShortInt;"
                      " { unreferenced gap at ds:0052h }",
                      "  F0053: ShortInt;"
                      " { unreferenced gap at ds:0053h }",
                      "  F0054: array[0..0] of Byte;",
                      "  F0055: ShortInt;"
                      " { unreferenced gap at ds:0055h }",
                      "  F0056: array[0..2] of Byte;",
                      "  F0059: ShortInt;"
                      " { unreferenced gap at ds:0059h }",
                      "  F005A: array[0..1] of Byte;"]
    assert names == {}
    assert size == 10

    implicit, _, _ = _global_record([
        ("integer", 0x52, 2), ("integer", 0x54, 2),
        ("word", 0x56, 2), ("filler", 0x58, 2),
    ], base=0x52)
    assert implicit == ["  G0052: Integer; { ds:0052h }",
                        "  G0054: Integer; { ds:0054h }",
                        "  G0056: Word; { ds:0056h }",
                        "  F0058: Integer;"
                        " { unreferenced gap at ds:0058h }"]

    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    text = bombki_text
    assert "F0064: Integer; { unreferenced gap at ds:0064h }" in text
    assert "F0072: Integer; { unreferenced gap at ds:0072h }" in text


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


def test_main_body_word_copies_render(bombki_bundle):
    """Main-body A1/A3 pairs convert (the word_copy arm's caller).

    Twelve main-body accumulator copies render as Pascal
    (three each into G017E/G0184/G0186, two into G019C - both
    fused into single-line ifs - and one into G01D6); the
    017E/0184/0186 cells each carry one more from the span
    path already, and the plain path contributes a third
    G019C copy (vision_plaincopy.md).
    """
    main = bombki_bundle["BOMBKI.PAS"]
    assert main.count("G017E := G01D6;") == 4
    assert main.count("G0184 := G01D6;") == 4
    assert main.count("G0186 := G01D6;") == 4
    assert main.count("G019C := G0664;") == 3
    assert main.count("G01D6 := G0180;") == 1
    assert "mov ax, word ptr [1D6h]\n        mov word ptr [17Eh], ax" \
        not in main


def test_main_body_expr_assigns_render(bombki_bundle):
    """Main-body multi-op expressions convert (the expr arm).

    The two multi-op sites render through the shared
    expr_store_assign shape (probes EXPR/EXPR2 plus AC1/SH1
    in probes/py/arithchain_probe.py): the sub-then-add
    chain and the shl multiply-add (rendered in threading
    order - probe SH1b proves `G + H * 2` lowers
    identically).
    """
    main = bombki_bundle["BOMBKI.PAS"]
    assert main.count("G019C := G019C - 25 + G0190;") == 1
    assert main.count("G019C := G018C * 2 + G019C;") == 1


def test_main_body_inc_tails_render(bombki_bundle):
    """Main-body inc/dec expression tails convert.

    The add-inc-inc site renders through the shared
    expr_store_assign shape (probes AI2/AI1/AI3/AID1/AID2
    in probes/py/arithchain_probe.py pin the inc range:
    one or two trailing inc/dec fold into the constant,
    three never occur).
    """
    main = bombki_bundle["BOMBKI.PAS"]
    assert main.count("G01AE := G01AE + G018C + 2;") == 1


def test_main_body_long_ifs_render(bombki_bundle):
    """Main-body LongInt ifs convert (the long-if caller).

    The three money-cell compares render through long_cond
    in the main head scan (probes LT0/LT200/GT199F in
    probes/py/longcmp_probe.py): the lt-0 clamp, the lt-imm
    absorbed into its and-chain, and the far-gt whose twin
    near transfers target the inner end.
    """
    main = bombki_bundle["BOMBKI.PAS"]
    assert main.count("if G021A < 0 then begin") == 1
    assert main.count("and (G021A < 200) then begin") == 1
    assert main.count("if G021A > 199 then begin") == 1


def test_main_body_strclear_renders(bombki_bundle):
    """Main-body empty-string clear converts.

    The length-byte zeroing renders `S := ''` (probe SC1
    in probes/py/emptystr_probe.py), matching the unit
    row's two twins.
    """
    main = bombki_bundle["BOMBKI.PAS"]
    assert main.count("G0264 := '';") == 1


def test_otchlan_long_range_ifs_render(otchlan_text):
    """OTCHLAN hunger/thirst range checks fold into and-chains.

    The lt-imm row spreads past BOMBKI: eight money-cell
    range tests render `(L > lo) and (L < hi)` with their
    status term (probes LT200/LT40000 in
    probes/py/longcmp_probe.py), dissolving sixteen
    goto-labels with the nested asm remnants.
    """
    import re
    folds = [line for line in otchlan_text.splitlines()
             if re.search(r"G1262 > \d+\) and \(G1262 < \d+\)", line)]
    assert len(folds) == 8


def test_or_chain_shape(bombki_analysis):
    """`or` of string equalities: je-run plus terminal jne, one header.

    Probe ORN in probes/py/bool_probe.py proves TPC threads an `or`
    of equalities as je-to-then per disjunct with the last disjunct
    jumping to the join on inequality. BOMBKI 129Dh carries seven
    such chains (10, 14, 6, 3, 13, 8, and 5 disjuncts); 0F5Dh and
    1BC4h carry none, so the plain-condition path there is
    untouched. The long ones thread distance-driven far forms
    (probe STROR in probes/py/stror_probe.py): far rungs ride
    skip plus transfer to the head, and a far join threads the
    terminal taken-to-head plus transfer.
    """
    from tpdecomp.disasm import or_chain
    helpers = {0x9D7: HelperShape("str_eq", 0, False, "")}

    def disjunct(addr, lit, jump, target):
        return [Insn(addr, bytes.fromhex("bf6405"), "mov", "di, 0x564"),
                Insn(addr + 3, b"\x1e", "push", "ds"),
                Insn(addr + 4, b"\x57", "push", "di"),
                Insn(addr + 5, bytes.fromhex("bf%02x00" % lit), "mov",
                     "di, 0x%x" % lit),
                Insn(addr + 8, b"\x0e", "push", "cs"),
                Insn(addr + 9, b"\x57", "push", "di"),
                Insn(addr + 10, b"\x9a" + (0x9D7).to_bytes(2, "little")
                     + b"\x71\x1c", "lcall", "0x1c71, 0x9d7", reloc=True,
                     far_call=(0x1C71, 0x9D7)),
                Insn(addr + 15, jump, "je" if jump[:1] == b"\x74" else "jne",
                     hex(target), branch_target=target)]

    first = disjunct(0, 0x10, b"\x74\x09", 0x22)
    second = disjunct(17, 0x30, b"\x75\x06", 0x30)
    body = first + second
    assert or_chain(body, 0, helpers) == ([(0x564, 0x10), (0x564, 0x30)],
                                          0x22, 0x30, 34)
    assert or_chain(body, 8, helpers) is None
    assert or_chain(first, 0, helpers) is None
    # Distance-driven far forms (probe STROR in
    # probes/py/stror_probe.py): far rungs ride skip plus
    # transfer to the head, near rungs stay bare taken, and a
    # far join threads the terminal taken-to-head plus
    # transfer.
    def jmpn(addr, target):
        disp = (target - addr - 3) & 0xFFFF
        return Insn(addr, bytes([0xE9, disp & 0xFF, disp >> 8]),
                    "jmp", hex(target), branch_target=target)

    fhead, fjoin = 0x103, 0x300
    chain = []
    for n in range(6):
        a = 20 * n
        chain += disjunct(a, 0x10 + n, b"\x75\x03", a + 20)
        chain.append(jmpn(a + 17, fhead))
    a = 0x78
    for n in range(7):
        disp = fhead - (a + 17)
        chain += disjunct(a, 0x20 + n,
                          bytes([0x74, disp & 0xFF]), fhead)
        a += 17
    assert a == 0xEF
    chain += disjunct(a, 0x40, b"\x74\x03", fhead)
    chain.append(jmpn(a + 17, fjoin))
    chain.append(Insn(fhead, b"\x90", "nop", "nop"))
    hitf = or_chain(chain, 0, helpers)
    assert hitf is not None and len(hitf[0]) == 14
    assert hitf[1:] == (fhead, fjoin, 6 * 20 + 7 * 17 + 20)
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    from tpdecomp.mz import parse_mz
    from tpdecomp.segments import analyse_unit
    from tpdecomp.disasm import disassemble
    from tpdecomp.reconstruct import analyse
    from tpdecomp.helpers import shape_offsets
    mz = parse_mz(data)
    _, _, system_seg, _, _ = bombki_analysis
    bounds = dict(mz.relocation_segment_ranges())
    shapes = shape_offsets(mz.image[system_seg * 16:bounds[system_seg] * 16])
    heads = {}
    for para in (0x0F5D, 0x1BC4, 0x129D):
        analysis = analyse_unit(data, para)
        base = para * 16
        segment = bytes(mz.image[base:base + analysis.size])
        relocs = {o for h, o in mz.relocs if h == para}
        matches = []
        for start, end in analysis.spans:
            body = disassemble(segment[start + 3:end - 2], start + 3,
                               {o for o in relocs if start + 3 <= o < end - 2})
            for pos in range(len(body)):
                hit = or_chain(body, pos, shapes)
                if hit is not None:
                    matches.append((body[pos].addr, len(hit[0]),
                                    body[pos].addr + hit[3]))
        # A chain head is a match no longer match contains.
        heads[para] = sorted(
            (addr, n) for addr, n, stop in matches
            if not any(other != addr and other <= addr < ostop
                       for other, _, ostop in matches))
    assert heads[0x0F5D] == [] and heads[0x1BC4] == []
    assert heads[0x129D] == [(0x2085, 10), (0x21A5, 14), (0x2342, 6),
                            (0x246F, 3), (0x2562, 13), (0x26BE, 8),
                            (0x2935, 5)]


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


def test_unit_numeric_or_pairs_convert(bombki_bundle):
    """129D numeric `or` ladders go native whole.

    The 49E1 dispatch ladder (and its twins) tests one variable
    against successive constants with a shared body per pair:
    exactly TPC's `or`-of-equalities lowering (probes
    JEOR/JEOR3), so all 32 runs (28 pairs, 3 triples, 1 quad)
    convert with the bodies they already had. 0F5D and 1BC4
    carry no numeric ors, so their paths are untouched. One
    ladder nests inside a flipped far-then block (a guard-goto
    to a far join reread as the then-block it regenerates),
    so the pins compare stripped lines. Two more ladders use
    distance-driven far forms (probes OR24/ORMIX2 in
    probes/py/or24_probe.py and probes/py/orfar2_probe.py):
    far rungs thread skip plus transfer to the body, and a
    far join threads the terminal taken-to-body plus transfer.
    """
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    src = bombki_bundle["TPD129D.PAS"]
    # `and`-fused headers also open with `if (` but carry no
    # `or`: only `or` disjuncts pin the ladder count.
    firsts = [line.strip() for line in src.splitlines()
              if line.strip().startswith("if (") and " or " in line
              and "'" not in line]
    assert len(firsts) == 34
    assert "if (G01B2 = 1) or (G01B2 = 2) then begin" in firsts
    assert "if (G01B2 = 3) or (G01B2 = 4) then begin" in firsts


def test_unit_var_evidence_129d(bombki_analysis):
    """Unit-evidenced word/integer kinds for 129D's refined offsets.

    The emitter's own kind rules run over the spans: `cdq` longs
    and signed loop-continue jumps evidence Integer, stores and
    Random evidence the generic 2-byte shape (Word evidence), and
    Integer wins on merge. Six offsets hit filler gaps
    (01B4/0214 retype, 01BA/01BC/01C0/01BE carve out of the
    8-byte gap - signed jumps evidence independently of
    direction, like the main map). The main-only model already
    reads the TPD1BC4 counters as Integer (no airtight unsigned
    use anywhere), so the unit notes agree instead of upgrading
    Word cells; everything else agrees with the main-segment
    model, and hosts/guests evidence nothing conflicting.
    """
    from tpdecomp.unit_reconstruct import refine_global_items, unit_var_evidence
    from tpdecomp.reconstruct import _var_items, analyse
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    _, main_split, _, _, main_relocs = bombki_analysis
    items = _var_items(data, main_split, main_relocs)
    model = {off: kind for kind, off, _ in items}
    merged = {}
    for para in (0x1BC4, 0x0F5D, 0x129D):
        for off, kind in (unit_var_evidence(data, para) or {}).items():
            if kind == "integer" or off not in merged:
                merged[off] = kind
            elif merged[off] == "byte" \
                    and kind in ("word", "integer"):
                merged[off] = kind
    # A byte cell may not carve into a cell the record already
    # owns: the string, table and record models keep their
    # extents (the project's scrub drops such notes).
    from tpdecomp.unit_reconstruct import scrub_var_evidence
    reserved = set()
    for kind, off, size in items:
        if kind in ("string", "bytes", "shbytes", "text"):
            reserved.update(range(off, off + size))
    merged = scrub_var_evidence(items, merged, reserved)
    assert merged[0x01B4] == "integer" and model[0x01B4] == "filler"
    assert merged[0x01BA] == "word" and model[0x01BA] == "filler"
    assert merged[0x01BC] == "word" and 0x01BC not in model
    assert merged[0x01C0] == "integer" and 0x01C0 not in model
    assert merged[0x0214] == "word" and model[0x0214] == "filler"
    for off in (0x666, 0x668, 0x66A, 0x66C, 0x66E,
                0x670, 0x672, 0x674, 0x676, 0x678):
        assert model[off] == "integer" and merged[off] == "integer"
    for off, kind in merged.items():
        if off in model and model[off] not in ("filler", "word", "integer",
                                             "byte", "shortint"):
            raise AssertionError((hex(off), kind, model[off]))
        if model.get(off) == "word":
            assert kind in ("word", "integer"), hex(off)
    refined = refine_global_items(items, merged)
    assert refined is not None
    got = {off: kind for kind, off, _ in refined}
    assert got[0x01B4] == "integer" and got[0x01BA] == "word"
    assert got[0x01BC] == "word" and got[0x01C0] == "integer"
    assert got[0x01BE] == "integer" and got[0x0214] == "word"
    # The bundle passes the airtight unsigned set: generic word
    # evidence carves Integer there, Word only on a forced offset.
    carved = {off: kind for kind, off, _ in
              refine_global_items(items, merged, set())}
    assert carved[0x01BA] == "integer"
    assert carved[0x01BC] == "integer"
    assert carved[0x01BE] == "integer"
    assert carved[0x01C0] == "integer"
    assert carved[0x0214] == "integer"
    kept = {off: kind for kind, off, _ in
            refine_global_items(items, merged, {0x01BA})}
    assert kept[0x01BA] == "word" and kept[0x01BC] == "integer"
    assert refine_global_items([("filler", 0x100, 2)], {0x101: "word"}) is None
    assert refine_global_items([("word", 0x100, 2)],
                               {0x100: "integer"}) == [("integer", 0x100, 2)]
    assert refine_global_items([("string", 0x100, 9)], {0x100: "word"}) is None


def test_typing_defaults_and_equality_literals(bombki_bundle):
    """BOMBKI typing defaults: Integer, ShortInt, signed literals.

    Word needs airtight unsigned use; every BOMBKI 2-byte cell is
    Integer. An unreferenced hole inside a scalar byte run stays a
    filler (F025A, not B025A), and ShortInt equality constants past
    0x7F are spelled as their signed value instead of casting the
    variable.
    """
    host = bombki_bundle["TPD129D.PAS"]
    assert "  F025A: ShortInt; { unreferenced gap at ds:025Ah }" in host
    # The 0263h gap models as implicit alignment padding once
    # the main string-if inversions land (the layout engine
    # re-pads identically, so later offsets hold - pinned by
    # the G0264 placement, not the filler spelling).
    assert "F0263" not in host
    assert "  G0264: string; { ds:0264h }" in host
    assert "B025A" not in host
    assert "if B0262 = -125 then begin" in host
    assert "Byte(B0262)" not in host
    for name, value in bombki_bundle.items():
        if not name.endswith(".PAS"):
            continue
        assert isinstance(value, str)
        assert ": Word;" not in value, name
        assert "Byte(" not in value, name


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


def test_read_int_call_shapes(bombki_analysis):
    """Numeric `Read`/`ReadLn`: 85 sites, file plus int arm plus store.

    Probe RD701 in probes/py/rd701_probe.py proves the shape: file
    setup, the integer arm, a word/byte/LongInt store, the Write
    closer (Read) or ReadLn terminator, and IOResult. BOMBKI reads
    integers through its own 072D arm; the stock toolchain reads
    them through the string arm instead, so converted sites
    substitute the helper exactly like every other helper move.
    Game arities: 78 closer-form, 7 terminator-form; destinations
    are word (76), one LongInt pair, and 9 byte stores (assembler
    regions only - no byte kind is modeled yet).
    """
    from tpdecomp.disasm import read_int_call
    from tpdecomp.reconstruct import _pre_entry_segments, analyse
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, pre_relocs = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    setup = bytes.fromhex("bf a2 06 1e 57")
    arm = bytes.fromhex("9a 2d 07 71 1c")
    closer = bytes.fromhex("9a fe 05 71 1c")
    term = bytes.fromhex("9a 9d 05 71 1c")
    io = bytes.fromhex("9a 91 02 71 1c")
    word = bytes.fromhex("a3 d0 01")
    byte = bytes.fromhex("a2 5c 02")
    long = bytes.fromhex("a3 1a 02 89 16 1c 02")
    calls = {"text_read_int": 0x72D, "text_write_close": 0x5FE,
             "text_readln": 0x59D, "io_check": 0x291}
    shapes = {off: HelperShape(name, 0, False, "") for name, off in
              calls.items()}
    code = setup + arm + word + closer + io
    insns = disassemble(code, 0, set())
    assert read_int_call(insns, 0, shapes) == \
        (0x6A2, ("word", 0x1D0), False, len(code))
    code = setup + arm + byte + term + io
    insns = disassemble(code, 0, set())
    assert read_int_call(insns, 0, shapes) == \
        (0x6A2, ("byte", 0x25C), True, len(code))
    code = setup + arm + long + closer + io
    insns = disassemble(code, 0, set())
    assert read_int_call(insns, 0, shapes) == \
        (0x6A2, ("long", 0x21A), False, len(code))
    assert read_int_call(insns, 1, shapes) is None
    _, _, pre_insns = _pre_entry_segments(split.pre_entry, set(pre_relocs))
    sites = []
    for _, group in sorted(pre_insns.items()):
        for n in range(len(group)):
            got = read_int_call(group, n, helpers)
            if got is not None:
                sites.append(got)
    assert len(sites) == 80
    assert sum(1 for _, _, term, _ in sites if term) == 1
    assert sum(1 for _, d, _, _ in sites if d[0] == "long") == 1
    assert sum(1 for _, d, _, _ in sites if d[0] == "byte") == 9


def test_word_arith_shapes(bombki_analysis):
    """Word/long assignment operators: inline load-op-store shapes.

    Probes ARTOP/ARTOP2 in probes/py/artop_probe.py and
    probes/py/artop2_probe.py prove each spelling: `W := 0` is
    xor-plus-store (the C7 06 form stays word_const_assign),
    `W := A + 1` is inc (never the mem-form `Inc`), `+/-2`
    double inc/dec, larger consts add/sub immediates, and the
    long forms carry pair loads/stores with the addend zero- or
    sign-extended. Probes ARTOP3/ARTOP4 show constants never
    widen (any dest/src kinds stay pure) while a mixed
    word/integer variable pair widens to 32-bit - so the
    emitters gate var-var pairs on same-kind operands and leave
    mixed ones (like 129D's `G01B2 := G018E - G01B6`) as bytes.
    Raw recognizer totals, kind-agnostic: body 35/10/22, pre
    110/28/18, 0F5D 9/8/10, 129D 190/14/56 (arith/long/zero).
    """
    from tpdecomp.disasm import (disassemble, long_arith_assign,
                                 long_random_assign,
                                 long_sub_random_assign,
                                 word_arith_assign, word_zero_assign,
                                 _stashed_random, _widened_byteprod,
                                 _widened_minteger)

    def at(hexbytes):
        return disassemble(bytes.fromhex(hexbytes), 0, set())

    zero = at("31 c0 a3 5a 00")
    assert word_zero_assign(zero, 0) == (0x5A, 5)
    assert word_zero_assign(zero, 1) is None
    assert word_arith_assign(at("a1 52 00 40 a3 50 00"), 0) == \
        (0x50, 0x52, "+", 1, True, 7)
    assert word_arith_assign(at("a1 52 00 48 a3 50 00"), 0) == \
        (0x50, 0x52, "-", 1, True, 7)
    double = at("a1 52 00 40 40 a3 50 00")
    assert word_arith_assign(double, 0) == (0x50, 0x52, "+", 2, True, 8)
    const = at("a1 52 00 05 0a 00 a3 50 00")
    assert word_arith_assign(const, 0) == (0x50, 0x52, "+", 10, True, 9)
    sub = at("a1 52 00 2d 0a 00 a3 50 00")
    assert word_arith_assign(sub, 0) == (0x50, 0x52, "-", 10, True, 9)
    # TPC never takes add/sub immediates 1 and 2 (inc/dec there).
    assert word_arith_assign(at("a1 52 00 05 01 00 a3 50 00"), 0) is None
    assert word_arith_assign(at("a1 52 00 2d 02 00 a3 50 00"), 0) is None
    var = at("a1 9c 01 03 06 8c 01 a3 9c 01")
    assert word_arith_assign(var, 0) == (0x19C, 0x19C, "+", 0x18C, False, 10)
    lzero = at("31 c0 a3 1a 02 a3 1c 02")
    assert long_arith_assign(lzero, 0) == (0x21A, 0x21A, "=", None, True,
                                           None, 8)
    # A second store past lo+2 is not a long zero (word zero matches).
    assert long_arith_assign(at("31 c0 a3 1a 02 a3 1e 02"), 0) is None
    assert word_zero_assign(lzero, 0) == (0x21A, 5)
    lconst = at("a1 1a 02 8b 16 1c 02 05 88 13 83 d2 00 a3 1a 02 89 16 1c 02")
    assert long_arith_assign(lconst, 0) == (0x21A, 0x21A, "+", 0x1388, True,
                                            None, 20)
    lsub = at("a1 1a 02 8b 16 1c 02 2d 64 00 83 da 00 a3 1a 02 89 16 1c 02")
    assert long_arith_assign(lsub, 0) == (0x21A, 0x21A, "-", 100, True,
                                          None, 20)
    lword = at("a1 52 00 31 d2 03 06 58 00 13 16 5a 00 a3 58 00 89 16 5a 00")
    assert long_arith_assign(lword, 0) == (0x58, 0x52, "+", None, False,
                                           "word", 20)
    lint = at("a1 12 02 99 03 06 1a 02 13 16 1c 02 a3 1a 02 89 16 1c 02")
    assert long_arith_assign(lint, 0) == (0x21A, 0x212, "+", None, False,
                                          "integer", 19)
    # Game anchors: F02D var-add, B437 long-plus-integer, C970 long zero.
    from tpdecomp.reconstruct import _pre_entry_segments, analyse
    from tpdecomp.segments import analyse_unit
    from tpdecomp.mz import parse_mz
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, _, _, pre_relocs = bombki_analysis
    body = list(split.body)
    idx = {ins.addr: n for n, ins in enumerate(body)}
    assert word_arith_assign(body, idx[0xF02D]) == \
        (0x19C, 0x19C, "+", 0x18C, False, 10)
    assert long_arith_assign(body, idx[0xB437]) == \
        (0x21A, 0x212, "+", None, False, "integer", 19)
    assert long_arith_assign(body, idx[0xC970]) == \
        (0x21A, 0x21A, "=", None, True, None, 8)
    # Long-plus-Random stores (probe MONFREE in
    # probes/py/monfree_probe.py): cast-free `I :=
    # I + Random(G * 2)` banks byte-exact - TPC widens the
    # mixed Integer/Word pair (probe ARTOP3) - with xor-zero
    # extension and set-bit stash forms, low-only store.
    from tpdecomp.helpers import HelperShape, shape_offsets
    lr_shapes = {0xBE4: HelperShape("random_limit", 2, False, "")}
    lr = at("a1 70 00 d1 e0 50 9a e4 0b 71 1c 31 d2 8b c8 8b da "
            "a1 d4 01 99 03 c1 13 d3 a3 d4 01")
    assert long_random_assign(lr, 0, lr_shapes) == \
        (0x1D4, 0x70, ("helper", "random_limit"), 28)
    assert long_random_assign(lr, 1, lr_shapes) is None
    mz_shapes = parse_mz(data)
    sys_seg = bombki_analysis[2]
    sys_end = dict(mz_shapes.relocation_segment_ranges())[sys_seg]
    game_helpers = shape_offsets(
        mz_shapes.image[sys_seg * 16:sys_end * 16])
    assert long_random_assign(body, idx[0xEFD3], game_helpers) == \
        (0x1D4, 0x70, ("helper", "random_limit"), 28)
    # Signature-wide slots (probe SIGRAND in
    # probes/py/sigrand_probe.py): user far and near
    # (Word)->Word callees lower the identical long shape;
    # only the transfer differs. The qualifiers render
    # just the helper - the grammar carries the callee.
    rshapes = {0xBE4: HelperShape("random_limit", 2, False, "")}
    near_shapes = dict(rshapes)
    near_call = at("a17000" "d1e0" "50" "e80300" "31d2" "8bc8"
                   "8bda" "a1d401" "99" "03c1" "13d3" "a3d401")
    assert long_random_assign(near_call, 0, near_shapes) == \
        (0x1D4, 0x70, ("near", 12), 26)
    manual_call = at("a17000" "d1e0" "50" "0e" "e80300" "31d2"
                     "8bc8" "8bda" "a1d401" "99" "03c1" "13d3"
                     "a3d401")
    assert long_random_assign(manual_call, 0, near_shapes) == \
        (0x1D4, 0x70, ("manual", 13), 27)
    # Integer side, a stashed Random, a widened byte
    # product, one right-first combine. Game anchors: the
    # 0x37E2 plain monster (sub, const limit, factor 5).
    assert _widened_minteger(at("a1d4012dfa0099"), 0) == \
        (0x1D4, "-", 250, 7)
    assert _widened_minteger(at("a1d40199"), 0) == \
        (0x1D4, "", 0, 4)
    assert _widened_minteger(at("a1d401050a0099"), 0) == \
        (0x1D4, "+", 10, 7)
    assert _widened_minteger(at("a1d4012dfa00"), 0) is None
    assert _widened_byteprod(
        at("a05c02988bf0d1e0d1e001f099"), 0) == (0x25C, 5, 13)
    assert _widened_byteprod(at("a05c02988bf0d1e001f099"), 0) == \
        (0x25C, 3, 11)
    assert _widened_byteprod(at("a05c02988bf0d1e0d1e099"), 0) == \
        (0x25C, 4, 11)
    assert _widened_byteprod(at("a05c02988bf001f099"), 0) is None
    assert _stashed_random(
        at("b83200509ae40b711c31d28bc88bda"), 0,
        rshapes) == ("imm", 50, 0, ("helper", "random_limit"), 15)
    assert _stashed_random(
        at("a17000d1e0509ae40b711c31d28bc88bda"), 0,
        rshapes) == ("mem", 0x70, 1, ("helper", "random_limit"), 17)
    assert _stashed_random(
        at("b83200509a0000711c31d28bc88bda"), 0,
        rshapes) == ("imm", 50, 0, ("far", 0x1C71, 0), 15)
    monster = at("a05c02988bf0d1e0d1e001f0995250b8320050"
                 "9ae40b711c31d28bc88bdaa1d4012dfa0099"
                 "03c113d3595b2bc11bd3a3d401")
    assert long_sub_random_assign(monster, 0, rshapes) == \
        (0x1D4, "-", 0x1D4, 250, "imm", 50, 0, ("helper", "random_limit"),
         0x25C, 5, 50)
    assert long_sub_random_assign(monster, 1, rshapes) is None
    variant = at("a05c02988bf0d1e001f0995250a17000d1e050"
                 "9ae40b711c31d28bc88bdaa1d401050a009903c1"
                 "13d3595b2bc11bd3a3d401")
    assert long_sub_random_assign(variant, 0, rshapes) == \
        (0x1D4, "+", 0x1D4, 10, "mem", 0x70, 1, ("helper", "random_limit"),
         0x25C, 3, 50)
    _, _, test_pre_insns = _pre_entry_segments(
        split.pre_entry, set(pre_relocs))
    assert long_sub_random_assign(
        test_pre_insns[0x36F4], 89, game_helpers) == \
        (0x1D4, "-", 0x1D4, 250, "imm", 50, 0, ("helper", "random_limit"),
         0x25C, 5, 50)
    # Non-helper callees decline at qualify time (signature-wide
    # slot, probe SIGRAND; unit and near callees like OTCHLAN
    # 0D57:66A7 need signature recovery first).
    from tpdecomp.reconstruct import _qualify_plain_lsubrand_sites
    user_shape = (0x1D4, "-", 0x1D4, 250, "imm", 50, 0,
                  ("near", 0x100), 0x25C, 5, 50)
    assert _qualify_plain_lsubrand_sites(
        {0x100: user_shape},
        {0x1D4: ("G01D4", "integer"),
         0x25C: ("B025C", "byte")},
        set(), [(0, 0x1000)], {0}) == {}
    # Raw recognizer totals per region, kind-agnostic, long first.
    mz = parse_mz(data)
    groups = [list(split.body)]
    _, _, pre_insns = _pre_entry_segments(split.pre_entry, set(pre_relocs))
    for _, ins in sorted(pre_insns.items()):
        groups.append(ins)
    for para in (0x0F5D, 0x129D, 0x1BC4):
        unit = analyse_unit(data, para)
        base = para * 16
        seg = bytes(mz.image[base:base + unit.size])
        rel = {o for h, o in mz.relocs if h == para}
        for s, e in unit.spans:
            groups.append(disassemble(seg[s:e], s,
                                      {o for o in rel if s <= o < e}))
    counts = {"body": [0, 0, 0], "pre": [0, 0, 0], "units": [0, 0, 0]}
    for n, insns in enumerate(groups):
        region = "body" if n == 0 else ("pre" if n <= len(pre_insns) else
                                       "units")
        for i in range(len(insns)):
            if long_arith_assign(insns, i) is not None:
                counts[region][0] += 1
            elif word_zero_assign(insns, i) is not None:
                counts[region][1] += 1
            elif word_arith_assign(insns, i) is not None:
                counts[region][2] += 1
    assert counts["body"] == [10, 22, 35]
    assert counts["pre"] == [28, 18, 110]
    assert counts["units"] == [22, 66, 199]


def test_word_div_shapes(bombki_bundle):
    """Integer `J := I div K`: cwd/idiv recognizer plus renders.

    Probe DV1 in probes/py/arithchain_probe.py proves the
    mov/cwd/mov-cx/idiv/mov threading for Integer divides;
    probe DV0 proves Word quotients never take it (so the
    row gates on the integer kind). Divisors {2, 3, 4, 8,
    16} thread alike (probes DV2/DV3/DV8/DV16) and
    destinations may differ (probe DVNS); anything else
    needs threading probes first. Both BOMBKI sites sit in
    the 7D80h span and render as Pascal.
    """
    from tpdecomp.disasm import disassemble, word_div_assign

    def at(hexbytes):
        return disassemble(bytes.fromhex(hexbytes), 0, set())

    good = at("a1 ac 01 99 b9 04 00 f7 f9 a3 ac 01")
    assert word_div_assign(good, 0) == (0x1AC, 0x1AC, 4, 12)
    assert word_div_assign(good, 1) is None
    assert word_div_assign(at("a1 ac 01 99 b9 03 00 f7 f9 "
                               "a3 ac 01"), 0) == (0x1AC, 0x1AC, 3, 12)
    assert word_div_assign(at("a1 ac 01 99 b9 10 00 f7 f9 "
                               "a3 ac 01"), 0) == (0x1AC, 0x1AC, 16, 12)
    assert word_div_assign(at("a1 ac 01 99 b9 04 00 f7 f9 "
                               "a3 ad 01"), 0) == (0x1AD, 0x1AC, 4, 12)
    assert word_div_assign(at("a1 ac 01 99 b9 05 00 f7 f9 "
                               "a3 ac 01"), 0) is None
    assert word_div_assign(at("a1 ac 01 31 d2 b9 04 00 f7 f1 "
                               "a3 ac 01"), 0) is None
    main = bombki_bundle["BOMBKI.PAS"]
    assert main.count("G01AC := G01AC div 4;") == 1
    assert main.count("G019C := G019C div 4;") == 1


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


def test_chunk_word_arith_assigns(bombki_bundle):
    """Pre-entry word arithmetic: chunk statements over ARTOP shapes.

    The shared word_arith_assign shape (test_word_arith_shapes
    maps the shapes) renders `G := G +/- N` and `G := A +/- B`
    through the unit renderer's word_arith row: constants sign
    by the destination kind, variable addends must share the
    source's kind (mixed pairs widen under TPC, probe ARTOP3),
    and both ends must be modeled word/Integer variables.
    BOMBKI anchors: the top-of-code counter, an inc/dec pair
    spelling, and a unit-variable addend.
    """
    main = bombki_bundle["BOMBKI.PAS"]
    assert "G0062 := G0062 + 4;" in main
    assert "G01C8 := G01C8 + G018C;" in main
    assert "G0194 := G0194 - 1;" in main


def test_chunk_trivial_shapes(bombki_bundle):
    """Pre-entry constant, zero, copy and LongInt shapes: statements.

    The unit renderer renders one statement per site
    (word_const, byte_const, word_zero, word_copy and
    long_arith rows): `G := N` over word_const_assign (probe
    wordasg; the value signs by the destination kind),
    `Bxxxx[i] := N` over byte_const_assign (probe BYTEMATRIX;
    modeled byte cells only), `G := 0` over word_zero_assign
    (probe ARTOP), `A := B` over word_copy (probe WC), and
    `L := 0` / `L +/- C` / `L + V` over long_arith_assign
    (probes ARTOP/ARTOP2; the variable addend must share the
    extension kind the shape used). Joined LongInt cells never
    render as halves. BOMBKI anchors: the coin counter bump,
    the startup constant run (byte cell included), a copy, and
    the monster-death zero stores.
    """
    main = bombki_bundle["BOMBKI.PAS"]
    assert "G021A := G021A + 30;" in main
    assert "G021A := G021A + G019E;" in main
    assert "G019C := 50;" in main
    assert "B025C := 1;" in main
    assert "G01AC := G01AE;" in main
    assert "G0668 := 0;" in main


def test_chunk_expr_stores(bombki_bundle, bombki_analysis):
    """Multi-op word expression stores render as Pascal expressions.

    Probes EXPR/EXPR2 in probes/py/expr_probe.py and
    expr2_probe.py bank every spelling: `D := C * V + W`
    (constant-first mul), `D := S + U + V - C` chains,
    `D := S * 2 + W - C` (shl 1), `A * B`, `A * 2`; TPC reorders
    a leading `+` constant onto the variable, so the recognizer
    admits an imm first term only onto `mul`. Same-kind operands
    only (a mixed word/integer chain widens to 32 bits, probe
    EXPR2); constant addends sign by the destination kind. The
    game anchors below are the four pasted bodies; the ledger
    holds (statements recompile to the same bytes).
    """
    from tpdecomp.disasm import disassemble, expr_store_assign
    from tpdecomp.reconstruct import _qualify_chunk_expr_sites

    def at(hexbytes):
        return disassemble(bytes.fromhex(hexbytes), 0, set())

    mul = at("b8 0a 00 f7 26 c4 01 03 06 c2 01 a3 6e 00")
    assert expr_store_assign(mul, 0) == \
        (0x6E, ("imm", 10), (("mul", 0x1C4), ("addv", 0x1C2)), 14)
    chain = at("a1 ce 01 03 06 8c 01 03 06 90 01 2d 05 00 a3 ce 01")
    assert expr_store_assign(chain, 0) == \
        (0x1CE, ("var", 0x1CE),
         (("addv", 0x18C), ("addv", 0x190), ("sub", 5)), 17)
    dbl = at("a1 8c 01 d1 e0 03 06 78 00 2d 03 00 a3 78 00")
    assert expr_store_assign(dbl, 0) == \
        (0x78, ("var", 0x18C),
         (("shl2", None), ("addv", 0x78), ("sub", 3)), 15)
    # Counted shifts: `mov cl, N` plus `shl ax, cl` reads one
    # ("shl", N) op (probes SH8/SH16); counts 1-2 repeat
    # `shl ax, 1` and never take this form.
    oct_ = at("a1 8c 01 b1 03 d3 e0 03 06 78 00 a3 78 00")
    assert expr_store_assign(oct_, 0) == \
        (0x78, ("var", 0x18C), (("shl", 3), ("addv", 0x78)), 14)
    assert expr_store_assign(at("a1 8c 01 b1 02 d3 e0 a3 78 00"),
                             0) is None
    assert expr_store_assign(at("a1 8c 01 b1 05 d3 e8 a3 78 00"),
                             0) is None
    from tpdecomp.reconstruct import _expr_text
    assert _expr_text((0x78, ("var", 0x18C), (("shl", 3),), 10),
                      {0x78: ("G0078", "word"),
                       0x18C: ("G018C", "word")}) == \
        "  G0078 := G018C * 8;"
    # A leading constant with a non-mul op never comes from TPC.
    assert expr_store_assign(at("b8 0a 00 05 0a 00 a3 50 00"), 0) is None
    # A copy has no ops; one-op forms still match.
    assert expr_store_assign(at("a1 52 00 a3 50 00"), 0) is None
    assert expr_store_assign(at("a1 52 00 f7 26 54 00 a3 50 00"), 0) == \
        (0x50, ("var", 0x52), (("mul", 0x54),), 10)
    var_names = {0x6E: ("G006E", "word"), 0x1C4: ("G01C4", "word"),
                 0x1C2: ("G01C2", "word"),
                 0x1CE: ("G01CE", "word"), 0x18C: ("G018C", "word"),
                 0x190: ("G0190", "word"),
                 0x78: ("G0078", "word")}
    got = _qualify_chunk_expr_sites(
        {0x100: (0x6E, ("imm", 10), (("mul", 0x1C4),
                                     ("addv", 0x1C2)), 14)},
        var_names, set(), [(0, 0x10000)], set())
    assert [line for lines, _, _ in got.values() for line in lines] \
        == ["  G006E := 10 * G01C4 + G01C2;"]
    # Mixed kinds widen (probe ARTOP3/EXPR2): a Word operand under
    # an Integer destination declines.
    mixed = dict(var_names)
    mixed[0x6E] = ("G006E", "integer")
    assert _qualify_chunk_expr_sites(
        {0x100: (0x6E, ("imm", 10), (("mul", 0x1C4),
                                     ("addv", 0x1C2)), 14)},
        mixed, set(), [(0, 0x10000)], set()) == {}
    main = bombki_bundle["BOMBKI.PAS"]
    assert "G006E := 10 * G01C4 + G01C2;" in main
    assert ("G01CE := G01CE + G018C + "
            "G0190 - 5;") in main
    assert "G0078 := G018C * 2 + G0078 - 3;" in main
    assert ("G01C6 := G01C6 + G018C + "
            "G0190 - 14;") in main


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


def test_num_cond_shapes(bombki_analysis):
    """Numeric then-only ifs: cmp plus skip jump, join past the header.

    Probes COND1/COND2 in probes/py/cond1_probe.py and
    cond2_probe.py map every lowering: `if W = C` compares in
    memory and skips with jne, `if W1 = W2` loads then compares
    with `3b 06`, relationals skip unsigned (ja/jae/jb/jbe) for
    Word and signed (jg/jge/jl/jle) for Integer, and a far
    then-block lowers as je-over-jmp (never a near conditional).
    Immediates 226/255 take the `81` form while -128..127 take
    `83`, so a high-bit imm8 only spells a negative Integer.
    Byte compares (`80 3e`) match with width 0 for byte cells
    (probes BYTECAST/RPT/NEG10). Raw recognizer totals,
    kind-agnostic: 168 mem-imm, 10 reg-var; 3 computed-operand
    compares stay unmatched.
    """
    from tpdecomp.disasm import JCC_SKIP, disassemble, num_cond

    def at(hexbytes):
        return disassemble(bytes.fromhex(hexbytes), 0, set())

    assert JCC_SKIP["jne"] == ("=", None)
    assert JCC_SKIP["je"] == ("<>", None)
    assert JCC_SKIP["jbe"] == (">", "u")
    assert JCC_SKIP["jb"] == (">=", "u")
    assert JCC_SKIP["jae"] == ("<", "u")
    assert JCC_SKIP["ja"] == ("<=", "u")
    assert JCC_SKIP["jle"] == (">", "s")
    assert JCC_SKIP["jl"] == (">=", "s")
    assert JCC_SKIP["jge"] == ("<", "s")
    assert JCC_SKIP["jg"] == ("<=", "s")
    assert JCC_SKIP["jo"] is None
    mem = at("83 3e 52 00 0e 75 1a")
    assert num_cond(mem, 0) == \
        ("mem", 0x52, 0x0E, True, 1, "jne", 0x21, 7)
    assert num_cond(mem, 1) is None
    wide = at("81 3e 52 00 e2 00 75 1a")
    assert num_cond(wide, 0) == \
        ("mem", 0x52, 0xE2, True, 2, "jne", 0x22, 8)
    reg = at("a1 52 00 3b 06 54 00 75 1a")
    assert num_cond(reg, 0) == \
        ("reg", 0x52, 0x54, False, 0, "jne", 0x23, 9)
    assert num_cond(reg, 1) is None
    over = at("83 3e 52 00 0e 74 03 e9 f0 00")
    assert num_cond(over, 0) == \
        ("mem", 0x52, 0x0E, True, 1, "je-over", 0xFA, 10)
    assert num_cond(over, 1) is None
    assert num_cond(at("80 3e 52 00 0e 74 1a"), 0) == \
        ("mem", 0x52, 0x0E, True, 0, "je", 0x21, 7)
    assert num_cond(at("83 3e 52 00 0e 0f 85 1a 00"), 0) is None
    # Game anchors: B280 equality, D0D9 signed relational.
    from tpdecomp.reconstruct import analyse
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    _, split, _, _, _ = bombki_analysis
    body = list(split.body)
    idx = {ins.addr: n for n, ins in enumerate(body)}
    assert num_cond(body, idx[0xB280]) == \
        ("mem", 0x5A, 0x0E, True, 1, "jne", 0xB2A3, 7)
    assert num_cond(body, idx[0xD0D9]) == \
        ("mem", 0x19C, 0x00, True, 1, "jle", 0xD102, 7)
    assert num_cond(body, idx[0xB25A]) == \
        ("mem", 0x1D6, 0x0E, True, 1, "je-over", 0xB521, 10)
    from collections import Counter
    found = Counter()
    for n in range(len(body)):
        got = num_cond(body, n)
        if got is not None:
            form, _, _, is_imm, width, jcc, _, _ = got
            found[(form, is_imm, width, jcc)] += 1
    assert sum(found.values()) == 178
    assert found[("mem", True, 1, "jne")] == 81
    assert found[("mem", True, 1, "je-over")] == 34
    assert found[("reg", False, 0, "jne")] == 5
    assert found[("mem", True, 0, "jle")] == 2
    assert found[("mem", True, 0, "je")] == 1


def test_repeat_end_shapes(bombki_analysis):
    """Repeat loops: boolean-call and exit-plus-back-jump ends.

    Probe REP1 in probes/py/rep1_probe.py maps both lowerings:
    near bodies test inline with a backward jump, far bodies
    skip forward past the back-jump (always short - it only
    clears the 3-byte transfer). R1 is a boolean call tested
    inline (`call KeyPressed; or al, al; je`-back, so `until
    KeyPressed`); R2 exits keep the jump's taken-meaning (`jne`
    exits on not-equal, so `until A <> B`). Game far exits are
    mem-imm equality (29 `jne`, one `je`); relational, reg-mem
    and byte far exits take the same skeleton over every taken
    jump (probes RPFAR6/RPFARSI6/RPFARRM/RPFARBYT/RPFARNOT in
    probes/py/repfar_probe.py). The main loop renders BASM today -
    its range would pin the split (needs a split-safe loop form).
    """
    from tpdecomp.disasm import disassemble, repeat_bool_end, \
        repeat_cond_end

    def at(hexbytes):
        return disassemble(bytes.fromhex(hexbytes), 0, set())

    call = at("9a 08 03 1e 00 08 c0 74 f0")
    assert repeat_bool_end(call, 0) == (0x1E, 0x308, -7, 9, "je")
    assert repeat_bool_end(call, 1) is None
    # Negated exit: `until not KeyPressed` closes with
    # `jne`-back (probe REP2).
    ncall = at("9a 08 03 1e 00 08 c0 75 f0")
    assert repeat_bool_end(ncall, 0) == (0x1E, 0x308, -7, 9, "jne")
    end = at("83 3e 52 00 0a 75 03 e9 00 fe")
    assert repeat_cond_end(end, 0) == \
        ("mem", 0x52, 0x0A, 1, "jne", -0x1F6, 0x0A, 10)
    assert repeat_cond_end(end, 1) is None
    # Relational far exit: `until W > 10` is cmp plus `ja` exit
    # plus the back-jump (probe RPFAR6).
    rel = at("83 3e 52 00 0a 77 03 e9 00 fe")
    assert repeat_cond_end(rel, 0) == \
        ("mem", 0x52, 0x0A, 1, "ja", -0x1F6, 0x0A, 10)
    # Signed relational far exit: `until I <= 10` exits with
    # `jle` (probe RPFARSI6).
    srel = at("83 3e 52 00 0a 7e 03 e9 00 fe")
    assert repeat_cond_end(srel, 0) == \
        ("mem", 0x52, 0x0A, 1, "jle", -0x1F6, 0x0A, 10)
    # Reg-mem far exit: `mov ax, [A]` plus `cmp ax, [B]`
    # (probe RPFARRM).
    reg = at("a1 52 00 3b 06 54 00 74 03 e9 00 fe")
    assert repeat_cond_end(reg, 0) == \
        ("reg", 0x52, 0x54, 0, "je", -0x1F4, 0x0C, 12)
    assert repeat_cond_end(reg, 1) is None
    # Byte far exit: `cmp byte` plus exit (probe RPFARBYT).
    byt = at("80 3e 52 00 05 77 03 e9 00 fe")
    assert repeat_cond_end(byt, 0) == \
        ("mem", 0x52, 0x05, 0, "ja", -0x1F6, 0x0A, 10)
    # Overflow jumps never exit a loop.
    assert repeat_cond_end(
        at("83 3e 52 00 0a 70 03 e9 00 fe"), 0) is None
    # Game anchors: E304's exit plus back-jump, EF02's KeyPressed.
    from tpdecomp.reconstruct import analyse
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    _, split, _, _, _ = bombki_analysis
    body = list(split.body)
    idx = {ins.addr: n for n, ins in enumerate(body)}
    assert repeat_cond_end(body, idx[0xE421]) == \
        ("mem", 0x1D6, 0x18, 1, "jne", 0xE304, 0xE42B, 10)
    assert repeat_bool_end(body, idx[0xEF5B]) == \
        (0x1C0F, 0x308, 0xEF02, 9, "je")
    from collections import Counter
    found = Counter()
    for n in range(len(body)):
        if repeat_cond_end(body, n) is not None:
            found["cond"] += 1
        elif repeat_bool_end(body, n) is not None:
            found["bool"] += 1
    assert found == {"cond": 30, "bool": 1}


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


def test_unit_numeric_repeat_exits_convert(bombki_bundle):
    """129D near- and far-form numeric repeat exits go native.

    Bottom-tested continue chains (`cmp` plus a backward jump
    per test, exits falling through) are `repeat body until`
    with `and`-chained disjuncts (probes REPCOND/REPROWS); the
    two five-test Integer chains convert whole, as do the two
    five-test byte chains (0484/04F2 - `cmp byte` rungs render
    through ShortInt, probes BYTECAST/RPT/NEG10). Far exits
    (`cmp ; jcc exit ; jmp top`, probe REP1) convert over every
    common idiom through the taken-meaning table (probes
    RPFAR6/RPFARSI6 in probes/py/repfar_probe.py): the three
    single-test signed exits below plus the two equality ones.
    Transfer-terminated exits (probes RAND/RANDFAR in
    probes/py/repand_probe.py, game sites 84/1413/85xx) fold
    their last disjunct the same way: `until`-`and` takes a
    taken-to-exit plus E9-back-to-top terminal, and
    `until`-`or` takes bare taken-to-exit rungs plus the same
    terminal. Far retry rungs (taken-to-NEXT plus E9-back-to-
    top, game sites L0104/L0285/L05CC) thread AFAR-style with
    a backward join and fold the same way.
    Conditionally entered loops (01FE/0366, joined from
    outside) and computed compares (5369) stay bytes with
    their principled reasons.
    """
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    src = bombki_bundle["TPD129D.PAS"]
    assert "  until (G0666 > 19) and (G0668 > 19) and (G066E > 19) " \
        "and (G066A > 19) and (G066C > 19);" in src
    assert "  until (G0670 > 19) and (G0672 > 19) and (G0674 > 19) " \
        "and (G0676 > 19) and (G0678 > 19);" in src
    assert "  until (G01D8 = 0) or (G01D6 = 1000);" in src
    assert "  until (G019C < 1) or (G01B0 < 1) or (G01D2 = 1);" in src
    assert "  until (G01DE > 32) and (G01E0 > 32) and (G01E2 > 32) " \
        "and (G01E4 > 32) and (G01E6 > 32) and\n" \
        "    (G01E8 > 32) and (G01EA > 32) and (G01EE > 32) " \
        "and (G01EC > 32) and (G01F0 > 32);" in src
    assert "  until (G01FA > 32) and (G01FC > 32) and (G01FE > 32) " \
        "and (G0200 > 32) and (G0202 > 32) and\n" \
        "    (G0204 > 32) and (G0206 > 32) and (G0208 > 32) " \
        "and (G020A > 32);" in src
    assert "  until (G0232 < 84) and (G0234 < 84) and (G0236 < 84) " \
        "and (G0238 < 84) and (G023A < 84) and\n" \
        "    (G023C < 84) and (G0240 < 84) and (G0244 < 84);" in src
    assert src.count("  repeat") == 12
    assert "  until (B024C > 60) and (B024D > 60) and (B024E > 60) " \
        "and (B024F > 60) and (B0250 > 60);" in src
    assert "  until (G020C > 32) and (G020E > 32) and (G0210 > 32);" in src
    # Length-byte sites render inline (probes LENNE/LENEQ/SEMP):
    # emptiness tests as the empty literal (probe LEN2: `S = ''`
    # lowers exactly like `Length(S) = 0`), clearings as
    # empty-string assignments.
    assert sum(1 for line in src.splitlines()
               if ("G0264 = ''" in line or "G0264 <> ''" in line)) == 2
    assert ("if (G0564 = 'UZYJ KOMPLET') and "
            "(G0216 <= -10) and (G0264 = '') then begin"
            ) in [line.strip() for line in src.splitlines()]
    assert sum(1 for line in src.splitlines()
               if line.strip() == "G0264 := '';") == 2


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


def test_file_call_rows(otchlan_bundle):
    """OTCHLAN's local-Text file rows render through the frame model.

    TPD_CODE_PREFIX_06 (main) assigns its local Text from a local
    string and rewrites/closes it (probe FILELOCAL); TPD0D57 binds
    its book file from a value-string parameter and opens it in the
    same shapes. PREFIX_04's pair converts (the threaded
    un-park converts the whole procedure).
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert "  Assign(L256, L272);" in main
    assert "  Rewrite(L256);" in main
    assert "  Close(L256);" in main
    assert "  Assign(L1942, 'book.dat');" in main
    assert "  Reset(L1942);" in main
    assert "  Assign(G2D3A, 'book.dat');" in main
    unit = otchlan_bundle["TPD0D57.PAS"]
    assert "  Assign(L768, A1);" in unit
    assert "  Assign(G2D3A, A2);" in unit
    assert "  Reset(G2D3A);" in unit
    assert "  Close(G2D3A);" in unit


def test_delete_statement_rows(otchlan_bundle):
    """Standalone `Delete(Dest, Index, Count)` statements convert.

    Probe insertdelete_probe.py pins the helper (game 0C12h):
    one far destination arm plus the index and count words, then
    the core. The game deletes from frame strings, globals and
    `var string` slots; the row renders all three, including
    PREFIX_04's L332 pair (threaded un-park).
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert "  Delete(L332, 1, 1);" in main
    assert "  Delete(L332, 1, L3);" in main
    assert "lea di, [bp - 14Ch]" not in main
    assert "    Delete(A0, L513, 1);" in main
    # The last-character idiom spells the index as the
    # destination's own length byte.
    assert "if L512 = ' ' then Delete(A0, Length(A0), 1);" in main
    unit = otchlan_bundle["TPD0D57.PAS"]
    assert "  Delete(A0, 1, L262);" in unit
    assert "  Delete(A1, 1, L516);" in unit
    assert "  Delete(L514, 1, L541);" in unit
    assert "  Delete(L272, Length(L272), 1);" in unit
    assert "    Delete(L768, 1, 1);" in otchlan_bundle["TPD13ED.PAS"]
    assert "Delete(L1282, 1, 1);" in otchlan_bundle["TPD17C6.PAS"]
    assert ("  Delete(L770, Length(L770), 1);"
            in otchlan_bundle["TPD17C6.PAS"])


def test_far_param_string_assign_rows(otchlan_bundle):
    """`les di, [bp+N]` arms name far string parameters.

    Probe strstmt_probe.py T2 and varstr_probe.py: a `var string`
    parameter's pointer slot is a far destination arm, and a
    value string read through its slot is a far source. The
    assignment rows resolve both through the span's recovered
    slots, producing `A0 := A1`, `A1 := A0` and `A2 := A1`.
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert "  A0 := A1;" in main
    assert "  A1 := A0;" in main
    unit = otchlan_bundle["TPD0D57.PAS"]
    assert "  A2 := A1;" in unit


def test_str_pair_rows(otchlan_bundle):
    """Two-variable compares render as if/until statements.

    The pairs come from disasm.str_pair_cmp (probe strpair_probe.py
    SP1): a frame temp against a value-string parameter, two
    locals, a frame local against a carved record field, a folded
    table element and a pointer table field. The main renderer's
    and-chain fusion turns the last main site into one compound
    header; the unit spans render theirs directly.
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert "  if L514 = A0 then G1270[L257].F0000 := '****';" in main
    # PREFIX_04's pair converts (threaded un-park).
    assert "  until L86 = G1270[L1].F0000;" in main
    assert "add di, 1229h" in main
    assert "  until (L1290 = L778) or (L1290 = L1034);" in main
    assert ("  if (B16DA <> 0) and (L2560 <> G01B0) then begin"
            in main)
    unit = otchlan_bundle["TPD0D57.PAS"]
    assert "  if L524 = A0 then begin" in unit
    assert "  if G46D0[L264].F0006 = A0 then begin" in unit
    assert "  until L512 = A0;" in unit
    assert "  if G3048[L514]^.F0000 = A1 then begin" in unit
    assert "  if A0 = L772 then begin" in unit
    assert "  until G2E3A = L516;" in unit
    assert "  if (L272 = ';') and (L282 = L794) then begin" in unit
    assert "  P6912 := L256;" in unit
    unit = otchlan_bundle["TPD13ED.PAS"]
    assert "  until L514 = L770;" in unit
    assert "  until L768 = A1;" in unit
    unit = otchlan_bundle["TPD17C6.PAS"]
    assert "  if (G46D0[L1281].F0006 <> L2328) and " \
        "(G46D0[L1281].F0006 = A0) then begin" in unit
    assert "  if L1038 <> L2318 then goto L3648;" in unit
    assert ("  if (L2328 = A0) and (G46D0[L1281].F0006 <> A0) "
            "then begin" in unit)


def test_str_chain_arg_call_rows(otchlan_bundle):
    """Pre-entry pieces pass Copy and Concat expressions to calls.

    TPD_CODE_PREFIX_02's `P4E87(Copy(L282, 1, 4),
    Copy(L282, 5, 9))` (probe strarg_probe.py SA1): two chain
    definers then the far call. Converting it lets the whole
    shell splice, so the piece keeps its recovered frame and
    locals instead of one raw asm block.
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert ("  TPD0D57.P4E87(Copy(L282, 1, 4), "
            "Copy(L282, 5, 9));") in main
    assert ("procedure TPD_CODE_PREFIX_02(A0: string);\n"
            "var\n"
            "  Pad1: Byte;\n"
            "  L282: string[24];") in main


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


def test_str_mixed_arg_call_rows(otchlan_bundle, bombki_bundle):
    """Concat expressions beside plain args; `{$V-}` recorded.

    PREFIX_22's `P5EBF('zarcie:' + G01B0, 'zarcie::' +
    G01B0, G0142, G0142, L3)` (probe chainargmixed_probe.py
    M1): two threaded chain temps then three plain pushes.
    A3 takes the sized G0142 into an open var slot, so the
    program carries `{$V-}` (probe varstrrelax_probe.py);
    the call banks ws=2 and the E row lands
    (`L74 := 'txkarcz' + L74`). BOMBKI converts nothing
    relaxed, so it carries no directive.
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert "{$V-}" in main
    assert ("  TPD0D57.P5EBF('zarcie:' + G01B0, "
            "'zarcie::' + G01B0, G0142, G0142, L3);") in main
    assert "  L74 := 'txkarcz' + L74;" in main
    assert "{$V-}" not in bombki_bundle["BOMBKI.PAS"]


def test_ptr_table_copy_source_rows(otchlan_bundle):
    """A pointer-table field can open a Copy chain.

    `L832 := Copy(G3048[L782]^.F0009, L774, 1)` splices the
    pointer-table source into the chain, then the bounded copy
    into the sized local (probe ptrfield_probe.py PT1/PT2).
    """
    unit = otchlan_bundle["TPD0D57.PAS"]
    assert ("  L832 := Copy(G3048[L782]^.F0009, L774, 1);"
            in unit)


def test_frame_array_read_rows(otchlan_bundle):
    """OTCHLAN's frame string arrays render as declared arrays.

    TPD_CODE_PREFIX_04 reads `L65E[L2]` (array[1..14] of
    string[80], stride 81) and builds `L692` (array[1..4] of
    string[8], stride 9); probe framearray_probe.py pins the
    scaled element lowering. The partition derives each array
    from the pad the element base sits in (threaded un-park
    converts the proc, declaring both arrays).
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert "  ReadLn(L1942, L65E[L2]);" in main
    assert "  L65E: array[1..14] of string[80];" in main
    assert "  L692: array[1..4] of string[8];" in main
    assert "lea di, [bp - 796h]" not in main


def test_frame_array_elements_as_call_args(otchlan_bundle):
    """A frame string-array element passes as a far string argument.

    `call_with_args` recognizes the `frame_array_arm` plus its
    `push ss ; push di` and `_param_arg_text` names the element
    through the declared array. The game passes `L65E[L2]` to the
    main's own procedures and to the unit routine (probe
    framearray_probe.py pins the element lowering; threaded
    un-park converts the arms).
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert "  TPD_CODE_PREFIX_03(L65E[L2]);" in main
    assert "  TPD_CODE_PREFIX_02(L65E[L2]);" in main
    assert "  TPD0D57.P65FA(L65E[L2]);" in main
    assert "bp + di - 665h" in main


def test_folded_string_table_rows(otchlan_bundle):
    """The main's folded ds:1229 string table converts as [1..5].

    The prefix loops index `0x1229 + 71 * I` with I 1..5; the
    declared base 0x1270 is one stride in, so the table declares
    as `array[1..5] of T1270` (a one-field record, the shape the
    record model can name) and every folded access keeps its
    index. `_record_name` recovers the array name from the main's
    field-spelled base (see reconstruct's var map).
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    unit = otchlan_bundle["TPD0D57.PAS"]
    assert "  G1270: array[1..5] of T1270;" in unit
    assert "  T1270 = record\n    F0000: string[70];\n  end;" in unit
    # The two-variable compare row wraps the prefix guard around
    # the element store (the frame temp holds parameter A0).
    assert ("  if L514 = A0 then G1270[L257].F0000 := '****';"
            in main)
    # PREFIX_04's guard and element Copy convert (threaded
    # un-park).
    assert "  if G1270[L1].F0000 = '****' then goto L090D;" in main
    assert "  WriteLn(L256, G1270[L292].F0000);" in main
    # A Copy chain reads the folded element (the copy core's
    # source is a scaled table arm, see attempt_expr_chain).
    assert "L514 := Copy(G1270[L257].F0000, 1, 4);" in main
    assert "add di, 1229h" in main


def test_close_call_shapes(bombki_analysis):
    """`Close(f)`: file setup, close core, I/O check, no store.

    Probe RD701 in probes/py/rd701_probe.py proves `Close(f)`
    compiles to exactly this (and Eof/Eoln/SeekEof to their own
    arms, which the game never calls). Both BOMBKI sites close the
    disk file.
    """
    from tpdecomp.disasm import close_call
    from tpdecomp.reconstruct import _pre_entry_segments, analyse
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, pre_relocs = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    setup = bytes.fromhex("bf 7e 00 1e 57")
    call = bytes.fromhex("9a be 03 71 1c")
    io = bytes.fromhex("9a 91 02 71 1c")
    code = setup + call + io
    insns = disassemble(code, 0, set())
    shapes = {"file_close": 0x3BE, "io_check": 0x291}
    helpers = {off: HelperShape(name, 0, False, "") for name, off in
               shapes.items()}
    assert close_call(insns, 0, helpers) == (0x7E, len(code))
    assert close_call(insns, 1, helpers) is None
    _, _, pre_insns = _pre_entry_segments(split.pre_entry, set(pre_relocs))
    sites = []
    for _, group in sorted(pre_insns.items()):
        for n in range(len(group)):
            got = close_call(group, n, helpers)
            if got is not None:
                sites.append(got)
    assert sites == [(0x7E, 15), (0x7E, 15)]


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


def test_assign_reset_rewrite_call_shapes(bombki_analysis):
    """`Assign`/`Reset`/`Rewrite` on Text files: setups plus cores.

    Probe FILEIO in probes/py/fileio_probe.py proves the shapes:
    Assign aims a `push cs` name pointer at the Assign core with
    no trailing check; Reset and Rewrite share the open body
    through distinct entries (0364h and 0369h in BOMBKI - the
    entries fingerprint differently, so the name tells which)
    with the I/O check after. Both BOMBKI Assigns target the
    disk file; Reset and Rewrite open it in opposite modes.
    """
    from tpdecomp.disasm import assign_call, reset_rewrite_call
    from tpdecomp.helpers import HelperShape
    from tpdecomp.reconstruct import _pre_entry_segments, analyse
    helpers = {0x2E6: HelperShape("file_assign", 8, False, ""),
               0x364: HelperShape("file_open_reset", 4, True, ""),
               0x369: HelperShape("file_open_rewrite", 4, True, ""),
               0x291: HelperShape("io_check", 0, False, "")}
    setup = bytes.fromhex("bf 7e 00 1e 57 bf 97 2b 0e 57")
    call = bytes.fromhex("9a e6 02 71 1c")
    insns = disassemble(setup + call, 0, set())
    assert assign_call(insns, 0, helpers) == (0x7E, 0x2B97, 15)
    assert assign_call(insns, 1, helpers) is None
    # A `push ds` name pointer is the ReadLn string setup, not Assign.
    readlnish = bytes.fromhex("bf 7e 00 1e 57 bf 97 2b 1e 57") + call
    assert assign_call(disassemble(readlnish, 0, set()), 0,
                       helpers) is None
    assert assign_call(insns[:-1], 0, helpers) is None
    for target, is_rewrite in ((0x364, False), (0x369, True)):
        open_call = bytes.fromhex(f"9a {target & 0xFF:02x} "
                                  f"{target >> 8:02x} 71 1c")
        io = bytes.fromhex("9a 91 02 71 1c")
        insns = disassemble(bytes.fromhex("bf 7e 00 1e 57")
                            + open_call + io, 0, set())
        assert reset_rewrite_call(insns, 0, helpers) == \
            (0x7E, is_rewrite, 15)
        assert reset_rewrite_call(insns, 1, helpers) is None
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, pre_relocs = bombki_analysis
    _, _, pre_insns = _pre_entry_segments(split.pre_entry, set(pre_relocs))
    assigns, opens = [], []
    for _, group in sorted(pre_insns.items()):
        for n in range(len(group)):
            got = assign_call(group, n, helpers)
            if got is not None:
                assigns.append(got)
            got = reset_rewrite_call(group, n, helpers)
            if got is not None:
                opens.append(got)
    assert assigns == [(0x7E, 0x2B97, 15), (0x7E, 0x7D6B, 15)]
    assert opens == [(0x7E, True, 15), (0x7E, False, 15)]
    """push-cs-plus-call recognizer: synthetic shapes, BOMBKI-anchored.

    Probe FC in probes/py/farcall_probe.py proves calling a
    same-unit far procedure compiles to `push cs` plus a near call
    (TPC's manual far call), so the pair catalogues as `Pxxxx;`.
    Bare near calls and mid-span targets never match.
    """
    from tpdecomp.disasm import near_call_pair
    pair = [Insn(0x62, b"\x0e", "push", "cs"),
            Insn(0x63, bytes.fromhex("e84044"), "call", "0x44a6",
                 branch_target=0x44A6)]
    assert near_call_pair(pair, 0, {0x44A6}) == (0x44A6, 4)
    assert near_call_pair(pair, 1, {0x44A6}) is None
    assert near_call_pair(pair, 0, {0x1234}) is None
    assert near_call_pair(pair[:1], 0, {0x44A6}) is None
    mov = Insn(0x62, bytes.fromhex("b81e00"), "mov", "ax, 0x1e")
    assert near_call_pair([mov] + pair[1:], 0, {0x44A6}) is None


def test_word_const_assign_bombki_sites(bombki_analysis):
    """BOMBKI holds 101 pre-entry and 89 body sites.

    Two pre-entry sites carry high-bit values (negative under
    Integer typing); the recognizer reports the raw unsigned
    word and leaves signedness to the var model. Span-owned
    bytes decode as code since the 2026-10-05 listing fix, which
    recovered three sites from bogus in-span records.
    """
    from tpdecomp.reconstruct import _pre_entry_segments
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    _, split, _, _, relocs = bombki_analysis
    _, _, pre_insns = _pre_entry_segments(split.pre_entry, set(relocs))
    pre = [word_const_assign(i) for insns in pre_insns.values() for i in insns]
    pre = [s for s in pre if s is not None]
    assert len(pre) == 101
    assert len({a for a, _ in pre}) == 26
    assert (0x18E, 10) in pre
    assert (0x62, 10) in pre
    assert (0x62, 12) in pre
    assert (0x17E, 65526) in pre
    assert min(v for _, v in pre) == 1
    assert max(v for _, v in pre) == 65526
    body = [s for i in split.body
            if (s := word_const_assign(i)) is not None]
    assert len(body) == 89
    assert len({a for a, _ in body}) == 13
    assert (0x1D6, 11) in body
    assert sum(1 for _, v in body if v >= 0x8000) == 6


def test_random_call_shapes(bombki_analysis):
    """`W := Random(N)[+1]`: 20 BOMBKI body sites plus synthetic forms.

    Probes RND1/RNDF in probes/py/random_probe.py prove the codegen:
    `mov ax, N; push ax` (constant) or `push [V]` (variable) for the
    limit, one call, an optional single `inc ax` for `+ 1`, and
    `mov [W], ax`. `+ 2` compiles to two incs (probe R4) and
    long-scaled results start with `xor dx, dx`; neither converts.
    The call transfer is signature-wide (probe SIGRAND in
    probes/py/sigrand_probe.py: user far and near
    `function (Word): Word` callees lower identically); the
    grammar carries the callee and only the helper renders.
    """
    from tpdecomp.disasm import random_call
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, _ = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    sites = []
    for n in range(len(split.body)):
        got = random_call(split.body, n, helpers)
        if got is not None:
            sites.append((split.body[n].addr,) + got)
    assert len(sites) == 20
    assert sum(1 for site in sites if site[4]) == 2   # `+ 1`
    assert {site[6] for site in sites} == {12, 13}
    assert (0xB19A, 0x19E, 5, False, 0,
            ("helper", "random_limit"), 12) in sites
    assert (0xC8A1, 0x19E, 3, False, 1,
            ("helper", "random_limit"), 13) in sites
    assert (0xF2CC, 0x180, 0x64, False, 1,
            ("helper", "random_limit"), 13) in sites
    assert all(site[3] is False for site in sites)  # no var limits here
    assert all(site[5] == ("helper", "random_limit")
               for site in sites)
    shapes = {0xBE4: HelperShape("random_limit", 2, False, "")}
    call = bytes.fromhex("9a e4 0b 71 1c")
    var = list(disassemble(bytes.fromhex("ff 36 34 12") + call
                           + bytes.fromhex("a3 78 56"), 0, set()))
    assert random_call(var, 0, shapes) == (
        0x5678, 0x1234, True, 0, ("helper", "random_limit"), 12)
    incinc = list(disassemble(bytes.fromhex("b8 14 00 50") + call
                              + bytes.fromhex("40 40 a3 78 56"), 0, set()))
    # `+ 2` is the two-inc form (probe R4) and now converts.
    assert random_call(incinc, 0, shapes) == (
        0x5678, 20, False, 2, ("helper", "random_limit"), 14)
    addform = list(disassemble(bytes.fromhex("b8 14 00 50") + call
                               + bytes.fromhex("05 14 00 a3 78 56"),
                               0, set()))
    # `+ 20` is the add form (probe RNDADD).
    assert random_call(addform, 0, shapes) == (
        0x5678, 20, False, 20, ("helper", "random_limit"), 15)
    scaled = list(disassemble(bytes.fromhex("b8 14 00 50") + call
                              + bytes.fromhex("31 d2 8b c8"), 0, set()))
    assert random_call(scaled, 0, shapes) is None
    plain = list(disassemble(bytes.fromhex("b8 14 00 50") + call
                             + bytes.fromhex("a3 78 56"), 0, set()))
    assert random_call(plain, 0, shapes) == (
        0x5678, 20, False, 0, ("helper", "random_limit"), 12)
    # Unfingerprinted far targets still match the grammar -
    # the qualifier, not the shape, owns the helper gate.
    assert random_call(plain, 0, {}) == (
        0x5678, 20, False, 0, ("far", 0x1C71, 0xBE4), 12)
    # Same-signature user transfers (probe SIGRAND): bare
    # near call and push-cs plus near call.
    near = list(disassemble(bytes.fromhex("b8 14 00 50 e80300")
                            + bytes.fromhex("a3 78 56"), 0, set()))
    assert random_call(near, 0, shapes) == (
        0x5678, 20, False, 0, ("near", 10), 10)
    manual = list(disassemble(bytes.fromhex("b8 14 00 50 0e e80300")
                              + bytes.fromhex("a3 78 56"), 0, set()))
    assert random_call(manual, 0, shapes) == (
        0x5678, 20, False, 0, ("manual", 11), 11)
    moved = list(disassemble(bytes.fromhex("b8 14 00 50") + call
                             + bytes.fromhex("a3 78 56"), 0, {0}))
    assert random_call(moved, 0, shapes) is None
    # Random sums (probe RNDFULL in probes/py/min1610_probe.py):
    # `W := Random(N) + Random(ShortInt(B))` evaluates right
    # to left, so the byte-fed call leads in bytes.
    from tpdecomp.disasm import random_add_call
    summ = list(disassemble(bytes.fromhex("a0 34 12 98 50") + call
                            + bytes.fromhex("50 b8 14 00 50") + call
                            + bytes.fromhex("5a 03 c2 a3 78 56"),
                            0, set()))
    assert random_add_call(summ, 0, shapes) == (0x5678, 0x1234, 20, 26)
    assert random_add_call(summ, 0, {}) is None
    # Random drains (probe PI): `G := G - Random(N) - M` with G
    # Integer already lowers long.
    from tpdecomp.disasm import random_sub_call
    drain = list(disassemble(bytes.fromhex("b8 03 00 50") + call
                             + bytes.fromhex("31 d2 8b c8 8b da a1 34 12 99 2b c1 1b d3 2d 03 00 83 da 00 a3 34 12"),
                             0, set()))
    assert random_sub_call(drain, 0, shapes) == (0x1234, 3, 3, 32)
    assert random_sub_call(drain, 0, {}) is None
    assert random_sub_call(drain[1:], 0, shapes) is None
    # Random-fed truncs (probe F1..F3 in
    # probes/py/randfeed_probe.py): `Trunc(Random(N)[ + C])`
    # evaluates the call inline - zeroed, converted and
    # truncated with no store and no pushes.
    from tpdecomp.disasm import random_feed_trunc
    feed_shapes = {0x0BE4: HelperShape("random_limit", 2, False, ""),
                   0x0BB0: HelperShape("int_to_real", 0, False, ""),
                   0x0BF0: HelperShape("real_trunc", 0, False, "")}
    feed_call = bytes.fromhex("9a e4 0b 71 1c")
    feed_real = bytes.fromhex("9a b0 0b 71 1c")
    feed_trunc = bytes.fromhex("9a f0 0b 71 1c")
    fed = list(disassemble(bytes.fromhex("b8 0a 00 50") + feed_call
                           + bytes.fromhex("31 d2") + feed_real
                           + feed_trunc, 0, set()))
    assert random_feed_trunc(fed, 0, feed_shapes) == (10, False, 0, 11)
    assert random_feed_trunc(fed, 0, {}) is None
    assert random_feed_trunc(fed[1:], 0, feed_shapes) is None
    fed_add = list(disassemble(bytes.fromhex("b8 0a 00 50") + feed_call
                               + bytes.fromhex("40 05 03 00 31 d2")
                               + feed_real + feed_trunc, 0, set()))
    assert random_feed_trunc(fed_add, 0, feed_shapes) == (
        10, False, 4, 15)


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


def test_random_call_arg_and_seed_rows(otchlan_bundle):
    """`Delay(Random(9))`, `RandSeed := Random(N)` and result stores render.

    Game 0D57:5411 pushes a Random result straight into the Crt
    Delay call (probe RNDAR C07); 0D57:48B9/4A93 zero-extend
    Random results over the System.RandSeed view halves (the
    LongInt view spells the store like the constant pair,
    probe randseed_probe.py); 0D57:P66A7 stores straight to
    its Word result slot (probe RNDRES in
    probes/py/randres_probe.py).
    """
    text = otchlan_bundle["TPD0D57.PAS"]
    assert "  Delay(Random(9));" in text
    assert text.count("LongInt(G00C4) := Random(") == 2
    assert "LongInt(G00C4) := Random(5235);" in text
    assert "LongInt(G00C4) := Random(52539);" in text
    assert "  P66A7 := Random(A0);" in text


def test_random_long_combine_rows(otchlan_bundle):
    """Word minuends stashed 32-bit render through Integer() (RNDAR G01-G03).

    Game 13ED `.523/.564/.902/.1018` combine a widened Word
    side with a stashed Random expression; the source spells
    the widening through Integer() (probe rndw_probe.py
    W2/W4/W5: the cast widens with cwd exactly like the game),
    and the addend stays inside the Random group. The
    `.902`-form keeps its `(M - C)` parentheses against
    left-associative `-` (probe RNDAR G02).
    """
    text = otchlan_bundle["TPD13ED.PAS"]
    assert "  A18 := Integer(A6) - (Random(20) + 20);" in text
    assert "  A18 := Integer(A6) - (Random(10) + 10);" in text
    assert "  A18 := Integer((A6 - 40)) - Random(10);" in text
    assert "  A18 := Integer(A6) - (Random(10) + 15);" in text


def test_random_pushed_trunc_rows(otchlan_bundle):
    """Pushed-limit Random long combines render (RNDAR Q04/Q05).

    Game 13ED `.2D8D/.2EA6/.2F11/.2F6B` push a whole
    `Trunc(...)` result as the Random limit and combine the
    call 32-bit beside a second trunc; the source spells both
    truncs and the pushed-limit Random (probe RNDAR Q05).
    """
    text = otchlan_bundle["TPD13ED.PAS"]
    assert "  A6 := Integer(A2) + Trunc(Integer(A2) * 0.4) + " \
        "Random(Trunc(Integer(A2) * 0.2));" in text
    assert text.count("Random(Trunc(") == 4


def test_random_head_and_tail_shapes():
    """The shared Random head and arithmetic tails parse (RNDAR battery).

    `_random_head` factors every Random-bearing shape's limit,
    doubling, transfer and addend; `random_arith_tail` reads the
    word operations TPC applies to the result still in ax;
    `random_word_sink` names the global/frame/far/push
    destinations; the combine matchers cover the stashed,
    reversed, two-call, call-argument, compare, and div/mod
    forms. Only the Random helper matches; relocated setups
    decline.
    """
    from tpdecomp.disasm import (random_arith_tail, random_call_push,
                                 random_cond_cmp, random_divmod,
                                 random_index_use, random_long_combine,
                                 random_long_rsub, random_pushed_trunc_long,
                                 random_rev_sub,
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
    # Combines.
    stash = list(disassemble(bytes.fromhex("b8 0a 00 50") + call
                             + bytes.fromhex("05 14 00 31 d2 8b c8 "
                                             "8b da a1 34 12 99 03 c1 "
                                             "13 d3"),
                             0, set()))
    assert random_long_combine(stash, 0, helpers) == (
        "imm", 10, 20, ("mem", 0x1234), None, True, 26)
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
        + bytes.fromhex("31 d2 59 5b 2b c1 1b d3"), 0, set()))
    assert random_long_rsub(rsub, 0, helpers)[:3] == (
        "imm", 10, 0x1234)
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


def test_body_random_statements_emit(bombki_text):
    """Body Random sites emit as Pascal with qualified/global names."""
    text = bombki_text
    found = [line for line in text.splitlines() if ":= Random(" in line]
    # Twenty body sites plus nine pre-entry ones (the mixed-piece
    # path converts those now).
    assert len(found) == 29
    stripped = [line.strip() for line in found]
    assert "G019E := Random(5);" in stripped
    assert "G019E := Random(3) + 1;" in stripped
    assert "G0180 := Random(100) + 1;" in stripped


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
def test_cli_force_extract_signatures(tmp_path):
    """de.py --force-extract-signatures re-extracts the bundle."""
    from tpdecomp.cli import main
    from tpdecomp.extract_signatures_from_tpus import cache_path
    if cache_path().exists():
        cache_path().unlink()
    out = tmp_path / "bundle"
    assert main([(Path(__file__).parent / "BOMBKI.EXE").as_posix(),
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


def test_trivial_call_shapes(bombki_analysis):
    """Far calls with trivial setups: shape first, name second.

    One procedure serves every library unit: bare calls, `mov ax,
    imm` / direct `push [w]` for word args, `mov al, imm` /
    `mov al, [b]` (low byte, even of a word) for byte args
    (probes CRT/CRTU in probes/py/crtcall_probe.py prove every
    form). The setup bytes are the arity - no catalogue is
    consulted to select the shape; the name resolves from the
    call address, and extracted signatures (see extract_signatures_from_tpus.py)
    corroborate the declaration count and callee cleanup (a
    20-unit app converts custom entries on shape alone, via
    `custom=True`). Game body sites are ClrScr and Delay(5000),
    the main-start bare ReadKey, plus the bare KeyPressed call
    the repeat pass consumes first (shape match here, loop
    statement there); anything outside named entries (System
    helpers included) never matches.
    """
    from tpdecomp.disasm import trivial_call
    from tpdecomp.extract_signatures_from_tpus import signatures_for_segment
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, _, _, _ = bombki_analysis
    entries = {0x1C0F: {0x0D: "P000D", 0x1CC: "ClrScr", 0x263: "TextColor",
                        0x27D: "TextBackground", 0x2A8: "Delay",
                        0x2D4: "Sound", 0x301: "NoSound",
                        0x308: "KeyPressed", 0x31A: "ReadKey"}}
    sigs = {0x1C0F: signatures_for_segment("Crt", entries[0x1C0F])}
    body = list(split.body)
    sites = []
    for n in range(len(body)):
        got = trivial_call(body, n, entries, sigs)
        if got is not None:
            sites.append((body[n].addr,) + got)
    assert sites == [(0xB0EB, "ReadKey", (), 5),
                     (0xEBAA, "ClrScr", (), 5),
                     (0xEF09, "Delay", (("imm", 5000),), 9),
                     (0xEF5B, "KeyPressed", (), 5)]
    shapes = {0x1C0F: dict(entries[0x1C0F])}
    from tpdecomp.extract_signatures_from_tpus import signatures_for_segment
    sigs = {0x1C0F: signatures_for_segment("Crt", entries[0x1C0F])}
    call = lambda off: b"\x9a" + off.to_bytes(2, "little") + b"\x0f\x1c"  # noqa: E731
    # Custom entries convert on shape alone with custom=True
    # (the unit path); stock-only keeps today's body behavior.
    # The bare KeyPressed call matches too (its signature
    # agrees); the repeat pass consumes it first in the body.
    key = list(disassemble(call(0x308), 0, set()))
    assert trivial_call(key, 0, shapes, sigs) == ("KeyPressed", (), 5)
    assert trivial_call(key, 0, shapes, sigs, custom=True) == \
        ("KeyPressed", (), 5)
    custom_call = list(disassemble(
        b"\x9a\x14\x31\x9d\x12", 0, set()))
    custom_entries = {0x129D: {0x3114: "P3114"}}
    assert trivial_call(custom_call, 0, custom_entries, {}) is None
    assert trivial_call(custom_call, 0, custom_entries, {},
                    custom=True) == ("P3114", (), 5)
    var_word = list(disassemble(bytes.fromhex("ff363412")
                                + call(0x2A8), 0, set()))
    assert trivial_call(var_word, 0, shapes, sigs) == \
        ("Delay", (("var", 0x1234),), 9)
    var_byte = list(disassemble(bytes.fromhex("a03412") + b"\x50"
                                + call(0x263), 0, set()))
    assert trivial_call(var_byte, 0, shapes, sigs) == \
        ("TextColor", (("var", 0x1234),), 9)
    const_byte = list(disassemble(bytes.fromhex("b00e") + b"\x50"
                                  + call(0x263), 0, set()))
    assert trivial_call(const_byte, 0, shapes, sigs) == \
        ("TextColor", (("imm", 14),), 8)
    bare = list(disassemble(call(0x301), 0, set()))
    assert trivial_call(bare, 0, shapes, sigs) == ("NoSound", (), 5)
    # Value-returning entries take no call arguments, so a setup
    # plus their call never matches (see above); consuming the
    # bare call into a boolean test is the caller's job.
    keyarg = list(disassemble(bytes.fromhex("b80a00") + b"\x50"
                              + call(0x308), 0, set()))
    assert trivial_call(keyarg, 0, shapes, sigs) is None
    # System helpers share no entries map: no match.
    assert trivial_call(var_word, 0, {}, {}) is None
    sysentries = {0x1C71: {0xBE4: "P0BE4"}}
    assert trivial_call(var_word, 0, sysentries, {}) is None
    # Relocated setup is not the plain sequence.
    moved = list(disassemble(bytes.fromhex("b86400") + b"\x50"
                             + call(0x2A8), 0, {0}))
    assert trivial_call(moved, 0, shapes, sigs) is None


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


def test_trivial_pre_sites_name_otchlan_textcolor(otchlan_analysis):
    """Pre-entry trivial-call sites resolve through Crt signatures.

    OTCHLAN's pre-entry holds 44 `mov al, imm ; push ax ;
    lcall Crt:TextColor` sites (7x18, 15x14, 8x4, 3/6x2,
    132/10/11/4x1) plus Delay imm, bare ClrScr/KeyPressed/
    ReadKey forms: _trivial_pre_sites names every one through
    the shared shape-plus-signature rule (entries name the
    target, the Crt signature corroborates one argument of
    two popped bytes - the frameless leaf reads
    `ss:[bx + 4]` and pops `retf 2`, so frame recovery does
    not see it). The shared span/jump qualifier keeps all
    64; unit-less maps record nothing, and a variable
    argument without a Word/Integer name never records
    (its site stays BASM like the main block's).
    """
    from collections import Counter
    from tpdecomp.extract_signatures_from_tpus import (
        signatures_for_segment)
    from tpdecomp.reconstruct import (_pre_entry_segments,
                                      _procedure_spans,
                                      _qualify_shape_sites,
                                      _trivial_pre_sites)
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    _, split, _, _, relocs = otchlan_analysis
    mz = parse_mz(data)
    pre_relocs = {r for r in relocs if r < mz.ip}
    crt = {0x0D: "P000D", 0x1CC: "ClrScr", 0x263: "TextColor",
           0x27D: "TextBackground", 0x2A8: "Delay",
           0x308: "KeyPressed", 0x31A: "ReadKey"}
    entries = {0x1B4C: dict(crt)}
    sigs = {0x1B4C: signatures_for_segment("Crt", crt)}
    sites = _trivial_pre_sites(split.pre_entry, pre_relocs,
                               entries, sigs, {})
    assert Counter(name for name, _, _ in sites.values()) == {
        "TextColor": 44, "Delay": 12, "ClrScr": 4,
        "KeyPressed": 2, "ReadKey": 2}
    assert Counter(arg for name, arg, _ in sites.values()
                   if name == "TextColor") == {
        "7": 18, "15": 14, "8": 4, "3": 2, "6": 2,
        "132": 1, "10": 1, "11": 1, "4": 1}
    assert {length for _, _, length in sites.values()} == {5, 8, 9}
    _, _, groups = _pre_entry_segments(split.pre_entry, pre_relocs)
    flat = [i for _, group in sorted(groups.items()) for i in group]
    targets = {i.branch_target for i in flat
               if i.branch_target is not None}
    targets |= {i.branch_target for i in split.body
                if i.branch_target is not None}
    spans = _procedure_spans(split.pre_entry)
    assert len(_qualify_shape_sites(sites, targets, spans)) == 64
    assert _trivial_pre_sites(split.pre_entry, pre_relocs,
                              {}, {}, {}) == {}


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


def test_randomize_call_shape(bombki_analysis):
    """A bare far call to the Randomize core is `Randomize;`.

    Probe RANDRKEY in probes/py/randrkey_probe.py compiles a bare
    `Randomize;` to one far call whose target fingerprints as the
    game's 0C79h core (DOS-clock seed of RandSeed, no args). The
    helper is matched by fingerprint, never by offset; any other
    helper or any non-call never matches.
    """
    from tpdecomp.disasm import randomize_call
    from tpdecomp.helpers import HelperShape
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, _ = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    body = list(split.body)
    assert randomize_call(body, 0, helpers) == 5
    assert body[0].addr == 0xB0E3
    assert randomize_call(body, 1, helpers) is None
    shapes = {0x1234: HelperShape("randomize", 0, False, "")}
    call = list(disassemble(b"\x9a\x34\x12\x34\x12", 0, set()))
    assert randomize_call(call, 0, shapes) == 5
    other = {0x1234: HelperShape("text_read_int", 0, True, "")}
    assert randomize_call(call, 0, other) is None
    assert randomize_call(call, 0, {}) is None
    assert randomize_call(body, len(body), helpers) is None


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
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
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


def test_body_crt_statements_emit(bombki_text, bombki_bundle):
    """Body Crt calls emit as Pascal; the stub declares signatures.

    A bare interface entry makes TPC reject calls with arguments
    (Error 85), so the Crt-backed stub spells the four single-word
    signatures out. Game sites: ClrScr and Delay(5000) in the body;
    the pilot unit adds its 22 (Sound/Delay consts, ClrScr, NoSound).
    """
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    bundle = bombki_bundle
    main = bundle["BOMBKI.PAS"]
    stripped = [line.strip() for line in main.splitlines()]
    assert "ClrScr;" in stripped
    assert "Delay(5000);" in stripped
    stub = bundle["_TPD1C0F.PAS"]
    assert "procedure Delay(A: Word); far;" in stub
    assert "procedure Delay(A: Word); external;" in stub
    assert "procedure Sound(A: Word); far;" in stub
    assert "procedure TextColor(A: Byte); far;" in stub
    assert "procedure TextBackground(A: Byte); far;" in stub
    assert "procedure P000D; far;" in stub
    assert "procedure ClrScr; far;" in stub
    pilot = bundle["TPD1BC4.PAS"]
    assert pilot.count("  Delay(100);") == 10
    assert "  ClrScr;" in pilot.splitlines()
    assert "  NoSound;" in pilot.splitlines()


def test_readln_call_shapes(bombki_analysis):
    """`ReadLn(Text, s)`: 30 body sites, 19 pre-entry, synthetic rejects.

    Probes RD/RD1 in probes/py/read_probe.py prove the 29-byte shape:
    file setup, string setup, `mov ax, 0FFh` maxlen, the string arm,
    the terminator, and IOResult. Every BOMBKI site reads the Input
    file into the same string with full maxlen. Plain `Read(f, s)`
    ends with the Write closer instead and matches read_str_call;
    bare `ReadLn(f)` drops the string arm and matches
    read_bare_call.
    """
    from tpdecomp.disasm import readln_call
    from tpdecomp.reconstruct import _pre_entry_segments, _readln_sites
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, pre_relocs = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    body = list(split.body)
    sites = []
    for n in range(len(body)):
        got = readln_call(body, n, helpers)
        if got is not None:
            sites.append((body[n].addr,) + got)
    assert len(sites) == 30
    assert {site[4] for site in sites} == {29}
    assert {site[1] for site in sites} == {0x6A2}
    assert {site[2] for site in sites} == {0x564}
    assert {site[3] for site in sites} == {0xFF}
    assert sites[0] == (sites[0][0], 0x6A2, 0x564, 0xFF, 29)
    pre = _readln_sites(split.pre_entry, set(pre_relocs), helpers)
    assert len(pre) == 19
    assert all(length == 29 for _, _, _, length in pre.values())
    shapes = {0x6C6: HelperShape("text_read_str", 6, True, ""),
              0x59D: HelperShape("text_readln", 4, True, ""),
              0x291: HelperShape("io_check", 0, False, "")}
    setup = bytes.fromhex("bf a2 06 1e 57 bf 64 05 1e 57 b8 ff 00 50")
    read = list(disassemble(
        setup + bytes.fromhex("9a c6 06 71 1c 9a 9d 05 71 1c"
                              " 9a 91 02 71 1c"), 0, set()))
    assert readln_call(read, 0, shapes) == (0x6A2, 0x564, 0xFF, 29)
    # Plain Read ends with the closer, not the terminator.
    plain = list(disassemble(
        setup + bytes.fromhex("9a c6 06 71 1c 9a fe 05 71 1c"
                              " 9a 91 02 71 1c"), 0, set()))
    assert readln_call(plain, 0, shapes) is None
    # A relocated setup word is not this shape; a short maxlen still
    # matches (the 0xFF gate lives at emission, by declared size).
    moved = list(disassemble(
        setup + bytes.fromhex("9a c6 06 71 1c 9a 9d 05 71 1c"
                              " 9a 91 02 71 1c"), 0, {0}))
    assert readln_call(moved, 0, shapes) is None
    short = list(disassemble(
        bytes.fromhex("bf a2 06 1e 57 bf 64 05 1e 57 b8 0a 00 50")
        + bytes.fromhex("9a c6 06 71 1c 9a 9d 05 71 1c"
                        " 9a 91 02 71 1c"), 0, set()))
    assert readln_call(short, 0, shapes) == (0x6A2, 0x564, 0x0A, 29)


def test_body_string_ifs_emit(bombki_text, bombki_analysis):
    """Body string compares emit as Pascal `if S = 'lit' then`.

    All 199 body str_eq sites compare G0564 against code-segment
    records (60 distinct literals, none hoisted, none empty);
    then-block `if` conditions plus 29 `if = then goto End`
    dispatch gotos (one `<>` mid-body goto included), (the rest fail branch/label/crossing rules
    or belong to or-chains, which need more than one
    statement). Nested conditions fuse to `and` chains
    (byte-identical per probe ANDMATRIX), so tallies count
    conditions, not header lines. Literals stay as db records while TPC
    hoists its own copies - each site moves exactly one fixup
    (the equality call, System to System), pinned in the bundle
    gate.
    """
    import re
    from tpdecomp.disasm import str_eq_cmp
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import _pre_entry_segments, analyse
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, pre_relocs = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    body = list(split.body)
    sites = []
    for n in range(len(body)):
        got = str_eq_cmp(body, n, helpers)
        if got is not None:
            sites.append(got)
    assert len(sites) == 199
    assert {var for var, _, _, _, _ in sites} == {0x564}
    segments, _, _ = _pre_entry_segments(split.pre_entry, set(pre_relocs))
    records = {s for kind, s, _, _ in segments if kind == "string"}
    assert all(lit in records for _, lit, _, _, _ in sites)
    text = bombki_text
    # Fused `and` headers keep every condition text once, so the
    # Fused `and` headers keep every condition text once, so the
    # tally counts occurrences in non-or `if` lines (345 = 322
    # `=` plus 23 `<>`); line-head matching would miss fused
    # second conjuncts. The `<>` rows are the body's raw far-jump
    # tails, which stay data.
    if_lines = [line for line in text.splitlines()
                if re.match(r"^if ", line.strip()) and " or " not in line]
    found = [line.strip() for line in text.splitlines()
             if re.match(r"^if G0564 (<>|=) '", line.strip())]
    # 337 + 0 since the far repeat-or closes the
    # POL-ELF race loop (the 5-leg and-chain and the
    # goto read as one `until` or instead); 320 + 23
    # before, when the mixed or-of-ands folded the
    # UZYJ and KOP guards.
    assert (sum(line.count("G0564 = '") for line in if_lines)
            + sum(line.count("G0564 <> '") for line in if_lines)) == 337 + 0
    assert "  if (G0564 = 'KUP PACZEK') and (G021A >= 8) then begin" \
        in text.splitlines()
    assert "if G0564 = 'LISTA' then begin" in found
    # Or-chain disjuncts never convert alone (their terminal jump
    # leaves any single-statement body): the F11A dispatch keeps
    # its threading with zero lone `if` lines.
    assert "if G0564 = 'ODRZUC BIGOS' then" not in text


def test_body_strassign_emit(bombki_text, bombki_analysis):
    """The single body string assignment emits as Pascal.

    One `str_const_assign` site sits in the body (0xECA7,
    `G0564 := 'ZDOLNOSCI'`, probe WLBODY); it moves exactly one fixup
    (the bounded-copy call, System to System), pinned in the
    bundle gate. Body WriteLn/Write shapes use the same
    recognizers but stay bytes: their pooled literals overflow
    the 64KB code segment (see docs/analysis-log.md).
    """
    from tpdecomp.disasm import str_const_assign
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import _pre_entry_segments, analyse
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, pre_relocs = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    body = list(split.body)
    sites = []
    for n in range(len(body)):
        got = str_const_assign(body, n, helpers)
        if got is not None:
            sites.append((body[n].addr, got))
    assert sites == [(0xECA7, (0x564, 0xABC0, 0xFF, 0x13))]
    text = bombki_text
    assert text.count("  G0564 := 'ZDOLNOSCI';") == 1


def test_body_readln_statements_emit(bombki_text):
    """Body, plain-piece, and chunk ReadLn sites emit as Pascal."""
    text = bombki_text
    found = [line for line in text.splitlines() if "ReadLn(" in line]
    assert len(found) == 53
    stripped = [line.strip() for line in found]
    assert "ReadLn(G0564);" in stripped
    assert "ReadLn(G01D0);" in stripped
    assert "ReadLn(G01CC);" in stripped
    assert "ReadLn(G01CA);" in stripped
    assert "  ReadLn;" in text.splitlines()
    assert "Read(G007E, G0264);" in [l.strip() for l in text.splitlines()]


def test_body_or_chains_emit(bombki_bundle, bombki_analysis):
    """Body `or` chains emit as (folded) `if` headers.

    Probe ORCHAIN in probes/py/orchain_probe.py: plain `or` of
    `=` disjuncts lowers to `je`-to-body per disjunct plus a
    `jne`-to-join terminal with fallthrough into the single
    body - the game shape at F57F (2 disjuncts, one line) and
    F11A (8 disjuncts, folded past the 127-column cap). The
    recognizer shape is shared with the unit path (or_chain);
    only the main-block header emission is new.
    """
    import re
    from tpdecomp.disasm import or_chain
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    mz = parse_mz(data)
    art, split, system_seg, _, _ = bombki_analysis
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(mz.image[system_seg * 16:bounds[system_seg] * 16])
    at = next(n for n, ins in enumerate(split.body) if ins.addr == 0xF57F)
    disjuncts, head, target, _ = or_chain(split.body, at, helpers)
    assert len(disjuncts) == 2 and head == 0xF5A1 and target == 0xF5A7
    at = next(n for n, ins in enumerate(split.body) if ins.addr == 0xF11A)
    disjuncts, head, target, _ = or_chain(split.body, at, helpers)
    assert len(disjuncts) == 8 and head == 0xF1A2 and target == 0xF1BE
    from tpdecomp.project import reconstruct_bundle
    unit = bombki_bundle["BOMBKI.PAS"]
    stripped = [line.strip() for line in unit.splitlines()]
    assert "if (G0564 = 'UNMODE') or " \
        "(G0564 = 'UM') then begin" in stripped
    assert stripped.count(
        "if (G0564 = 'ODRZUC PACZEK') or "
        "(G0564 = 'ODRZUC CIASTKO') or "
        "(G0564 = 'ODRZUC SUCHA RACJA') or") == 1
    folded = [line.strip() for line in unit.splitlines()
              if line.strip().startswith("(G0564 = 'ODRZUC ")]
    assert len(folded) == 2
    assert max(len(line) for line in unit.splitlines()
               if "G0564 = '" in line) <= 127


def test_qualify_segments_bombki(bombki_segments):
    """BOMBKI segments: main, four user units, System unit, filler.

    Only the System segment verifies against the bundled TURBO.TPLs
    (reloc-masked code windows); the 96-byte zero-dominant tail with
    no relocation sites is filler, never a unit.
    """
    from tpdecomp.segments import qualify_segments
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    segs = bombki_segments
    assert [(s.paragraph, s.kind) for s in segs] == [
        (0x0, "main"), (0xF5D, "unit"), (0x129D, "unit"),
        (0x1BC4, "unit"), (0x1C0F, "unit"), (0x1C71, "system"),
        (0x1D49, "filler")]
    assert [s.size for s in segs] == [
        62928, 13312, 37488, 1200, 1568, 3456, 96]
    system = [s for s in segs if s.kind == "system"]
    assert len(system) == 1 and system[0].tpl_hit == "7.0"
    assert all(s.tpl_hit is None for s in segs if s.kind == "unit")


def test_unit_proc_naming_scheme(bombki_segments):
    """Anonymous names are deterministic, valid, collision-free.

    Units keep bundle names, procedures are P{offset} (entries tile,
    so offsets are unique per unit), and far references resolve to
    qualified names only at known entries - System helpers and
    mid-range code keep the linkable TPDR form byte-identical to
    basm's. BOMBKI: 95 named entries, 21 entry calls resolve.
    """
    from tpdecomp.segments import (analyse_unit, far_proc_ref, proc_map,
                                   proc_name, qualify_segments, unit_name)
    assert unit_name(0xF5D) == "TPD0F5D"
    assert proc_name(0x22B) == "P022B"
    assert unit_name(0x1C71).isidentifier() and proc_name(0).isidentifier()
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    kinds = {s.paragraph: s.kind for s in bombki_segments}
    maps = {}
    for para in (0xF5D, 0x129D, 0x1BC4, 0x1C0F):
        maps[para] = proc_map(analyse_unit(data, para))
    assert [len(m) for m in maps.values()] == [25, 64, 3, 3]
    qualified = {f"{unit_name(p)}.{n}" for p, m in maps.items() for n in m.values()}
    assert len(qualified) == 95
    assert maps[0x1C0F][0xD] == "P000D"
    assert far_proc_ref(0x129D, 0x3114, kinds, maps) == "TPD129D.P3114"
    assert far_proc_ref(0x1C71, 0x701, kinds, maps) == "TPDR1C71 + 0701h"
    assert far_proc_ref(0x1C0F, 0x1CC, kinds, maps) == "TPDR1C0F + 01CCh"
    assert far_proc_ref(0x1234, 0, kinds, maps) == "TPDR1234"


def test_analyse_unit_tiles_bombki_units():
    """Per-unit entry: traced init, located spans, chunked remainder.

    Spans plus chunks tile each unit segment exactly; the init-less
    units carry init None; 1C0Fh's frameless tail becomes one chunk.
    """
    from tpdecomp.segments import analyse_unit
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    small = analyse_unit(data, 0x1C0F)
    assert small.init == 0xD
    assert small.spans == [(0, 0xD), (0xD, 0x3B)]
    assert small.chunks == [(0x3B, 0x620)]
    assert small.size == 0x620
    for para, nspans in ((0xF5D, 12), (0x129D, 33), (0x1BC4, 1)):
        unit = analyse_unit(data, para)
        assert unit.init is None
        assert len(unit.spans) == nspans
        tiled = sorted(unit.spans + unit.chunks)
        assert tiled[0][0] == 0 and tiled[-1][1] == unit.size
        for (a, b), (c, d) in zip(tiled, tiled[1:]):
            assert b == c
    with pytest.raises(ValueError):
        analyse_unit(data, 0x1234)
    with pytest.raises(ValueError):
        analyse_unit(fx("tp55", "EMPTY.EXE"), 0)


def test_qualify_segments_rejects_non_70():
    from tpdecomp.segments import qualify_segments
    with pytest.raises(ValueError):
        qualify_segments(fx("tp55", "EMPTY.EXE"))


def test_unit_strings_catalogue_unit_literal_pools(bombki_segments, otchlan_segments):
    """Unit literal pools: same detector and confidence split as pre-entry.

    BOMBKI's three literal-pool units hold 661 records, 658 of
    them named by located unit code outright; 1BC4h's pool is the
    title-screen ASCII art. The 28 candidates at 1C0Fh are that
    unit's frameless residual: 16 overlap reachable code and 12
    remain unknown. OTCHLAN carries the same unit at 1B4Ch plus
    its 1CDDh keyboard table (`a`..`z` as one-byte records, weak
    evidence by design). Reference-backed shorts (a `push cs`
    far-pointer use anchors sub-threshold chains and singles)
    add only anchored records: 17C6 gains `+`/`-`/`tst`,
    0D57 twenty menu/config fragments, 13ED seven - BOMBKI
    gains none. Length-0 records (probe E2 in
    probes/py/emptystr_probe.py: a `''` literal operand pools
    `db 0`) anchor the same way: 0D57 and 13ED gain one each
    (their tiling-blocking `00` bytes, both `mov di` loaded).
    """
    from tpdecomp.segments import qualify_segments, unit_strings
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    got = {}
    for seg in bombki_segments:
        if seg.kind != "unit":
            continue
        recs = unit_strings(data, seg.paragraph)
        got[seg.paragraph] = (len({r.run for r in recs}), len(recs),
                              sum(1 for r in recs
                                  if r.kind == "code-referenced Pascal short string"))
    assert got == {0xF5D: (12, 214, 213), 0x129D: (30, 432, 431),
                   0x1BC4: (1, 15, 14), 0x1C0F: (19, 28, 0)}

    other = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    tallies = {seg.paragraph: len(unit_strings(other, seg.paragraph))
               for seg in otchlan_segments if seg.kind == "unit"}
    assert tallies == {0xCFB: 15, 0xD57: 193, 0x13ED: 171, 0x17C6: 201,
                       0x1B44: 1, 0x1B4C: 27, 0x1CDD: 48}
    keyboard = unit_strings(other, 0x1CDD)
    assert [bytes(r.text) for r in keyboard[:3]] == [b"a", b"b", b"c"]
    assert all(r.kind == "possible Pascal short string"
               for r in keyboard[:3])

    with pytest.raises(ValueError):
        unit_strings(data, 0x1234)
    with pytest.raises(ValueError):
        unit_strings(fx("tp55", "EMPTY.EXE"), 0)


def test_unit_strings_admit_tier2_gap_records():
    """Tier 2 rescues referenced chains tiling leftover gaps.

    0C6Bh holds four sub-threshold gaps (272 tier-1
    records leave holes at 3606h, 39DBh, 3F14h, 8205h):
    the tier-2 tiling pass admits the eight NUL-free
    referenced chains filling them exactly (box graphics,
    diacritics, short buffers), taking the unit from 272
    to 280 records with nothing else added.
    """
    from tpdecomp.segments import unit_strings
    data = (Path(__file__).parent / "DIGIWARR.EXE").read_bytes()
    recs = unit_strings(data, 0xC6B)
    assert len(recs) == 280
    by_off = {record.offset: bytes(record.text) for record in recs}
    assert by_off[0x3606] == b"\xb1"
    assert by_off[0x39DB] == b"Zapisa\x8a "
    assert by_off[0x3F14] == b"\x98\x99"
    assert by_off[0x3F17] == b"\xd8\xd9"
    assert by_off[0x8205] == b"\xa6\xa7"
    assert by_off[0x8208] == b"\xc6\xc7"
    assert by_off[0x820B] == b"\xa4\xa5"
    assert by_off[0x820E] == b"\xc4\xc5"


def test_unit_reachability_marks_frameless_code_candidates():
    """Trace 1C0Fh entries and flag candidate strings consumed as code.

    The init and eight other direct far-call targets, plus the two
    frame-located starts, reach 326 instructions. Sixteen of the 28
    possible string candidates overlap those reachable instruction
    bytes; the other candidates and all unvisited bytes stay unknown.
    No entry decodes through a second instruction boundary.
    """
    from tpdecomp.segments import unit_reachability, unit_routines, unit_strings
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    result = unit_reachability(data, 0x1C0F)
    assert result.roots == (0x0000, 0x000D, 0x01CC, 0x0263, 0x027D,
                            0x02A8, 0x02D4, 0x0301, 0x0308, 0x031A)
    assert len(result.instructions) == 326
    assert len(result.code_offsets) == 774
    assert not result.ambiguous_offsets
    assert len(result.unknown_offsets) == 794
    assert (result.code_offsets | result.ambiguous_offsets
            | result.unknown_offsets) == frozenset(range(result.size))
    assert not result.unresolved
    records = unit_strings(data, 0x1C0F, reachability=result)
    assert len(records) == 28
    overlaps = [record.offset for record in records if record.code_overlap]
    assert overlaps == [0x0097, 0x0119, 0x0132, 0x016B, 0x016F, 0x01D4,
                        0x0250, 0x029C, 0x02E3, 0x0322, 0x032D, 0x0353,
                        0x0493, 0x049B, 0x04BF, 0x04E9]
    assert not any(record.ambiguous_overlap for record in records)
    assert len([record for record in records if not record.code_overlap]) == 12
    assert all(record.offset in result.unknown_offsets
               for record in records if not record.code_overlap)
    routine_map = unit_routines(result)
    routines = {routine.entry: routine for routine in routine_map.routines}
    assert len(routines) == 22
    assert not routine_map.unowned_code_offsets
    assert routine_map.shared_offsets == frozenset(range(0x0489, 0x04E2))
    assert (routines[0x0482].code_offsets & routines[0x0489].code_offsets
            == routine_map.shared_offsets)
    assert routines[0x0503].exits == ((0x0507, "tail jump", 0x0614),)
    assert routines[0x050A].exits == ((0x050E, "tail jump", 0x0614),)
    with pytest.raises(ValueError):
        unit_strings(data, 0x0F5D, reachability=result)


def test_unit_reachability_marks_otchlan_frameless_code_candidates():
    """The matching OTCHLAN residual also separates code from candidates."""
    from tpdecomp.segments import unit_reachability, unit_routines, unit_strings
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    result = unit_reachability(data, 0x1B4C)
    assert result.roots == (0x0000, 0x000D, 0x01CC, 0x0263, 0x02A8,
                            0x0308, 0x031A)
    assert len(result.instructions) == 296
    assert len(result.code_offsets) == 698
    assert len(result.unknown_offsets) == 870
    assert not result.ambiguous_offsets
    assert not result.unresolved
    records = unit_strings(data, 0x1B4C, reachability=result)
    assert len(records) == 27
    assert [record.offset for record in records if record.code_overlap] == [
        0x0097, 0x0119, 0x016B, 0x016F, 0x01D4, 0x0250, 0x029C,
        0x0322, 0x032D, 0x0353, 0x0493, 0x049B, 0x04BF, 0x04E9,
    ]
    assert len([record for record in records if not record.code_overlap]) == 13
    routine_map = unit_routines(result)
    assert len(routine_map.routines) == 19
    assert not routine_map.unowned_code_offsets
    assert routine_map.shared_offsets == frozenset(range(0x0489, 0x04E2))


def test_unit_layout_tiles_frameless_segment_in_order():
    """1C0Fh layout: 14 ordered regions with entries, fixups, candidates.

    Seven code runs interleave seven unknown runs across the 1568-byte
    segment. Code regions carry their owning routine entries; only the
    0482h run holds shared bytes. The first code run holds three
    relocation sites and the 013Bh site sits in unknown bytes decoding
    as `mov ax, imm16`, so a source emitter must preserve that fixup.
    Four candidates straddle a code/unknown boundary and can never be
    emitted as string data.
    """
    from tpdecomp.segments import unit_layout
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    layout = unit_layout(data, 0x1C0F)
    assert layout.size == 0x0620
    assert [(region.start, region.end, region.kind) for region in layout.regions] == [
        (0x0000, 0x0138, "code"), (0x0138, 0x014E, "unknown"),
        (0x014E, 0x0177, "code"), (0x0177, 0x01CC, "unknown"),
        (0x01CC, 0x01E6, "code"), (0x01E6, 0x0263, "unknown"),
        (0x0263, 0x0295, "code"), (0x0295, 0x02A8, "unknown"),
        (0x02A8, 0x0367, "code"), (0x0367, 0x0482, "unknown"),
        (0x0482, 0x0511, "code"), (0x0511, 0x0614, "unknown"),
        (0x0614, 0x061F, "code"), (0x061F, 0x0620, "unknown"),
    ]
    by_start = {region.start: region for region in layout.regions}
    assert by_start[0x0000].entries == (0x0000, 0x000D, 0x003B, 0x00A3, 0x00F0)
    assert by_start[0x014E].entries == (0x014E,)
    assert by_start[0x02A8].entries == (0x02A8, 0x02C6, 0x02D4, 0x0301,
                                        0x0308, 0x031A, 0x033C)
    assert by_start[0x0482].entries == (0x0482, 0x0489, 0x04E2, 0x0503, 0x050A)
    assert by_start[0x0614].entries == (0x0614,)
    assert all(not region.entries for region in layout.regions
               if region.kind == "unknown")
    assert [region.start for region in layout.regions if region.shared] == [0x0482]
    assert by_start[0x0000].relocs == (0x0009, 0x0024, 0x0037)
    assert by_start[0x0138].relocs == (0x013B,)
    assert all(not region.relocs for region in layout.regions
               if region.start not in (0x0000, 0x0138))
    assert by_start[0x0000].candidates == (0x0097, 0x0119, 0x0132)
    assert by_start[0x0138].candidates == (0x0132,)
    assert by_start[0x0263].candidates == (0x0250,)
    assert by_start[0x02A8].candidates == (0x029C, 0x02E3, 0x0322, 0x032D, 0x0353)
    assert by_start[0x0367].candidates == (0x0384, 0x0389, 0x03CA, 0x03CF, 0x0437)
    from tpdecomp.segments import unit_reachability
    with pytest.raises(ValueError):
        unit_layout(data, 0x1C0F,
                    reachability=unit_reachability(data, 0x0F5D))


def test_unit_literal_runs_precede_framed_procedures():
    """0F5D/129D match the 1BC4h pilot shape repeated per procedure.

    Every span is a framed far procedure and every inter-span gap is
    byte-covered by string records (129Dh has three zero-length gaps
    where procedures sit back to back). 1C0Fh differs: one of its two
    spans is not framed far. The pilot vocabulary (WriteLn plus word
    stores) covers only some literal uses per procedure, so broader
    emission still waits on the item-4 statement families.
    """
    from tpdecomp.mz import parse_mz
    from tpdecomp.segments import analyse_unit, unit_strings
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    mz = parse_mz(data)
    for paragraph, nspans in ((0x0F5D, 12), (0x129D, 33), (0x1BC4, 1)):
        analysis = analyse_unit(data, paragraph)
        assert len(analysis.spans) == nspans
        segment = mz.image[paragraph * 16:paragraph * 16 + analysis.size]
        assert all(segment[start:start + 3] == b"\x55\x89\xe5"
                   and segment[end - 2:end] == b"\x5D\xCB"
                   for start, end in analysis.spans)
        runs = {}
        for record in unit_strings(data, paragraph):
            runs.setdefault(record.run, []).append(record)
        for index, (start, _) in enumerate(analysis.spans):
            low = 0 if index == 0 else analysis.spans[index - 1][1]
            covered = sum(len(record.text) + 1
                          for record in runs.get(low, []))
            assert covered == start - low
    analysis = analyse_unit(data, 0x1C0F)
    segment = mz.image[0x1C0F * 16:0x1C0F * 16 + analysis.size]
    assert sum(1 for start, end in analysis.spans
               if segment[start:start + 3] == b"\x55\x89\xe5"
               and segment[end - 2:end] == b"\x5D\xCB") == 1


@pytest.mark.slow
def test_unit_run_coverage_first_use_order():
    """Every unit run record is first-used in order, inside its span.

    0F5Dh (12 spans, 214 records), 129Dh (33 spans, 432 records),
    and 1BC4h (1 span, 15 records): the compositional Write plus
    string-assign and string-compare shapes name every run record
    exactly once, in run order, with no uncovered records and none
    shared across spans - the literal premise of per-procedure
    [run, proc] emission. Span 1233h's 0x1186h record, missed by
    the per-arity recognizers, is first-used by a (String, Long)
    Write. No unit span contains a computed-long group, so unit
    emission needs no expression rendering.
    """
    from tpdecomp.disasm import disassemble, write_stmt
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.segments import analyse_unit, unit_run_coverage
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[0x1C71]
    helpers = shape_offsets(mz.image[0x1C71 * 16:end * 16])
    for paragraph, nspans, nrecords in ((0x0F5D, 12, 214), (0x129D, 33, 432),
                                        (0x1BC4, 1, 15)):
        coverage = unit_run_coverage(data, paragraph)
        assert len(coverage) == nspans
        assert sum(len(span.records) for span in coverage) == nrecords
        for span in coverage:
            assert span.uncovered == ()
            assert span.foreign == ()
            assert [offset for offset, _ in span.first_uses] == list(span.records)
        analysis = analyse_unit(data, paragraph)
        base = paragraph * 16
        segment = bytes(mz.image[base:base + analysis.size])
        relocs = {offset for holder, offset in mz.relocs
                  if holder == paragraph}
        computed = 0
        for start, stop in analysis.spans:
            body = disassemble(segment[start:stop], start,
                               {offset for offset in relocs
                                if start <= offset < stop})
            for pos in range(len(body)):
                hit = write_stmt(body, pos, helpers)
                if hit is not None and any(
                        group[0] == "long*" for group in hit[1]):
                    computed += 1
        assert computed == 0
    by_span = {span.span[0]: span
               for span in unit_run_coverage(data, 0x0F5D)}
    assert (0x1186, "write") in by_span[0x1233].first_uses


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
        data = (Path(__file__).parent / name).read_bytes()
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


def test_unit_init_entries_bombki():
    """Init entries trace from the startup prologue in dependency order.

    System:0 then 1C0Fh:0Dh; the other user units are init-less and
    stay absent. 1C0Fh:0Dh is that segment's second located span,
    so the traced body decodes with the existing span machinery.
    """
    from tpdecomp.reconstruct import _procedure_spans
    from tpdecomp.segments import unit_init_entries
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    inits = unit_init_entries(data)
    assert inits == {0x1C71: 0, 0x1C0F: 0xD}
    for para in (0xF5D, 0x129D, 0x1BC4):
        assert para not in inits
    from tpdecomp.mz import parse_mz
    seg = parse_mz(data).image[0x1C0F * 16:0x1C71 * 16]
    assert (0xD, 0x3B) in _procedure_spans(seg)
    with pytest.raises(ValueError):
        unit_init_entries(fx("tp55", "EMPTY.EXE"))


def test_unit_init_file_setup_matches_stock_skeleton():
    """1C0Fh init: stock Crt init shape around its file setup.

    The init body at 000Dh opens with the plain frame and closes with
    the far epilogue but carries no StackCheck pair, matching stock
    {$S-} unit-init output (probes INTA/INTS2); its file opens use the
    fingerprinted System helpers (Reset of 06A2h, Rewrite of 07A2h).
    The 033Ch prefill it near-calls returns far popping one pointer;
    stock Crt's own init uses the identical near-call convention
    (its AssignCrt), so the shape is Borland's, not hand-rolled -
    only the installed driver word differs (0367h vs 032Ch).
    """
    from tpdecomp.disasm import disassemble
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    mz = parse_mz(data)
    seg = mz.image[0x1C0F * 16:0x1C0F * 16 + 0x370]
    assert seg[0xD:0xD + 3] == b"\x55\x89\xe5"
    assert seg[0x39:0x39 + 2] == b"\x5d\xcb"
    relocs = {off for holder, off in mz.relocs if holder == 0x1C0F}
    insns = {i.addr: i for i in disassemble(seg, 0, relocs)}
    # No StackCheck pair behind the frame: hand or {$S-} shape, never
    # stock {$S+} output.
    assert insns[0x10].mnemonic == "call"
    assert insns[0x10].branch_target == 0x3B
    end = dict(mz.relocation_segment_ranges())[0x1C71]
    helpers = shape_offsets(mz.image[0x1C71 * 16:end * 16])
    assert helpers[0x364].name == "file_open_reset"
    assert helpers[0x369].name == "file_open_rewrite"
    assert insns[0x21].far_call == (0x1C71, 0x364)
    assert insns[0x34].far_call == (0x1C71, 0x369)
    assert insns[0x19].mnemonic == "call"
    assert insns[0x19].branch_target == 0x33C
    assert insns[0x2C].mnemonic == "call"
    assert insns[0x2C].branch_target == 0x33C
    assert seg[0x364:0x364 + 3] == b"\xca\x04\x00"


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
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    hits = identify_stock_unit(data, 0x1C0F)
    assert {hit.unit for hit in hits} == {"Crt"}
    assert {"7.0", "7.01"} <= {hit.build for hit in hits}
    assert identify_stock_unit(data, 0x0F5D) == []
    assert identify_stock_unit(data, 0x1BC4) == []
    other = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    assert {hit.unit for hit in identify_stock_unit(other, 0x1B4C)} == {"Crt"}
    assert identify_stock_unit(other, 0x1CDD) == []


def test_bundle_annotates_stock_unit_match(bombki_bundle):
    """Stock-backed stubs name their stock match; game stubs do not."""
    from tpdecomp.project import reconstruct_bundle
    from tpdecomp.stockunits import stock_unit_inits
    if not stock_unit_inits():
        pytest.skip("no toolchains with stock TPUs installed")
    bundle = bombki_bundle
    assert "{ stock init match: Crt (" in bundle["_TPD1C0F.PAS"]
    assert "stock init match" not in bundle["TPD0F5D.PAS"]
    assert "stock init match" not in bundle["_TPD1C71.PAS"]
    assert "{ stock code match: System (" in bundle["_TPD1C71.PAS"]


def test_startup_inits_are_in_uses_closure(bombki_bundle, bombki_analysis):
    """Both startup-called inits resolve to used units, correctly ordered.

    BOMBKI's startup calls exactly two unit inits: System 1C71h:0000h
    (startup trampoline; stock System TPUs carry no init section, so
    the registry rightly matches nothing) then Crt 1C0Fh:000Dh
    (stock Crt init). Both targets are in the main uses closure: Crt
    as a linked bundle unit, System implicitly from the toolchain -
    the zero-demand System shim demotes to a doc-only stub, so no
    emitted source names it and the stub leaves the closure. A
    future initialization section would run them in startup order.
    """
    from tpdecomp.disasm import disassemble
    from tpdecomp.mz import parse_mz
    from tpdecomp.project import reconstruct_bundle
    from tpdecomp.reconstruct import analyse
    from tpdecomp.segments import unit_init_entries
    from tpdecomp.stockunits import identify_stock_unit, stock_unit_inits
    if not stock_unit_inits():
        pytest.skip("no toolchains with stock TPUs installed")
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, _, _, _ = bombki_analysis
    mz = parse_mz(data)
    inits = unit_init_entries(data)
    calls = [(i.addr, i.far_call) for i in split.prologue
             if i.far_call is not None
             and i.far_call[1] == inits.get(i.far_call[0])]
    assert calls == [(mz.ip, (0x1C71, 0)), (mz.ip + 5, (0x1C0F, 0x0D))]
    assert identify_stock_unit(data, 0x1C71) == []
    assert {hit.unit for hit in identify_stock_unit(data, 0x1C0F)} == {"Crt"}
    bundle = bombki_bundle
    main_uses = next(line for line in bundle["BOMBKI.PAS"].splitlines()
                     if line.startswith("uses "))
    assert "Crt" in main_uses
    assert "TPD1C71" not in main_uses and "TPD1C0F" not in main_uses
    # The demoted stubs are documentation only: no uses edge
    # survives in either (the System shim's was the Crt stub's
    # only one).
    assert "uses " not in bundle["_TPD1C0F.PAS"]
    assert "documentation only: System unit equivalent" \
        in bundle["_TPD1C71.PAS"]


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


def test_stock_code_identifies_dos_date_block(bombki_segments, otchlan_segments):
    """OTCHLAN 1B44h is stock Dos date/time code, placed whole at zero."""
    from tpdecomp.mz import parse_mz
    from tpdecomp.stockunits import match_stock_code, stock_unit_code
    if not stock_unit_code():
        pytest.skip("no toolchains with stock TPUs installed")
    from tpdecomp.segments import qualify_segments
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    mz = parse_mz(data)
    seg = next(s for s in otchlan_segments if s.paragraph == 0x1B44)
    code = bytes(mz.image[seg.paragraph * 16:seg.paragraph * 16 + seg.size])
    hits = match_stock_code(
        code, {o for h, o in mz.relocs if h == seg.paragraph})
    by_unit = {(h.unit, h.build) for h in hits}
    assert ("Dos", "7.0") in by_unit and ("Dos", "7.01") in by_unit
    assert ("DOS", "5.5") in by_unit
    placed = [h for h in hits if h.unit == "Dos" and h.build == "7.01"]
    assert len(placed) == 1 and placed[0].offset == 0
    assert placed[0].procs == ("GetDate", "GetTime", "SetDate", "SetTime")
    # The patched Crt body next door is correctly NOT a code match,
    # while its init still identifies the unit.
    seg2 = next(s for s in otchlan_segments if s.paragraph == 0x1B4C)
    code2 = bytes(mz.image[seg2.paragraph * 16:seg2.paragraph * 16 + seg2.size])
    assert not [h for h in match_stock_code(
        code2, {o for h, o in mz.relocs if h == seg2.paragraph})
        if h.unit == "Crt" and h.build in ("7.0", "7.01")]
    bombki = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    bseg = next(s for s in bombki_segments if s.paragraph == 0x1C0F)
    bcode = bytes(parse_mz(bombki).image[
        bseg.paragraph * 16:bseg.paragraph * 16 + bseg.size])
    assert any(h.unit == "Crt" and h.offset == 0x3B for h in match_stock_code(
        bcode, {o for h, o in parse_mz(bombki).relocs if h == bseg.paragraph}))


def test_bombki_system_segment_is_stock(bombki_segments):
    """BOMBKI 1C71h is stock System code, nothing custom.

    match_stock_code over the segment bytes (relocs masked)
    places only System blocks from stock TPUs; every build in
    the registry agrees byte-wise. The one gap is heap-init
    with link-determined bounds (unmatchable by construction,
    verified by reading: zero-fill between two immediates).
    This is the VERIFY behind the TPD1C71 endgame: stock
    identity means the implicitly linked System reproduces
    these bytes. The refcount below tracks conversion
    progress on the raw call sites.
    """
    from tpdecomp.mz import parse_mz
    from tpdecomp.segments import qualify_segments
    from tpdecomp.stockunits import match_stock_code, stock_unit_code
    if not stock_unit_code():
        pytest.skip("no toolchains with stock TPUs installed")
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    mz = parse_mz(data)
    seg = next(s for s in bombki_segments if s.paragraph == 0x1C71)
    code = bytes(mz.image[seg.paragraph * 16:seg.paragraph * 16 + seg.size])
    hits = match_stock_code(
        code, {o for h, o in mz.relocs if h == seg.paragraph})
    assert len(hits) >= 5
    assert {h.unit for h in hits} == {"System"}


def test_phantom_system_refs_ratchet(bombki_bundle):
    """TPDR1C71 call sites only ever shrink.

    Every `call TPDR1C71 + xxxx` is a hand-written System
    helper call; converting its site to Pascal/named form lets
    TPC emit the call against implicit System itself (no BASM
    spelling names System+offset - freshly probed in
    probes/py/sysdrop_probe.py: `uses System` is Duplicate
    identifier, `unit System` needs SYSTEM.TPS, a bare
    `external` without an OBJ is Error 46). The string-equality
    sites took the last three: their compare now renders as the
    `if` head (see _body_items' raw-tail path), so TPC emits the
    call itself. The count below must never grow; at zero the
    pair stays linked because the units' OBJs still import its
    publics (see _demote_unreferenced_system's `pinned`).
    """
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    bundle = bombki_bundle
    calls = [line for fn in ("BOMBKI.PAS", "TPD129D.PAS")
             for line in bundle[fn].splitlines()
             if "call TPDR1C71" in line]
    assert len(calls) == 0


def test_phantom_system_demand_ledger(bombki_bundle):
    """Per-helper demand behind the 1869 ratchet, plus the unit retained.

    All Write-family helpers read zero (0291/0701/05DD/0789
    plus char/Read arms converted whole), the last Random
    site converted through the plain long-sub-Random shape,
    and the string-equality sites convert as `if` heads (the
    body's raw-tail form), so TPC emits their calls itself and
    the ledger is empty; the prologue/init calls are dropped
    synthetic code (see the file header). Conversions update
    this ledger entry by entry; at zero demand the TPD1C71
    PAS+OBJ pair demotes to the doc-only underscore pair
    (never linked: its own relocations are internal far calls
    and every other original reference is a source-emitted
    unit's documentation, not an OMF external), so no bundle
    file names the stub's publics.
    """
    import re
    from collections import Counter
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    bundle = bombki_bundle
    demand: Counter = Counter()
    for fn in ("BOMBKI.PAS", "TPD129D.PAS"):
        for line in bundle[fn].splitlines():
            if "call TPDR1C71" in line:
                match = re.search(r"TPDR1C71 \+ ([0-9A-F]+)h", line)
                assert match is not None
                demand[match.group(1)] += 1
    assert dict(demand) == {}
    assert "_TPD1C71.PAS" in bundle and "_TPD1C71.OBJ" in bundle
    assert "TPD1C71.PAS" not in bundle
    assert "documentation only: System unit equivalent" \
        in bundle["_TPD1C71.PAS"]
    assert "{$L _TPD1C71.OBJ}" in bundle["_TPD1C71.PAS"]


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


def test_stock_entries_promote_to_real_names(bombki_bundle, bombki_segments):
    """Observed entries inside stock-matched blocks use TPU proc names."""
    from tpdecomp.mz import parse_mz
    from tpdecomp.stockunits import (
        StockCodeHit, match_stock_code, stock_entry_names, stock_unit_code)
    if not stock_unit_code():
        pytest.skip("no toolchains with stock TPUs installed")
    from tpdecomp.segments import qualify_segments
    bombki = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    bseg = next(s for s in bombki_segments if s.paragraph == 0x1C0F)
    bcode = bytes(parse_mz(bombki).image[
        bseg.paragraph * 16:bseg.paragraph * 16 + bseg.size])
    names = stock_entry_names(match_stock_code(
        bcode, {o for h, o in parse_mz(bombki).relocs if h == bseg.paragraph}))
    # Every TPU entry in the matched block rebases (base 003Bh); only the
    # observed ones rename bundle publics, and the init body (000Dh) maps
    # to no procedure.
    assert names == {0x177: "TextMode", 0x18C: "Window", 0x1CC: "ClrScr",
                     0x1E6: "ClrEol", 0x1FA: "InsLine", 0x1FF: "DelLine",
                     0x21F: "GotoXY", 0x24B: "WhereX", 0x257: "WhereY",
                     0x263: "TextColor", 0x27D: "TextBackground",
                     0x295: "LowVideo", 0x29B: "HighVideo",
                     0x2A1: "NormVideo", 0x2A8: "Delay", 0x2D4: "Sound",
                     0x301: "NoSound", 0x308: "KeyPressed",
                     0x31A: "ReadKey", 0x33C: "AssignCrt"}
    assert 0x0D not in names
    # Builds that disagree on a name keep the anonymous P-number.
    clash = [StockCodeHit(unit="Crt", build="7.01", procs=("Delay",),
                          offset=0x3B, block=2, entries=(("Delay", 0x26D),)),
             StockCodeHit(unit="Crt", build="7.0", procs=("Sound",),
                          offset=0x3B, block=2, entries=(("Sound", 0x26D),))]
    assert stock_entry_names(clash) == {}
    assert stock_entry_names([]) == {}
    from tpdecomp.project import reconstruct_bundle
    bundle = bombki_bundle
    stub = bundle["_TPD1C0F.PAS"]
    assert "procedure ClrScr; far;" in stub
    assert "procedure P01CC" not in stub
    assert "procedure P000D; far;" in stub  # init keeps no proc name
    assert "\n  ClrScr;" in bundle["BOMBKI.PAS"]


@pytest.mark.slow
def test_bundle_progress_callback_reports_kinds(bombki_bundle):
    """The CLI progress path reports unit kinds without failing.

    `reconstruct_bundle` with a progress callback used to crash
    iterating segment bounds (only the callback-less path ran in
    tests, so `de.py --project-dir` failed). The callback changes
    nothing about the emitted files.
    """
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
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


def test_no_bare_gotos_in_reconstruction(
        bombki_bundle, bombki_text, otchlan_text, otchlan_bundle):
    """Lone asm jumps become bare gotos; paired ones fuse to structure.

    A jump whose target carries a Pascal label in the same
    statement part converts to a `goto Lxxxx;` statement: the
    BASM form and the goto re-encode identically (probes V1/V2/V3
    and LP2 keep short/near forms with the exact displacement, and
    the original bytes came from a TPC-compiled goto in the first
    place), so the ledger holds while the asm block disappears.
    Labels that also carry calls, jumps TPC would shorten, jumps
    inside `assembler;` pieces (`_unshape_asm_only_span_stmts`
    covers the siblings), and pairs a new statement cut would
    sever keep the asm form. Adjacent goto pairs still fuse back
    into structure through the re-run fusions (the 873Eh ladders),
    so the bare lines that remain are the converted lone jumps:
    9 in BOMBKI's sources, 140 in OTCHLAN's single-file render
    (counted anywhere on the line: the default `same-line` layout
    joins a lone jump onto its `if ... then` header). The body's
    raw-tail rows leave two `<>` string jumps to in-body labels
    (LD6C0/LF2D9) as gotos: their targets are not the exit, so
    no early-exit spelling applies.
    The 872Eh or-of-ands compound if (probes OR1-OR4 in
    probes/py/vn_orofands_probe.py) dissolves two more: its
    disjunct ladder's exit jumps regenerate from the rendered
    condition. The mixed far/near `and` heads (probes MX1/MX2 in
    probes/py/vn_mxchain_probe.py) dissolve nine OTCHLAN rows and
    the BOMBKI CWICZ ladders the same way.
    The near `and`-chain heads (BOMBKI 27D5h, 291Ch, 445Dh,
    5F07h and OTCHLAN siblings) dissolve their compiler-generated
    transfers into the natural wrapper instead: the transfer is
    regenerated by the compiler, so its standalone goto folds
    away (four BOMBKI lines, six OTCHLAN ones).
    The 0F5D loot tail is no bare goto: it reads as the then-tail
    of the `if G01D2 = 0 then <loot> end else begin G01D2 := 0;
    end` it regenerates (probes NEST1-NEST4 in
    probes/py/nestfar_probe.py).
    """
    import re

    def count(text):
        # Count the statement wherever it starts: a same-line
        # body join can attach a lone jump to its `if ... then`
        # header.
        return len(re.findall(r"\bgoto L[0-9A-F]{4};", text))

    # The bundle render takes the unit renderer for main procedures
    # (structured where the main rows left lone gotos: 9 -> 3); the
    # single-file output is the same file. The mixed
    # or-of-ands folds the UZYJ guard goto (probe SOA3);
    # the far string-if inversion dissolves the STARUCH
    # guard goto with LD6C0; the far repeat-or closes
    # the POL-ELF race loop, leaving no goto at all.
    assert count(bombki_bundle["BOMBKI.PAS"]) == 0
    assert count(bombki_text) == 0
    # 140 before the counted-loop fusion; each of its 7 loops drops
    # its `goto T` and its `if ... then goto L` (see _fuse_for_loops);
    # the two unfused numeric twins (ADD4/BA4C) went back to asm (see
    # _dissolve_twins); the 095B string `or` chain no longer spells
    # its early rungs as `if S = 'x' then goto L09BE;` (see
    # _qualify_chunk_or_sites); the string or-of-ands headers add one
    # net (B799 -> B7B7, one more C55C exit).
    # 75 since A803 and the other large procedures convert whole.
    # The pre-entry capacity sweep made six `if ... then G00DC :=
    # '...'` statements native; four of their early-exit jumps stay
    # bare gotos (the chain's raw tail has no early-exit spelling).
    # The frame-file read rows convert the numeric ReadLn tails
    # around them, whose branch guards add one bare goto. The file
    # call rows (Assign/Reset/Rewrite/Close over frame Texts) turn
    # 04E2's trailing close into `Close(L1942)`, and the transfer
    # that used to sit inside that asm block reads as one goto; the
    # frame-array `ReadLn(L1942, L65E[L2])` loop entry adds one
    # more. The folded string table (0x1270) converts three entry
    # transfers and one guard into gotos (four loop entries and
    # `if G1270[L1].F0000 = '****' then goto L090D;`).
    # The cross-unit call rows convert 0C's initialisation block
    # whole, whose `jmp L3087` escapes the converted region and adds
    # one more bare goto. The folded-table Copy chain rebuilds
    # 0005's prefix loop head, whose entry jump remains a bare goto.
    # The Randomize row splits a large asm block at L5CE8, whose
    # entry jump becomes a bare goto. The two-variable compare row
    # converts a pair inside the 0B08 loop, splitting its asm block
    # at LBBEB (one more bare goto); `_chain_temps_land` keeps the
    # span spliced instead of falling back to raw asm.
    # The tiered table sweep restores the 0x457B string table
    # (the 0x46C7 phantom overlap vetoed it), converting
    # 0A41's WriteStr loop entry into `goto L0F69` ahead of
    # the `WriteLn(L256, G457B[L292])` row.
    # The 0346 alias-table carve converts the D rows inside four
    # shell counted loops (vision_shellassign.md, probes D8-D13 in
    # probes/py/shellassign_probe.py), whose headers fuse to
    # `until` while their entry jumps stay bare gotos
    # (L0FDF/LA9C5/LAA18/LC4BA).
    # The threaded un-park converts PREFIX_04, whose entry
    # jumps stay bare gotos (L053F/L05B7/two L090D).
    # The farray-tail park keeps site 576 BASM.
    # The bound-temp for-row fuses PREFIX_1F's `goto L8A70`.
    # The Length(global/table) for bounds fuse the
    # LAA18/LC227/LC32C loop entries (three gotos); the
    # Copy-computed row converts the C3CD K site, whose new
    # Pascal label turns the loop's early-exit jump into
    # `goto LC3CD` (one back).
    # The empty-or row converts the C2E1 rungs inside the
    # alias search, whose split head leaves the for-entry
    # jump a bare goto (LC2E1).
    # The generalized far if/else trigger folds the LCB57
    # LongInt head (if G1262 >= 1260) with its trailing
    # skip, dissolving `goto LCBA6` and its label.
    assert count(otchlan_text) == 93
    assert all(count(text) == 0 for name, text in bombki_bundle.items()
               if name.endswith(".PAS") and name != "BOMBKI.PAS")


def test_then_goto_peephole_collapses_main_guards(bombki_bundle):
    """Main-level then-goto peephole (stage 5): fused single-jump
    then-blocks collapse to `goto`, sharing the unit peephole.

    The four `<>` guards now convert through the near
    `and`-chain-head wrapper (the plain pieces' 3E8Eh/4F53h/548Ah/
    68BCh string heads): no row and no fused five-line shape
    survives in main output (byte-exact per the bundle gate).
    """
    import re
    text = bombki_bundle["BOMBKI.PAS"]
    stripped = [line.strip() for line in text.splitlines()]
    for lit, label in (("LISTA", "L3AA0"), ("LISTA", "L4BDB"),
                       ("ZABIJ MINI-BARMAN", "L745C"),
                       ("ZABIJ D.J", "L78DC")):
        assert (f"if G0564 <> '{lit}' then goto {label};"
                not in stripped), (lit, label)
    lines = text.splitlines()
    left = []
    for i in range(len(lines) - 4):
        head = lines[i]
        window = lines[i:i + 5]
        if head.strip().endswith(" then begin") \
                and window[1].strip() == "asm" \
                and re.match(r"^jmp (L[0-9A-F]{4})$",
                             window[2].strip()) \
                and window[3].strip() == "end;" \
                and window[4].strip() == "end;":
            left.append((i, head.strip()))
    assert left == []


def test_no_multi_test_until_in_main(
        bombki_bundle, bombki_text, otchlan_text):
    """Multi-test repeat exits have no main-level sites (stage 6).

    Main converts single-test far/bool exits only; the only
    near-form exits anywhere (9 in OTCHLAN main) test an
    unnamed byte with no var model, so they stay bytes too.
    Units keep their own multi-test `until (A) and (B)`
    machinery. The OTCHLAN string `or` exits are the pre-entry
    one at 2FD7h (probes SRP2/SRP3 in
    probes/py/strrepeat_probe.py, see _repeat_or_sites) and
    the PREFIX_24/25 frame pair at 9707h/9CD8h (probe O1 in
    probes/py/streqescape_probe.py).
    """
    import re
    mains = [bombki_bundle["BOMBKI.PAS"], bombki_text, otchlan_text]
    multi = [line.strip() for text in mains
             for line in text.splitlines()
             if re.match(r"^until \(.*\) and ", line.strip())]
    assert multi == []
    # The main procedures render through the unit renderer, so
    # their frame-local exits (L*) convert too.
    untils = [line.strip() for line in otchlan_text.splitlines()
              if re.match(r"^until ", line.strip())
              and not re.match(r"^until L\d+ ", line.strip())]
    assert untils == ["until (G0C36 = 'm') or (G0C36 = 'k');",
                      "until KeyPressed;",
                      "until (L1290 = L778) or (L1290 = L1034);",
                      "until (L1290 = L778) or (L1290 = L1034);",
                      "until G02FA = 5;"]


def test_body_unit_calls_become_pascal_statements(bombki_bundle):
    """Call-family convergence (stage 9): main far-calls to unit
    entries spell Pascal.

    Bare far calls to interface-declared unit entries lower to
    `Pxxxx;` (probe FARCALL in build/tmp/: identical far
    transfer either way). The pre-entry pieces convert the same
    way now: signature-less game-unit entries convert on shape
    alone (the units' rule; the bundle gate verifies every
    conversion), so the pinned count covers body and pre-entry
    calls alike. System, demoted, and undeclared targets keep
    their existing forms.
    """
    import re
    mainsrc = bombki_bundle["BOMBKI.PAS"]
    # A same-line body join can attach a call to its `if ... then`
    # header; match the statement wherever it starts.
    stmts = re.findall(
        r"(?:^\s+|then |else |do |:\s*)(P[0-9A-F]{4});", mainsrc, re.M)
    assert len(stmts) == 168
    declared = set()
    for name, text in bombki_bundle.items():
        if not name.endswith(".PAS") or not isinstance(text, str):
            continue
        declared.update(
            m.group(1) for m in re.finditer(
                r"^procedure (P[0-9A-F]{4});$", text, re.M))
    for stmt in stmts:
        assert stmt in declared
    assert "  ClrScr;" in mainsrc.splitlines()


@pytest.mark.slow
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
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    bundle = reconstruct_bundle(data, "BOMBKI.EXE",
                                far_names=load_system_symbols())
    out = tmp_path / "bundle"
    assert main([(Path(__file__).parent / "BOMBKI.EXE").as_posix(),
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


def test_real_trunc_write_rows(otchlan_bundle):
    """OTCHLAN's two Real-division writes render as Trunc groups.

    Both `WriteLn('Jest w okolicach godziny ', ...)` sites divide
    G1262 by 180.0, truncate and write the LongInt (probe
    realwrite_probe.py). Everything else around them keeps its
    original form.
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    line = ("  WriteLn('Jest w okolicach godziny ', "
            "Trunc(G1262 / 180.0), ' i jest to ', G031A, "
            "' dzien twojej krucjaty');")
    assert main.count("Trunc(G1262 / 180.0)") == 2
    nested = ("    WriteLn('Jest w okolicach godziny ', "
              "Trunc(G1262 / 180.0), ' i jest to ', G031A, "
              "' dzien twojej krucjaty.');")
    assert line in main
    assert nested in main


def test_val_rows_convert_unit_sites(otchlan_bundle):
    """Val statements replace the raw Val core calls (probe val_probe).

    The bundle carries 45 Val sites (34 in the decoded units,
    11 in the main); all render as Pascal, none stays raw.
    The main's pre-entry shell TPD_CODE_PREFIX_02 adds its own Val
    once the shell splices (see test_str_chain_arg_call_rows);
    the converted PREFIX_03 function shell adds a tenth Val
    (Val(L280, L282, G02F8)); the spliced PREFIX_22 shell adds
    an eleventh (Val(L74, L2, G02F8)).
    The code variables are carved out of filler gaps by the Val
    evidence (see code_val_evidence), so the host block declares
    them next to their neighbours without moving any byte.
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    host = otchlan_bundle["TPD0D57.PAS"]
    assert host.count("Val(") == 26
    assert "1299h" not in host
    assert otchlan_bundle["TPD13ED.PAS"].count("Val(") == 4
    assert "1299h" not in otchlan_bundle["TPD13ED.PAS"]
    assert otchlan_bundle["TPD17C6.PAS"].count("Val(") == 4
    assert main.count("Val(") == 11
    assert "  Val(L74, L2, G02F8);" in main
    assert "G2D38: Integer; { ds:2D38h }" in host
    assert "G3740: Integer; { ds:3740h }" in host
    assert "G4578: Integer; { ds:4578h }" in host
    assert "G02F8: Integer; { ds:02F8h }" in host
    assert "  Val(A0, L1038, G2D38);" in host
    assert "  Val(A2, A5, L772);" in main
    assert "  Val(A1, L774, G3740);" in otchlan_bundle["TPD13ED.PAS"]
    assert "  Val(L1282, L1540, G4578);" in otchlan_bundle["TPD17C6.PAS"]
    assert "    Val(L560, L562, G02F8);" in main


@pytest.mark.slow
def test_otchlan_bundle_splits_cyclic_units(otchlan_bundle):
    """Cycle members emit as separate units, not one merged pseudo-unit.

    OTCHLAN's 0xD57 and 0x13ED segments call each other directly:
    the bundle keeps them separate with the interface/
    implementation split (lower-para member takes
    implementation-uses, linking first per probe R-b), so each
    keeps its own PAS, OBJ, and entry namespace. 0x17C6 calls
    into both while linking after them, so it stays a separate
    unit with honest uses edges (displaced before them - no
    stock-TPC spelling puts it at 0x17C6, see analysis-log).
    """
    import re
    bundle = otchlan_bundle
    assert "TPD0D57.PAS" in bundle
    assert "TPD13ED.PAS" in bundle
    assert "TPD17C6.PAS" in bundle
    # Every demand unit compiles, so none carries an OBJ.
    for name in ("TPD0D57.OBJ", "TPD13ED.OBJ", "TPD17C6.OBJ"):
        assert name not in bundle
    impl_user = bundle["TPD0D57.PAS"]
    # The mutual 0D57/13ED edge rides the implementation section
    # (an interface cycle is Error 68), next to the low unit.
    assert "uses TPD13ED, TPDLOW;" in impl_user.split("implementation")[1]
    assert "uses TPD13ED" not in impl_user.split("implementation")[0]
    iface_user = bundle["TPD13ED.PAS"]
    # 13ED's public interface needs no other unit, so every
    # edge (the mutual 0D57 call, the host's data) rides its
    # implementation section: no interface cycle survives.
    assert "uses" not in iface_user.split("implementation")[0]
    impl_uses = next(line for line in
                     iface_user.split("implementation")[1].splitlines()
                     if line.startswith("uses "))
    assert "TPD0D57" in impl_uses.removeprefix("uses ").rstrip(";") \
        .split(", ")
    follower = bundle["TPD17C6.PAS"]
    assert "uses TPD0D57, TPD13ED, Crt, TPD1BAE" in follower
    # Every uses clause names each unit once: no circular
    # interface-uses survives for TPC to reject.
    for filename, contents in bundle.items():
        if not filename.endswith(".PAS"):
            continue
        for line in contents.splitlines():
            match = re.match(r"^\s*uses\s+(.*?);\s*$", line)
            if match:
                names = [part.strip() for part in match.group(1).split(",")]
                assert len(names) == len(set(names)), (filename, line)
    mains = [name for name in bundle if name.endswith(".PAS")
             and is_program(bundle[name])]
    assert mains == ["OTCHLAN.PAS"]
    assert "TPD0D57" in bundle["OTCHLAN.PAS"]


def test_otchlan_demotes_stock_dos_unit(otchlan_bundle):
    """1B44 links stock Dos instead of an OBJ-backed wrapper.

    The 128-byte segment is one Dos code block verbatim
    (GetDate/GetTime/SetDate/SetTime in 7.0, 7.01 and 5.5
    spellings - Pascal is case-insensitive, so `Dos` vs
    `DOS` is one unit, not two). Its single entry renamed
    to GetTime, demotion replaces the wrapper with `uses
    Dos`; the one linked-OBJ call into it repoints at the
    stock entry public (pinned by MAP offset in the link
    test). The patched Crt in 1B4C stays OBJ-backed - its
    video-detect body matches no stock layout.
    """
    from tpdecomp.project import link_objects
    bundle = otchlan_bundle
    assert "TPD1B44.PAS" not in bundle
    assert "_TPD1B44.PAS" in bundle
    assert "TPD1B44.OBJ" not in bundle
    assert "_TPD1B44.OBJ" in bundle
    assert "_TPD1B44.OBJ" not in link_objects(bundle)
    assert "TPD1B4C.PAS" not in bundle
    # The patched unit keeps its own name and links against the
    # provided TPU; its wrapper and object are the audit side.
    assert "Crt.TPU" in bundle
    assert "Crt.PAS" in bundle and "Crt.OBJ" in bundle
    main = bundle["OTCHLAN.PAS"]
    assert "Dos" in [part.strip() for line in main.splitlines()
                     if line.startswith("uses ")
                     for part in line[len("uses "):-1].split(",")]
    d57 = bundle["TPD0D57.PAS"]
    assert "Dos" in [part.strip() for line in d57.splitlines()
                     if line.startswith("uses ")
                     for part in line[len("uses "):-1].split(",")]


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
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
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
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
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
    p.write_bytes((Path(__file__).parent / "BOMBKI.EXE").read_bytes())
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


def test_window_match_names_patched_crt_procedures(otchlan_analysis):
    """Per-procedure windows name all 20 Crt bodies in patched 1B4C.

    Entry-bounded windows (masked/relocated words wildcarded)
    match every exported procedure; the 6 failing runs are the
    patch spans. BOMBKI's fully stock Crt needs no windows.
    """
    from tpdecomp.stockunits import (scan_stock_windows,
                                     window_entry_names)
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    scans = [s for s in scan_stock_windows(data) if s.paragraph == 0x1B4C]
    assert len(scans) == 1
    scan = scans[0]
    assert (scan.unit, scan.block, scan.base) == ("Crt", 2, 0x3B)
    names = window_entry_names([(o, n, b) for o, n, b in scan.names])
    assert names == {0x177: "TextMode", 0x18C: "Window",
                     0x1CC: "ClrScr", 0x1E6: "ClrEol",
                     0x1FA: "InsLine", 0x1FF: "DelLine",
                     0x21F: "GotoXY", 0x24B: "WhereX",
                     0x257: "WhereY", 0x263: "TextColor",
                     0x27D: "TextBackground", 0x295: "LowVideo",
                     0x29B: "HighVideo", 0x2A1: "NormVideo",
                     0x2A8: "Delay", 0x2D4: "Sound",
                     0x301: "NoSound", 0x308: "KeyPressed",
                     0x31A: "ReadKey", 0x33C: "AssignCrt"}
    assert [(o, l) for o, l, _, _ in scan.spans] == [
        (0x29, 1), (0x2C, 1), (0x2F, 1), (0x32, 2), (0x36, 2),
        (0x3A, 28)]
    bombki = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    assert scan_stock_windows(bombki) == []


def test_otchlan_wrapper_init_section_regenerates_startup_call(otchlan_bundle):
    """A startup-called app-unit init gains a `begin...end.` section.

    The original startup calls 1B4C:000D directly after System's
    init; TPC regenerates that call only from an init section,
    so the patched Crt unit runs its declared entry there
    (verbatim patched bytes, init included). System-kind and
    stock-demoted units stay init-less (TPC's own System, the
    linked stock unit).
    """
    init_unit = otchlan_bundle["Crt.PAS"]
    assert "procedure P000D; far;" in init_unit
    assert "begin\n  P000D;\nend." in init_unit
    assert "{ patch Crt.1 }" in init_unit
    assert "{ original paragraph 1B4Ch }" in init_unit
    assert otchlan_bundle["TPD0D57.PAS"].rstrip().endswith("end.")
    assert otchlan_bundle["TPD0CFB.PAS"].rstrip().endswith("end.")


def test_otchlan_patched_crt_declares_signature_params(otchlan_bundle):
    """A renamed patched unit keeps its stock interface headers.

    The patched unit's bytes differ from stock (the whole-block
    hit demoted it), but its stock-named entries keep stock
    declarations: signatures resolve under the TPU-declared
    name, which the bundle now uses too ("Crt", the name the
    TPU carries). Without this the headers stay
    parameterless and main-code `Delay(500);` / `TextColor(6);`
    statements would not recompile; entries without a
    library signature (P000D, TPDR1B4C) stay bare.
    """
    unit = otchlan_bundle["Crt.PAS"]
    assert "procedure TextColor(A: Byte); far;" in unit
    assert "procedure TextColor(A: Byte); external;" in unit
    assert "procedure Delay(A: Word); far;" in unit
    assert "procedure Delay(A: Word); external;" in unit
    assert "procedure P000D; far;" in unit
    assert "procedure TPDR1B4C;" in unit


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
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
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
def test_cli_ratio_marks_binary_objects(tmp_path, capsys):
    """The per-unit metric flags OMF-backed stubs as binary objects.

    A stub PAS reports 0 asm lines without containing any decoded
    code, so the report must say so next to the numbers; decoded
    units and the main program carry no marker.
    """
    from tpdecomp.cli import main
    out = tmp_path / "bundle"
    assert main([(Path(__file__).parent / "BOMBKI.EXE").as_posix(),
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
    assert rows["TPD129D.PAS"][:3] == ["2457", "0", "100.0"]
    assert rows["TPD129D.PAS"][3:6] == ["37488", "/", "37488"]
    assert rows["TPD129D.PAS"][6] == "129D"
    assert rows["TPD129D.PAS"][7] == "0"
    assert rows["TPD129D.PAS"][8:11] == ["1288", "/", "1288"]
    assert rows["TPD129D.PAS"][11:14] == ["33", "/", "33"]
    assert rows["TPD0F5D.PAS"][:3] == ["561", "0", "100.0"]
    assert rows["TPD1BC4.PAS"][:3] == ["71", "0", "100.0"]
    assert rows["_TPD1C0F.PAS"][:3] == ["24", "0", "100.0"]
    assert rows["_TPD1C0F.PAS"][12:] == [
        "[PAS+OBJ", "==", "Crt", "equiv]"]
    # The demoted System shim: original size kept, no linked side,
    # 7 relocs against 0 (the stub never reaches the link).
    assert rows["_TPD1C71.PAS"][:3] == ["8", "0", "100.0"]
    assert rows["_TPD1C71.PAS"][3:6] == ["3456", "/", "-"]
    assert rows["_TPD1C71.PAS"][8] == "7"
    assert rows["_TPD1C71.PAS"][10] == "0"
    assert rows["_TPD1C71.PAS"][12:] == [
        "[PAS+OBJ", "==", "System", "equiv]"]
    assert rows["BOMBKI.PAS"][:3] == ["2236", "551", "80.2"]
    assert len(rows["BOMBKI.PAS"]) == 12
    assert extra["System"][0:3] == ["-", "-", "-"]
    assert extra["System"][3:6] == ["-", "/", "3456"]
    assert extra["System"][6] == "1C71"
    # Implicit System: no original side, so no reloc tally either.
    assert extra["System"][8] == "-"
    # Byte-perfect: one screen line (no digests there) and both
    # digests in the project dir, one per file line.
    import hashlib
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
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
    assert main([(Path(__file__).parent / "BOMBKI.EXE").as_posix(),
                 "--project-dir", out.as_posix(), "--no-ledger"]) == 0
    assert not stale.exists()
    report = capsys.readouterr().err
    assert "linked with" not in report
    rows = {}
    for line in report.splitlines():
        tokens = line.split()
        if tokens and tokens[0].endswith(".PAS"):
            rows[tokens[0]] = tokens[1:]
    assert rows["TPD129D.PAS"] == ["2457", "0", "100.0", "-", "-",
                                   "-", "-", "33", "/", "33"]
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
    # Filename plus the inverted 7 / 7 reloc cell; the equal
    # size and zero diffs stay green.
    assert kept_line.count(red) == 2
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


def test_chunk_multi_write_family(bombki_bundle, bombki_analysis):
    """Pre-entry multi-group Write/WriteLn converts in chunks.

    Item 4 through the shared write_stmt grammar: explicit
    `:10` widths, imm-minus-variable subs (probes WWIDE/W5),
    div-quotients (probe DIVW) and long-mul products (probe
    LONGMUL) render against Integer variables, signed array
    bytes render `ShortInt(Bxxxx)` per cell (probe CBWCAST), each
    statement hoists
    its own literals, and the shared-helper ownership rule
    drops fully-owned records (0397h hoists now that its
    long* namers converted through dxsub). The nine known
    sites spell their exact statements; the demand ratchet
    pins the totals.
    """
    from tpdecomp.reconstruct import _pre_entry_segments, \
        _procedure_spans, _qualify_chunk_write_stmts, _var_items, \
        _var_name_map, _writeln_sites, _write_stmt_sites, \
        _byte_cell_names
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, pre_relocs = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    sw, swl = _write_stmt_sites(split.pre_entry, pre_relocs, helpers)
    assert len(sw) == 152
    assert all(not (len(groups) == 1 and groups[0][0] == "str"
                   and groups[0][1] == "cs" and ln)
               for _, groups, ln, _ in sw.values())
    var_names = _var_name_map(_var_items(data, split, pre_relocs), None)
    # Same byte-cell rule as the pipeline (unqualified here):
    # byte-array members name `Bxxxx[i]` for the cbw groups.
    for off, entry in _byte_cell_names(
            _var_items(data, split, pre_relocs), "").items():
        var_names.setdefault(off, entry)
    text_names = {o: n for o, (n, k) in var_names.items() if k == "text"}
    spans = _procedure_spans(split.pre_entry)
    targets = {i.branch_target for i in split.body
               if i.branch_target is not None}
    _, _, pre_insns = _pre_entry_segments(split.pre_entry, pre_relocs)
    for insns in pre_insns.values():
        for i in insns:
            if i.branch_target is not None:
                targets.add(i.branch_target)
    w, lits = _writeln_sites(split.pre_entry, pre_relocs, helpers)
    multi = _qualify_chunk_write_stmts(
        sw, text_names, {**lits, **swl}, var_names, targets, spans)
    assert len(multi) == 152
    want = {
        0x0883: "  WriteLn('SMACZNY POLANY LIKIEREM PACZEK', G01A0:10);",
        0x0DCB: "  WriteLn('JESTES NA PIERWSZYM LEVELU A DO NASTEPNEGO "
                "BRAKUJE CI ', 700 - G01D4, ' KUNSZTU');",
        0x09AF: "  WriteLn('PYSZNY BIGOS Z KAPUSTA Z WROGA', "
                "B0259:10);",
    }
    for addr, line in want.items():
        assert multi[addr][0] == (line,)
    assert multi[0x09E2][0] == (
        "  WriteLn('OZEWIAJACE PIWSKO Z KONKRETNYM KLIMATEM', "
        "G007C div 10);",)
    assert multi[0x2E0A][0] == (
        "  WriteLn(G007E, G018C * G021A);",)
    assert multi[0x2C29][0] == (
        "  WriteLn(G007E, B025C + 23);",)
    assert multi[0x0E91][0] == (
        "  WriteLn('JESTES NA CZWARTYM LEVELU A DO NASTEPNEGO BRAKUJE CI ', "
        "735 - G01D4 + B025C, ' KUNSZTU');",)
    # Overlong statements fold (listing limit 120); the
    # per-owner shorter names keep the continuation on
    # one line and it still holds.
    folded = "    WriteLn('CWICZYSZ POWRACANIE - PRAWDOPODOBIENSTWO " \
        "JEST TERAZ ', G0078, '% MASZ ', G0194, ' PRAKTYK');"
    assert folded in bombki_bundle["BOMBKI.PAS"]
    main = bombki_bundle["BOMBKI.PAS"]
    assert "G01A0:10" in main
    assert "700 - G01D4" in main
    assert "{ code-referenced Pascal short string at 0397h }" not in main
    assert "G024A - 150" in main
    assert "G01AC * 4" in main


def test_chunk_funcall_shapes(otchlan_bundle):
    """Unit function calls in expressions convert in chunks.

    Shared call-slot grammars: plain `W := F(N) + C` over
    random_call (constant, pushed-variable and
    inc/add-adjusted limits all banked), long `L := L - F(N)`
    over long_sub_call_assign, each with a recovered
    Word-function callee taking one pushed word (probes
    SIGCALL/SIGCALL2 in probes/py/sigcall_probe.py,
    probes/py/sigcall2_probe.py - user far callees lower
    the identical surroundings; only the transfer
    differs). The unit renderer's call-result rows render
    them; helper callees stay on the helper rows. Game
    anchors: eight P66A7 expression sites plus the 30E2
    long-sub grammar hit (its pair waits on carving).
    """
    from tpdecomp.disasm import disassemble, long_sub_call_assign, \
        random_call
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import _pre_entry_segments, analyse
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    mz = parse_mz(data)
    art, split, system_seg, _, pre_relocs = analyse(data)
    helpers = shape_offsets(
        mz.image[system_seg * 16:dict(
            mz.relocation_segment_ranges())[system_seg] * 16])
    var_names = {0x5888: ("G5888", "integer"),
                 0x589E: ("G589E", "integer"),
                 0x58A8: ("G58A8", "longint")}
    entries = {0x0D57: {0x66A7: "P66A7"}}
    recovered = {(0x0D57, 0x66A7): ("P66A7", "(A0: Word)",
                                    "Word", 1)}
    spans = [(0, 0x10000)]
    call = bytes.fromhex("9a a7 66 57 0d")
    # Plain helper and unit forms share the grammar; the unit
    # renderer's call-result rows dispatch by callee.
    helper = list(disassemble(
        bytes.fromhex("b8 02 00 50") + call
        + bytes.fromhex("05 10 00 a3 88 58"), 0, set()))
    assert random_call(helper, 0, helpers) is not None
    # Long-sub grammar pins (probe SIGCALL/SIGCALL2).
    ashape = list(disassemble(
        bytes.fromhex("b8 64 00 50") + call
        + bytes.fromhex("31 d2 8b c8 8b da a1 a8 58 8b 16 aa 58"
                        " 2b c1 1b d3 a3 a8 58 89 16 aa 58"),
        0, set()))
    assert long_sub_call_assign(ashape, 0, helpers) == \
        (0x58A8, "imm", 100, ("far", 0x0D57, 0x66A7), 33)
    assert long_sub_call_assign(ashape, 2, helpers) is None
    # The statement renders in the unit renderer's long_sub_call
    # row (main procedures go through it); pinned on the game
    # site below.
    # The game long-sub site matches the grammar and its
    # pair joins (load evidence wins the overlap - see
    # test_long_const_carve_join below), so the full
    # pipeline renders the longest line of the family.
    _, _, test_pre_insns = _pre_entry_segments(
        split.pre_entry, set(pre_relocs))
    group = test_pre_insns[0x30E2]
    at = next(i for i, ins in enumerate(group)
              if ins.addr == 0x3181)
    assert long_sub_call_assign(group, at, helpers)[0] == 0x58A8
    main = otchlan_bundle["OTCHLAN.PAS"]
    for line in ("G5888 := TPD0D57.P66A7(2) + 16;",
                 "G1048 := TPD0D57.P66A7(100);",
                 "G0302 := TPD0D57.P66A7(2);",
                 "G0C12 := TPD0D57.P66A7(35) + 70;",
                 "G58A8 := G58A8 - P66A7(100);"):
        assert line in main
    # Ten since A803 converts whole (`B0C08 := P66A7(20) + 50`).
    assert sum(1 for line in main.splitlines()
               if "P66A7(" in line and ":=" in line) == 10


def test_long_const_carve_join(otchlan_bundle):
    """Load-backed pairs join; LongInt inits render everywhere.

    Item 4 over the shared long_const_assign shape (probe
    LCONST in probes/py/lconst_probe.py: 1000, -1 and
    100000 all spell one adjacent mov-pair, lo first): the
    pair offset must name a joined LongInt, and the value
    is the halves as signed 32-bit. Plain pieces read it
    in the pre-entry arm, units and main procedures through
    the word_const row, the body through the arith row - one shared reading everywhere. The carver
    joins only load-backed pairs (game 58A8: every use is
    pair-shaped, zero counter-evidence); consecutive
    pushes also spell adjacent word arguments, so
    push-only proves nothing (game 5884/5886: a
    seven-push call-arg chain, falsified by a cwd-widened
    Integer read of [5884]). Game anchors: the
    58A8/1256/1262 inits fuse, and the 30E2 long-sub
    converts now that its pair is one LongInt.
    """
    from tpdecomp.disasm import Insn, disassemble, long_const_assign
    from tpdecomp.reconstruct import _var_items, analyse
    pair = list(disassemble(
        bytes.fromhex("c7 06 a8 58 e8 03 c7 06 aa 58 00 00"),
        0, set()))
    assert long_const_assign(pair, 0) == (0x58A8, 1000, 12)
    neg = list(disassemble(
        bytes.fromhex("c7 06 54 00 ff ff c7 06 56 00 ff ff"),
        0, set()))
    assert long_const_assign(neg, 0) == (0x54, -1, 12)
    big = list(disassemble(
        bytes.fromhex("c7 06 58 00 a0 86 c7 06 5a 00 01 00"),
        0, set()))
    assert long_const_assign(big, 0) == (0x58, 100000, 12)
    staggered = list(disassemble(
        bytes.fromhex("c7 06 82 58 0f 00 c7 06 84 58 14 00"),
        0, set()))
    # Staggered word inits match the grammar too - the
    # carver, not the shape, owns the join (see below).
    assert long_const_assign(staggered, 0) == (0x5882, 1310735, 12)
    gap = list(disassemble(
        bytes.fromhex("c7 06 a8 58 e8 03 90 c7 06 aa 58 00 00"),
        0, set()))
    assert long_const_assign(gap, 0) is None
    reloc = list(pair)
    reloc[1] = Insn(reloc[1].addr, reloc[1].raw, reloc[1].mnemonic,
                    reloc[1].text, reloc=True)
    assert long_const_assign(reloc, 0) is None
    # Word offsets match the grammar but never land: only a
    # joined LongInt renders (the unit renderer's word_const row,
    # pinned on the game sites below).
    # Carve: OTCHLAN 58A8 joins on load evidence, its
    # push-only rival stays covered, push-only 5884/5886
    # stay Integers, BOMBKI is untouched.
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    art, split, _, _, pre_relocs = analyse(data)
    items = {off: kind
             for kind, off, _ in _var_items(data, split, pre_relocs)}
    assert items[0x58A8] == "longint"
    assert 0x58AA not in items
    assert items[0x58AC] == "integer"
    assert items[0x5884] == "integer"
    assert items[0x5886] == "integer"
    bdata = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    _, bsplit, _, _, bpre = analyse(bdata)
    bitems = {off: kind for kind, off, _ in
              _var_items(bdata, bsplit, bpre)}
    assert sorted(off for off, kind in bitems.items()
                  if kind == "longint") == [0x21A, 0x21E]
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert main.count("G58A8 := 1000;") == 2
    assert "G58A8 := G58A8 - P66A7(100);" in main
    assert "G1256 := 90;" in main
    assert "G1262 := 1450;" in main
    assert "G58AA :=" not in main and "G1258 :=" not in main
    assert "1310740" not in main


def test_chunk_read_family(bombki_bundle, bombki_analysis):
    """Pre-entry Read/ReadLn converts in chunks and plain pieces.

    The shared read shapes (probes RD/RD1, closer-form
    `Read(Text, s)`, bare `ReadLn(file)` in probe RDBARE):
    `ReadLn(Text, s)` sites convert when the file names a Text
    variable and the string names a string variable at maxlen
    0xFF. The closer-form Read and the bare ReadLn (0x3832)
    render through the unit renderer's rows (read_str,
    readln). The demand ratchet pins the totals.
    """
    from tpdecomp.reconstruct import _pre_entry_segments, \
        _procedure_spans, \
        _var_items, _var_name_map, _byte_cell_names, \
        _readln_sites, _readstr_sites, _bareread_sites
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, pre_relocs = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    rl = _readln_sites(split.pre_entry, pre_relocs, helpers)
    rs = _readstr_sites(split.pre_entry, pre_relocs, helpers)
    br = _bareread_sites(split.pre_entry, pre_relocs, helpers)
    assert len(rl) == 19 and len(rs) == 1 and len(br) == 1
    # The closer-form Read and the bare ReadLn (0x3832) render
    # through the unit renderer's rows (read_str, readln).
    main = bombki_bundle["BOMBKI.PAS"]
    assert main.count("ReadLn(G0564);") == 49
    assert main.count("Read(G007E, G0264);") == 1
    assert "  ReadLn;" in main.splitlines()


def test_chunk_assign_family(bombki_bundle, bombki_analysis):
    """Pre-entry string assignment converts in chunks.

    Item 4 over the shared str_const_assign shape (probes
    ASGSTR/MIXU in probes/py/strassign_probe.py): the dest
    must name a string variable, the literal a known record
    at maxlen 0xFF, no jump may land inside, and the shape
    must sit within one procedure span. Plain pieces keep
    the plain path (0x381F renders `G0564 := 'PAMIETAJ'`
    there); only chunk sites land in chunk_assigns, and the
    source record hoists on ownership like chunk-write
    literals (span04's 2B75h record leaves the db listing).
    The demand ratchet pins the totals.
    """
    from tpdecomp.reconstruct import _strassign_sites, \
        _pre_entry_segments, _procedure_spans, \
        _qualify_chunk_assign_sites, _var_items, _var_name_map, \
        _byte_cell_names
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, pre_relocs = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    sites, lits = _strassign_sites(split.pre_entry, pre_relocs, helpers)
    assert len(sites) == 2
    var_names = _var_name_map(_var_items(data, split, pre_relocs), None)
    for off, entry in _byte_cell_names(
            _var_items(data, split, pre_relocs), "").items():
        var_names.setdefault(off, entry)
    string_names = {o: n for o, (n, k) in var_names.items()
                    if k == "string"}
    spans = _procedure_spans(split.pre_entry)
    targets = {i.branch_target for i in split.body
               if i.branch_target is not None}
    _, _, pre_insns = _pre_entry_segments(split.pre_entry, pre_relocs)
    for insns in pre_insns.values():
        for i in insns:
            if i.branch_target is not None:
                targets.add(i.branch_target)
    qualified = _qualify_chunk_assign_sites(
        sites, lits, string_names, targets, spans)
    assert len(qualified) == 2
    by_addr = {a: s for a, (s, _, _) in qualified.items()}
    assert by_addr[0x2BAB] == ("  G0564 := 'JA';",)
    assert by_addr[0x381F] == ("  G0564 := 'PAMIETAJ';",)
    main = bombki_bundle["BOMBKI.PAS"]
    assert "  G0564 := 'JA';" in main.splitlines()
    assert "{ code-referenced Pascal short string at 2B75h }" \
        not in main


def test_chunk_cond_goto_family(bombki_bundle, bombki_analysis):
    """Pre-entry string-compare goto-ifs convert in chunks.

    Item 4 over the shared str_eq_cmp shape: `if S = '<lit>'
    then goto L` (probe EQB pins the polarity, GOTOP plus
    linked instances prove the lowering regenerates). A site
    converts when its variable names a string, its literal
    names a known record, no jump lands inside, the shape
    sits within one span, and the line fits 127 columns; the
    target label stays referenced, so no else machinery is
    needed whatever follows, and literals never hoist (body
    conds double freely). Plain pieces keep their
    structured-if path - 48 chunk sites, demand-pinned.
    """
    from tpdecomp.reconstruct import _cond_sites, _pre_entry_segments, \
        _procedure_spans, _qualify_chunk_cond_sites, _var_items, \
        _var_name_map, _writeln_sites
    from tpdecomp.mz import parse_mz
    from tpdecomp.helpers import shape_offsets
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, pre_relocs = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    cond_sites, cond_lits = _cond_sites(split.pre_entry, pre_relocs,
                                        helpers)
    assert len(cond_sites) == 160
    var_names = _var_name_map(_var_items(data, split, pre_relocs), None)
    string_names = {o: n for o, (n, k) in var_names.items()
                    if k == "string"}
    w, lits = _writeln_sites(split.pre_entry, pre_relocs, helpers)
    spans = _procedure_spans(split.pre_entry)
    targets = {i.branch_target for i in split.body
               if i.branch_target is not None}
    _, _, pre_insns = _pre_entry_segments(split.pre_entry, pre_relocs)
    for insns in pre_insns.values():
        for i in insns:
            if i.branch_target is not None:
                targets.add(i.branch_target)
    qualified = _qualify_chunk_cond_sites(
        cond_sites, string_names, {**lits, **cond_lits}, targets, spans)
    assert len(qualified) == 160
    by_addr = {}
    for addr, (line, _, target) in qualified.items():
        by_addr[addr] = line
    jne = [a for a, (line, _, _) in qualified.items()
           if " <> '" in line]
    je = [a for a, (line, _, _) in qualified.items() if " = '" in line
          and " <> '" not in line]
    assert jne and je
    sample = by_addr[0x0CC2] if 0x0CC2 in by_addr else None
    assert sample is not None and sample.startswith("  if G0264 <> 'SYF'")
    assert sample.endswith(" then goto L0CEF;")
    main = bombki_bundle["BOMBKI.PAS"]
    # Straight-line bodies render structured (non-inverted), and a
    # single-statement body drops its begin-end block and joins
    # its header ([output] elide_begin_end).
    import re
    assert "  if G0264 = 'SYF' then " \
        "WriteLn('MASZ NA SOBIE KOMPLET UBRAN FIRMY \"SYF\"');\n" \
        "  if G0264 = 'GARNITUR' then " \
        "WriteLn('MASZ NA SOBIE GRANITUR Z KOLCAMI ');" in main
    cond_gotos = [line for line in main.splitlines()
                  if re.match(r"\s*if .*G0564 (<>|=) '.*' "
                              r"then goto L[0-9A-F]+;", line)]
    # Exit-targeted rows read as early exits (see _rewrite_exits;
    # probes YG1/XP1 in probes/py/exit2_probe.py: `goto L_exit` and
    # `Exit` lower to the same pair into the epilogue). The UZYJ
    # row folded into the mixed or-of-ands (probe SOA3); the
    # STARUCH guard fused into an affirmative wrapper with
    # the far string-if inversion. The far repeat-or closes
    # the POL-ELF race loop (probe SRPFAR), so no cond
    # goto survives anywhere.
    assert cond_gotos == []
    cond_exits = [line for line in main.splitlines()
                  if re.match(r"\s*if .*G0564 (<>|=) '.*' then Exit;",
                              line)]
    # 45 since body-end sites spell `Exit` too (16 pre-entry
    # plus 29 main-body dispatch exits; see the exit-goto
    # routing in _body_items).
    assert len(cond_exits) == 45
    assert "G0564 <> 'CZLOWIEK' then goto L176C;" not in main


def test_chunk_numeric_if_family(bombki_bundle, bombki_analysis):
    """Pre-entry numeric-compare ifs convert in chunks.

    Item 4 over the shared num_cond shape (`cmp,
    conditional jmp after, block, :after`), rendered through
    the shared if_cond_text (probes COND1/COND2 map every
    row; the polarity is already the body-executed one, so
    no inversion). A site converts when its operands render
    (word/integer kinds with matching jump signedness,
    ShortInt casts), no jump lands inside, the shape sits
    within one span, and the header fits 127 columns;
    straight-line bodies are verified at emission (jump
    bodies stay raw - no numeric goto-form exists here).
    Plain pieces have no numeric family yet (future work).
    """
    from tpdecomp.reconstruct import _byte_cell_names, \
        _num_cond_sites, _qualify_chunk_num_conds, _var_items, \
        _var_name_map
    from tpdecomp.mz import parse_mz
    from tpdecomp.helpers import shape_offsets
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    art, split, system_seg, _, pre_relocs = bombki_analysis
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[system_seg]
    helpers = shape_offsets(mz.image[system_seg * 16:end * 16])
    sw = _num_cond_sites(split.pre_entry, pre_relocs, helpers)
    assert len(sw) == 311
    var_names = _var_name_map(_var_items(data, split, pre_relocs), None)
    for off, entry in _byte_cell_names(
            _var_items(data, split, pre_relocs), "").items():
        var_names.setdefault(off, entry)
    spans = _procedure_spans(split.pre_entry)
    targets = {i.branch_target for i in split.body
               if i.branch_target is not None}
    _, _, pre_insns = _pre_entry_segments(split.pre_entry, pre_relocs)
    for insns in pre_insns.values():
        for i in insns:
            if i.branch_target is not None:
                targets.add(i.branch_target)
    qualified = _qualify_chunk_num_conds(sw, var_names, targets, spans)
    assert len(qualified) == 293
    main = bombki_bundle["BOMBKI.PAS"]
    assert "  if G0060 = 0 then " \
        "WriteLn('NIE MASZ ZADNEJ OCHRONY');\n" in main


def test_elide_begin_end_switch(bombki_bundle):
    """`elide_begin_end = none` restores the begin-end block bodies.

    All layouts compile byte-identically (probe COSTBEGIN), so
    the choice is spelling: the default (`same-line`) drops the
    block around a one-statement body and joins the statement
    onto its header while the line stays under 127 columns;
    `next-line` keeps the statement on its own line; `none`
    keeps the block (see the join test below).
    """
    from tpdecomp.project import reconstruct_bundle
    from tpdecomp.reconstruct import set_elide_begin_end
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    set_elide_begin_end("none")
    try:
        bundle = reconstruct_bundle(data, "BOMBKI.EXE")
    finally:
        set_elide_begin_end("same-line")
    main = bundle["BOMBKI.PAS"]
    assert "  if G0060 = 0 then begin\n" \
        "    WriteLn('NIE MASZ ZADNEJ OCHRONY');\n" \
        "  end;" in main
    assert "  if G0060 = 0 then\n" not in main
    # The goto-on-header layout check retired with the
    # POL-ELF goto (the far repeat-or closes the race
    # loop, so BOMBKI keeps no goto in any layout).
    assert "goto L" not in main
    default_main = bombki_bundle["BOMBKI.PAS"]
    assert "goto L" not in default_main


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


def test_byte_arrays_switch(bombki_bundle):
    """`scalar_bytes = no` restores the synthetic array spelling.

    Both 8-bit readings are byte-identical (same layout, same
    access encodings - probes SCAST and cellkind), so the
    scalar/array choice is spelling: the default splits small runs
    into per-cell scalars, set_scalar_bytes(False) (config
    `[output] scalar_bytes = no`) keeps the array.
    """
    from tpdecomp.project import reconstruct_bundle
    from tpdecomp.reconstruct import set_scalar_bytes
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    set_scalar_bytes(False)
    try:
        bundle = reconstruct_bundle(data, "BOMBKI.EXE")
    finally:
        set_scalar_bytes(True)
    unit = bundle["TPD129D.PAS"]
    assert "B024C: array[0..23] of ShortInt;" in bundle["TPD129D.PAS"]
    assert unit.count("B024C[") == 80
    assert "B024C: ShortInt;" in bombki_bundle["TPD129D.PAS"]
    # The conservative combination restores the pre-flip spelling.
    from tpdecomp.reconstruct import set_conservative_bytes
    set_scalar_bytes(False)
    set_conservative_bytes(True)
    try:
        old = reconstruct_bundle(data, "BOMBKI.EXE")
    finally:
        set_conservative_bytes(False)
        set_scalar_bytes(True)
    assert "B024C: array[0..23] of Byte;" in old["TPD129D.PAS"]


def test_otchlan_main_var_section(otchlan_bundle):
    """The main program follows the bundle's carve.

    It declares the data prefix below the measured System block
    (F0052) and a bridge over the System span the record no
    longer owns (F0088); the cells the code uses (G5888, ...)
    are published by the unit that owns them, and the main's
    implementation uses clause makes them visible. (The
    single-file output is this same file, see
    cli._main_program_text.)
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert "\nvar\n" in main
    assert "  F0052: array[0..53] of Byte;" in main
    assert "  F0088: array[0..79] of Byte;" in main
    assert "  G5888 := TPD0D57.P66A7(2) + 16;" in main

def test_otchlan_host_declares_the_unowned_gap(otchlan_bundle):
    """The host declares the gap no unit owns.

    The host record must tile the original layout, so the filler
    at ds:031Ch..0346h (2Ah bytes) stays declared ahead of the
    carved 0346 alias table: no application unit references it
    and no measured library block covers it
    (`_system_data_range` measures the System block).
    The stock System's code embeds message strings, and a linear
    decode of the bytes `00 2e 0d 0a` inside one of them reads as
    `add byte ptr [0xa0d], ch` - a reference into that gap. The
    foreign-reference rule used to withdraw the whole filler on
    that one hit, moving every cell behind it 8E6h low;
    `_undeclared_data` now keeps only the System segment's
    references inside the measured System block. The cells behind
    the gap keep their named offsets.
    """
    host = otchlan_bundle["TPD0D57.PAS"]
    assert "  F031C: array[0..41] of Byte;" in host
    assert "  G0346: array[1..20] of T0346; { ds:0346h }" in host
    assert "  B0C06: ShortInt;" in host


def test_otchlan_host_aliases_the_system_randseed_cells(otchlan_bundle):
    """The System's first cells become absolute views, not storage.

    ds:00C4h/00C6h lie inside the measured System block
    (0088h..00D6h). The record drops them and the code names
    them through `System.RandSeed`, a two-Integer array overlaid
    at zero storage, so the host record opens at ds:00D8h.
    """
    host = otchlan_bundle["TPD0D57.PAS"]
    assert ("  G00C4: array[0..1] of Integer absolute System.RandSeed;"
            in host)
    assert "  G00C4: Integer;" not in host
    assert "  B00D8: Byte; { ds:00D8h }" in host


def test_bombki_record_keeps_its_base_above_the_system_span(bombki_bundle):
    """No filler is synthesized below the record's own base.

    BOMBKI's System span is 0002h..0050h while the record's base
    (its first declared item, where TPC places it) is 0052h. A
    boundary filler at 0050h would be emitted as the first
    declaration and push every cell up two bytes; the trim only
    emits such a tail at or above the base.
    """
    main = bombki_bundle["BOMBKI.PAS"]
    assert "  G0052: Integer; { ds:0052h }" in main
    assert "  F0050:" not in main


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
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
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

    Fully decompiled units paint `%pas` at the clean hue; thin
    PAS+OBJ wrappers at 100.0 keep the number yellow (no code
    actually converted) and paint their filename the same neutral
    yellow. A native 100.0 filename with no red cells reads
    green even without a ledger row.
    """
    from tpdecomp.cli import (_CLEAN_HUE_INDEX, _NUMBER_HUE_INDEX,
                              _bundle_table, _hue_esc)
    from tpdecomp.ledger import LedgerRow
    files = {"TPD0F5D.PAS": "unit x;\nend.\n",
             "TPD1CDD.PAS": "unit y;\nend.\n", "TPD1CDD.OBJ": b"obj"}
    rows = [LedgerRow("TPD1CDD.PAS", 10, 10, 0, 0, 0, 0)]
    _bundle_table(files, rows, color=True)
    err = capsys.readouterr().err
    green = _hue_esc(_CLEAN_HUE_INDEX)
    yellow = _hue_esc(_NUMBER_HUE_INDEX)
    assert f"{green}100.0" in err
    assert f"{yellow}100.0" in err
    assert f"{yellow}TPD1CDD.PAS" in err
    assert f"{green}TPD1CDD.PAS" not in err
    assert f"{green}TPD0F5D.PAS" in err


def test_bundle_table_zero_asm_paints_counts_green(capsys):
    """Zero-asm native rows paint `pas`/`asm` green too.

    A fully reconstructed unit reads done in all three
    ratio cells; partial rows and PAS+OBJ wrappers at
    100.0 keep their counts yellow.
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


def test_bundle_decodes_second_unit(bombki_bundle):
    """129Dh emits as 33 source procedures plus its prefix vars.

    Thirty observed entries stay interface publics; three private
    spans keep `far` on their implementation definition (probe PV).
    Near calls between spans rebuild as manual far calls, string
    dispatch chains as `or` conditions, and six filler gaps refine
    to word/integer fields. The carve gives 129D the shared prefix
    block (ds:017Eh..0664h); its cells and the TPD1BC4 suffix it
    names stay bare through the visible uses edge. Site counts
    mirror the byte gate (274 writes, 196 conditions, 2 ReadLns, 77
    Randoms, 422 numeric ifs, 4 numeric repeats).
    """
    import re
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    bundle = bombki_bundle
    unit = bundle["TPD129D.PAS"]
    interface, implementation = unit.split("implementation", 1)
    for entry in ("0046", "00FA", "44A6", "7160", "9137", "9263"):
        assert f"procedure P{entry};\n" in interface
    # Interface procedures compile far implicitly (probe FAR),
    # so only the private spans keep the directive.
    assert "; far;" not in interface
    for entry in ("2F38", "3B12", "3F4C"):
        assert f"procedure P{entry}; far;" not in interface
        assert f"\nprocedure P{entry}; far;\n" in implementation
    assert "TGlobalData" not in unit
    # The carve gives this unit the prefix block, so its own
    # cells and the suffix it reads from TPD1BC4 stay bare.
    assert "TPD1BC4." not in unit
    assert "uses TPD1BC4, Crt;" in unit
    assert "TPD1C71" not in unit
    assert "{$L TPD129D.OBJ}" not in unit
    assert "TPD129D.OBJ" not in bundle
    # 41 `or` headers plus 196 `and`-fused headers (each fusion
    # drops its inner header, so `if` lines fall 700 to 490)
    # plus 5 far-body `and`-chain headers (probe AFAR in
    # probes/py/andfar_probe.py: taken-to-NEXT rungs with E9
    # transfers fold guard-goto pairs into one header) plus 6
    # distance-driven string `or` chains (probe STROR in
    # probes/py/stror_probe.py).
    assert sum(1 for line in unit.splitlines() if " or " in line
               and line.strip().startswith("if ")) == 41
    assert len(re.findall(r"^\s*if \(.*\) and \(.*\) then( begin)?$",
                          unit, re.M)) == 246
    assert len(re.findall(r"^\s+P[0-9A-F]{4};$", unit, re.M)) == 68
    # One far-form numeric repeat (now a two-way or-exit,
    # `until (G01D8 = 0) or (G01D6 = 1000)`) plus three
    # single-test far-form relational exits
    # (`until G01F0/G020A > 32`, `until G0244 < 84` - probes
    # RPFARSI6 in probes/py/repfar_probe.py) plus one
    # three-way or-exit (`until (G019C < 1) or (G01B0 < 1) or
    # (G01D2 = 1)`) plus the multiply-tested exit
    # (`until 10 * G01C0 > G0224` - probe MULREP in
    # probes/py/arith_probe.py) plus three far-rung
    # retry-loop until-ands (game sites L0104/L0285/L05CC -
    # the retry gotos fold into the until, so only
    # single-line untils tally here); the other
    # exit's top label joins from outside. Bare per-owner names
    # put nine of these exits on one line (the former four plus
    # five and-chains); the longest still fold. Pinned in
    # test_unit_numeric_repeat_exits_convert.
    assert len(re.findall(r"^\s+until .+;$", unit, re.M)) == 9
    assert "        until 10 * G01C0 > G0224;" in unit.splitlines()
    assert "    until (G01D8 = 0) or (G01D6 = 1000);" in unit.splitlines()
    assert "  if G0190 = G01B8 then begin" in unit.splitlines()
    assert len(re.findall(r"^\s+if ", unit, re.M)) == 556
    assert unit.count("ReadLn(") == 4
    assert unit.count("ReadLn(G019E);") == 2
    assert unit.count("Random(") == 170
    assert len(re.findall(r"\bB02[4-6][0-9A-F]\b(?!:)", unit)) == 80
    assert "    B024C := Random(7) + 60;" in unit.splitlines()
    # Checked prologues regenerate under the ambient {$S+}
    # (probe STACKCHECK): no hand-emitted pair, no directives.
    assert "TPDR1C71 + 02CDh" not in unit
    assert "{$S-}" not in unit and "{$S+}" not in unit
    assert len(re.findall(r"^\s+G[0-9A-F]{4} := 0;$",
                          unit, re.M)) == 56
    assert len(re.findall(r"^\s+G[0-9A-F]{4} := "
                          r"G[0-9A-F]{4} [+-] -?\d+;$",
                          unit, re.M)) == 180
    assert len(re.findall(r"^\s+G[0-9A-F]{4} := "
                          r"G[0-9A-F]{4} [+-] "
                          r"G[0-9A-F]{4};$",
                          unit, re.M)) == 24
    # Same-kind integer arithmetic converts (probe ARTOP3 widens only
    # truly mixed pairs): the 44A6 `G01B2 := G018E - G01B6` shapes go
    # native once propagation unites their kinds.
    assert "G01B2 := G018E - G01B6;" in unit
    assert "G01B6 - G018E;" in unit
    # The carve puts the prefix block in 129D; the consumed cells
    # (0x1B4/0x1BA/0x1BC/0x1C0/0x214) are declared there.
    host = bundle["TPD129D.PAS"]
    for field in ("G01B4: Integer;", "G01BA: Integer;", "G01BC: Integer;",
                  "G01C0: Integer;", "G0214: Integer;"):
        assert field in host


def test_bundle_decodes_multispan_unit(bombki_bundle):
    """0F5Dh emits as twelve source procedures naming the shared vars.

    Every span becomes one far procedure in segment order, each
    preceded by its TPC-hoisted literal run; the unit declares no
    vars of its own, reads the 129D prefix and the TPD1BC4 suffix
    bare through its uses edges, and keeps no OMF object. Site
    counts mirror the byte gate (141 writes, 93 conditions, 15
    ReadLns, 4 Randoms, 12 numeric repeats, 25 numeric ifs).
    """
    import re
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    bundle = bombki_bundle
    unit = bundle["TPD0F5D.PAS"]
    interface, implementation = unit.split("implementation", 1)
    for entry in ("0196", "048F", "090F", "0E77", "1233", "15BD",
                  "1C91", "2068", "232E", "260C", "28FA", "2E44"):
        assert f"procedure P{entry};\n" in interface
        assert f"\nprocedure P{entry};\n" in implementation
    # Interface procedures compile far implicitly (probe FAR).
    assert "; far;" not in interface
    assert "TGlobalData" not in unit
    assert "var Globals" not in unit
    # 0F5D reads both carved blocks bare: the 129D prefix and the
    # TPD1BC4 suffix are both visible through its uses edges.
    assert "TPD1BC4." not in unit
    assert "uses TPD129D, TPD1BC4;" in unit
    assert "TPD1C71" not in unit
    assert "{$L TPD0F5D.OBJ}" not in unit
    assert "TPD0F5D.OBJ" not in bundle
    assert unit.count("WriteLn(") == 126
    assert len(re.findall(r"(?<!Ln)Write\(", unit)) == 15
    assert unit.count("ReadLn(") == 15
    assert unit.count("Random(") == 4
    # Checked prologues regenerate under the ambient {$S+}
    # (probe STACKCHECK): no hand-emitted pair, no directives.
    assert "TPDR1C71 + 02CDh" not in unit
    assert "{$S-}" not in unit and "{$S+}" not in unit
    # 21 bare inter-unit calls convert on shape alone (no
    # catalogue: armless far calls into observed entries).
    assert len(re.findall(r"^\s+P[0-9A-F]{4};$", unit, re.M)) == 21
    # Fourteen room loops convert to `repeat body until G01D6
    # <> N`: guard-gotos flipped to far-then blocks unblock the
    # two whose until-tests took skip jumps (`<> 1`, whose test
    # took a skip from the flipped L0C89 guard, and `<> 4`),
    # which regenerate the far exit byte-exact, and the
    # loop_ok epilogue-jump exemption converts the three
    # mid-procedure loops (`<> 6/8/7`, whose bodies exit via
    # `then Exit`), which nest as repeats inside their flipped
    # guards - no `L15ED`/`L1707`/`L1821` labels or gotos remain.
    assert len(re.findall(r"^\s+until .+;$", unit, re.M)) == 15
    assert len(re.findall(r"^\s+repeat$", unit, re.M)) == 15
    assert "  until G01D6 <> 5;" in unit.splitlines()
    for num in (6, 8, 7):
        assert f"    until G01D6 <> {num};" in unit.splitlines()
    assert "  until G01D6 <> 13;" in unit.splitlines()
    assert len(re.findall(r"^\s+if ", unit, re.M)) == 120
    # Fused `and` headers keep every condition text once, so the
    # 93 string conditions tally as occurrences in non-or `if`
    # lines, not line heads.
    if_lines = [line for line in unit.splitlines()
                if re.match(r"^\s*if ", line) and " or " not in line]
    assert sum(line.count("G0564 = '") for line in if_lines) \
        + sum(line.count("G0564 <> '") for line in if_lines) == 93
    assert len(re.findall(r"G[0-9A-F]{4} := 0;$",
                          unit, re.M)) == 10
    assert len(re.findall(r"G[0-9A-F]{4} := "
                          r"G[0-9A-F]{4} [+-] -?\d+;$",
                          unit, re.M)) == 16
    assert len(re.findall(r"G[0-9A-F]{4} := "
                          r"G[0-9A-F]{4} [+-] "
                          r"G[0-9A-F]{4};$",
                          unit, re.M)) == 1


def test_body_numeric_ifs_emit(bombki_bundle):
    """Body numeric ifs emit as Pascal with statement bodies.

    Ninety const-operand and nine var-var conditions convert
    (equality kind-free, relationals gated on jump/model
    signedness agreement, mixed word/integer pairs left as
    bytes); bodies mix converted statements and assembly under
    one begin/end, joins carry the splitter past the block, and
    the far je-over-jmp headers read as plain equality. Nested
    conditions fuse to `and` chains (byte-identical per probe
    ANDMATRIX), so tallies count conditions, not header lines.
    """
    import re
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    bundle = bombki_bundle
    main = bundle["BOMBKI.PAS"]
    # Fused `and` headers keep every condition text once, so the
    # tallies count occurrences in non-or `if` lines; plain
    # line-head matching would miss fused conjuncts. Goto
    # statements carry their conditions the same way (3 more
    # here), so the tally counts all rendered conditions. The
    # 872Eh or-of-ands header keeps its later disjuncts on `or`
    # lines, so two const conditions drop out of this tally; the
    # free-standing exit pairs (5494h-class) add four back.
    if_lines = [line for line in main.splitlines()
                if re.match(r"^\s*if ", line) and " or " not in line]
    const = sum(len(re.findall(r"G[0-9A-F]{4} [<>=]+ -?\d+", line))
                for line in if_lines)
    var = sum(len(re.findall(r"G[0-9A-F]{4} [<>=]+ "
                             r"G[0-9A-F]{4}", line))
              for line in if_lines)
    # 343 since the mixed or-of-ands dissolves the
    # `if G007A < 0` wrapper into its `or` header (out
    # of the tally); 344 before, when and-legs fused
    # into near if/else heads.
    assert const == 343
    assert var == 36
    assert "  if G005A = 14 then" in main
    assert "  if G019C > 0 then" in main
    assert "  if G019E < 7 then" in main
    assert "  if G0688 <> 0 then" in main


def test_body_dispatch_rooms_fold(bombki_bundle):
    """Fused je-over dispatch heads fold into room ifs.

    Thirty-two far heads convert (probe COND1 in
    probes/py/cond1_probe.py; bodies tolerate early exits
    but no other leaving jump, see check_then_body), e.g.
    room 14 reads structured. The three nested small
    heads convert as far if/else (probes IE4/IE5 in
    probes/py/ifelse_probe.py). Every main-block label
    dissolved with its last user (LF2D9 with the mixed
    or-of-ands, the loop-back target with the repeat
    fold, LF29B with the portal and-chain fold, LD6C0
    with the STARUCH guard fusion, L16FE with the far
    repeat-or); no label survives anywhere.
    """
    main = bombki_bundle["BOMBKI.PAS"]
    assert "LD6C0" not in main
    assert "LF2D9" not in main
    assert "LF29B" not in main
    assert "L16FE" not in main
    assert "    if G01D6 = 14 then begin" in main.splitlines()
    assert "    if G01D6 = 101 then begin" in main.splitlines()
    assert main.count("cmp word ptr [1D2h], 0") == 0
    # Three main-body if/else plus the 0xF0B6 cbw
    # if/else (see test_main_body_ifelse_render and
    # test_cbw_far_ifelse_renders); the 0x2886 and-else
    # renders a single-statement else (see
    # test_andelse_legs_fuse).
    assert main.count("if G01D2 = 0 then begin") == 4
    assert main.count("end else begin") == 4


def test_main_body_ifelse_render(bombki_bundle):
    """Main-body far if/else triplets convert.

    The three loot-flag sites render through consider_else
    (probes IE4/IE5 in probes/py/ifelse_probe.py): the
    je-over transfer names the else start, the trailing
    skip over the else is the distinguisher, and both
    blocks validate like then-only bodies. Single-statement
    elses keep their begin-end (labeled singles never
    elide, see _elide_begin_end). The fourth 10-space
    closer belongs to the 0xF0B6 cbw if/else (see
    test_cbw_far_ifelse_renders).
    """
    main = bombki_bundle["BOMBKI.PAS"]
    assert main.count("          if G01D2 = 0 then begin") == 3
    assert main.count("          end else begin") == 4


def test_cbw_far_ifelse_renders(bombki_bundle, otchlan_text):
    """Generalized far if/else trigger folds jcc-over heads.

    The 0xF0B6 cbw compare renders through consider_else
    (vision vision_cbwelse.md; probes IE6/IE7 in
    probes/py/ifelse_probe.py): the jle-over transfer names
    the else start, the trailing skip over the else is the
    distinguisher, and both arms validate like then-only
    bodies. The last `cbw` line leaves the BOMBKI main
    render. OTCHLAN's LCB57 LongInt head folds the same
    way, dissolving `goto LCBA6` and its label.
    """
    main = bombki_bundle["BOMBKI.PAS"]
    assert "          if B025D > G019E then begin" in main.splitlines()
    assert "            P1F46;" in main.splitlines()
    assert "            G01AC := G01AC - 10;" in main.splitlines()
    assert "            G01AC := G01AC - 5;" in main.splitlines()
    assert "cbw" not in main
    assert "db 7Eh, 10h" not in main
    assert "  if G1262 >= 1260 then begin" in otchlan_text.splitlines()
    assert "goto LCBA6" not in otchlan_text


def test_andelse_legs_fuse(bombki_bundle):
    """And-legs skipping to the else start fuse into the head.

    The 0x2886 head reads through attempt_if_else_near
    (vision vision_andelse.md; probe AE1 in
    probes/py/ifelse_probe.py): both legs skip to the
    same else start, the condition extends with `and`,
    and the then-body starts after the legs. L2900
    dissolves with its last user, so the single-line
    else elides its begin-end.
    """
    main = bombki_bundle["BOMBKI.PAS"]
    assert "      if (G0194 > 0) and (G01CE < 85) then begin" \
        in main.splitlines()
    assert main.count("end else WriteLn(") == 1
    assert "cmp word ptr [1CEh], 55h" not in main
    assert "L2900" not in main


def test_mixed_or_of_ands_renders(bombki_bundle):
    """Main or-of-ands row admits numeric legs.

    The 0xF1BE run reads through the widened row
    (vision vision_mixedor.md; probe SOA3 in
    probes/py/strorand_probe.py pins the threading):
    each disjunct's false edge reaches the next
    disjunct (last: the join through a transfer) and
    each terminal true edge jumps taken into the
    shared body. The jg tail, the UZYJ guard goto,
    and the `if G007A < 0` wrapper dissolve; the KOP
    single-disjunct and folds the same way. LF2D9
    loses its last Pascal user (the computed jge kept
    it as db data until the portal fold below).
    """
    main = bombki_bundle["BOMBKI.PAS"]
    assert "        if ((G0564 = 'POWROT') and (G0078 > 0)) or " \
        "((G0564 = 'UZYJ SCROLL POWROT') and (G007A < 0)) " \
        "then begin" in main.splitlines()
    assert "        if ((G0564 = 'KOP') and (G01C8 > 0)) then begin" \
        in main.splitlines()
    assert "db 7Fh, 1Eh" not in main
    assert "LF2D9" not in main
    assert "db 7Dh, 32h" not in main


def test_addchain_portal_renders(bombki_bundle):
    """Portal computed sites fold into an and-chain plus if.

    The 0xF261 outer reg head and the leading computed
    skip share the LF29B join (vision
    vision_addchain.md; probe ADDAND in
    probes/py/arith_probe.py pins the concatenated skips
    on both toolchains), so the main arith row plus
    _fuse_and_ifs render one and-chain header, and the
    0xF29B standalone skip renders its own if (probe
    ADDSKIP). The fusion carries the metric, so splits
    never move; LF29B dissolves with its last user.
    """
    main = bombki_bundle["BOMBKI.PAS"]
    assert "          if (G019E > G0078) and " \
        "((G0078 + 30) > G019E) then begin" in main.splitlines()
    assert "          if (G0078 + 29) < G019E then begin" \
        in main.splitlines()
    assert "LF29B" not in main
    assert "add ax, 1Eh" not in main
    assert "add ax, 1Dh" not in main


def test_strfar_inversion_renders(bombki_bundle, otchlan_bundle):
    """Far string guards invert to affirmative ifs.

    The `je +3 ; jmp` taken-first threading (vision
    vision_strfar.md; probe FARSTR in
    probes/py/strfar_probe.py pins it on both toolchains)
    reads `if S = 'lit'`, not the `<>` tail form: the
    main-body cross-unit row inverts all 14 transfers
    (8 EXIT, 6 cross-part), the unit flip takes the two
    piece sites once the goto disp rule stops gating it,
    and the STARUCH guard goto fuses into an affirmative
    wrapper. OTCHLAN gains the same spillover fold.
    """
    main = bombki_bundle["BOMBKI.PAS"]
    assert "if G0564 <> 'EXIT' then begin" not in main
    assert main.count("if G0564 = 'EXIT' then begin") == 43
    assert "  if G0564 = 'LISTA' then begin" in main.splitlines()
    assert "  if (G0564 = 'ZABIJ DZIADEK') and (B0253 = G01D6) " \
        "then begin" in main.splitlines()
    assert "        if G0564 = 'ROZMAWIAJ STARUCH' then begin" \
        in main.splitlines()
    assert "db 0E9h" not in main
    assert "db $E9" not in main
    omain = otchlan_bundle["OTCHLAN.PAS"]
    assert "    if G01B0 = 'le322;' then begin" in omain.splitlines()
    assert "db $E9, $7D, $00" not in omain


def test_strfar_repeat_or_closes_race_loop(bombki_bundle):
    """Far repeat-or closes the POL-ELF race loop.

    The six `je EXIT` rungs plus the trailing E9 back to
    TOP (vision vision_polelf.md; probe SRPFAR in
    probes/py/strrepeat_probe.py pins the threading on
    both toolchains) read as a validation loop, not a
    5-leg and wrapping a guard goto: the prompt, ReadLn
    and stat blocks form the body, the 6-way or the
    exit. L16FE dissolves with the goto.
    """
    main = bombki_bundle["BOMBKI.PAS"]
    assert "  until (G0564 = 'CZLOWIEK') or (G0564 = 'OLBRZYM') " \
        "or (G0564 = 'NIMFA') or (G0564 = 'UFOK') or" \
        in main.splitlines()
    assert "    (G0564 = 'CZAROMIL') or (G0564 = 'POL-ELF');" \
        in main.splitlines()
    assert "L16FE" not in main
    assert "goto L" not in main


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


def test_plain_span_numeric_family_renders(bombki_bundle):
    """Plain pieces share the numeric family plus a copy arm.

    The 36F4 pair renders through the shared chunk numeric
    emission (visions vision_plainnum.md/vision_plaincopy.md;
    probes COND1/COND2/WC pin the shapes): numeric conditions
    own no string records, so the hoisting rules that keep
    the other families apart do not apply. Both joins
    dissolve with their labels.
    """
    main = bombki_bundle["BOMBKI.PAS"]
    assert "  if G0248 = 1 then G024A := 50;" in main.splitlines()
    assert "  if G0248 > 1 then G024A := 200;" in main.splitlines()


def test_body_repeat_loops_emit(bombki_bundle):
    """Body repeat loops emit as Pascal with until closers.

    Twenty-nine numeric exits plus the KeyPressed boolean
    convert (exit taken-meaning kept, no inversion); bodies mix
    converted statements and assembly sequentially, program-exit
    gotos included (probe GOUT2). The whole-body loop closes
    with a far repeat exit (the quarter-span cap exempts
    body-end exits; the range dissolves back to bytes on
    split retry, see _BlockedByFarGoto). Loops reaching
    past their outer stay BASM.
    """
    import re
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    bundle = bombki_bundle
    main = bundle["BOMBKI.PAS"]
    # 48 since the far repeat-or closes the POL-ELF race
    # loop; 47 before, when the main loop closed (the
    # body-end far exit).
    assert sum(1 for line in main.splitlines()
               if line.strip() == "repeat") == 48
    untils = [line.strip() for line in main.splitlines()
              if line.strip().startswith("until ")]
    assert len(untils) == 48
    assert "until G01D6 <> 24;" in untils
    assert "until G01D6 = 193;" in untils
    assert "until KeyPressed;" in untils


def test_cross_block_jumps_use_pascal_labels(bombki_bundle):
    """Block-crossing jumps render against Pascal labels, not db.

    An asm-local `@L` reference cannot cross an `asm...end` boundary
    (Error 82), so the splitter used to db every crosser; a
    procedure-scoped Pascal label carries jumps across freely
    (probes V1/V2/V3/LP2 in probes/py/label_*_probe.py). Survivors
    stay db only where labels cannot go: calls, jumps TPC would
    shorten, and cross-procedure targets.
    """
    import re
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    bundle = bombki_bundle
    main = bundle["BOMBKI.PAS"]
    # The dissolved dispatch jumps rejoin the db-note form
    # (most cross the statement parts as data; the last
    # stays a plain intra-part jump); the reverted sites
    # keep it (their jumps still cross the statement parts
    # as data). Conversions move the part boundaries, so more
    # crossers fall to data (body Writes and unit-call
    # statements); severed-pair promotion carries two more on
    # an existing Pascal label (to LF2D9; the LD6C0 pair
    # dissolved into the far-gt LongInt fold); the
    # dispatch far-jumps convert to Pascal gotos on the
    # re-resolved suffix, and the free-standing exit pairs
    # (5494h/5728h/5C40h/7C2Ah) render as `Exit`, so their db
    # transfers drop. The inline body part keeps its own
    # shortenable-tail transfers as data: 69 notes remain
    # (55 jmp, 14 conditional jumps). The eight calls into the
    # 4F53h piece entry convert to real `call TPD_CODE_PREFIX_0A`
    # lines (the entry's dropped frame no longer hides the piece;
    # see _convert_cross_chunk's `starts`).
    # 0 since the far string-if inversion folds the
    # last db transfers; 6 before, when the portal
    # fold took the computed jge's note with LF29B.
    assert main.count("label in another asm statement") == 0
    assert "asm" not in main
    # The far-gt fold took the two severed-pair `jmp LD6C0`
    # lines with its header; the STARUCH guard fusion took
    # the guard goto and the label with the inversion.
    assert "LD6C0" not in main
    assert "      jmp LF2D9" not in main.splitlines()
    # The 36F4 pair folded (plain numeric family), so both
    # labels dissolved with their headers.
    assert "L37DC" not in main
    assert "L37CF" not in main
    assert "    TPD_CODE_PREFIX_0B;" in main.splitlines()
    # The loop-back folded into the main repeat, so LB0F0
    # left the label list with its asm block.
    assert "LB0F0" not in main
    # The eight calls into the 4F53h piece entry used to fall to
    # data (the entry's frame drop hid the span start), then to
    # assembler `call TPD_CODE_PREFIX_0A` lines; they now render
    # as Pascal calls (see _piece_call_span).
    assert main.count("call TPD_CODE_PREFIX_0A") == 0
    assert main.splitlines().count("      TPD_CODE_PREFIX_0A;") == 8
    assert "{ call 0x4f53 -- label in another asm statement, " not in main
    # The 5499h pair's target was the piece's own regenerated
    # epilogue, so it renders as an early exit (see _rewrite_exits
    # and _qualify_chunk_exit_pairs) instead of a db transfer.
    assert "if G01D6 <> 2 then Exit;" in main
    assert "{ jmp 0x5650 -- label in another asm statement, " not in main
    # One declaration dissolved whole: the LISTA near-head
    # wrapper (445Dh) absorbed its only label, so its piece no
    # longer declares any.
    # The 0x2886 and-else fused, so L2900 dissolved
    # with its last user and its declaration with it.
    assert "L2900" not in main
    # 0 since the far repeat-or closes the POL-ELF
    # race loop with it; 1 before, when only the
    # piece-01 L16FE survived.
    assert len(re.findall(r"^label ", main, re.M)) == 0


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


def test_bundle_merges_filler_and_annotates_system(bombki_bundle):
    """Filler emits no unit: it merges into the preceding blob.

    BOMBKI's 1D49h tail joins the System object with its TPDR name
    kept as an extra public (existing fixups link unchanged), the
    main uses clause drops the filler unit, and the zero-demand
    System stub demotes to the doc-only note (never linked).
    Extra publics also validate.
    """
    from tpdecomp.omf import make_binary_object
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    bundle = bombki_bundle
    assert "TPD1D49.PAS" not in bundle
    assert "TPD1D49.OBJ" not in bundle
    assert b"TPDR1D49" in bundle["_TPD1C71.OBJ"]
    main = bundle["BOMBKI.PAS"]
    assert "uses Crt, TPD1BC4, TPD129D, TPD0F5D;" in main
    assert "documentation only: System unit equivalent" \
        in bundle["_TPD1C71.PAS"]
    host_stub = bundle["_TPD1C71.PAS"]
    assert "procedure TPDR1D49;\n" in host_stub
    assert "procedure TPDR1D49; external;\n" in host_stub
    decoded_interface = bundle["TPD1BC4.PAS"]
    assert "procedure P022B;\n" in decoded_interface
    assert "TGlobalData" not in decoded_interface
    # The carve keeps the main prefix in the program and gives
    # 1BC4 the 0664h suffix; its own cells and title procedure
    # stay in this unit.
    assert "  G0052" not in decoded_interface
    assert "  G0052: Integer; { ds:0052h }" in main
    assert "WriteLn(Globals." not in decoded_interface
    assert decoded_interface.count("WriteLn('") == 15
    assert "G0664 := 50;" in decoded_interface
    assert "db $E9, $24, $FF" not in decoded_interface
    assert not [line for line in decoded_interface.splitlines()
               if line.startswith("label")]
    assert "    Sound(100);" in decoded_interface.splitlines()
    assert "  NoSound;" in decoded_interface.splitlines()
    # The tune loop tests KeyPressed through far-form
    # repeat-until (`repeat body until KeyPressed`, probe
    # REPEATFAR): a body past the short-jump range closes
    # with `jne`-over plus backward-`jmp`, which neither the
    # short repeat (`je`-back) nor while-break (trampoline)
    # matches. Its top and exit labels are unreferenced now
    # the exit is an `until`, so neither is declared.
    assert "  repeat\n    Sound(100);" in decoded_interface
    assert "    WriteLn('TICK !!!');\n  until KeyPressed;" \
        in decoded_interface
    # Checked prologue regenerates under the ambient {$S+}
    # (probe STACKCHECK): no hand-emitted pair, no directives.
    assert "TPDR1C71 + 02CDh" not in decoded_interface
    assert "{$S-}" not in decoded_interface \
        and "{$S+}" not in decoded_interface
    assert "    jne L04A4" not in decoded_interface
    assert "    jmp L03C8" not in decoded_interface
    assert "{$L TPD1BC4.OBJ}" not in decoded_interface
    assert "TPD1BC4.OBJ" not in bundle
    # The main owns the ds:0052..017E pool after the carve.
    assert "\nvar\n" in main
    assert "G0564" in main
    assert "P022B;" in main
    assert "TPDR1BC4 + 022Bh" not in main
    frameless_unit = bundle["_TPD1C0F.PAS"]
    for offset, entry in ((0x01CC, "ClrScr"), (0x0263, "TextColor"),
                          (0x027D, "TextBackground"), (0x02A8, "Delay"),
                          (0x02D4, "Sound"), (0x0301, "NoSound"),
                          (0x0308, "KeyPressed"), (0x031A, "ReadKey")):
        assert f"procedure {entry}" in frameless_unit
    for name, params in (("Delay", "(A: Word)"), ("Sound", "(A: Word)"),
                         ("TextColor", "(A: Byte)"),
                         ("TextBackground", "(A: Byte)")):
        assert f"procedure {name}{params}; far;\n" in frameless_unit
        assert f"procedure {name}{params}; external;\n" in frameless_unit
    for entry in ("ClrScr", "NoSound", "KeyPressed", "ReadKey", "P000D"):
        assert f"procedure {entry}; far;\n" in frameless_unit
    assert "ClrScr;" in [line.strip() for line in main.splitlines()]
    assert "Delay(5000);" in [line.strip() for line in main.splitlines()]
    assert "TPDR1C0F + " not in main
    obj = make_binary_object(b"\x90" * 8, "P", extra_publics={"Q": 8})
    assert b"TPDR1D49" not in obj and b"\x01Q" in obj
    with pytest.raises(ValueError):
        make_binary_object(b"\x90" * 8, "P", extra_publics={"P": 0})
    with pytest.raises(ValueError):
        make_binary_object(b"\x90" * 8, "P", extra_publics={"Q": 9})


def test_helper_shapes_bombki_system():
    """Entry-shape catalog: 26 runtime helpers by body fingerprint.

    Offsets move per program (block linking) but bodies do not;
    5 of the original 7 verify byte-identically in small tp70 fixtures
    (the string pair has no fixture coverage - no string ops there),
    and the 3 Write arms verify byte-identically against stock 7.01
    output (probe W5P). Random's core verifies byte-identically
    against stock 7.01 output (probe RND1); the Read pair verifies
    against a stock 7.01 Read/ReadLn link (probes RD/RD1) with
    per-link words masked. The Read-integer arm verifies against a
    stock 7.01 maximal link (probe MAXREF) and a minimal integer-Read link
    (probe RDINT in probes/py/rdint_probe.py) with its System-data
    pointer masked; the Close and LongInt cores verify
    byte-identically against the maximal link. The IOResult
    read-and-clear core verifies against 7.0 and 7.01 links
    (probe IOR1/IOR2 in probes/py/ioresult_probe.py) with
    its InOutRes data word masked. Names are working
    labels; probes promote each to the Pascal construct it serves.
    """
    from tpdecomp.helpers import helper_shape, shape_offsets
    from tpdecomp.mz import parse_mz
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    system = parse_mz(data).image[0x1C71 * 16:0x1D49 * 16]
    found = shape_offsets(system)
    assert {s.name for s in found.values()} == {
        "str_eq", "str_insert", "str_insert_stmt", "str_delete",
        "str_copy", "str_append",
        "str_copy_fn", "str_of_char",
        "file_assign", "file_open_reset",
        "file_open_rewrite",
        "text_write_str", "text_writeln", "io_check",
        "text_write_long", "text_write_char", "text_write_close",
        "random_limit", "randomize", "text_read_str", "text_readln",
        "text_read_int", "file_close", "long_mul", "long_div",
        "ioresult"}
    assert found[0x28A].name == "ioresult"
    assert found[0x9D7].pops == 8 and not found[0x9D7].framed
    assert found[0x900].pops == 10 and not found[0x900].framed
    assert found[0xA2F].name == "str_insert_stmt"
    assert found[0xA2F].pops == 12 and found[0xA2F].framed
    assert found[0xA8E].name == "str_delete"
    assert found[0xA8E].pops == 8 and found[0xA8E].framed
    assert found[0x2E6].pops == 8 and not found[0x2E6].framed
    assert found[0x369].pops == 4 and found[0x369].framed
    assert found[0x369].name == "file_open_rewrite"
    assert found[0x364].name == "file_open_reset"
    assert found[0x701].pops == 6 and found[0x701].framed
    assert found[0x5DD].pops == 4 and found[0x5DD].framed
    assert found[0x291].pops == 0 and not found[0x291].framed
    assert found[0x789].pops == 6 and found[0x789].framed
    assert found[0x67B].pops == 4 and found[0x67B].framed
    assert found[0x5FE].pops == 4 and found[0x5FE].framed
    assert found[0xBE4].name == "random_limit"
    assert found[0xBE4].pops == 2 and not found[0xBE4].framed
    assert found[0xC79].name == "randomize"
    assert found[0xC79].pops == 0 and not found[0xC79].framed
    assert found[0x6C6].name == "text_read_str"
    assert found[0x6C6].pops == 6 and found[0x6C6].framed
    assert found[0x59D].name == "text_readln"
    assert found[0x59D].pops == 4 and found[0x59D].framed
    assert found[0x72D].name == "text_read_int"
    assert found[0x72D].pops == 0 and found[0x72D].framed
    # The masked System-data pointer moves per link (RDINT's minimal
    # link carries 6C 06 where the game has 64 07); the entry opcode
    # stays compared, so a changed pointer still matches while a
    # changed opcode does not.
    assert helper_shape(bytes(system[:0x72D])
                        + bytes.fromhex("558bec83ec20c45e06b86c06b920008d")
                        + bytes(system[0x72D + 16:]), 0x72D).name == \
        "text_read_int"
    assert helper_shape(bytes(system[:0x72D])
                        + bytes.fromhex("558bec83ec20c45e06bb6407b920008d")
                        + bytes(system[0x72D + 16:]), 0x72D) is None
    assert found[0x3BE].name == "file_close"
    assert found[0x3BE].pops == 4 and found[0x3BE].framed
    assert found[0x7BD].name == "long_mul"
    assert found[0x7BD].pops == 0 and not found[0x7BD].framed
    assert found[0x7FA].name == "long_div"
    assert found[0x7FA].pops == 0 and not found[0x7FA].framed
    assert helper_shape(b"\x00" * 64, 0) is None
    assert helper_shape(b"\x90", 0) is None


def test_helper_shapes_kept_system_untyped_file_family():
    """Untyped/typed-file core family fingerprinted in the kept System.

    Probe U1/U2/U4 in probes/py/ufio_probe.py plus CLS1/CLS2
    in probes/py/close_probe.py: the same entry skeletons
    link into stock 7.0 and 7.01 Systems with only
    relative-call displacements and the FileMode data word
    moving, so the masked windows name the kept copies too.
    The rows stay dormant until untyped file variables are
    modeled (no `Assign(`/`Close(` renders today).
    """
    from tpdecomp.helpers import helper_shape
    data = (Path(__file__).parent / "DIGIWARR.EXE").read_bytes()
    system = parse_mz(data).image[0x1A34 * 16:0x1C02 * 16]
    found = shape_offsets(system)
    assert found[0x9DA].name == "file_assign_untyped"
    assert found[0x9DA].pops == 8 and not found[0x9DA].framed
    assert found[0xA15].name == "file_open_reset_untyped"
    assert found[0xA15].pops == 6 and found[0xA15].framed
    assert found[0xA1E].name == "file_open_rewrite_untyped"
    assert found[0xA1E].pops == 6 and found[0xA1E].framed
    assert found[0xA96].name == "file_close_untyped"
    assert found[0xA96].pops == 4 and found[0xA96].framed
    assert found[0xA7A].name == "file_truncate"
    assert found[0xA7A].pops == 4 and not found[0xA7A].framed
    assert found[0xB00].name == "file_block_read"
    assert found[0xB00].pops == 14 and not found[0xB00].framed
    assert found[0xB07].name == "file_block_write"
    assert found[0xB07].pops == 14 and not found[0xB07].framed
    assert found[0xB68].name == "file_seek"
    assert found[0xB68].pops == 8 and found[0xB68].framed
    assert found[0x621].name == "file_close"
    # The FileMode data word moves per link (U1's link
    # carries 4E 00 where the kept System has B4 03); the
    # entry opcode stays compared, so a moved word still
    # matches while a changed opcode does not.
    assert helper_shape(bytes(system[:0xA15])
                        + bytes.fromhex("a04e00b43d33d2eb06b800"
                                        "3cba010055")
                        + bytes(system[0xA15 + 16:]),
                        0xA15).name == "file_open_reset_untyped"
    assert helper_shape(bytes(system[:0xA15])
                        + bytes.fromhex("a0b403b43c33d2eb06b800"
                                        "3cba010055")
                        + bytes(system[0xA15 + 16:]),
                        0xA15) is None


def test_helper_shapes_kept_system_move_fillchar():
    """Move and FillChar cores fingerprinted in the kept System.

    Probes M1..M4/F1..F5 in probes/py/movefill_probe.py:
    the same entry skeletons link into stock 7.0 and 7.01
    Systems with no moving bytes, so the exact windows
    name the kept copies too. Move's 16-byte prefix also
    opens an unchecked move worker and a lodsb worker, so
    its window runs long through the retf and names only
    the overlap-checked core.
    """
    from tpdecomp.helpers import helper_shape
    data = (Path(__file__).parent / "DIGIWARR.EXE").read_bytes()
    system = parse_mz(data).image[0x1A34 * 16:0x1C02 * 16]
    found = shape_offsets(system)
    assert found[0x1C80].name == "move"
    assert found[0x1C80].pops == 10 and not found[0x1C80].framed
    assert found[0x1CA4].name == "fill_char"
    assert found[0x1CA4].pops == 8 and not found[0x1CA4].framed
    assert helper_shape(bytes(system), 0xC94) is None
    assert helper_shape(bytes(system), 0xDDC) is None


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


def test_otchlan_rtl_writeln_iocheck_variants(otchlan_analysis):
    """OTCHLAN's RTL spells WriteLn/Write-close/io_check with moved words.

    Its System (1BAEh) is a third build variant: identical
    skeletons to stock (text_writeln's `les bx,[bp+6]` plus
    `mov si` plus call; io_check's `cmp [InOutRes],0` plus
    error jump) with relocated words only. Both fingerprint
    at their real offsets with stock pops/framed facts, and
    the masked windows add no hits to BOMBKI's stock System
    (whose text_writeln/io_check stay exactly at
    0x5DD/0x291).
    """
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import analyse
    otchlan = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    art, _, system_seg, _, _ = analyse(otchlan)
    mz = parse_mz(otchlan)
    bounds = dict(mz.relocation_segment_ranges())
    found = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    assert found[0x840].name == "text_writeln"
    assert found[0x840].pops == 4 and found[0x840].framed
    assert found[0x4F4].name == "io_check"
    assert found[0x4F4].pops == 0 and not found[0x4F4].framed
    assert found[0x861].name == "text_write_close"
    assert found[0x861].pops == 4 and found[0x861].framed
    bombki = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    bmz = parse_mz(bombki)
    bbounds = dict(bmz.relocation_segment_ranges())
    bfound = shape_offsets(
        bmz.image[0x1C71 * 16:bbounds[0x1C71] * 16])
    assert {o for o, s in bfound.items()
            if s.name == "text_writeln"} == {0x5DD}
    assert {o for o, s in bfound.items()
            if s.name == "io_check"} == {0x291}
    assert {o for o, s in bfound.items()
            if s.name == "text_write_close"} == {0x5FE}


def test_stock_string_copy_append_cores(otchlan_analysis):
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
        data = (Path(__file__).parent / name).read_bytes()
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
        data = (Path(__file__).parent / name).read_bytes()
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
        data = (Path(__file__).parent / name).read_bytes()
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
        data = (Path(__file__).parent / name).read_bytes()
        art, _, system_seg, _, _ = analyse(data)
        mz = parse_mz(data)
        bounds = dict(mz.relocation_segment_ranges())
        found = shape_offsets(
            mz.image[system_seg * 16:bounds[system_seg] * 16])
        assert [o for o, h in found.items()
                if h.name == "str_of_long"] == want
        for off in want:
            assert found[off].pops == 12 and found[off].framed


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


def test_frame_of_reads_bombki_frames_as_empty():
    """BOMBKI: every procedure declares no parameters and no locals.

    Four independent signals agree per span: no bp slot operands, no
    `ret imm16`, no argument pushes at the 21 near calls, and a
    `xor ax, ax` StackCheck immediate (frame size 0).
    """
    art, split, _, _, relocs = analyse((Path(__file__).parent
                                        / "BOMBKI.EXE").read_bytes())
    spans = _procedure_spans(split.pre_entry)
    assert len(spans) == 19
    for start, end in spans:
        frame = frame_of(disassemble(split.pre_entry[start:end], start,
                                     set(relocs)))
        assert (frame.params, frame.locals) == ([], [])
        assert (frame.size, frame.param_bytes) == (0, 0)


def test_frame_of_reads_otchlan_frames(otchlan_analysis):
    """OTCHLAN: real frames survive recovery even though the round trip is blocked."""
    art, split, _, _, relocs = otchlan_analysis
    spans = _procedure_spans(split.pre_entry)
    frames = [frame_of(disassemble(split.pre_entry[s:e], s, set(relocs)))
              for s, e in spans]
    assert len(frames) == 39
    assert sum(1 for f in frames if f.params or f.locals) == 36
    first = frames[0]
    # a far-pointer (string) parameter at bp+4, popped by `ret 4`
    assert (first.params, first.param_bytes) == ([(4, 4)], 4)
    # local frame from the StackCheck immediate, buffers down to bp-770
    assert first.size == 770
    assert first.locals[0] == (-256, 2)
    assert first.locals[-1] == (-770, 2)
    assert all(f.size is None or f.size % 2 == 0 for f in frames)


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


def test_recover_2c8e_hole_from_caller_pushes(otchlan_analysis):
    """17C6:2C8E recovers its unaccessed slot from callers.

    The body never touches `[bp+10]` (a 4-byte hole), but its
    one caller pushes four far pointers unanimously, so the
    slot is an unused far pointer - spelled Pointer, never
    string (an unused string would still reserve its 256-byte
    temporary). Shapes come from the production caller scan
    (forward search, shapes-only so relocated global setups
    count); the header, temporaries (two open strings), and
    the locals array follow by arithmetic.
    """
    from tpdecomp.disasm import disassemble
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import _verified_code, frame_of
    from tpdecomp.reconstruct import _var_items, _var_name_map
    from tpdecomp.reconstruct import frame_temp_bytes, recover_params
    from tpdecomp.reconstruct import param_decl_text
    from tpdecomp.segments import analyse_unit
    from tpdecomp.unit_reconstruct import _pre_entry_ret_map
    from tpdecomp.unit_reconstruct import _split_span_shell
    from tpdecomp.unit_reconstruct import _unit_caller_shapes
    from tpdecomp.unit_reconstruct import _unit_ret_map
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    mz = parse_mz(data)
    art, split, system_seg, _, rel = otchlan_analysis
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    variables = _var_name_map(_var_items(data, split, rel), None)
    analysis = analyse_unit(data, 0x17C6)
    base = 0x17C6 * 16
    seg = mz.image[base:base + analysis.size]
    relocs = {o for (sg, o) in mz.relocs if sg == 0x17C6}
    bodies = {}
    for s, e in analysis.spans:
        bodies[s] = disassemble(seg[s:e], s,
                                {o for o in relocs if s <= o < e})
    ret_of, far_of = {}, {}
    for s, insns in bodies.items():
        tail = insns[-1]
        if tail.raw == b"\xCB":
            ret_of[s], far_of[s] = 0, True
        else:
            assert tail.raw[:1] == b"\xCA" and len(tail.raw) == 3
            ret_of[s] = int.from_bytes(tail.raw[1:3], "little")
            far_of[s] = True
    assert ret_of[0x2C8E] == 16
    pre_relocs = {r for r in rel if r < mz.ip}
    streams = [("unit", insns) for insns in bodies.values()]
    streams.append(("main", _verified_code(split, pre_relocs)))
    unit_rets = _unit_ret_map(
        data, [0x0CFB, 0x0D57, 0x13ED, 0x17C6,
               0x1B44, 0x1B4C, 0x1CDD])
    pre_rets = _pre_entry_ret_map(split.pre_entry)

    def pops(kind, ins):
        if ins.mnemonic == "call" \
                and ins.branch_target is not None:
            if kind == "unit":
                return unit_rets.get((0x17C6, ins.branch_target))
            return pre_rets.get(ins.branch_target)
        if ins.mnemonic == "lcall" and ins.far_call is not None:
            seg_no, off = ins.far_call
            if seg_no == system_seg:
                helper = helpers.get(off)
                return helper.pops if helper is not None else None
            return unit_rets.get((seg_no, off))
        return None

    caller_map = _unit_caller_shapes(0x17C6, bodies, ret_of,
                                     far_of, streams, pops)
    totals, shapes = caller_map[0x2C8E]
    assert totals == [16]
    assert shapes == [(("far", 2), ("far", 2), ("far", 2),
                       ("far", 2))]
    end = next(e for s, e in analysis.spans if s == 0x2C8E)
    full = bodies[0x2C8E]
    assert full[0].addr == 0x2C8E and full[-1].end == end
    split_shell = _split_span_shell(full, 0x2C8E, end, system_seg)
    assert split_shell is not None
    check_end, sub_end, epi_start, check_off, sub_sp, ret, far = \
        split_shell
    assert (check_off, sub_sp, ret, far) == (0x530, 1028, 16, True)
    assert sub_end - check_end == 4 and epi_start - sub_end > 0
    middle = [i for i in full if sub_end <= i.addr < epi_start]
    assert frame_of(middle).params == [(18, 4), (14, 4), (6, 4)]
    got, reason = recover_params(middle, ret, far, totals,
                                variables, helpers,
                                push_shapes=shapes)
    assert got is not None, reason
    assert [(p.offset, p.size, p.is_var, p.typename)
            for p in got] == [
        (18, 4, False, "string"), (14, 4, False, "string"),
        (10, 4, False, "Pointer"), (6, 4, True, "Word")]
    assert "unused-ptr@10" in reason
    assert param_decl_text(got) == \
        "(A0: string; A1: string; A2: Pointer; var A3: Word)"
    assert frame_temp_bytes(got) == 512
    assert sub_sp - frame_temp_bytes(got) == 516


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


def test_split_span_shell_cuts_17c6_shells(otchlan_analysis):
    """Shell cutting matches every 17C6 prologue/epilogue.

    All eleven spans share one shape (`push bp; mov bp, sp;
    mov ax, N; check; sub sp, N; ...; mov sp, bp; pop bp;
    retf M` with unanimous check helper 0x530 and matching
    `mov`/`sub` sizes): the splitter names every cut point,
    and declines near tails, frame mismatches, and a `mov`
    disagreeing with its `sub sp` on synthetic inputs.
    """
    from tpdecomp.disasm import disassemble, Insn
    from tpdecomp.mz import parse_mz
    from tpdecomp.segments import analyse_unit
    from tpdecomp.unit_reconstruct import _split_span_shell
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    mz = parse_mz(data)
    _, _, system_seg, _, _ = otchlan_analysis
    analysis = analyse_unit(data, 0x17C6)
    base = 0x17C6 * 16
    seg = mz.image[base:base + analysis.size]
    relocs = {o for (sg, o) in mz.relocs if sg == 0x17C6}
    want = {0x0004: 1798, 0x02C6: 516, 0x0386: 260, 0x0721: 2,
            0x1570: 770, 0x180A: 258, 0x1AD0: 3110, 0x273F: 1640,
            0x2C8E: 1028, 0x2EF6: 2574, 0x367D: 4}
    for s, e in analysis.spans:
        full = disassemble(seg[s:e], s,
                           {o for o in relocs if s <= o < e})
        got = _split_span_shell(full, s, e, system_seg)
        assert got is not None, hex(s)
        check_end, sub_end, epi_start, check_off, sub_sp, ret, \
            far = got
        assert check_off == 0x530, hex(s)
        assert sub_sp == want[s], hex(s)
        assert far is True
        assert check_end - (s + 3) in (7, 8)
        assert sub_end - check_end in (0, 3, 4)
        assert epi_start - sub_end >= 0
    full = disassemble(seg[0x0004:0x02C2], 0x0004,
                       {o for o in relocs if 0x0004 <= o < 0x02C2})
    near = [Insn(full[0].addr, b"\x55", "push", "bp"),
            Insn(full[0].addr + 1, b"\x89\xE5", "mov", "bp, sp"),
            Insn(full[0].addr + 3, b"\x5D", "pop", "bp"),
            Insn(full[0].addr + 4, b"\xC3", "ret", "")]
    assert _split_span_shell(near, 0, 5, system_seg) is None
    mismatch = list(full)
    assert _split_span_shell(mismatch, 0x0004, 0x02C2,
                             system_seg) is not None
    bad = (mismatch[0], mismatch[1],
           Insn(mismatch[2].addr, b"\xB8\x00\x00", "mov", "ax, 0"),
           *mismatch[3:])
    assert _split_span_shell(list(bad), 0x0004, 0x02C2,
                             system_seg) is None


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


def test_anchored_shorts_tile_17c6_gaps(otchlan_analysis):
    """17C6's untiled gaps are anchored string records.

    `01 '+' 01 '-'` at segment start and `03 'tst'` at 02C2
    sit below every table threshold, but `push cs`
    far-pointer uses name them (`mov di, 0/2` plus str_eq in
    0004, `mov di, 0x2c2` in 02C6), so unit_strings admits
    all three - and both 4-byte gaps tile exactly afterward.
    """
    from tpdecomp.mz import parse_mz
    from tpdecomp.segments import analyse_unit, unit_strings
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    mz = parse_mz(data)
    recs = {(r.offset, bytes(r.text)) for r in unit_strings(data, 0x17C6)}
    assert (0, b"+") in recs
    assert (2, b"-") in recs
    assert (0x2C2, b"tst") in recs
    analysis = analyse_unit(data, 0x17C6)
    base = 0x17C6 * 16
    seg = mz.image[base:base + analysis.size]
    by_off = {r.offset: r.text for r in unit_strings(data, 0x17C6)}
    for lo, hi in ((0x0000, 0x0004), (0x02C2, 0x02C6)):
        cursor = lo
        while cursor < hi:
            assert cursor in by_off, hex(cursor)
            cursor += len(by_off[cursor]) + 1
        assert cursor == hi


def test_anchored_empty_strings_tile_0d57_13ed_gaps():
    """0D57's and 13ED's untiled gaps are one empty literal each.

    A single `00` byte (a `''` literal operand - probe E2 in
    probes/py/emptystr_probe.py pools exactly `db 0`) sits
    ahead of each segment's final string run, both `mov di`
    loaded through a `push cs` Write arm - so unit_strings
    anchors both, and each segment's last gap tiles exactly
    afterward.
    """
    from tpdecomp.mz import parse_mz
    from tpdecomp.segments import analyse_unit, unit_strings
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    mz = parse_mz(data)
    for paragraph, gap in ((0x0D57, (0x1F25, 0x1F34)),
                            (0x13ED, (0x2AE7, 0x2B96))):
        recs = {r.offset: r.text for r in unit_strings(data, paragraph)}
        assert recs[gap[0]] == b""
        analysis = analyse_unit(data, paragraph)
        base = paragraph * 16
        seg = mz.image[base:base + analysis.size]
        lo, hi = gap
        cursor = lo
        while cursor < hi:
            assert cursor in recs, hex(cursor)
            cursor += len(recs[cursor]) + 1
        assert cursor == hi


def test_unit_recovery_chain_counts(otchlan_analysis):
    """Chain-aware counting recovers every 0D57 push total.

    Eleven spans declined on caller pushes (0/4/6/8/10/16
    against `ret N`): split chains, persisting residue, and
    manual-far synthesis combined. Backward exact-peeling
    with callee pops (unit tails, pre-entry tails,
    fingerprinted System cores - including the new
    `str_of_char` char-to-string core) counts all 142
    artifact sites exactly; 1F34 (40 sites), 1A17 (49),
    0573, 47F5, and 55CA (whose second argument rides the
    char core's persisting dest) recover unanimously.
    """
    from collections import Counter
    from tpdecomp.disasm import disassemble
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import _verified_code, frame_of
    from tpdecomp.reconstruct import _var_items, _var_name_map
    from tpdecomp.reconstruct import recover_params
    from tpdecomp.segments import analyse_unit
    from tpdecomp.unit_reconstruct import _pre_entry_ret_map
    from tpdecomp.unit_reconstruct import _split_span_shell
    from tpdecomp.unit_reconstruct import _unit_caller_shapes
    from tpdecomp.unit_reconstruct import _unit_ret_map
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    mz = parse_mz(data)
    art, split, system_seg, _, rel = otchlan_analysis
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    variables = _var_name_map(_var_items(data, split, rel), None)
    analysis = analyse_unit(data, 0x0D57)
    base = 0x0D57 * 16
    seg = mz.image[base:base + analysis.size]
    relocs = {o for (sg, o) in mz.relocs if sg == 0x0D57}
    bodies = {}
    for s, e in analysis.spans:
        bodies[s] = disassemble(seg[s:e], s,
                                {o for o in relocs if s <= o < e})
    ret_of, far_of = {}, {}
    for s, insns in bodies.items():
        tail = insns[-1]
        if tail.raw == b"\xCB":
            ret_of[s], far_of[s] = 0, True
        elif len(tail.raw) == 3 and tail.raw[:1] == b"\xCA":
            ret_of[s] = int.from_bytes(tail.raw[1:3], "little")
            far_of[s] = True
        else:
            ret_of[s], far_of[s] = 0, False
    pre_relocs = {r for r in rel if r < mz.ip}
    streams = [("unit", insns) for insns in bodies.values()]
    streams.append(("main", _verified_code(split, pre_relocs)))
    unit_rets = _unit_ret_map(
        data, [0x0CFB, 0x0D57, 0x13ED, 0x17C6,
               0x1B44, 0x1B4C, 0x1CDD])
    pre_rets = _pre_entry_ret_map(split.pre_entry)

    def pops(kind, ins):
        if ins.mnemonic == "call" \
                and ins.branch_target is not None:
            if kind == "unit":
                return unit_rets.get((0x0D57, ins.branch_target))
            return pre_rets.get(ins.branch_target)
        if ins.mnemonic == "lcall" and ins.far_call is not None:
            seg_no, off = ins.far_call
            if seg_no == system_seg:
                helper = helpers.get(off)
                return helper.pops if helper is not None else None
            return unit_rets.get((seg_no, off))
        return None

    caller_map = _unit_caller_shapes(0x0D57, bodies, ret_of,
                                     far_of, streams, pops)
    for start, count, slots in (
            (0x1F34, 40, [(14, 4, False, "string"),
                          (12, 2, False, "Word"),
                          (10, 2, False, "Byte"),
                          (6, 4, True, "string")]),
            (0x1A17, 49, [(6, 4, False, "string")]),
            (0x0573, 11, [(14, 4, False, "string"),
                          (10, 4, False, "string"),
                          (6, 4, True, "string")]),
            (0x47F5, 42, [(14, 2, False, "Boolean"),
                          (10, 4, False, "string"),
                          (6, 4, True, "string")]),
            (0x55CA, 2, [(14, 4, False, "string"),
                         (10, 4, True, "Byte"),
                         (6, 4, True, "Word")])):
        totals, shapes = caller_map[start]
        assert set(totals) == {ret_of[start]}, (hex(start), totals)
        assert len(totals) == count, (hex(start), len(totals))
        end = next(e for s, e in analysis.spans if s == start)
        shell = _split_span_shell(bodies[start], start, end,
                                  system_seg)
        assert shell is not None
        _, sub_end, epi_start, _, _, ret, far = shell
        middle = [i for i in bodies[start]
                  if sub_end <= i.addr < epi_start]
        got, reason = recover_params(middle, ret, far, totals,
                                     variables, helpers,
                                     push_shapes=shapes)
        assert got is not None, (hex(start), reason)
        assert [(p.offset, p.size, p.is_var, p.typename)
                for p in got] == slots, hex(start)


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


def test_partition_frame_locals_names_exact_strings(otchlan_analysis):
    """Frame partition names exact strings and scalars, pads the rest.

    0004's five 256-byte buffers (length store plus far `lea`
    at the same depth, clean regions, even highs) become
    L514/L770/L1282 (A overlaps the param temp, D has no
    far-use - both degrade to pad); byte/word counters
    evidence scalar slots (L257/L1026/L1541 bytes, L1540
    word - probe F1 in probes/py/framelocal_probe.py);
    gaps become even arrays and single Bytes in depth order,
    and the books balance to the locals size exactly.
    Anything inexact degrades, never fatals - the trial link
    proves every address.
    """
    from tpdecomp.disasm import disassemble
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import _verified_code
    from tpdecomp.reconstruct import _var_items, _var_name_map
    from tpdecomp.reconstruct import frame_temp_bytes, recover_params
    from tpdecomp.segments import analyse_unit
    from tpdecomp.unit_reconstruct import _partition_frame_locals
    from tpdecomp.unit_reconstruct import _split_span_shell
    from tpdecomp.unit_reconstruct import _unit_caller_shapes
    from tpdecomp.unit_reconstruct import _unit_ret_map
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    mz = parse_mz(data)
    art, split, system_seg, _, rel = otchlan_analysis
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    variables = _var_name_map(_var_items(data, split, rel), None)
    analysis = analyse_unit(data, 0x17C6)
    base = 0x17C6 * 16
    seg = mz.image[base:base + analysis.size]
    relocs = {o for (sg, o) in mz.relocs if sg == 0x17C6}
    bodies = {}
    for s, e in analysis.spans:
        bodies[s] = disassemble(seg[s:e], s,
                                {o for o in relocs if s <= o < e})
    ret_of, far_of = {}, {}
    for s, insns in bodies.items():
        tail = insns[-1]
        if tail.raw == b"\xCB":
            ret_of[s], far_of[s] = 0, True
        else:
            ret_of[s] = int.from_bytes(tail.raw[1:3], "little")
            far_of[s] = True
    assert ret_of[0x0004] == 4
    pre_relocs = {r for r in rel if r < mz.ip}
    streams = [("unit", insns) for insns in bodies.values()]
    streams.append(("main", _verified_code(split, pre_relocs)))
    unit_rets = _unit_ret_map(
        data, [0x0CFB, 0x0D57, 0x13ED, 0x17C6,
               0x1B44, 0x1B4C, 0x1CDD])
    from tpdecomp.unit_reconstruct import _pre_entry_ret_map
    pre_rets = _pre_entry_ret_map(split.pre_entry)

    def pops(kind, ins):
        if ins.mnemonic == "call" \
                and ins.branch_target is not None:
            if kind == "unit":
                return unit_rets.get((0x17C6, ins.branch_target))
            return pre_rets.get(ins.branch_target)
        if ins.mnemonic == "lcall" and ins.far_call is not None:
            seg_no, off = ins.far_call
            if seg_no == system_seg:
                helper = helpers.get(off)
                return helper.pops if helper is not None else None
            return unit_rets.get((seg_no, off))
        return None

    caller_map = _unit_caller_shapes(0x17C6, bodies, ret_of,
                                     far_of, streams, pops)
    end = next(e for s, e in analysis.spans if s == 0x0004)
    full = bodies[0x0004]
    assert full[0].addr == 0x0004 and full[-1].end == end
    split_shell = _split_span_shell(full, 0x0004, end, system_seg)
    assert split_shell is not None
    _, sub_end, epi_start, _, sub_sp, ret, far = split_shell
    assert (sub_sp, ret, far) == (1798, 4, True)
    middle = [i for i in full if sub_end <= i.addr < epi_start]
    totals, shapes = caller_map[0x0004]
    assert set(totals) == {4}
    slots, reason = recover_params(middle, ret, far, totals,
                                   variables, helpers,
                                   push_shapes=shapes)
    assert slots is not None, reason
    assert [(p.offset, p.size, p.typename) for p in slots] == [
        (6, 4, "string")]
    temps = frame_temp_bytes(slots)
    assert temps == 256
    got = _partition_frame_locals(middle, sub_sp, temps)
    assert got is not None
    decls, locals_map = got
    assert [(n, t) for n, t, _ in decls] == [
        ("L257", "Byte"), ("Pad1", "Byte"), ("L514", "string"),
        ("L770", "string"), ("Pad2", "array[0..253] of Byte"),
        ("Pad3", "Byte"), ("L1026", "Byte"), ("L1282", "string"),
        ("Pad4", "array[0..255] of Byte"), ("L1540", "Word"),
        ("L1541", "Byte"), ("Pad5", "array[0..256] of Byte")]
    assert sum(size for _, _, size in decls) == 1542
    assert locals_map == {257: ("L257", "byte"),
                          514: ("L514", "string"),
                          770: ("L770", "string"),
                          1026: ("L1026", "byte"),
                          1282: ("L1282", "string"),
                          1540: ("L1540", "word"),
                          1541: ("L1541", "byte")}
    bare = _partition_frame_locals([], 0, 0)
    assert bare == ([], {})
    assert _partition_frame_locals([], -2, 0) is None


def test_str_eq_local_names_frame_string(otchlan_analysis):
    """0004's `+`/`-` dispatch converts through a named local.

    Both str_eq sites read 0004's own `[bp-0x502]` (depth
    1282, partitioned as L1282): the local row spells `if
    L1282 <> '+' then` / `<> '-'` with the run literals
    hoisted in order, and everything else pools to BASM.
    Unmapped depths stay BASM-bound (abort, soft-demoted).
    """
    from tpdecomp.disasm import disassemble
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import _verified_code
    from tpdecomp.segments import analyse_unit, unit_strings
    from tpdecomp.unit_reconstruct import _partition_frame_locals
    from tpdecomp.unit_reconstruct import _split_span_shell
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    mz = parse_mz(data)
    art, split, system_seg, _, rel = otchlan_analysis
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    analysis = analyse_unit(data, 0x17C6)
    base = 0x17C6 * 16
    seg = mz.image[base:base + analysis.size]
    relocs = {o for (sg, o) in mz.relocs if sg == 0x17C6}
    reclist = unit_strings(data, 0x17C6)
    record_text = {r.offset: r.text for r in reclist}
    run_ranges = []
    previous = 0
    for s, e in analysis.spans:
        run_ranges.append((previous, s))
        previous = e
    run_ranges = tuple(run_ranges)
    starts = tuple(s for s, _ in analysis.spans)

    def prev_end(start):
        ends = [e for s, e in analysis.spans if e <= start]
        return max(ends) if ends else 0

    end = next(e for s, e in analysis.spans if s == 0x0004)
    full = disassemble(seg[0x0004:end], 0x0004,
                       {o for o in relocs if 0x0004 <= o < end})
    _, sub_end, epi_start, _, sub_sp, _, _ = \
        _split_span_shell(full, 0x0004, end, system_seg)
    middle = [i for i in full if sub_end <= i.addr < epi_start]
    part = _partition_frame_locals(middle, sub_sp, 256)
    assert part is not None
    _, locals_map = part
    run = tuple(r.offset for r in reclist
                if prev_end(0x0004) <= r.offset < 0x0004)
    assert [hex(o) for o in run] == ["0x0", "0x2"]
    ctx = _SpanCtx(helpers, {}, "", {o: record_text[o] for o in run},
                   run, run_ranges, starts, {}, {}, {}, system_seg,
                   0x17C6, sub_end, epi_start, {}, {},
                   frame_locals=locals_map)
    shapes = _span_shapes(middle, ctx)
    assert shapes is not None
    assert {k: v[1] for k, v in shapes.conds.items()} == {
        0x187: "  if L1282 <> '+' then",
        0x199: "  if L1282 <> '-' then"}
    assert shapes.order == [0, 2]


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


def _param_shapes_ctx(slots, spans=(0x100,), entries=None):
    """Minimal span context with recovered parameter slots."""
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _SpanCtx
    return _SpanCtx(
        {}, {}, "", {}, (), (), spans,
        {-1: dict(entries or {})}, {-1: dict(entries or {})},
        {}, None, -1, 0x100, 0x200, {}, {},
        {0x100: tuple(slots)}, tuple(slots))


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


def test_recover_unit_far_params(otchlan_analysis):
    """Shared recovery covers far (retf) unit procedures.

    0D57:1B83 takes one value string (the callee 30E2's
    run literal feeds), 13ED:3CFB one byte (2440's pushed
    1); both pop retf N with no caller cleanup, and the
    frame tail now reads retf as well as ret. Locals ride
    the wrapper's own frame and never enter the slots.
    """
    from tpdecomp.disasm import disassemble
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import frame_of, recover_params
    from tpdecomp.segments import analyse_unit
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    mz = parse_mz(data)
    for para, start, pushes, want in (
            (0x0D57, 0x1B83, [4], [(6, 4, False, "string")]),
            (0x13ED, 0x3CFB, [2], [(6, 2, False, "Byte")])):
        analysis = analyse_unit(data, para)
        base = para * 16
        seg = mz.image[base:base + analysis.size]
        relocs = {o for (sg, o) in mz.relocs if sg == para}
        end = next(e for s, e in analysis.spans if s == start)
        insns = disassemble(seg[start:end], start,
                            {o for o in relocs if start <= o < end})
        frame = frame_of(insns)
        assert frame.param_bytes > 0
        tail = insns[-1]
        assert tail.raw[:1] == b"\xca"
        ret = int.from_bytes(tail.raw[1:3], "little")
        body = [i for i in insns[2:] if i.addr < tail.addr - 1]
        got, reason = recover_params(body, ret, True, pushes,
                                         {}, {})
        assert got is not None, (hex(start), reason)
        assert [(p.offset, p.size, p.is_var, p.typename)
                for p in got] == \
            [(o, s, v, t) for (o, s, v, t) in want]


def test_recover_1f34_mixed_params(otchlan_analysis):
    """0D57:1F34 recovers far/string/word/byte/var-string.

    The side-quest shape (far local, `mov ax, 1`, `mov al,
    2`, far local, then `push cs` plus near call intra-unit
    or `lcall` from main) matches call_with_args as
    far/word/word/far over 12 pushed bytes, and the body
    recovers as value string, Word, Byte, `var` string -
    the +10 slot compares against 1, 2, 3, 4, so the
    all-immediates Boolean gate leaves it Byte (one
    `cmp ..., 1` among them must not claim Boolean). A
    single 8-byte site (55CA's chain residue) declines the
    span: caller pushes must agree unanimously.
    """
    from tpdecomp.disasm import call_with_args, disassemble
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import analyse, frame_of, recover_params
    from tpdecomp.reconstruct import _var_items, _var_name_map
    from tpdecomp.segments import analyse_unit
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    mz = parse_mz(data)
    _, split, system_seg, _, rel = analyse(data)
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    variables = _var_name_map(_var_items(data, split, rel), None)
    analysis = analyse_unit(data, 0x0D57)
    base = 0x0D57 * 16
    seg = mz.image[base:base + analysis.size]
    relocs = {o for (sg, o) in mz.relocs if sg == 0x0D57}
    end = next(e for s, e in analysis.spans if s == 0x1F34)
    insns = disassemble(seg[0x1F34:end], 0x1F34,
                        {o for o in relocs if 0x1F34 <= o < end})
    tail = insns[-1]
    assert tail.raw == b"\xca\x0c\x00"
    assert frame_of(insns).param_bytes == 12
    body = [i for i in insns[2:] if i.addr < tail.addr - 1]
    got, reason = recover_params(body, 12, True, [12] * 39, variables,
                                 helpers)
    assert got is not None, reason
    assert [(p.offset, p.size, p.is_var, p.typename) for p in got] == [
        (14, 4, False, "string"), (12, 2, False, "Word"),
        (10, 2, False, "Byte"), (6, 4, True, "string")]
    assert "Byte@10" in reason
    outlier, reason = recover_params(body, 12, True, [12] * 39 + [8],
                                     variables, helpers)
    assert outlier is None and "pushes 8" in reason
    caller = next(e for s, e in analysis.spans if s == 0x083E)
    site = disassemble(seg[0x083E:caller], 0x083E,
                       {o for o in relocs if 0x083E <= o < caller})
    pos = next(k for k, i in enumerate(site) if i.addr == 0x08DA)
    hit = call_with_args(site, pos,
                         {s for s, _ in analysis.spans}, {0x1F34: 12})
    assert hit is not None
    assert hit[0] == 0x1F34
    assert [kind for kind, _, _ in hit[1]] == ["far", "word", "word",
                                              "far"]
    assert hit[2] == 23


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


def test_span_pieces_cut_recovered_ret_n(otchlan_analysis):
    """Recovered `ret N` spans cut their own pieces.

    With every recovered end passed, OTCHLAN's pre-entry
    grows from 19 pieces to 40 (19 + 21, one per ret-N
    span); the default cut set changes nothing. Each cut
    needs an unreferenced epilogue, like the plain-RET cut.
    """
    from tpdecomp.reconstruct import (_pre_entry_items,
                                      _procedure_spans,
                                      recover_pre_entry_params,
                                      _span_pieces)
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    _, split, system_seg, _, relocs = otchlan_analysis
    items = _pre_entry_items(split.pre_entry)
    assert len(_span_pieces(split.pre_entry, set(relocs),
                            items)) == 19
    mz = parse_mz(data)
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    var_items = _var_items(data, split, relocs)
    var_names = _var_name_map(var_items, None)
    var_names.update({offset: name for offset, name
                      in _byte_cell_names(var_items).items()
                      if offset not in var_names})
    recovered = recover_pre_entry_params(
        split.pre_entry, set(relocs), helpers, var_names,
        split.body)
    assert len(recovered) == 21
    located = []
    for start, end in _procedure_spans(split.pre_entry):
        if not located or start >= located[-1][1]:
            located.append((start, end))
    ends = frozenset(end for start, end in located
                     if start in recovered)
    assert len(ends) == 21
    assert len(_span_pieces(split.pre_entry, set(relocs), items,
                            param_ends=ends)) == 40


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
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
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
    instead of looping. Clean rows plan nothing.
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
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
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


def test_chunk_writeln_demand_and_disjointness(bombki_analysis):
    """Chunk 1-arg WriteLn sites: count, column cap, disjoint literals.

    81 of the 230 pre-entry WriteLn sites sit outside plain spans
    (144 convert there, 5 match the shape with no record text and
    stay raw); all render within 127 columns, and their 81
    literals are disjoint from the plain-hoisted set and from
    every other statement family's literals, so dropping their db
    records strands no other site.
    """
    from tpdecomp.reconstruct import (
        _cond_sites, _file_sites, _plain_spans, _procedure_spans,
        _qualify_writeln_sites, _strassign_sites, _var_items,
        _var_name_map, _writemix_sites, _writeln_sites, analyse)
    from tpdecomp.disasm import disassemble
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    mz = parse_mz(data)
    art, split, system_seg, _, pre_relocs = bombki_analysis
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    var_names = _var_name_map(_var_items(data, split, pre_relocs), None)
    w, lits = _writeln_sites(split.pre_entry, pre_relocs, helpers)
    a, alits = _strassign_sites(split.pre_entry, pre_relocs, helpers)
    m, mlits = _writemix_sites(split.pre_entry, pre_relocs, helpers)
    c, clits = _cond_sites(split.pre_entry, pre_relocs, helpers)
    f, flits = _file_sites(split.pre_entry, pre_relocs, helpers)
    lits = {**lits, **alits, **mlits, **clits, **flits}
    # Same byte-cell rule as the pipeline (unqualified here):
    # byte-array members name `Bxxxx[i]` for the cbw/dxsub groups.
    for off, entry in _byte_cell_names(
            _var_items(data, split, pre_relocs), "").items():
        var_names.setdefault(off, entry)
    text_names = {o: n for o, (n, k) in var_names.items() if k == "text"}
    plain, hoisted = _plain_spans(
        split.pre_entry, pre_relocs, w, lits, text_names, a,
        {o: n for o, (n, k) in var_names.items() if k == "string"}, m,
        {o: n for o, (n, k) in var_names.items() if k == "integer"}, c)
    spans = _procedure_spans(split.pre_entry)
    targets = {i.branch_target for i in split.body
               if i.branch_target is not None}
    _, _, pre_insns = _pre_entry_segments(split.pre_entry, pre_relocs)
    for insns in pre_insns.values():
        for i in insns:
            if i.branch_target is not None:
                targets.add(i.branch_target)
    qualified = _qualify_writeln_sites(w, text_names, lits, targets, spans)
    plain_ranges = [s for s in spans if s[0] in plain]
    chunk = {a: s for a, s in qualified.items()
             if not any(s0 <= a < s1 for s0, s1 in plain_ranges)}
    assert len(chunk) == 86
    chunk_lits = {lit for _, lit, _ in chunk.values()}
    assert len(chunk_lits) == 83
    assert not (chunk_lits & hoisted)
    others = ({s[1] for s in a.values()} | {s[2] for s in m.values()}
              | {s[1] for s in c.values()})
    assert not (chunk_lits & others)
    # Multi-group chunk writes (item 4, shared write_stmt grammar):
    # multi-group only (no 1-arg duplicates of the narrow path),
    # disjoint from the hoisted and other-family sets; the one
    # shared literal (0397h, also named by raw long* sites) is
    # covered by the ownership test below, not here.
    from tpdecomp.reconstruct import _qualify_chunk_write_stmts, \
        _write_stmt_sites
    sw, swl = _write_stmt_sites(split.pre_entry, pre_relocs, helpers)
    assert all(not (len(groups) == 1 and groups[0][0] == "str"
                   and groups[0][1] == "cs" and ln)
               for _, groups, ln, _ in sw.values())
    multi = _qualify_chunk_write_stmts(
        sw, text_names, {**lits, **swl}, var_names, targets, spans)
    multi_chunk = {a: s for a, s in multi.items()
                   if not any(s0 <= a < s1 for s0, s1 in plain_ranges)}
    multi_lits = {lit for _, _, lits in multi_chunk.values()
                  for lit in lits}
    assert not (multi_lits & hoisted)
    # One literal is shared with another family: 0x5B34 (`%.`)
    # also feeds the mixed site at 0x5CAC, which sits in the
    # multi chunk map itself and converts through it (chunk
    # mixed never fires outside plain pieces).
    assert multi_lits & others == {0x5B34}
    assert 0x5B34 in {lit for _, _, lits in multi_chunk.values()
                      for lit in lits}
    assert 0x5CAC in multi_chunk
    assert not (set(multi_chunk) & set(chunk))
    # Ownership through the shared helper: 0397h's namers all
    # converted through dxsub, so it hoists with the
    # fully-owned records (its db note is gone from the bundle).
    from tpdecomp.reconstruct import _owned_chunk_literals
    owned = _owned_chunk_literals(multi_chunk, pre_insns, hoisted,
                                  chunk_lits)
    assert 0x0397 in owned
    assert 0x0060 in owned and 0x0360 in owned and 0x5B34 in owned


def test_no_raw_namers_of_dropped_records(bombki_bundle, bombki_analysis):
    """Every dropped db record's namers all converted (emitted truth).

    A dropped record (plain-hoisted or chunk-write-hoisted) must
    have no remaining raw `mov di` reference in the emitted
    bundle: only `push cs` literal loads count (file setups push
    ds). This pins the drop+hoist soundness invariant end to
    end; any future family sharing a literal with a raw site
    fails here instead of emitting a dangling reference.
    """
    import re
    from tpdecomp.project import reconstruct_bundle
    data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    bundle = bombki_bundle
    main = bundle["BOMBKI.PAS"].splitlines()
    from tpdecomp.reconstruct import (
        _cond_sites, _file_sites, _plain_spans, _pre_entry_segments,
        _procedure_spans, _qualify_writeln_sites, _strassign_sites,
        _var_items, _var_name_map, _writemix_sites, _writeln_sites,
        analyse)
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    mz = parse_mz(data)
    art, split, system_seg, _, pre_relocs = bombki_analysis
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    var_names = _var_name_map(_var_items(data, split, pre_relocs), None)
    w, lits = _writeln_sites(split.pre_entry, pre_relocs, helpers)
    a, alits = _strassign_sites(split.pre_entry, pre_relocs, helpers)
    m, mlits = _writemix_sites(split.pre_entry, pre_relocs, helpers)
    c, clits = _cond_sites(split.pre_entry, pre_relocs, helpers)
    f, flits = _file_sites(split.pre_entry, pre_relocs, helpers)
    lits = {**lits, **alits, **mlits, **clits, **flits}
    # Same byte-cell rule as the pipeline (unqualified here):
    # byte-array members name `Bxxxx[i]` for the cbw/dxsub groups.
    for off, entry in _byte_cell_names(
            _var_items(data, split, pre_relocs), "").items():
        var_names.setdefault(off, entry)
    text_names = {o: n for o, (n, k) in var_names.items() if k == "text"}
    plain, hoisted = _plain_spans(
        split.pre_entry, pre_relocs, w, lits, text_names, a,
        {o: n for o, (n, k) in var_names.items() if k == "string"}, m,
        {o: n for o, (n, k) in var_names.items() if k == "integer"}, c)
    spans = _procedure_spans(split.pre_entry)
    targets = {i.branch_target for i in split.body
               if i.branch_target is not None}
    _, _, pre_insns = _pre_entry_segments(split.pre_entry, pre_relocs)
    for insns in pre_insns.values():
        for i in insns:
            if i.branch_target is not None:
                targets.add(i.branch_target)
    qualified = _qualify_writeln_sites(w, text_names, lits, targets, spans)
    plain_ranges = [s for s in spans if s[0] in plain]
    chunk_lits = {lit for addr, (_, lit, _) in qualified.items()
                  if not any(s0 <= addr < s1 for s0, s1 in plain_ranges)}
    dropped = hoisted | chunk_lits
    # Multi-group chunk writes (item 4) drop only fully-owned
    # literals through the same helper the bundle build uses:
    # 0397h hoists now that its namers converted through dxsub.
    from tpdecomp.reconstruct import _owned_chunk_literals, \
        _qualify_chunk_write_stmts, _write_stmt_sites
    sw, swl = _write_stmt_sites(split.pre_entry, pre_relocs, helpers)
    multi = _qualify_chunk_write_stmts(
        sw, text_names, {**lits, **swl}, var_names, targets, spans)
    multi_chunk = {addr: site for addr, site in multi.items()
                   if not any(s0 <= addr < s1 for s0, s1 in plain_ranges)}
    owned = _owned_chunk_literals(multi_chunk, pre_insns, hoisted,
                                  set(chunk_lits))
    assert 0x0397 in owned
    assert 0x0060 in owned and 0x0360 in owned
    dropped |= owned
    dangling = []
    for i, line in enumerate(main):
        if "call TPDR1C71" not in line:
            continue
        for j in range(max(0, i - 12), i):
            match = re.match(r"\s*mov\s+di,\s*([0-9A-F]+)h", main[j])
            if match is None or int(match.group(1), 16) not in dropped:
                continue
            nxt = main[j + 1] if j + 1 < len(main) else ""
            if "push cs" in nxt:
                dangling.append((i, main[j].strip()))
    assert dangling == []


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


def test_real_wrapper_fingerprints_pin_otchlan_offsets():
    """The six block-34 wrappers land at their measured offsets."""
    from pathlib import Path as _Path
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    data = (_Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    mz = parse_mz(data)
    bounds = dict(mz.relocation_segment_ranges())
    shapes = shape_offsets(mz.image[0x1BAE * 16:bounds[0x1BAE] * 16])
    found = {shape.name: off for off, shape in shapes.items()
             if shape.name in ("real_mul", "real_div", "int_to_real",
                               "real_trunc", "real_add", "real_sub")}
    assert found == {"real_mul": 0x108F, "real_div": 0x1095,
                     "int_to_real": 0x10A3, "real_trunc": 0x10A7,
                     "real_add": 0x1083, "real_sub": 0x107D}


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


def test_folded_record_table_declares_one_based_array(otchlan_bundle):
    """A table whose code addresses fold one stride out is `array[1..N]`.

    Declaring it `[0..N-1]` and indexing `[I - 1]` adds a `dec ax` the
    original lacks (probes/py/arrlo1_probe.py).
    """
    import re
    host = otchlan_bundle["TPD0D57.PAS"]
    user = otchlan_bundle["TPD13ED.PAS"]
    assert re.search(r"G31EA: array\[1\.\.\d+\] of T31EA", host)
    assert not re.search(r"G31EA\[[^\]]* - 1\]", user)
    assert "G31EA[1].F0000 :=" in user


def test_linked_obj_data_segment_words_relocate_to_the_data_unit(otchlan_bundle):
    """An OBJ's `mov dx, <ds>` word names the data segment through an EXTDEF.

    Left as a bare literal it keeps the original paragraph, which points
    into another segment once the link lays out differently. The fixup
    framed by an EXTDEF naming a global of the data-owning unit resolves
    to the data segment (probes/py/dsfixup_probe.py), so the wrapper
    must `uses` that unit and the OBJ must carry the external.
    """
    wrapper = otchlan_bundle["TPD1BAE.PAS"]
    assert "uses TPDLOW;" in wrapper
    obj = otchlan_bundle["TPD1BAE.OBJ"]
    assert b"\x03LOW" in obj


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


def test_otchlan_counted_loops_render_as_for(otchlan_text):
    import re
    assert "  for G104E := 1 to 210 do begin" in otchlan_text
    assert len(re.findall(r"^\s*for G[0-9A-F]{4} := \d+ (?:to|downto) \d+ "
                          r"do begin$", otchlan_text, re.M)) == 7


def test_otchlan_pocket_literal_assigns_convert(otchlan_text):
    """Sized-dest `S := 'literal'` pockets convert
    (vision_mainpool.md).

    The three main-block bounded-copy sites with pool-literal
    sources take maxlen == declared capacity (probes PP1-PP4
    in probes/py/poolplace_probe.py): the 0x46 pair targets
    the string[70] T1270 field (computed and constant
    index), the 0x64 site the string[100] G0216 (ten
    already Pascal; the pocket makes eleven). The computed
    index reads Byte() over the ShortInt B00DA (PP4). No raw
    0A84 site remains in the main render.
    """
    assert "G1270[Byte(B00DA)].F0000 := '****';" in otchlan_text
    assert "G1270[1].F0000 := '0001;1';" in otchlan_text
    assert otchlan_text.count("G0216 := 'miasto.are';") == 11
    assert "call TPDR1BAE + 0A84h" not in otchlan_text


def test_0d57_varvar_streq_claims_operand(otchlan_bundle):
    """str_eq var-var operands claim strings (vision_streqvarvar.md).

    The P5C57/P5EBF compares read ds:0x2F3A against the known
    G2E3A; str_eq operands are strings by helper contract
    (probe SP1 in probes/py/strpair_probe.py), so the sweep
    claims G2F3A and the repeat row fuses both guards (one
    raw 0B5B remains unit-wide: P22FD).
    """
    host = otchlan_bundle["TPD0D57.PAS"]
    assert "G2F3A: string;" in host
    assert host.count("  until G2E3A = G2F3A;") == 2
    assert host.count("call TPDR1BAE + 0B5Bh") == 1


def test_0d57_callres_streq_threads_result(otchlan_bundle):
    """str_eq call-result operands thread direct (vision_streqcallres.md).

    The P4468 sites compare L84 against P6912(A2) with the
    result pointer left on the stack (probes N1/K1 in
    probes/py/callres_probe.py), so the row renders both
    fused guards (one raw 0B5B remains unit-wide: P22FD).
    """
    host = otchlan_bundle["TPD0D57.PAS"]
    assert host.count("if (L92 = ';') and (L84 = P6912(A2)) then begin") == 2
    assert host.count("call TPDR1BAE + 0B5Bh") == 1


def test_0d57_charelem_streq_threads_char(otchlan_bundle):
    """str_eq char-element operands thread direct (vision_streqcharelem.md).

    The P6877 site compares A1[L516] against A0 with the
    str_of_char result pointer left on the stack (probes
    C2/C6 in probes/py/charelem_probe.py), so the row renders
    the guard inside the converted for loop (one raw 0B5B
    remains unit-wide: P22FD).
    """
    host = otchlan_bundle["TPD0D57.PAS"]
    assert "if A1[L516] = A0 then begin" in host
    assert "for L516 := 1 to Length(A1) do begin" in host
    assert host.count("call TPDR1BAE + 0B5Bh") == 1


def test_0d57_val_char_source_materializes(otchlan_bundle):
    """Val over a char element materializes it (vision_valcharelem.md).

    The site Vals A0[L278] with the str_of_char result threaded
    into the core (probes V1/H1 in probes/py/valchar_probe.py),
    so the row renders it with the local value and the global
    code (no raw 1299h remains unit-wide).
    """
    host = otchlan_bundle["TPD0D57.PAS"]
    assert "Val(A0[L278], L280, G2D38);" in host
    assert host.count("call TPDR1BAE + 1299h") == 0


def test_0d57_readln_farparam_dest(otchlan_bundle):
    """ReadLn into a var param reads through it (vision_readfarparam.md).

    The P1F34 site reads into A3 with the caller pointer armed
    by les (probes R1/H1 in probes/py/readfar_probe.py), so the
    row renders it with the file and the param (two raw 0929h
    remain unit-wide, both non-canonical-byte poisoned).
    """
    host = otchlan_bundle["TPD0D57.PAS"]
    assert "ReadLn(G2B32, A3);" in host
    assert host.count("call TPDR1BAE + 0929h") == 2


def test_13ed_readln_tablecell_byte(otchlan_bundle):
    """ReadLn into a table byte cell parks across (vision_readtablecell.md).

    The P3082 site reads into G31EA[L257].F0001 with the value
    parked in cl across the mul index (probes T1/H1 in
    probes/py/readcell_probe.py), so the row renders it with
    the file and the cell (one raw 0990h remains unit-wide:
    the word-park twin at an uncarved base).
    """
    host = otchlan_bundle["TPD13ED.PAS"]
    assert "ReadLn(L514, G31EA[L257].F0001);" in host
    assert host.count("call TPDR1BAE + 0990h") == 1


def _procedure_holding(text, marker):
    """The `procedure ... end;` block of a bundle render holding `marker`."""
    at = text.index(marker)
    start = text.rfind("\nprocedure ", 0, at) + 1
    return text[start:text.index("\nend;\n", at) + 6]


def test_sized_begin_piece_drops_its_raw_frame(otchlan_bundle):
    """A `begin` piece with a sized frame gets TPC's own `55 89 E5` and `5D C3`.

    Keeping the original frame doubles both ends (probe
    probes/py/beginframe_probe.py), so the raw head and the final
    `pop bp` go; the explicit `mov ax, N ; call check ; sub sp, N`
    middle stays.
    """
    import re
    # The bundle render knows the System segment, so the check call
    # stays a call; the single-file render emits it as data and keeps
    # the raw frame (nothing regenerates the check there).
    text = otchlan_bundle["OTCHLAN.PAS"]
    block = _procedure_holding(text, "{ code at 095Bh..0A23h }")
    assert "push bp" not in block
    assert "mov bp, sp" not in block
    assert "pop bp" not in block
    # Whole shell since the unit renderer converts main procedures
    # (probes/py/nearframe_probe.py): the check and `sub sp` middle
    # rebuild from the declared locals too.
    assert "sub sp" not in block
    assert block.split("\n")[1:4] == ["var", "  L1: Byte;", "  Pad1: Byte;"]


def test_begin_piece_pools_its_leading_records_through_dead_statements(
        otchlan_bundle):
    """A `begin` piece's record run pools through `if False then Write(..)`.

    TPC pools only the literals statements name, ahead of the frame, so
    a run left as `db` inside the body would land behind TPC's own
    frame. A literal in a folded-away branch still pools, in source
    order, and generates no code; later live uses reuse the pooled copy
    (probes/py/poolorder_probe.py, probes/py/deadlit_probe.py).
    """
    import re
    text = otchlan_bundle["OTCHLAN.PAS"]
    block = _procedure_holding(text, "{ code at 7A33h..7D4Fh }")
    # The whole shell converts (probes/py/nearframe_probe.py), and
    # the live statements name the run's records in order, so no
    # dead pool is needed (_run_pool_lines pools only when they
    # do not): the literals ride the statements themselves.
    assert "L22 := 'txrest' + L22;" in block
    assert "db " not in block.split("repeat", 1)[0]
    assert "push bp" not in block and "pop bp" not in block


def test_recovered_ret_n_spans_cut_their_own_headered_pieces(otchlan_bundle):
    """Recovered `ret N` spans become procedures that declare their parameters.

    TPC then regenerates `55 89 E5` and the callee-cleaned `5D C2 N 00`
    itself (probes/py/asmparam_probe.py). Value strings go `const`: a
    `begin` procedure with a value string copies it in its own
    prologue, which the original body already carries as raw bytes.
    The bytes ahead of each head pool through dead statements (a
    one-character or empty record through a string variable, see
    probes/py/onechar_probe.py), and the raw frame ends drop.
    """
    text = otchlan_bundle["OTCHLAN.PAS"]
    # Whole shell (the unit renderer, probes/py/nearframe_probe.py):
    # value strings are plain value parameters again, since TPC's
    # own prologue copies them and the raw copy dropped with the
    # rest of the shell.
    header_at = text.index("(A0: string; A1: string; "
                           "A2: string; var A3: Word; "
                           "var A4: Word; var A5: Word);")
    block = text[text.rfind("\nprocedure ", 0, header_at) + 1:
                 text.index("\nend;\n", header_at) + 6]
    assert block.split("\n", 2)[1] == "var"
    assert "push bp" not in block and "pop bp" not in block
    assert "mov ax, 304h" not in block
    thirteen = _procedure_holding(text, "{ code at 13E0h..148Eh }")
    assert thirteen.split("\n", 1)[0] == (
        "procedure TPD_CODE_PREFIX_08(A0: string; var A1: Word);")
    assert "  if A0 = 'dd;' then A1 := 1;" in thirteen
    assert "  if A0 = 'd;' then A1 := 2;" in thirteen
    assert "  if A0 = ';' then A1 := 3;" in thirteen
    assert "  if A0 = 'u;' then A1 := 4;" in thirteen
    assert "  if A0 = 'uu;' then A1 := 5;" in thirteen
    assert "if False then" not in thirteen
    assert "call TPDR1BAE + 0B5Bh" not in thirteen


def test_main_block_pools_its_trailing_records(otchlan_bundle):
    """The records ahead of the main entry pool from the main block.

    Dead statements at the head of the main block pool in source
    order right before the entry (probes/py/mainpool_probe.py), so
    the trailing `db`-only piece goes and its records keep their
    order ahead of the live literals; the empty record pools through
    `Write('')` (probes/py/deadempty_probe.py: `S := ''` pools
    nothing).
    """
    text = otchlan_bundle["OTCHLAN.PAS"]
    main = text[text.rindex("\nbegin\n"):]
    assert "pool the main block's string records" in main
    assert main.index("if False then Write('****');") \
        < main.index("if False then Write('lekcja22');")
    # The empty record's pool now comes from the converted 0C block's
    # live `WriteLn('')` statements ahead of the initialisation run;
    # a dead `Write('')` there would repeat it.
    assert "  WriteLn('');" in text
    assert "if False then G01B0 := '';" not in text


def test_unfused_numeric_twins_stay_asm(otchlan_bundle):
    """A numeric goto twin no fusion consumed renders back as asm.

    TPC lowers `if C then goto L` to `j<not C> +2 ; jmp L` whatever the
    distance (probe TGFWD in probes/py/twingoto_probe.py), two bytes
    more than the site's direct `jcc L`.
    """
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert "if B37AE <> 0 then goto LAE4F;" not in text
    # A803 converts whole through the unit renderer now: the twin is
    # a structured `if` there, not asm.
    assert "jne LAE4F" not in text
    # BA4C's twin now reads as the head of the string or-of-ands
    # it guards (see test_string_or_of_ands_render_as_one_if).
    assert "if B030F = 0 then goto LBABA;" not in text


def test_every_recovered_ret_n_span_owns_its_header(otchlan_bundle):
    """All 21 recovered `ret N` spans of the OTCHLAN main cut.

    Twenty stay procedures; PREFIX_03 converts as a Boolean
    function (see test_one_sided_boolean_result_declares_function),
    so its header spells `function`. A jump to a span's
    `pop bp` (40B0's `jle 4856`) needs no exclusion: the
    dropped raw `5D` leaves its label on TPC's own.
    """
    import re
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert len(re.findall(r"^procedure TPD_CODE_PREFIX_[0-9A-F]{2}\(",
                          text, re.M)) == 20
    assert len(re.findall(r"^function TPD_CODE_PREFIX_[0-9A-F]{2}\(",
                          text, re.M)) == 1


def test_string_or_chains_render_as_one_if(otchlan_bundle):
    """A string `or` chain in a chunk renders as one `if ... or ... then`.

    `if (S = 'a') or (S = 'b') or (S = 'c') then BODY` lowers to `je
    BODY` per early rung and `jne END` for the last (probe SOC3 in
    probes/py/strorchain_probe.py); nested single compares close
    past BODY and TPC retargets the early jumps.
    """
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert ("if (G0216 = 'kopalnia.are') or (G0216 = 'podzamk.are') "
            "or (G0216 = 'podzskul.are') then begin") in text
    assert "if (G0216 = 'ogrj.are') or (G0216 = 'miasto.are') then begin" \
        in text


def test_scalar_unit_functions_leave_their_result_reload_to_tpc(
        otchlan_bundle):
    """A Word/Boolean unit function drops its final result reload.

    TPC appends `mov ax, [bp-2]` / `mov al, [bp-1]` after a scalar
    function's statement part itself (probes FRW/FRB/FRWR in
    probes/py/funcreload_probe.py); keeping the original's reload
    doubles it. OTCHLAN 0D57:P66A7 assigns its result straight
    from the Random call (`P66A7 := Random(A0);`, probe RNDRES in
    probes/py/randres_probe.py), so there is no trailing reload
    to drop - the store IS the statement.
    """
    text = otchlan_bundle["TPD0D57.PAS"]
    head = "function P66A7(A0: Word): Word;"
    at = text.index(head, text.index("implementation"))
    body = text[at:text.index("\nend;\n", at)]
    assert body.endswith("  P66A7 := Random(A0);")


def test_randseed_constant_pair_is_one_longint_store(otchlan_bundle):
    """Both RandSeed halves stored as immediates are one LongInt store.

    `X[1] := 0` alone lowers to `xor ax, ax ; mov`, one byte short;
    the LongInt typecast over the array view keeps both immediates
    (probes RSLNG/RSCST in probes/py/randseed_probe.py).
    """
    text = otchlan_bundle["TPD0D57.PAS"]
    assert text.count("LongInt(G00C4) := 52539;") == 2
    assert "G00C4[1] := 0;" not in text


def test_unshaped_far_calls_name_their_unit_entry(otchlan_bundle):
    """A shape statement dissolved back to asm names its unit entry.

    The bare `TPDRxxxx + off` form resolves against the segment-base
    public, which a source unit carries on one of its entries (see
    _alias_unit_base_publics), not on offset 0: OTCHLAN 48AB's
    `call TPDR0D57 + 66A7h` linked as A4D6.
    """
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert "call TPDR0D57 + " not in text


def test_deeper_call_temps_spell_concat(otchlan_bundle):
    """A string-call operand with a deeper temp renders through Concat.

    `G := G + F(x) + ';'` puts F's result temp nearer bp than the
    accumulator; `Concat(G, F(x), ';')` puts it deeper and is
    otherwise byte-identical (probes STA/STF in
    probes/py/strtemp_probe.py). OTCHLAN 0D57:12F0 holds the deeper
    form.
    """
    text = otchlan_bundle["TPD0D57.PAS"]
    assert "G15DA := Concat(G15DA, P6912(L1558), ';');" in text
    assert "G14DA := G14DA + P6912(" not in text


def test_one_sided_boolean_result_declares_function(otchlan_bundle):
    """A body that only stores 1 into its reloaded byte is a Boolean function.

    TPC lays the result word above the value-string copy either way
    (probe FRBT in probes/py/funcreload_probe.py), so OTCHLAN
    0D57:6710 (`if L <> 0 then F := True`) copies its string to
    [bp-102h], not [bp-100h]. The converted main call makes
    6710 the least-referenced entry, so the segment-base alias
    (see _alias_unit_base_publics) renames it to TPDR0D57; the
    Boolean function header rides the alias.
    """
    text = otchlan_bundle["TPD0D57.PAS"]
    assert "function TPDR0D57(A0: string): Boolean;" in text


def test_unit_local_for_loops_keep_their_limit_temp(otchlan_bundle):
    """Local-counter unit loops over Length(S) render as `for`.

    TPC keeps the limit in an undeclared temp at the frame bottom,
    below the declared locals and above the statement temps (probes
    FLA/FLC/FLI in probes/py/forlocal_probe.py), so the declared area
    ends right above it. OTCHLAN 0D57:0573 counts with `jle`
    (Integer).
    """
    text = otchlan_bundle["TPD0D57.PAS"]
    assert "  for L532 := 1 to Length(A1) do" in text
    assert "  L532: Integer;" in text
    assert "    for L772 := 1 to Length(G14DA) do" in text


def test_unit_copy_adjusted_length_index(otchlan_bundle):
    """Copies over `Length(S) + N` render with the adjustment.

    TPC emits repeated single-byte `inc`/`dec` for small constant
    adjustments on the widened byte path (probes AD1/AD2 in
    probes/py/copyadj_probe.py: `Length(T) + 2` lowers to
    `inc ax ; inc ax`), which the shared index/count arm banks
    alongside the single-step and imm forms. Game 17C6:P0004
    copies from `Length(L770) + 2`.
    """
    text = otchlan_bundle["TPD17C6.PAS"]
    assert "  L514 := Copy(A0, Length(L770) + 2, Length(A0));" in text


def test_main_looptop_copy_chain(otchlan_bundle):
    """Copy chains at a repeat-body top render despite the back edge.

    A loop-back edge landing on the chain's first byte opens the
    chain like a then-entry does (probes R1/R2 in
    probes/py/looptop_probe.py pin the definer plus assignback
    staying adjacent at loop top with the `until` targeting the
    definer). The temp slot follows from the `for` below
    (probes R33-R35: the bound temp sits live over the L8A70
    body, so this pre-for chain keeps -0x302). OTCHLAN
    PREFIX_1F repeats `L512 := Copy(A0, Length(A0), 1)` first.
    """
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert "    L512 := Copy(A0, Length(A0), 1);" in text


def test_main_threaded_copy_chain(otchlan_bundle):
    """Threaded Copy chains render as Concat rows.

    A `str_copy`-opened chain whose second operand is a Copy
    result in its own scratch temp renders Concat: the
    operand temp sits deeper than the accumulator, which is
    the Concat lowering (probe T6 in
    probes/py/threadcopy_probe.py), while plus mirrors the
    slots (probe T4); twin-sequential probes (T22) reuse
    both slots exactly like the game. OTCHLAN PREFIX_04
    sites 659/717 append Copy slices of the frame arrays.
    """
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert ("  G1270[L1].F0000 := Concat(G1270[L1].F0000, "
            "Copy(L692[L3], 3, Length(L692[L3])));" in text)
    assert ("  G1270[L1].F0000 := Concat(G1270[L1].F0000, "
            "Copy(L65E[L2], 2, Length(L65E[L2])));" in text)


def test_main_farray_tail_copy_chain(otchlan_bundle):
    """Farray-tail Copy chains render the element assignback.

    A copyfn definer plus a scaled frame-array tail arm
    renders the plain Copy row (vision_chainfarraytail.md
    hypothesizes exactly this source; probes F1-F5 in
    probes/py/farraytail_probe.py pin the definer-through-
    assignback shape; OTCHLAN PREFIX_04 site 576). The slot
    is TPC's allocation detail and the link gate proves the
    recompiled bytes match.
    """
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert "  L692[L4] := Copy(L332, 1, L3 - 1);" in text
    assert "lea di, [bp - 898h]" not in text


def test_main_strtable_append_chain(otchlan_bundle):
    """Str-fed append chains over a runtime-filled word table.

    Each PREFIX_09 shell converts a scaled word-table
    element through `Str(Integer(W[I]), D)` (probes W1-W5
    in probes/py/strtable_probe.py pin the explicit cast:
    only `Integer()` regenerates the `cdq` sign extend)
    and appends the temp between table elements and a
    literal; the fill loop (probes F1-F6 in
    probes/py/strtablefill_probe.py) evidences the
    `array[0..700] of Word` decl the bridge names for
    main rows.
    """
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert "  Str(Integer(G3F82[L80]), L10);" in text
    assert ("  L60 := TPDLOW.Low.K0000[L76] + "
            "TPDLOW.Low.K002E[L78] + L10 + "
            "TPDLOW.Low.K005B[L82] + ';';" in text)
    host = otchlan_bundle["TPD0D57.PAS"]
    assert "G3F82: array[0..700] of Word;" in host


def test_unit_byte_for_loops_keep_their_limit_temp(otchlan_bundle):
    """Frame-local Byte-counter loops over Length(S) render as `for`.

    The byte-wide twin of the word skeleton above (probes
    FBB/FBL/FBD in probes/py/forbyte_probe.py): the limit is a
    1-byte compiler temp (`mov al, S` with no widening), the
    past-test is unsigned (`ja`/`jb`), and the limit slot is
    2-aligned like the word row's, so the same frame books
    apply. OTCHLAN 0D57:P5A97 counts its Copy index with one.
    """
    text = otchlan_bundle["TPD0D57.PAS"]
    assert "  for L516 := 1 to Length(A1) do begin" in text
    assert "  L516: Byte;" in text
    assert "    L772 := Copy(A1, L516, Length(A0));" in text


def test_main_byte_for_loop_over_param_length_borrows_temp(otchlan_bundle):
    """A Byte-counter loop over Length(var param) fuses to `for`.

    PREFIX_1F's L8A70 tail counts `for L513 := 1 to
    Length(A1)` (probes R33-R35 in
    probes/py/looptop_probe.py): the les-bound lands in the
    2-byte limit temp, the past-test is the `jbe` plus far
    jump form, and the tail is the far `je` plus jump-back
    form. The bound temp ([bp-0x203]) is not a named local,
    so the loop-top chain above it keeps the game's -0x302
    slot once un-parked.
    """
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert "  for L513 := 1 to Length(A1) do begin" in text
    assert "  L515: Byte;" not in text
    assert "  goto L8A70;" not in text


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


def test_random_frame_rows(otchlan_bundle):
    """Frame-local Random stores render in unit spans.

    The limit may be an immediate or a global word; the
    destination is a Word/Integer or a Byte/ShortInt local
    (probe randframe_probe.py RF1, including `+ C` addends).
    """
    text = otchlan_bundle["TPD13ED.PAS"]
    assert "  L1028 := Random(100);" in text
    assert "  L1028 := Random(60);" in text
    assert "  L257 := Random(100);" in text
    assert "  L258 := Random(5);" in text
    assert "  L259 := Random(70);" in text
    assert "  L261 := Random(70);" in text


def test_randomize_statement_rows(otchlan_bundle):
    """`Randomize;` converts in unit spans (game 115Eh core).

    The helper body is the DOS-clock seed of RandSeed; its two data
    words move with the link (OTCHLAN seeds ds:00C4h, stock 7.01
    ds:003Eh), so the fingerprint masks them. Every game site is a
    bare far call, and the units render it as the statement.
    """
    assert otchlan_bundle["OTCHLAN.PAS"].count("  Randomize;") == 9
    assert otchlan_bundle["TPD13ED.PAS"].count("  Randomize;") == 7
    assert otchlan_bundle["TPD17C6.PAS"].count("  Randomize;") == 1
    assert otchlan_bundle["TPD0CFB.PAS"].count("        Randomize;") == 1


def test_halt_rows(otchlan_bundle):
    """Halt/Halt(0) lower to zero ax plus the finalization core.

    Probe halt_probe.py H1..H4 pins the shape: `Halt` and
    `Halt(0)` both zero ax, `Halt(N)` loads N, and every form calls
    the same core at the stock 7.01 offset 0116h. The fingerprint
    masks the embedded segment word, which moves with the link.
    The 0D57 error paths render; one site in the unspliced A803
    main span stays raw.
    """
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import analyse
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    _, _, system_seg, _, _ = analyse(data)
    mz = parse_mz(data)
    bounds = dict(mz.relocation_segment_ranges())
    found = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    assert found[0x116].name == "halt"
    main = otchlan_bundle["OTCHLAN.PAS"]
    host = otchlan_bundle["TPD0D57.PAS"]
    assert main.count("Halt;") == 1
    assert host.count("Halt;") == 2
    assert main.count("TPDR1BAE + 0116h") == 1
    assert "TPDR1BAE + 0116h" not in host


def test_upcase_helper_and_sites(otchlan_bundle):
    """System block 44 is UpCase, and global/frame sites convert.

    The fingerprint holds the whole 16-byte body (no relocated word;
    probe probes/py/upcase_probe.py, the same bytes in a 7.01 link and
    the game's System). TPC gives a Char, a string index and a cast
    byte the same `mov al, X ; push ax ; call UpCase ; mov X, al`
    (UC1..UC5), so the OTCHLAN ShortInt cells render through casts
    and a frame byte inside a named string renders as its element.
    """
    from tpdecomp.helpers import helper_shape
    body = bytes.fromhex("8bdc368a47043c6172063c7a77022c20")
    assert helper_shape(body, 0).name == "upcase"
    text = otchlan_bundle["OTCHLAN.PAS"]
    # ds:0D39h is the first character of the string at 0D38h.
    assert "G0D38[1] := UpCase(G0D38[1]);" in text
    # Frame string elements and a value-string parameter temp.
    assert "  L264[1] := UpCase(L264[1]);" in text
    assert "  A0[1] := UpCase(A0[1]);" in text
    assert ("    L804[1] := UpCase(L804[1]);"
            in otchlan_bundle["TPD0D57.PAS"])
    assert ("  L2596[1] := UpCase(L2596[1]);"
            in otchlan_bundle["TPD17C6.PAS"])


def test_crt_patch_record_relocates_the_moved_code():
    """The OTCHLAN Crt record carries the moved code's relocation entries.

    The delay-calibration patch moves three data stores (58FFh,
    58EEh, 00CAh) onto block offsets where stock holds no relocated
    word, and leaves stock entries inside other instructions; the
    record's [relocs] section replaces the window's entries, so the
    recreated TPU holds the game's bytes exactly, relocated words
    aside (probe probes/py/crtreloc_probe.py: 7 linked diffs without
    the section, 0 with it).
    """
    if not Path("tools/tp701/TURBO.TPL").exists():
        pytest.skip("no 7.01 toolchain installed")
    from tpdecomp.mz import parse_mz
    from tpdecomp.stockunits import (parse_patch_file,
                                     recreate_patched_tpu,
                                     stock_tpu_image)
    from tpdecomp.tpu import parse_tpu
    base = Path("tools/tp701.patches")
    patch = parse_patch_file((base / "crt.tpu.patch.1").read_text())
    assert patch.reloc_window == (0x29, 0x56)
    assert [entry[0] for entry in patch.relocs] == [0x2A, 0x2E, 0x32]
    stock, *_ = stock_tpu_image("Crt", "7.01")
    image = recreate_patched_tpu(stock, patch)
    assert image == (base / "crt.tpu.1").read_bytes()
    block = parse_tpu(image).blocks[patch.block]
    game = parse_mz((Path(__file__).parent / "OTCHLAN.EXE").read_bytes())
    start = 0x1B4C * 16 + patch.base
    code = bytes(game.image[start:start + block.size])
    fields = set()
    for reloc in block.relocs:
        fields.update((reloc.offset, reloc.offset + 1))
    assert [pos for pos in range(block.size)
            if pos not in fields and block.code[pos] != code[pos]] == []


def test_string_or_of_ands_render_as_one_if(otchlan_bundle):
    """An or-of-ands over string compares renders as one header.

    `if ((S = 'a') and (T = 'b')) or ((S = 'c') and (T = 'd'))`
    threads like the numeric or-of-ands (probes SOA1/SOA2 in
    probes/py/strorand_probe.py: each disjunct's false edges reach the
    next disjunct, the last one's through a far transfer when the body
    is long). OTCHLAN B694 (chunk) and CED9 (main body).
    """
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert "if (G0D38 = 'WAR') and (G01B0 = 'kr342;')" in text
    assert ("if ((G01B0 = 'kr332;') and (G0D38 = 'WAR')) or "
            "((G01B0 = 'ku334;') and (G0D38 = 'MAG')) then begin") in text


def test_string_element_accesses_keep_their_string(otchlan_bundle):
    """Byte accesses inside an evidenced string are its elements.

    `S[1] = 'k'`, `Length(S) > 0` and `S := ''` compile to the plain
    byte forms (probes SE1..SE12 in probes/py/strelem_probe.py), so
    byte references inside a string with string evidence (a StrEqual
    operand, a bounded copy) no longer split it into byte cells; the
    bounded copy's maxlen sizes it.
    """
    host = otchlan_bundle["TPD0D57.PAS"]
    assert "G00DC: string[100]; { ds:00DCh }" in host
    assert "G0D38: string; { ds:0D38h }" in host
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert "if Length(G0142) > 0 then B030F := 1;" in text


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


def test_string_capacity_sweep_reads_pre_entry_spans(otchlan_data,
                                                     otchlan_analysis):
    """Pre-entry procedure spans evidence global string capacities.

    The main's own body never assigns G00DC directly: the six
    `G00DC := '...'` copies live in the pre-entry span at 0x4CBD,
    and a byte element read at ds:00DD (`G00DC[1]`) must not be
    mistaken for an overlay. G1270's bounded copy then sizes an
    open-string cell down to string[70] (see the carve test).
    """
    from tpdecomp.unit_reconstruct import sweep_string_capacities
    _, split, _, _, relocs = otchlan_analysis
    caps = sweep_string_capacities(
        otchlan_data, [0xD57], list(split.body), split.pre_entry,
        frozenset(relocs))
    assert caps.get(0x00DC) == 100
    assert caps.get(0x1270) == 70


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


def test_otchlan_main_names_linked_low_tables(otchlan_bundle):
    """Main pre-entry chains name the shared TPDLOW typed constants.

    TPD17C6 already renders its direction chain through
    TPDLOW.Low.K0000/K002E/K005B; the main's spliced procedures use
    the same views (PREFIX_24), so the program's uses clause must
    expose TPDLOW directly.
    """
    text = otchlan_bundle["OTCHLAN.PAS"]
    uses = next(line for line in text.splitlines()
                if line.startswith("uses "))
    assert "TPDLOW" in uses.removeprefix("uses ").rstrip(";").split(", ")
    assert "TPDLOW.Low.K0000[" in text
    assert "TPDLOW.Low.K005B[" in text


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


def test_frame_array_copy_source_renders_element(otchlan_bundle):
    """The game PREFIX_04 bounded copy renders its element source.

    The `str_insert` core at main line 575 carries the folded
    `L65E[L2]` source; the row names it through the carved
    array, so the committed statement reads
    `L332 := L65E[L2]` (probe farraydst_probe.py; threaded
    un-park converts the site).
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert "  L332 := L65E[L2];" in main
    assert "lea di, [bp - 14Ch]" not in main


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


def test_stride104_record_declares_and_converts(otchlan_bundle):
    """The game 0D57 stride-104 table declares as a 1-based record.

    The 0x167A uses (source-first bounded copies) anchor a
    capacity-None string element; the folded word/byte
    consumers size the siblings, the string sizes by
    contiguity (capacity 100), and the 1-based shifted tile
    wins over the code-address tile (whose base sits inside
    the open string G15DA). Both raw sites convert to
    `L := G16E2[L].F0000` (probe tablesrc_probe.py).
    """
    unit = otchlan_bundle["TPD0D57.PAS"]
    assert "  T16E2 = record\n    F0000: string[100];\n" in unit
    assert "  G16E2: array[1..30] of T16E2; { ds:16E2h }" in unit
    assert "  L548 := G16E2[L262].F0000;" in unit
    assert "  L1042 := G16E2[L1578].F0000;" in unit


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


def test_partition_carves_use_only_shallow_string():
    """Use-only shallow strings carve to the boundary
    (vision_streqframepair.md).

    PREFIX_22's depth 146 has str_eq compare evidence but no
    bounded copy (P47F5 fills it through its var-param; probes
    V1/P2 in probes/py/strframepair_probe.py), so the partition
    carves L146: string[71] down to L74 (maximal fill - B[70]
    and B[71] land the same depths).
    """
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import analyse
    from tpdecomp.unit_reconstruct import (
        _partition_frame_locals, sweep_frame_caps,
        sweep_string_op_depths)
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    art, split, system_seg, labels, pre = analyse(data)
    mz = parse_mz(data)
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    body = disassemble(bytes(split.pre_entry[0x9029:0x9289]), 0x9029,
                       {r for r in pre if 0x9029 <= r < 0x9289})
    caps = sweep_frame_caps(body, helpers)
    assert caps == {74: 70}
    op = sweep_string_op_depths(body, helpers)
    assert op == {74, 146}
    decls, locals_map = _partition_frame_locals(
        body, 0x292, 0, caps=caps, op_depths=op)
    assert ("L146", "string[71]", 72) in decls
    assert locals_map[146] == ("L146", "string")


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


def test_main_framepair_streq_converts_loop(otchlan_bundle):
    """Frame-frame str_eq converts its loop (vision_streqframepair.md).

    PREFIX_22's 0x9100 site compares L74 against the
    var-param-filled L146 (probes V1/P2 in
    probes/py/strframepair_probe.py), so the rows render the
    fill call and the repeat (2 raw 0B5B remain main-wide).
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert "  L146: string[71];" in main
    assert "  TPD0D57.P47F5(True, G01B0 + 'zarcie', L146);" in main
    assert "  until L74 = L146;" in main
    assert main.count("call TPDR1BAE + 0B5Bh") == 2


def test_main_strempty_or_fuses_field_rungs(otchlan_bundle):
    """Table-field empty-or fuses both disjuncts (vision_streqemptyor.md).

    The PREFIX_26 alias search tests `G0346[I].F0000 = ''`
    through the length byte, then the field against L2900,
    with a far then-block (probe S2 in
    probes/py/streqemptyor_probe.py), so the row renders
    the compound header over the converted for body while
    the const-limit for skeleton stays bytes.
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert ("    if (G0346[L2824].F0000 = '') or "
            "(G0346[L2824].F0000 = L2900) then begin") in main
    assert "      cmp word ptr [bp - 0B08h], 14h" in main


def test_main_strpair_or_until_fuses_rungs(otchlan_bundle):
    """Frame-frame or-until fuses both disjuncts (vision_streqescape.md).

    The PREFIX_24/25 loops end in `until (A = B) or (A = C)`
    with the first rung jumping taken to the exit (probe O1
    in probes/py/streqescape_probe.py; lone Break/goto lower
    to skip-over-jump per E1/G1), so the row renders both
    compound untils and drops the exit labels.
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert main.count("  until (L1290 = L778) or (L1290 = L1034);") == 2
    assert "L9793" not in main
    assert "L9D45" not in main
