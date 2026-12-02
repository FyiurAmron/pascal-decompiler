"""No-emulator tests over DIGIWARR.EXE reconstruction."""

import re

import pytest

from helpers import game_data
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import (_procedure_spans, frame_of)

pytestmark = [pytest.mark.xdist_group("digiwarr"), pytest.mark.slow, pytest.mark.extra]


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
    assert "  B85FA := B04A6;" in main.splitlines()
    unit = digiwarr_bundle["TPD174C.PAS"]
    assert "  TPD19FF.BA7A6 := TPD19FF.B8657;" in unit.splitlines()
    assert "  TPD19FF.BC816 := TPD19FF.B8656;" in unit.splitlines()
    assert "mov byte ptr [85FAh], al" not in main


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
    the nonzero block row takes the nested static-link
    header, whose call body stays asm).
    """
    text = digiwarr_bundle["TPD0BB0.PAS"]
    assert "  if IOResult <> 0 then P0214(1);" in text
    assert "call TPDR1A34 + 04EDh" not in text
    text = digiwarr_bundle["TPD0176.PAS"]
    assert text.count("if IOResult <> 0 then P0214(") == 11
    assert "  if IOResult <> 0 then begin" in text
    assert "call TPDR1A34 + 04EDh" not in text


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
    assert "procedure P0214(A0: Byte);" in text
    assert "procedure P0313(A0: Byte);" in text
    assert "procedure P0000_U0C6B(A0: Byte);" in text
    assert ("function P03A0(A0: Word; A1: Word; A2: Integer; "
            "A3: Integer): Boolean;") in text
    assert "procedure P0422(A0: Integer);" in text
    assert "procedure P044B(A0: Pointer);" in text
    assert "procedure P0104;" in text
    assert "procedure P04CB;" in text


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


def test_digiwarr_data_base_pad(digiwarr_bundle):
    """DIGIWARR's first record owner declares the ds:0050h pad word.

    No emitted DIGIWARR source performs a live Read/Write
    (stdio transfers stay BASM helper calls), so TPC would
    link the synthetic record at ds:0050h, 2 bytes below
    every measured cell. The owner whose block opens at
    0052h re-renders with the pad (bundle MAP: every
    name-encoded cell lands on its offset). That owner is
    0C6B in the tiled shape (0176 hosted the lump while
    1A2A failed the record gate).
    """
    unit = digiwarr_bundle["TPD0C6B.PAS"]
    assert "  P0050: Word;" in unit
    assert unit.index("P0050: Word;") < unit.index("F0052:")


def test_digiwarr_decoded_units_carry_init_sections(digiwarr_bundle):
    """Decoded units carry a real init section, no marker.

    0C6B decoded with the rest, so no wrapper carries the
    init-entry marker anymore: 0C6B, 174C, and 0176 each
    end on a real `begin...end.` section (0C6B's and
    0176's empty for their empty inits). The marker path
    stays for verbatim PAS+OBJ units (see project
    _init_tail); this bundle just has none left.
    """
    for name in ("TPD0C6B.PAS", "TPD174C.PAS", "TPD0176.PAS"):
        unit = digiwarr_bundle[name]
        assert "{ tpdecomp init-entry:" not in unit
        assert "\nbegin\n" in unit and unit.rstrip().endswith("end.")


def test_init_tail_marks_verbatim_wrapper():
    """A verbatim unit's tail carries the init-entry marker.

    A source-level init section would shift the OBJ segment
    (+16 hop), so the wrapper carries the marker the link
    ledger repoints the compiled TPU's entry 0 from; the
    traced init offset names the declared public.
    """
    from tpdecomp.project import _init_tail
    tail = _init_tail([0xC6B], {0xC6B: 0xADFE},
                      {0xC6B: {0xADFE: "PADFE"}},
                      {0xC6B: "unit"}, {}, {0xC6B: {"PADFE": 0xADFE}},
                      set())
    assert tail == "{ tpdecomp init-entry: PADFE }\nend.\n"


def test_digiwarr_link_order_is_paragraph_order(digiwarr_bundle):
    """Units link in original paragraph order, Dos included.

    TPC emits the startup init calls in reverse link order,
    so segment order shows up byte-for-byte in the main
    program's glue (MAP-identical across carve shapes). The
    misplaced window contains demoted Dos (no bundle
    source): its successor edge slides to TPD19FF, the
    previous sourced unit. Each unit declares its carved
    block; 0176 hosts nothing, so it trails the uses
    (second in the lump shape, where it hosted the shared
    record) and 19FF needs no uses clause at all.
    """
    assert ("uses TPD1A34, TPD1A2A, Dos, TPD19FF, TPD174C, "
            "TPD0C6B, TPD0BB0, TPD0176;") in digiwarr_bundle[
                "DIGIWARR.PAS"]
    assert not any(line.startswith("uses ")
                   for line in digiwarr_bundle[
                       "TPD19FF.PAS"].splitlines())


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


def test_untyped_file_rows_convert(digiwarr_bundle):
    """Assigned/opened/closed frame files render as Pascal.

    The untyped rows convert literal-name assigns,
    sized-unchecked opens, and unchecked closes through
    declared `file` locals; a unit with no checked I/O
    anywhere carries the header `{$I-}` and renders its
    unchecked statements bare, while mixed units wrap each
    unchecked statement in `{$I-}`/`{$I+}` so TPC
    regenerates the unchecked cores.
    """
    text = digiwarr_bundle["TPD0176.PAS"]
    assert "  Assign(L128, 'digiwarr.dat');" in text
    assert "  Reset(L128, 1);" in text
    assert "  Close(L128);" in text
    assert "  Seek(L128, 0);" in text
    assert "{$I-}\ninterface" in text
    assert "{$I+}" not in text
    other = digiwarr_bundle["TPD0BB0.PAS"]
    assert "  Close(L1666);" in other
    assert "  Seek(L1666, 518144);" in other
    assert "{$I-}" in other
    assert "{$I-}" in digiwarr_bundle["TPD174C.PAS"]
    assert "  Seek(TPD19FF.GC612, 1165824);" in \
        digiwarr_bundle["TPD174C.PAS"]


def test_block_file_rows_convert(digiwarr_bundle):
    """Block transfers through declared buffers render as Pascal.

    Frame and global buffers, les dereferences, video
    pointers, and the 4-form result convert; computed
    buffers and counts stay BASM.
    """
    text = digiwarr_bundle["TPD0176.PAS"]
    assert "  BlockRead(L128, L132^, 64000);" in text
    assert "  BlockRead(L128, TPD0C6B.B04DA, 9600);" in text
    assert "  BlockRead(L128, L904, 768);" in text
    other = digiwarr_bundle["TPD0BB0.PAS"]
    assert "  BlockRead(L1666, Ptr($A000, 0)^, 64000);" in other
    assert "  BlockRead(L1666, L768, 768);" in other
    assert "  BlockRead(L896, L900^, 64000);" in other
    assert "  BlockRead(L896, L1668, 768);" in other
    assert "  BlockRead(L896, TPD0C6B.B04DA, 25600);" in other
    assert "  BlockRead(L1664, Ptr($A000, 0)^, 64000);" in other
    assert "  BlockRead(L1664, L768, 768);" in other
    assert "  BlockRead(L140, TPD19FF.GC60A^, 40000, L2);" in \
        digiwarr_bundle["TPD174C.PAS"]


def test_move_fillchar_rows_convert(digiwarr_bundle):
    """Move/FillChar through declared buffers render as Pascal.

    The video-memory Move, the global-pointer FillChar,
    and the video FillChar convert; computed buffers
    stay BASM.
    """
    other = digiwarr_bundle["TPD0BB0.PAS"]
    assert "  Move(L900^, Ptr($A000, 0)^, 64000);" in other
    assert "  FillChar(TPD0C6B.G03BC^, 4092, 128);" in other
    assert "  FillChar(Ptr($A000, 0)^, 64000, 0);" in other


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


def test_frame_untyped_partition():
    """Frame untyped-file variables from family-called arms.

    A family-called file arm evidences a 128-byte local at
    its depth (0BB0 span 0x346 names L1536 and L1666); the
    partition declares them with balanced books.
    """
    from tpdecomp.segments import analyse_unit
    from tpdecomp.unit_reconstruct import (_partition_frame_locals,
                                           sweep_frame_untyped)
    data = game_data("DIGIWARR.EXE")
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
    data = game_data("DIGIWARR.EXE")
    _, split, _, _, _ = analyse(data)
    paras = [0x176, 0xBB0, 0x174C]
    offs = sweep_untyped_offsets(data, paras, list(split.body))
    assert {0x4C4, 0x8600, 0xC612} <= offs
    assert 0xC92A not in offs
    text = sweep_file_offsets(data, paras, list(split.body))
    assert not (offs & text)


def test_digiwarr_tiled_shape_needs_no_retry(digiwarr_bundle):
    """The carved shape links without the host-lump fallback.

    1A2A owns only the skipped standard Text at ds:C92Ah, so
    it decodes with no var section at all instead of failing
    the record gate; the record prefix below the System
    boundary stays with the first unit (0C6B opens at the
    pad word) instead of orphaning. Both shapes link
    byte-identical (see the link ratchet); this pins the
    tiled spelling that proves pass one succeeded.
    """
    unit = digiwarr_bundle["TPD1A2A.PAS"]
    assert "0C92Ah" in unit
    assert not any(line == "var" for line in unit.splitlines())
    host = digiwarr_bundle["TPD0C6B.PAS"]
    assert "  P0050: Word;" in host
    assert "  F0052: array[0..789] of Byte;" in host


def test_untyped_text_spans_disjoint():
    """No span claims one depth for both file kinds.

    The conflict rule (see convert_span) never fires on the
    observed spans: text and untyped evidence stay disjoint,
    so every evidenced depth declares exactly one kind.
    """
    from tpdecomp.segments import analyse_unit
    from tpdecomp.unit_reconstruct import (sweep_frame_files,
                                           sweep_frame_untyped)
    data = game_data("DIGIWARR.EXE")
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
    data = game_data("DIGIWARR.EXE")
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
    data = game_data("DIGIWARR.EXE")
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
    data = game_data("DIGIWARR.EXE")
    _, split, _, _, _ = analyse(data)
    bufs, ptrs = sweep_buf_offsets(data, [0x176, 0xBB0, 0x174C],
                                   list(split.body))
    assert bufs == {0x4DA: 25600}
    assert ptrs == {0x3BC, 0xC60A}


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
    data = game_data("DIGIWARR.EXE")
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
    data = game_data("DIGIWARR.EXE")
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
    data = game_data("DIGIWARR.EXE")
    system = parse_mz(data).image[0x1A34 * 16:0x1C02 * 16]
    found = shape_offsets(system)
    assert found[0x1C80].name == "move"
    assert found[0x1C80].pops == 10 and not found[0x1C80].framed
    assert found[0x1CA4].name == "fill_char"
    assert found[0x1CA4].pops == 8 and not found[0x1CA4].framed
    assert helper_shape(bytes(system), 0xC94) is None
    assert helper_shape(bytes(system), 0xDDC) is None


def test_digiwarr_main_shell_procedures_keep_headers(digiwarr_bundle):
    """Twelve spliced main spans keep headers with params and locals.

    The fused enter-head ret-N chain splits in the splice and
    span-behind-run members join through the containment
    fallback, so every located span renders a shell procedure:
    the ret-N spans declare their recovered parameters (0x2f2
    returns Boolean), the rest their locals. Headers are
    demotion-proof (only helper-call bodies go BASM), so this
    pins the verified text too.
    """
    main = digiwarr_bundle["DIGIWARR.PAS"]
    heads = [line for line in main.split("\n")
             if line.startswith(("procedure TPD_CODE_PREFIX",
                                 "function TPD_CODE_PREFIX"))]
    assert heads == [
        "procedure TPD_CODE_PREFIX_00;",
        "procedure TPD_CODE_PREFIX_01;",
        "procedure TPD_CODE_PREFIX_02(A0: Word; A1: Word; A2: Byte; A3: Word);",
        "procedure TPD_CODE_PREFIX_03(A0: Word; A1: Word; A2: string; A3: Word);",
        "function TPD_CODE_PREFIX_04(A0: Word): Boolean;",
        "procedure TPD_CODE_PREFIX_05(A0: Word);",
        "procedure TPD_CODE_PREFIX_06;",
        "procedure TPD_CODE_PREFIX_07;",
        "procedure TPD_CODE_PREFIX_08;",
        "procedure TPD_CODE_PREFIX_09;",
        "procedure TPD_CODE_PREFIX_0A(A0: Byte; A1: string; A2: Word);",
        "procedure TPD_CODE_PREFIX_0B;",
    ]


def test_bare_piece_call_across_label_declines(digiwarr_data, monkeypatch):
    """The call at 0F03h depends on the piece entry and label scope.

    Without splicing it enters 1Ch bytes into the piece and stays BASM.
    With splicing it calls the piece entry, and the preceding branch
    already targets a Pascal label outside the assembler block.
    """
    from tpdecomp.project import reconstruct_bundle

    monkeypatch.setenv("TPDECOMP_MAIN_PROCS_AS_UNITS", "0")
    text = reconstruct_bundle(digiwarr_data, "DIGIWARR.EXE")["DIGIWARR.PAS"]
    assert "call TPD_CODE_PREFIX_01" in text
    assert "call TPD_CODE_PREFIX_01 + 1Ch" in text
    assert not any(line.strip() == "TPD_CODE_PREFIX_01;"
                   for line in text.splitlines())

    monkeypatch.setenv("TPDECOMP_MAIN_PROCS_AS_UNITS", "1")
    text = reconstruct_bundle(digiwarr_data, "DIGIWARR.EXE")["DIGIWARR.PAS"]
    assert "    jne L0F06\n  end;\n  TPD_CODE_PREFIX_01;\n  L0F06:\n" in text
    assert "call TPD_CODE_PREFIX_01" not in text


def test_c7_zero_word_store_stays_basm(digiwarr_bundle):
    """C7-imm0 word stores stay BASM (probes/py/longzero_probe.py).

    TPC never spells a single-word `V := 0` as C7 (word
    zeros take `xor; mov` on both toolchains, G+ or not,
    globals/locals/records/casts alike; only LongInt
    const halves spell C7-imm0). 0176's four VGA-loop
    C7 sites are hand asm and keep their bytes; the
    converted `L6 := 0` spelling mislinked 20 bytes.
    """
    text = digiwarr_bundle["TPD0176.PAS"]
    assert "    mov word ptr [bp - 6], 0\n" in text
    assert "    mov word ptr [bp - 8], 0\n" in text
    assert "    mov word ptr [bp - 0Ah], 0\n" in text
    assert "    mov word ptr [bp - 0Ch], 0\n" in text
