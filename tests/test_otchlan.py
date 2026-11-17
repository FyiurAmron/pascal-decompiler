"""No-emulator tests over OTCHLAN.EXE reconstruction."""

import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.xdist_group("otchlan")

from helpers import game_data
from tpdecomp.disasm import (Insn, disassemble, lea_str_arm, lea_str_assign,
                             param_copy_sequence, ptr_str_assign)
from tpdecomp.helpers import (HelperShape, shape_offsets)
from tpdecomp.ledger import is_program
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import (_asm_groups, _byte_arrays, _byte_cell_names,
                                  _direct_references, _procedure_spans, _var_items,
                                  _var_name_map, frame_of)
from tpdecomp.unit_reconstruct import scan_pre_entry_spans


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


def _procedure_holding(text, marker):
    """The `procedure ... end;` block of a bundle render holding `marker`."""
    at = text.index(marker)
    start = text.rfind("\nprocedure ", 0, at) + 1
    return text[start:text.index("\nend;\n", at) + 6]


def test_large_executable_pre_entry_data_is_compiled_and_wrapped(
        otchlan_text):
    text = otchlan_text
    # The record pools through a dead statement since main
    # procedures render through the unit renderer.
    assert "if False then Write('****');" in text
    # High bytes encode numeric with a leading zero (see
    # test_data_byte_hex_style); the recfield Str row
    # converted the `mov ax, 0FFh` maxlen pushes, so db
    # bytes carry the style now.
    assert "0F8h" in text
    # TPC 7.0 rejects source lines over 127 chars (Error 11;
    # probe LL: 127 compiles, 128 does not); the unit renderer's
    # statements use the whole width (_STATEMENT_CAP), and the
    # pre-entry listing wraps at 120.
    for line in text.splitlines():
        assert len(line) <= 127, line


def test_body_calls_cover_pieces_and_begin_calls_the_rest():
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
    # 30 pieces since the recovered `ret N` spans cut their own
    # (see _param_cut_ends); the main body reaches four of them.
    begin = [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 16, 17, 18,
             19, 20, 21, 22, 23, 24, 27, 28, 29]
    data = game_data("OTCHLAN.EXE")
    pre, body, _, _, _ = _asm_groups(data)
    called = {line.call_to for group in body for line in group
              if line.call_to is not None}
    # pieces are entered by their own code only: a marker there
    # would insert a call into the byte-exact pre-entry
    assert not [line.call_to for group in pre for line in group
                if line.call_to is not None]
    assert sum(1 for group in body for line in group
               if line.call_to is not None) == 4
    assert all(line.nbytes == 3 for group in body for line in group
               if line.call_to is not None)
    assert [i for i in range(len(pre)) if i not in called] == begin
    assert len(called | set(begin)) == len(pre)   # full coverage


def test_pre_entry_unit_scan_pins(otchlan_analysis):
    """Pseudo-unit scan coverage of the pre-entry region.

    The unit scanner/renderer, run over a near-procedure
    view of the pre-entry region (the experimental bridge
    behind TPDECOMP_MAIN_PROCS_AS_UNITS): entry hints are direct
    near calls into framed spans. OTCHLAN's 21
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
    # Whole-shell conversion (near frames rebuilt from header and
    # locals, probes/py/nearframe_probe.py) adds the spans whose only
    # shapes needed their locals named. Protected runs whose live
    # statements cover the run re-pool it natively (OTCHLAN 13E0),
    # so no span declines on ownership anymore.
    converted = [0x0005, 0x00B1, 0x013A, 0x0399, 0x04E2, 0x095B, 0x0A41,
                 0x130D, 0x13E0, 0x14DE, 0x1AD5, 0x2440, 0x288C, 0x30E2,
                 0x3255, 0x35D2, 0x389D, 0x396E, 0x3D40, 0x3EED, 0x40B0,
                 0x486F, 0x4919, 0x4CBD, 0x6B23, 0x76D7, 0x7A33, 0x7D85,
                 0x7E85, 0x7F44, 0x8172, 0x899E, 0x8BBA, 0x8DE0, 0x9029,
                 0x92BA, 0x9537, 0x9B08, 0xA803]
    data = game_data("OTCHLAN.EXE")
    scan = _pre_entry_unit_scan(data, otchlan_analysis)
    assert len(scan.entries) == 39
    assert [span.start for span in scan.spans] == converted
    tally = {}
    for _, reason in scan.rejected:
        tally[reason] = tally.get(reason, 0) + 1
    assert set(tally.items()) == set()
    assert len(scan.rejected) == 39 - len(converted)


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


def test_str_shortint_byte_renders_cast(otchlan_bundle):
    """A cbw-widened byte feeds Str through ShortInt().

    PREFIX_1A formats the P66A7(9) result L2 (probes S4/S5 in
    probes/py/str124e_probe.py pin the spelling: ShortInt cells
    read bare, Byte cells through the cast, which emits the same
    cbw; the Integer()-over-Word twin renders for table
    elements).
    """
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert "Str(ShortInt(L2), L22);" in text


def test_data_base_pad_covers_hidden_file_io(otchlan_text):
    """TPC uses ds:0050h with transfers hidden in asm, ds:0052h with them.

    The var model claims ds:0052h (true for the original, whose file
    I/O is visible Pascal). With no transfer statement in the
    emitted code a 2-byte pad variable opens the section so named
    references land on their claimed offsets; only Read/Write
    transfers reserve the two bytes (probes
    build/tmp/base{,2,3}_probe.py - Assign/Reset/Rewrite/Close/
    Append/Erase/Rename stay at ds:0050h). OTCHLAN's transfers
    used to stay hidden (three Assigns do not count), so its
    pad stood first; the OTCHLAN-RTL WriteLn/io_check
    fingerprints make its WriteLn transfers visible,
    dropping its pad the same way while every offset holds.
    """
    assert "P0050" not in otchlan_text     # pad gone: the OTCHLAN-RTL
    # WriteLn/io_check fingerprints; the measured standard pair
    # (5902h/5A02h) renders implicitly, so no file operand is named.
    assert "WriteLn('" in otchlan_text
    assert "WriteLn(G5A02" not in otchlan_text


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
    data = game_data("OTCHLAN.EXE")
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


def test_file_call_rows(otchlan_bundle):
    """OTCHLAN's local-Text file rows render through the frame model.

    TPD_CODE_PREFIX_06 (main) assigns its local Text from a local
    string and rewrites/closes it (probe FILELOCAL); TPD0D57 binds
    its book file from a value-string parameter and opens it in the
    same shapes. PREFIX_04's pair converts (the threaded
    un-park converts the whole procedure). PREFIX_23's temp
    string evidences through its cross-unit var-string call
    (P52A4 in TPD0D57), so the book file binds it by name.
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert "  Assign(G2D3A, L512);" in main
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
    PREFIX_04's L332 pair (threaded un-park). A computed index
    stages the subtrahend into dx with a post-sub inc run
    (probe IN2/Q), and a `var` dest may share its les with a
    preceding test (probe IN2/R pins les/cmp/jne/push/push):
    the test and the Delete fuse into one if, since either
    half alone recompiles its own les.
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
    assert "if A1[1] = ' ' then Delete(A1, 1, 1);" in main
    assert ("Delete(A1, L532 - Length(L524) + 1, Length(L524));"
            in unit)
    assert "TPDR1BAE + 0C12h" not in main
    assert "TPDR1BAE + 0C12h" not in unit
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
    # The 0x1229-cell Read converted with the tablecell row.
    assert ("  for G104E := 1 to 5 do "
            "ReadLn(L512, G1270[G104E].F0000);") in main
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


def test_str_mixed_arg_call_rows(otchlan_bundle):
    """Concat expressions beside plain args; `{$V-}` recorded.

    PREFIX_22's `P5EBF('zarcie:' + G01B0, 'zarcie::' +
    G01B0, G0142, G0142, L3)` (probe chainargmixed_probe.py
    M1): two threaded chain temps then three plain pushes.
    A3 takes the sized G0142 into an open var slot, so the
    program carries `{$V-}` (probe varstrrelax_probe.py);
    the call banks ws=2 and the E row lands
    (`L74 := 'txkarcz' + L74`).
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert "{$V-}" in main
    assert ("  TPD0D57.P5EBF('zarcie:' + G01B0, "
            "'zarcie::' + G01B0, G0142, G0142, L3);") in main
    assert "  L74 := 'txkarcz' + L74;" in main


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
    # The folded-cell ReadLn converts (probe T464).
    assert ("  for G104E := 1 to 5 do "
            "ReadLn(L512, G1270[G104E].F0000);") in main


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


def test_chain_combine_rows(otchlan_bundle):
    """Word minuends stashed 32-bit render through Integer() (RNDAR G01-G03).

    Game 13ED `.523/.564/.902/.1018` combine a widened Word
    side with a stashed Random expression through the
    piece-wise chain; the source spells the widening
    through Integer() (probe rndw_probe.py W2/W4/W5: the
    cast widens with cwd exactly like the game), and the
    addend stays inside the Random group. The `.902`-form
    drops its redundant `(M - C)` parentheses (left-assoc
    `-` regroups them; probe RNDAR G02).
    """
    text = otchlan_bundle["TPD13ED.PAS"]
    assert "  A18 := Integer(A6) - (Random(20) + 20);" in text
    assert "  A18 := Integer(A6) - (Random(10) + 10);" in text
    assert "  A18 := Integer(A6 - 40) - Random(10);" in text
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
    data = game_data("OTCHLAN.EXE")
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


def test_unit_strings_catalogue_unit_literal_pools(otchlan_segments):
    """Unit literal pools: same detector and confidence split as pre-entry.

    OTCHLAN carries the frameless-residual unit at 1B4Ch plus
    its 1CDDh keyboard table (`a`..`z` as one-byte records, weak
    evidence by design). Reference-backed shorts (a `push cs`
    far-pointer use anchors sub-threshold chains and singles)
    add only anchored records: 17C6 gains `+`/`-`/`tst`,
    0D57 twenty menu/config fragments, 13ED seven.
    Length-0 records (probe E2 in
    probes/py/emptystr_probe.py: a `''` literal operand pools
    `db 0`) anchor the same way: 0D57 and 13ED gain one each
    (their tiling-blocking `00` bytes, both `mov di` loaded).
    """
    from tpdecomp.segments import qualify_segments, unit_strings
    other = game_data("OTCHLAN.EXE")
    tallies = {seg.paragraph: len(unit_strings(other, seg.paragraph))
               for seg in otchlan_segments if seg.kind == "unit"}
    assert tallies == {0xCFB: 15, 0xD57: 193, 0x13ED: 171, 0x17C6: 201,
                       0x1B44: 1, 0x1B4C: 27, 0x1CDD: 48}
    keyboard = unit_strings(other, 0x1CDD)
    assert [bytes(r.text) for r in keyboard[:3]] == [b"a", b"b", b"c"]
    assert all(r.kind == "possible Pascal short string"
               for r in keyboard[:3])


def test_stock_code_identifies_dos_date_block(otchlan_segments):
    """OTCHLAN 1B44h is stock Dos date/time code, placed whole at zero."""
    from tpdecomp.mz import parse_mz
    from tpdecomp.stockunits import match_stock_code, stock_unit_code
    if not stock_unit_code():
        pytest.skip("no toolchains with stock TPUs installed")
    from tpdecomp.segments import qualify_segments
    data = game_data("OTCHLAN.EXE")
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


def test_no_bare_gotos_in_reconstruction(otchlan_text):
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
    into structure through the re-run fusions, so the bare lines
    that remain are the converted lone jumps, 140 in OTCHLAN's
    single-file render (counted anywhere on the line: the default
    `same-line` layout joins a lone jump onto its `if ... then`
    header). The mixed far/near `and` heads (probes MX1/MX2 in
    probes/py/vn_mxchain_probe.py) dissolve nine OTCHLAN rows;
    the near `and`-chain heads dissolve six more into their
    natural wrappers (the transfer regenerates, so the
    standalone goto folds away).
    """
    import re

    def count(text):
        # Count the statement wherever it starts: a same-line
        # body join can attach a lone jump to its `if ... then`
        # header.
        return len(re.findall(r"\bgoto L[0-9A-F]{4};", text))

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
    # The scaled record-field Str row converts the 5B13
    # site, whose new Pascal label turns the trailing
    # loop-exit jump into `goto L5B06` (one back).
    # The scaled record-field Write row converts the two
    # 09EC sites, fusing their counted loops with entry
    # jumps (L0F2D/L0FA3, two back).
    # The Trunc call-arg row converts the 0D57:P66A7 site,
    # fusing its counted loop with an entry jump (L51B0).
    # The Trunc self-op row converts the 7884 loop body,
    # fusing its counted loop with an entry jump (L7884).
    # The case row converts the three compare chains whose
    # arm exits spelled `goto L5AA6` (x4), `goto L6262`
    # (x4) and `goto LAE37` (x2): case owns its exit jmps,
    # so all ten dissolve.
    # The param-goto row converts PREFIX_24's two Boolean
    # dispatch heads (`if not A1 then goto L98AD;`, `if not
    # A2 then goto L9A8D;`; probe PARGOTO in
    # probes/py/parrel_probe.py), two back.
    # The str_eq TABLE carve converts PREFIX_07's two 0B5B
    # sites through TPDLOW's K0000 view, whose repeat loop
    # keeps its entry jump a bare goto (L135A, one back).
    # The word-table store row converts the G3F82 loop body,
    # whose new Pascal label turns the loop-entry jump into
    # `goto L7F5C` (one back).
    # The ifield zero-store row converts the G58CA loop body,
    # whose new Pascal label turns the loop-entry jump into
    # `goto L673B` (one back).
    # The ifield word-if row converts two G46D0 guards, and
    # five loop-entry EB jumps resolve to bare gotos
    # (L50BB/L5426/L5AC0/L5EE4/L663E, five back).
    assert count(otchlan_text) == 98


def test_prefix_24_boolean_param_gotos(otchlan_text):
    """PREFIX_24's Boolean dispatch heads read as param-gotos.

    `cmp byte [bp+N], 0 ; jne-over ; jmp` on the Boolean
    params spells `if not A1/A2 then goto L` (probe PARGOTO
    in probes/py/parrel_probe.py pins je-over plus the
    EB-near/E9-far transfer split).
    """
    assert "  if not A1 then goto L98AD;" in otchlan_text
    assert "  if not A2 then goto L9A8D;" in otchlan_text


def test_no_multi_test_until_in_main(otchlan_text):
    """Multi-test repeat exits have no main-level sites (stage 6).

    Main converts single-test far/bool exits only; the only
    near-form exits anywhere (9 in OTCHLAN main) test an
    unnamed byte with no var model, so they stay bytes too.
    Units keep their own multi-test `until (A) and (B)`
    machinery. The OTCHLAN string `or` exits are the pre-entry
    one at 2FD7h (probes SRP2/SRP3 in
    probes/py/strrepeat_probe.py, see _repeat_or_sites) and
    the PREFIX_24/25 frame pair at 9707h/9CD8h (probe O1 in
    probes/py/streqescape_probe.py). The Char key loop adds
    the frame-local numeric or-exit (probes L1/L2/L3 in
    probes/py/localor_probe.py).
    """
    import re
    multi = [line.strip() for line in otchlan_text.splitlines()
             if re.match(r"^until \(.*\) and ", line.strip())]
    assert multi == []
    # The main procedures render through the unit renderer, so
    # their frame-local exits (L*) convert too.
    untils = [line.strip() for line in otchlan_text.splitlines()
              if re.match(r"^until ", line.strip())
              and not re.match(r"^until L\d+ ", line.strip())]
    assert untils == ["until (G0C36 = 'm') or (G0C36 = 'k');",
                      "until (L1 = 't') or (L1 = 'n');",
                      "until KeyPressed;",
                      "until (L1290 = L778) or (L1290 = L1034);",
                      "until (L1290 = L778) or (L1290 = L1034);",
                      "until G02FA = 5;"]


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
    assert "uses TPD0D57, TPD13ED, Crt, TPDLOW;" in follower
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


def test_window_match_names_patched_crt_procedures(otchlan_analysis):
    """Per-procedure windows name all 20 Crt bodies in patched 1B4C.

    Entry-bounded windows (masked/relocated words wildcarded)
    match every exported procedure; the 6 failing runs are the
    patch spans.
    """
    from tpdecomp.stockunits import (scan_stock_windows,
                                     window_entry_names)
    data = game_data("OTCHLAN.EXE")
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
    data = game_data("OTCHLAN.EXE")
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
    # Eleven since the pushleaf row converts the stashed
    # `Trunc + P66A7(Trunc)` combine whole.
    assert "L1568 := Trunc(G46D0[G58CA[L1566].F0000].F0002 / 2.0) + " \
        "TPD0D57.P66A7(Trunc(G46D0[G58CA[L1566].F0000].F0002 " \
        "/ 2.0));" in main
    assert sum(1 for line in main.splitlines()
               if "P66A7(" in line and ":=" in line) == 11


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
    # stay Integers.
    data = game_data("OTCHLAN.EXE")
    art, split, _, _, pre_relocs = analyse(data)
    items = {off: kind
             for kind, off, _ in _var_items(data, split, pre_relocs)}
    assert items[0x58A8] == "longint"
    assert 0x58AA not in items
    assert items[0x58AC] == "integer"
    assert items[0x5884] == "integer"
    assert items[0x5886] == "integer"
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert main.count("G58A8 := 1000;") == 2
    assert "G58A8 := G58A8 - P66A7(100);" in main
    assert "G1256 := 90;" in main
    assert "G1262 := 1450;" in main
    assert "G58AA :=" not in main and "G1258 :=" not in main
    assert "1310740" not in main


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


def test_cbw_far_ifelse_renders(otchlan_text):
    """Generalized far if/else trigger folds jcc-over heads.

    A jcc-over head renders through consider_else
    (vision vision_cbwelse.md; probes IE6/IE7 in
    probes/py/ifelse_probe.py): the jle-over transfer names
    the else start, the trailing skip over the else is the
    distinguisher, and both arms validate like then-only
    bodies. OTCHLAN's LCB57 LongInt head folds this
    way, dissolving `goto LCBA6` and its label.
    """
    assert "  if G1262 >= 1260 then begin" in otchlan_text.splitlines()
    assert "goto LCBA6" not in otchlan_text


def test_strfar_inversion_renders(otchlan_bundle):
    """Far string guards invert to affirmative ifs.

    The `je +3 ; jmp` taken-first threading (vision
    vision_strfar.md; probe FARSTR in
    probes/py/strfar_probe.py pins it on both toolchains)
    reads `if S = 'lit'`, not the `<>` tail form.
    OTCHLAN gains the spillover fold.
    """
    omain = otchlan_bundle["OTCHLAN.PAS"]
    assert "    if G01B0 = 'le322;' then begin" in omain.splitlines()
    assert "db $E9, $7D, $00" not in omain


def test_otchlan_rtl_writeln_iocheck_variants(otchlan_analysis):
    """OTCHLAN's RTL spells WriteLn/Write-close/io_check with moved words.

    Its System (1BAEh) is a third build variant: identical
    skeletons to stock (text_writeln's `les bx,[bp+6]` plus
    `mov si` plus call; io_check's `cmp [InOutRes],0` plus
    error jump) with relocated words only. All three fingerprint
    at their real offsets with stock pops/framed facts.
    """
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import analyse
    otchlan = game_data("OTCHLAN.EXE")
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
    data = game_data("OTCHLAN.EXE")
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
    data = game_data("OTCHLAN.EXE")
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
    data = game_data("OTCHLAN.EXE")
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
    data = game_data("OTCHLAN.EXE")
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
    data = game_data("OTCHLAN.EXE")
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
    """0004's `+`/`-` dispatch fuses to a local `or` with else.

    Both str_eq sites read 0004's own `[bp-0x502]` (depth
    1282, partitioned as L1282): the `je`-pair plus the far
    transfer reads `if (L1282 = '+') or (L1282 = '-') then`
    with the run literals hoisted in order, and everything
    else pools to BASM. Unmapped depths stay BASM-bound
    (abort, soft-demoted).
    """
    from tpdecomp.disasm import disassemble
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import _verified_code
    from tpdecomp.segments import analyse_unit, unit_strings
    from tpdecomp.unit_reconstruct import _partition_frame_locals
    from tpdecomp.unit_reconstruct import _split_span_shell
    from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes
    data = game_data("OTCHLAN.EXE")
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
    assert shapes.conds == {}
    assert {k: (v[0], v[1]) for k, v in shapes.ors.items()} == {
        0x187: (0x1AE, 0x235)}
    assert shapes.ors[0x187][2] == [
        "  if (L1282 = '+') or (L1282 = '-') then"]
    assert shapes.order == [0, 2]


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
    data = game_data("OTCHLAN.EXE")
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
    data = game_data("OTCHLAN.EXE")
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
    data = game_data("OTCHLAN.EXE")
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
    wrapper = otchlan_bundle["_TPD1BAE.PAS"]
    assert "uses TPDLOW;" in wrapper
    obj = otchlan_bundle["_TPD1BAE.OBJ"]
    assert b"\x03LOW" in obj


def test_otchlan_counted_loops_render_as_for(otchlan_text):
    import re
    # The read loops fuse single-statement once their
    # table-cell bodies lift (probes T464/T465); only the
    # two multi-statement loops keep `begin`.
    assert ("  for G104E := 1 to 210 do "
            "ReadLn(L512, G46D0[G104E].F0006);") in otchlan_text
    assert ("  for G104E := 1 to 210 do "
            "ReadLn(L512, G46D0[G104E].F0000);") in otchlan_text
    assert ("  for G104E := 200 to 210 do "
            "ReadLn(L512, G46D0[G104E].F0002);") in otchlan_text
    assert ("  for G104E := 1 to 5 do "
            "ReadLn(L512, G1270[G104E].F0000);") in otchlan_text
    assert len(re.findall(r"^\s*for G[0-9A-F]{4} := \d+ (?:to|downto) \d+ "
                          r"do begin$", otchlan_text, re.M)) == 2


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
    claims G2F3A and the repeat row fuses both guards (no
    raw 0B5B remains unit-wide: P22FD demoted).
    """
    host = otchlan_bundle["TPD0D57.PAS"]
    assert "G2F3A: string;" in host
    assert host.count("  until G2E3A = G2F3A;") == 2
    assert host.count("call TPDR1BAE + 0B5Bh") == 0


def test_0d57_callres_streq_threads_result(otchlan_bundle):
    """str_eq call-result operands thread direct (vision_streqcallres.md).

    The P4468 sites compare L84 against P6912(A2) with the
    result pointer left on the stack (probes N1/K1 in
    probes/py/callres_probe.py), so the row renders both
    fused guards (no raw 0B5B remains unit-wide: P22FD
    demoted).
    """
    host = otchlan_bundle["TPD0D57.PAS"]
    assert host.count("if (L92 = ';') and (L84 = P6912(A2)) then begin") == 2
    assert host.count("call TPDR1BAE + 0B5Bh") == 0


def test_0d57_charelem_streq_threads_char(otchlan_bundle):
    """str_eq char-element operands thread direct (vision_streqcharelem.md).

    The P6877 site compares A1[L516] against A0 with the
    str_of_char result pointer left on the stack (probes
    C2/C6 in probes/py/charelem_probe.py), so the row renders
    the guard inside the converted for loop (no raw 0B5B
    remains unit-wide: P22FD demoted).
    """
    host = otchlan_bundle["TPD0D57.PAS"]
    assert "if A1[L516] = A0 then begin" in host
    assert "for L516 := 1 to Length(A1) do begin" in host
    assert host.count("call TPDR1BAE + 0B5Bh") == 0


def test_0d57_p22fd_streq_demotes_via_param_goto(otchlan_bundle):
    """P22FD's search loop demotes through the param-goto chain.

    The C1 pair is a plain `if ... = ... then goto`
    (probe E5 in probes/py/whileand_probe.py pins the pair
    as TPC's default if-goto threading; E3 proves while-and
    lowers both tests to single exit jumps, which can never
    pair). The str-pair row commits it once the param-goto
    row (probe PARGOTO in probes/py/parrel_probe.py)
    converts the A0 dispatch exit it targets; the fifth arm
    stays asm (its 0x31CE join is a loop head, unconverted).
    """
    host = otchlan_bundle["TPD0D57.PAS"]
    assert "  if G3048[L782]^.F0000 = A2 then goto L2393;" in host
    assert "  if A0 <> 1 then goto L261D;" in host
    assert "  if A0 <> 2 then goto L2B7E;" in host
    assert "  if A0 <> 3 then goto L2D22;" in host
    assert "  if A0 <> 4 then goto L2F86;" in host
    assert host.count("call TPDR1BAE + 0B5Bh") == 0


def test_0d57_random_self_ops_convert(otchlan_bundle):
    """P47F5/P48F0 accumulate Random(15) into Byte/Integer accs.

    `B := B +/- Random(15)` parks in dx and truncates the
    byte store; `I := I +/- Random(15)` stashes long and
    truncates the word store (probes N1-N4/F1-F4 in
    probes/py/rndnop_probe.py pin both lowerings over
    globals and frame locals, F5/F6 that Word stays
    word-form). The parks and combines keep TPC's
    non-canonical direction, so only Pascal regeneration
    reproduces them. No raw 10C9 remains unit-wide.
    """
    host = otchlan_bundle["TPD0D57.PAS"]
    assert "L258 := L258 + Random(15);" in host
    assert "L258 := L258 - Random(15);" in host
    assert "L1284 := L1284 + Random(15);" in host
    assert "L1284 := L1284 - Random(15);" in host
    assert host.count("call TPDR1BAE + 10C9h") == 0


def test_0d57_breakout_callconds_convert(otchlan_bundle):
    """P3645 call-conditions fold despite the break past the join.

    The 0C13/0FC7 then-bodies end in a forward jump past the
    if-join (a Break out of the enclosing for, conditional at
    0C13 and bare at 0FC7; probes BCT3/BCT4 in
    probes/py/boolcall_probe.py pin the lowering and the `> 0`
    polarity). The boolcall-if row folds the header while the
    crossing jump stays data in the opaque body. No `or al,
    al` remains unit-wide.
    """
    host = otchlan_bundle["TPD0D57.PAS"]
    assert "if TPD13ED.P3645('s', L288) then begin" in host
    assert "if TPD13ED.P3645('s', L1554) then begin" in host
    assert host.count("or al, al") == 0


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
    row renders it with the file and the param. The two
    far-field 0929h sites convert with the farfield row
    (probe FARFLD), leaving no raw 0929h unit-wide.
    """
    host = otchlan_bundle["TPD0D57.PAS"]
    assert "ReadLn(G2B32, A3);" in host
    assert "ReadLn(L514, G3048[L257]^.F0009);" in host
    assert "ReadLn(L514, G3048[L257]^.F0000);" in host
    assert host.count("call TPDR1BAE + 0929h") == 0


def test_13ed_readln_tablecell_byte(otchlan_bundle):
    """ReadLn into a table byte cell parks across (vision_readtablecell.md).

    The P3082 site reads into G31EA[L257].F0001 with the value
    parked in cl across the mul index (probes T1/H1 in
    probes/py/readcell_probe.py), so the row renders it with
    the file and the cell (no raw 0990h remains unit-wide:
    the dx-park shl twin demoted through the overlay below).
    """
    host = otchlan_bundle["TPD13ED.PAS"]
    assert "ReadLn(L514, G31EA[L257].F0001);" in host
    assert host.count("call TPDR1BAE + 0990h") == 0


def test_13ed_indexed_file_io_demotes_via_overlay(otchlan_bundle):
    """Indexed file I/O over aliased bytes reads an overlay (vision_absoverlay.md).

    The P3082 WriteLn/ReadLn loops move integers between L514
    and [L257*2+3732h] (probe T4 in
    probes/py/tablewrite_probe.py pins the write shape, R1 in
    probes/py/absoverlay_probe.py the dx-park read twin).
    Those bytes alias G31EA's record tail and live scalars,
    so the carve truncates the host to [1..39] and the
    overlay declares absolute over the anchor filler (A4
    pins the flat access; N1/A3 pin the address forms
    out). All six helper calls convert.
    """
    host = otchlan_bundle["TPD13ED.PAS"]
    owner = otchlan_bundle["TPD0D57.PAS"]
    assert "G31EA: array[1..39] of T31EA; { ds:31EAh }" in owner
    assert "G3732: array[0..30] of Integer absolute F3732;" in owner
    assert "      WriteLn(L514, G3732[L257]);" in host
    assert "      ReadLn(L514, G3732[L257]);" in host
    assert host.count("call TPDR1BAE + 09ECh") == 0
    assert host.count("call TPDR1BAE + 0840h") == 0
    assert host.count("call TPDR1BAE + 0800h") == 0
    assert host.count("call TPDR1BAE + 0990h") == 0
    assert host.count("call TPDR1BAE + 04F4h") == 0


def test_otchlan_system_demotes_without_demand(otchlan_bundle):
    """The System extraction demotes once nothing references it.

    With no raw call site left, no emitted source names the
    segment-base symbol or qualifies the unit, so the shim
    drops to a doc-only stub and its name leaves every uses
    clause (a provided unit's OBJ relocs never pin: it links
    from its TPU). TPC's stock System takes the link slot.
    """
    import re
    bundle = otchlan_bundle
    assert "TPD1BAE.PAS" not in bundle
    assert "TPD1BAE.OBJ" not in bundle
    stub = bundle["_TPD1BAE.PAS"]
    assert ("{ documentation only: System unit equivalent, "
            "never linked }") in stub
    assert ("uses Crt, Dos, TPD0D57, TPD13ED, TPD17C6, TPD0CFB, "
            "TPDLOW;") in bundle["OTCHLAN.PAS"]
    for filename, contents in bundle.items():
        if not filename.endswith(".PAS") \
                or filename == "_TPD1BAE.PAS":
            continue
        for line in contents.splitlines():
            if line.startswith("uses ") and re.search(
                    r"(?<![\w_])TPD1BAE(?![\w])", line):
                raise AssertionError((filename, line))


def test_cracked_bundle_stays_dos_83_linkable(cracked_bundle):
    """The cracked input's long name still emits a linkable bundle.

    OTCHLAN.CRACKED.EXE sanitizes to a 14-character stem,
    which TPC under DOS cannot open (Error 15), so the
    main program truncates to OTCHLAN_.PAS with a matching
    header and every emitted PAS key fits 8.3.
    """
    import re
    bundle = cracked_bundle
    assert "OTCHLAN_.PAS" in bundle
    assert "program Otchlan_;" in bundle["OTCHLAN_.PAS"]
    for filename in bundle:
        if filename.endswith((".PAS", ".OBJ", ".TPU")):
            stem, dot, ext = filename.partition(".")
            assert dot and len(stem) <= 8, filename
            assert re.fullmatch(r"[A-Za-z0-9_]+", stem), filename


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


def test_copy_length_index_compare_breaks(otchlan_bundle):
    """A Copy length indexing an element compare breaks out by goto.

    Game 17C6:P0004 tests `L770[Length(Copy(A0, 1, L257))]`
    against `';'` (probes C1/C2/C3 in
    probes/py/copyexpr_probe.py pin the function-form Copy
    with its popped result pointer, the di-loaded index,
    and the direct imm8 compare): the jne-over-jmp pair
    spells if-then-goto, and the Break-out reads as its
    goto - same bytes. The consumed jne's loop-end label
    drops as dead.
    """
    text = otchlan_bundle["TPD17C6.PAS"]
    assert ("    if L770[Length(Copy(A0, 1, L257))] = ';' then goto L00BB;"
            in text)
    assert "L00B1:" not in text


def test_char_arg_call_with_kind_votes(otchlan_bundle):
    """A Char-coerced call lands once kinds agree (game 0D57:P55CA).

    The main passes `G00DC[1]` (Char coerced through a
    str_of_char temp, probes OFC1/OFC2 in
    probes/py/str0b86_probe.py) plus two `var` actuals to
    P55CA: the default-ShortInt B0C08 flips to the
    slot's Byte, while the measured-Integer G0C12 flips
    the default-Word slot to Integer instead (probe
    varsign_probe.py S1..S4: TPC enforces exact type
    identity, so each call site proves one side; probe
    slotread_probe.py W1 gates the slot flip on an
    unsigned-read-free body).
    """
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert ("TPD0D57.P55CA(G00DC[1], B0C08, G0C12);" in text)
    assert ("if G0302 = 0 then "
            "TPD0D57.P55CA(G00DC[1], B0C08, G0C12);" in text)
    unit = otchlan_bundle["TPD0D57.PAS"]
    assert ("procedure P55CA(A0: string; var A1: Byte; "
            "var A2: Integer);" in unit)
    assert "B0C08: Byte; { ds:0C08h }" in unit
    assert "G0C12: Integer; { ds:0C12h }" in unit


def test_readln_char_local(otchlan_bundle):
    """A ReadLn into a Char local (game PREFIX_0C key loop).

    The text_read_char store at [bp-1] proves a Char local
    (probes RC5/RC6 in probes/py/readchar_probe.py: a Byte
    destination reads a number through a wider core), the
    frame partition declares it, and the repeat exit spells
    the or-chain over character literals (probe RC7, numeric
    twins L1/L2/L3 in probes/py/localor_probe.py; the
    single-arm case after the loop stays BASM).
    """
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert "  L1: Char;" in text
    assert "    ReadLn(L1);" in text
    assert "  until (L1 = 't') or (L1 = 'n');" in text


def test_case_dispatches_render(otchlan_bundle):
    """Case statements over loads and a Trunc selector.

    The selector evaluates once into ax/al and each arm
    tests `cmp reg, imm ; jne` (probes C1..C5 in
    probes/py/case_probe.py); arm bodies convert through
    the regular rows and the compiler's exit jmps belong
    to the shape, never to a Pascal goto. Sites: the
    Trunc health ladder in 17C6, the G0302 quest dispatch
    with an else arm, and the Char key loop's single arm.
    """
    unit = otchlan_bundle["TPD17C6.PAS"]
    assert ("case Trunc(10 * G46D0[L513].F0000 / "
            "(20 * G46D0[L513].F0002)) of" in unit)
    assert "10: begin" in unit
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert "case G0302 of" in text
    assert "else WriteLn('kicha');" in text
    assert "'t': B37B0 := 1;" in text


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
    The 0D57 error paths render, and the main-body site renders
    through the body halt row (the pre-entry twin splices).
    """
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import analyse
    data = game_data("OTCHLAN.EXE")
    _, _, system_seg, _, _ = analyse(data)
    mz = parse_mz(data)
    bounds = dict(mz.relocation_segment_ranges())
    found = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    assert found[0x116].name == "halt"
    main = otchlan_bundle["OTCHLAN.PAS"]
    host = otchlan_bundle["TPD0D57.PAS"]
    assert main.count("Halt;") == 2
    assert host.count("Halt;") == 2
    assert "TPDR1BAE + 0116h" not in main
    assert "TPDR1BAE + 0116h" not in host


def test_upcase_helper_and_sites(otchlan_bundle):
    """System block 44 is UpCase, and global/frame sites convert.

    The fingerprint holds the whole 16-byte body (no relocated word;
    probe probes/py/upcase_probe.py, the same bytes in a 7.01 link and
    the game's System). TPC gives a Char, a string index and a cast
    byte the same `mov al, X ; push ax ; call UpCase ; mov X, al`
    (UC1..UC5), so the OTCHLAN ShortInt cells render through casts
    and a frame byte inside a named string renders as its element.
    A variable index evaluates twice with the result stashed in dl
    (UC6/UC7); the race-answer loop fuses over a single-byte limit
    temp at the frame bottom (sub sp,4, limit at [bp-4]), and the
    main block's name-answer site converts through the main row.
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
    assert ("for L3 := 1 to Length(G0C2A) do "
            "G0C2A[L3] := UpCase(G0C2A[L3]);" in text)
    assert "G0C38[1] := UpCase(G0C38[1]);" in text
    assert "TPDR1BAE + 12CAh" not in text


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


def test_main_framepair_streq_converts_loop(otchlan_bundle):
    """Frame-frame str_eq converts its loop (vision_streqframepair.md).

    PREFIX_22's 0x9100 site compares L74 against the
    var-param-filled L146 (probes V1/P2 in
    probes/py/strframepair_probe.py), so the rows render the
    fill call and the repeat (no raw 0B5B remains main-wide:
    PREFIX_07 demoted below).
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert "  L146: string[71];" in main
    assert "  TPD0D57.P47F5(True, G01B0 + 'zarcie', L146);" in main
    assert "  until L74 = L146;" in main
    assert main.count("call TPDR1BAE + 0B5Bh") == 0


def test_main_prefix07_streq_demotes_via_kview(otchlan_bundle):
    """PREFIX_07's str_eq sites read the K0000 view (vision_streqdstable.md).

    The base-0 TABLE is both the str_eq source pool and
    TPDLOW's K0000 head; no G declaration can exist below
    the var block, so the rows spell it through the linked
    K view (probe T2 in probes/py/strdstable_probe.py).
    """
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert "procedure TPD_CODE_PREFIX_07(A0: string; A1: string;" in main
    assert "    if A0 = TPDLOW.Low.K0000[L769] then begin" in main
    assert "    if A1 = TPDLOW.Low.K0000[L769] then begin" in main
    assert "G0000" not in main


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


@pytest.mark.slow
@pytest.mark.extra
def test_parked_wrappers_carry_audit_reconstruction(
        otchlan_census_bundle):
    """The demand units compile; none stays OBJ-backed.

    13ED (15/15) compiles: its host edge rides the
    implementation section, so the pair builds (probe
    probes/py/hostcycle_probe.py). 0D57 (49/49) and 17C6
    (11/11) compile too: the guests' byte accesses name
    cells in the host's record, and the low string tables
    come from the shared low unit (TPDLOW) instead of a
    local absolute view.
    """
    bundle, census = otchlan_census_bundle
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


@pytest.mark.slow
@pytest.mark.extra
def test_bundle_resolves_p_calls(otchlan_bundle):
    """End-to-end P-call resolution through the bundle driver.

    396E's `P30E2` sites resolve into piece calls (see
    test_splice_resolves_p_calls_into_tpd_piece_calls): no
    `P30E2(` reference survives. 30E2's span is spliced whole
    (PREFIX_0D), so its six callers name the Boolean procedure
    directly and no `+ 31h` offset survives. Slow: full
    reconstruct_bundle without linking.
    """
    bundle = otchlan_bundle
    text = bundle["OTCHLAN.PAS"]
    text = text.decode("latin1") if isinstance(text, bytes) else text
    assert "P30E2(" not in text
    assert not re.findall(
        r"call TPD_CODE_PREFIX_[0-9A-F]{2} \+ 31h", text)
    assert "procedure TPD_CODE_PREFIX_0D(A0: Boolean);" in text
    assert len(re.findall(r"TPD_CODE_PREFIX_0D\(", text)) >= 6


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
    data = game_data("OTCHLAN.EXE")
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
    data = game_data("OTCHLAN.EXE")
    art, split, _, _, _ = analyse(data)
    layouts = sweep_pointer_fields(data, [0xD57], list(split.body))
    assert layouts[0x304C] == {0: ("string", 8), 9: ("string", 28)}
    assert layouts[0x3050] == {0: ("string", 8), 9: ("string", 28)}
    caps = sweep_string_capacities(data, [0xD57], list(split.body))
    assert caps[0x16E2] == 100
    assert caps[0x174A] == 100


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
    data = game_data("OTCHLAN.EXE")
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
    data = game_data("OTCHLAN.EXE")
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
    data = game_data("OTCHLAN.EXE")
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


def test_partition_fit_sized_string():
    """Exact-fit sized strings between placed neighbors.

    String-kind evidence with no maxlen site and no room
    for an open string still names a sized local when the
    placed neighbors pin its extent (game 17C6:P273F
    carries string[90] at depth 1638 between a Byte and a
    Word local; the capacity enters no statement spelling,
    so layout is the evidence). A scalar in the window is
    a bound, never evicted.
    """
    from tpdecomp.unit_reconstruct import _partition_frame_locals
    # Depth 260 sits above the shallow-string floor, and a
    # Word access inside its would-be open region vetoes
    # the open candidacy; only exact fit can name it.
    body = disassemble(bytes.fromhex(
        "8b86f8fe"    # mov ax, [bp-108h]  (Word bound above)
        "8b8606ff"    # mov ax, [bp-0FAh]  (Word bound below)
        "8dbefcfe"),  # lea di, [bp-104h]  (string use)
        0, set())
    got = _partition_frame_locals(body, 0x108, 0,
                                   op_depths={0x104})
    assert got is not None
    decls, locals_map = got
    assert ("L260", "string[9]", 10) in decls
    assert locals_map[0x104] == ("L260", "string")
    assert locals_map[0xFA][1] == "word"
    assert locals_map[0x108][1] == "word"
    # Without the evidence the window stays pad.
    decls2, _ = _partition_frame_locals(body, 0x108, 0)
    assert ("L260", "string[9]", 10) not in decls2


def test_fit_string_writeln(otchlan_bundle):
    """WriteLn over an exact-fit frame string (game 17C6:P273F).

    The monster-name buffer has string evidence (a var
    actual to P1F34 and a WriteLn source) but no maxlen
    site and no room for an open string between its Byte
    and Word neighbors: the partition declares the exact
    fit, and both statements render.
    """
    unit = otchlan_bundle["TPD17C6.PAS"]
    assert "  L1638: string[90];" in unit
    assert "TPD0D57.P1F34(G457B[L514 - 200], 8, 2, L1638);" in unit
    assert "    WriteLn(L1638);" in unit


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
    data = game_data("OTCHLAN.EXE")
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


@pytest.mark.slow
@pytest.mark.extra
def test_standard_pair_drops_even_when_the_crt_opens_it(
        otchlan_bundle):
    """The runtime's Input/Output pair leaves the record.

    OTCHLAN's Crt init opens both cells through unchecked cores,
    and the application's Read/Write statements push them as file
    operands. They are the System's own Input/Output (the stock
    var symbols put the pair one Text stride apart), so the
    measured pair drops from the declarations and the calls render
    implicitly: 13ED carries no Text declaration and its WriteLn
    names no file.
    """
    from tpdecomp.reconstruct import STANDARD_FILES
    bundle = otchlan_bundle
    assert STANDARD_FILES == {0x5902, 0x5A02}
    src = bundle["TPD13ED.PAS"]
    assert "  G5902: Text;" not in src.splitlines()
    assert "  G5A02: Text;" not in src.splitlines()
    assert "WriteLn(G5A02" not in src
    assert "WriteLn('Nie starcza ci many.');" in src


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
    data = game_data("OTCHLAN.EXE")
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
    data = game_data("OTCHLAN.EXE")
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
    a layout instead of guessing shapes. The word fields
    widen sign-extended (`cwd`) at every load, so both
    layouts declare Integer (see _word_anchor_kind; the
    pre-entry scopes carry the deciding votes, like the
    bundle sweep).
    """
    from tpdecomp.reconstruct import analyse
    from tpdecomp.unit_reconstruct import (sweep_data_tables,
                                           sweep_record_tables)
    data = game_data("OTCHLAN.EXE")
    art, split, _, _, main_relocs = analyse(data)
    tables = sweep_data_tables(data, [0x17C6], list(split.body))
    assert tables[0x457B] == (11, 31, "string", 30)
    # The main's 0x1229 table takes its own loop's bound (5), not
    # the unrelated G00DA maximum of 40 (see _loop_bound_after).
    assert tables[0x1229] == (6, 71, "string", 70)
    records = sweep_record_tables(data, [0x17C6], list(split.body),
                                  tables, split.pre_entry,
                                  main_relocs)
    assert 0x46C1 not in records
    assert records == {
        0x58CA: (9, 4, ((0, "integer", None), (2, "integer", None))),
        0x46D0: (210, 15, ((0, "integer", None), (2, "integer", None),
                           (4, "integer", None), (6, "string", 8))),
        # The main's 0x1229 folded string table (G00DA, bound 5)
        # shifts to its actual base 0x1270 and declares as a
        # one-field record array (see the folded-string rule).
        0x1270: (5, 71, ((0, "string", 70),)),
        # A pre-entry-only string pair at 0x2D6 (the bundle
        # sweep carries it too; other units' scopes add
        # 0x16E2 and 0x31EA there).
        0x2D6: (21, 112, ((0, "string", 10),
                          (11, "string", 100)))}


def test_str_num_call_matches_game_sites():
    """Game Str sites match (17C6 15D4 word-local, 2F8B xor-byte,
    main 7A5F cbw-byte)."""
    from tpdecomp.disasm import disassemble, str_num_call
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import main_segment, parse_mz
    from tpdecomp.reconstruct import analyse
    from tpdecomp.segments import analyse_unit
    data = game_data("OTCHLAN.EXE")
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
    lo, hi = main_segment(mz)
    main = bytes(mz.image[lo:hi])
    insns = disassemble(main[0x7A40:0x7A80], 0x7A40, set())
    at = {i.addr: n for n, i in enumerate(insns)}
    got = str_num_call(insns, at[0x7A5F], helpers)
    assert got is not None
    assert got[0] == ("mem", True, "local", 2, 1)
    assert got[1] == ("lea", 22) and got[2] == 9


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
    data = game_data("OTCHLAN.EXE")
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
    data = game_data("OTCHLAN.EXE")
    from tpdecomp.disasm import disassemble
    from tpdecomp.reconstruct import analyse
    _, split, _, _, pre = analyse(data)
    insns = list(disassemble(split.pre_entry[0x4E2:0x921], 0x4E2, pre))
    at = {i.addr: n for n, i in enumerate(insns)}
    assert frame_array_arm(insns, at[0x5BD]) == (0x6AF, 81, ("local", 2), 6)
    assert frame_array_arm(insns, at[0x74F]) == (0x69B, 9, ("local", 4), 6)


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
    data = game_data("OTCHLAN.EXE")
    from tpdecomp.reconstruct import analyse
    art, split, _, _, _ = analyse(data)
    caps = sweep_string_capacities(data, [0xD57], list(split.body))
    assert caps.get(0x2E3A) == 0xFF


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
    data = game_data("OTCHLAN.EXE")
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


def test_callarg_depths_evidence_strings():
    """Call-argument depths evidence strings (game 0D57:5CAA).

    A `lea` far arm of a parsed call evidences a string
    local at its depth; global and constant arms stay out,
    and unparseable sequences contribute nothing.
    """
    from tpdecomp.segments import analyse_unit
    from tpdecomp.unit_reconstruct import sweep_callarg_strings
    data = game_data("OTCHLAN.EXE")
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


@pytest.mark.slow
@pytest.mark.extra
def test_p66a7_declares_word_function(otchlan_census_bundle):
    """OTCHLAN 0D57:66A7 declares `function P66A7(A0: Word): Word`.

    Structural signature: one Word param (retf 2), AX loaded
    from a computed local at teardown, callers using AX as a
    Word value. The declaration and the unit-side callee
    result row render `W := P66A7(N) + C` (probe SIGCALL in
    probes/py/sigcall_probe.py). Full bundle build (census
    mode skips param recovery).
    """
    bundle, census = otchlan_census_bundle
    assert "function P66A7(A0: Word): Word;" in \
        bundle["TPD0D57.PAS"]
    assert "G31DC := P66A7(7) + 80;" in \
        bundle["TPD0D57.PAS"]


@pytest.mark.slow
@pytest.mark.extra
def test_unit_string_chain_game_sites(otchlan_census_bundle):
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
    bundle, census = otchlan_census_bundle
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
    # 13ED's record table carves 40 cells 1-based at ds:31EA (the
    # code's own element numbering), truncated to [1..39] under the
    # 0x3732 overlay anchor (vision_absoverlay.md); indexed arms use
    # the index unchanged.
    assert "G31EA: array[1..39] of T31EA;" in bundle["TPD0D57.PAS"]
    assert "G31EA[L257].F0002" in bundle["TPD13ED.PAS"]
    assert "G31EA[L259].F0002" in bundle["TPD13ED.PAS"]
    assert ("G31EA[1].F0002 := 'miecze';"
            in bundle["TPD13ED.PAS"])
    assert "G31EA[L1].F0001" in bundle["TPD13ED.PAS"]


@pytest.mark.slow
@pytest.mark.extra
def test_55ca_pointer_table_and_far_params(
        otchlan_census_bundle):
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
    from tpdecomp.unit_reconstruct import sweep_data_tables
    data = game_data("OTCHLAN.EXE")
    bundle, census = otchlan_census_bundle
    text = bundle["TPD0D57.PAS"]
    host = bundle["TPD0D57.PAS"]
    assert "G3048: array[0..100] of ^T304C;" in host
    assert "T304C = record" in host
    # Integer per the kind-vote flip (see
    # test_char_arg_call_with_kind_votes): the measured-Integer
    # actual forces the default-Word slot, never the reverse.
    assert "procedure P55CA(A0: string; var A1: Byte; " \
        "var A2: Integer);" in text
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


@pytest.mark.slow
@pytest.mark.extra
def test_boolean_call_condition_game_sites(
        otchlan_census_bundle):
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
    bundle, census = otchlan_census_bundle
    text = bundle["TPD17C6.PAS"]
    assert "Partial reconstruction" not in text
    assert ("if TPD13ED.P3645('a', "
            "G457B[L514 - 200]) then begin" in text)
    assert ("if not TPD13ED.P3645('w', L768) then begin"
            in text)


@pytest.mark.slow
@pytest.mark.extra
def test_folded_record_table_game_site(otchlan_census_bundle):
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
    bundle, census = otchlan_census_bundle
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
@pytest.mark.extra
def test_unit_1ad0_expression_chain_game_site(
        otchlan_census_bundle):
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
    bundle, census = otchlan_census_bundle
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


def test_word_refinement_declares_index():
    """Refined words declare index variables (game 0D57:0x31E4).

    Unit-evidenced words survive the scrub and carve
    exact cells from covering filler, so the host
    declares the shared index; init-only stores never
    evidence. A computed store (`W := W -/+ 1`) evidences
    its cell the same way (game 17C6:0x586E, read only
    through self-inc/dec and a Str widening).
    """
    from tpdecomp.reconstruct import analyse, _var_items
    from tpdecomp.unit_reconstruct import (
        refine_global_items, scrub_var_evidence, unit_var_evidence)
    data = game_data("OTCHLAN.EXE")
    art, split, _, _, pre = analyse(data)
    items = _var_items(data, split, pre)
    merged = {}
    for para in (0xD57, 0x13ED, 0x17C6):
        for off, kind in (unit_var_evidence(data, para) or {}).items():
            if kind == "integer" or off not in merged:
                merged[off] = kind
    assert merged.get(0x31E4) == "word"
    assert merged.get(0x1747) == "word"
    assert merged.get(0x586E) == "word"
    clean = scrub_var_evidence(items, merged)
    assert clean.get(0x31E4) == "word"
    assert clean.get(0x586E) == "word"
    assert 0x1747 not in clean
    refined = refine_global_items(items, clean)
    assert refined is not None
    assert ("word", 0x31E4, 2) in refined
    assert ("word", 0x586A, 2) in refined
    assert ("word", 0x586E, 2) in refined


@pytest.mark.slow
@pytest.mark.extra
def test_word_refinement_declares_shared(otchlan_census_bundle):
    """Generic word evidence declares shared Integer cells once.

    The shared index and counters carry only the generic
    2-byte shape (stores/copies); no airtight unsigned use
    forces Word, so the host declares Integers (guests
    qualify); the decl, not any single row, is the slice's
    contract - parked bodies keep pooling where their other
    gates fail. The host is 0D57: the guests' byte accesses
    name cells it owns, so it hosts the shared record.
    """
    bundle, census = otchlan_census_bundle
    src = bundle["TPD0D57.PAS"]
    assert "  G31E4: Integer;" in src
    assert "  G586A: Integer;" in src
    assert "  G586C: Integer;" in src


def test_unit_reachability_marks_otchlan_frameless_code_candidates():
    """The matching OTCHLAN residual also separates code from candidates."""
    from tpdecomp.segments import unit_reachability, unit_routines, unit_strings
    data = game_data("OTCHLAN.EXE")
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
    data = game_data("OTCHLAN.EXE")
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


def test_real_wrapper_fingerprints_pin_otchlan_offsets():
    """The six block-34 wrappers land at their measured offsets."""
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    data = game_data("OTCHLAN.EXE")
    mz = parse_mz(data)
    bounds = dict(mz.relocation_segment_ranges())
    shapes = shape_offsets(mz.image[0x1BAE * 16:bounds[0x1BAE] * 16])
    found = {shape.name: off for off, shape in shapes.items()
             if shape.name in ("real_mul", "real_div", "int_to_real",
                               "real_trunc", "real_add", "real_sub")}
    assert found == {"real_mul": 0x108F, "real_div": 0x1095,
                     "int_to_real": 0x10A3, "real_trunc": 0x10A7,
                     "real_add": 0x1083, "real_sub": 0x107D}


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
    game = parse_mz(game_data("OTCHLAN.EXE"))
    start = 0x1B4C * 16 + patch.base
    code = bytes(game.image[start:start + block.size])
    fields = set()
    for reloc in block.relocs:
        fields.update((reloc.offset, reloc.offset + 1))
    assert [pos for pos in range(block.size)
            if pos not in fields and block.code[pos] != code[pos]] == []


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
    data = game_data("OTCHLAN.EXE")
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


def test_bare_piece_calls_render_pascal(otchlan_bundle):
    """Bare near calls to earlier pieces render as Pascal statements.

    The caller-side near-call row's bare arm (probe PC1 in
    probes/py/piececall_probe.py): the nine argumentless
    main-body calls convert (the 1800 triple drops its
    emptied block; 2566/2889/3302/4065/4936/4976 split
    theirs; 05/10 keep one pre-existing Pascal call
    each and 1E five), while the remaining argument-push
    sites (14) stay BASM (17/1F/26 convert, pinned below).
    """
    text = otchlan_bundle["OTCHLAN.PAS"]
    bare = {"04": 3, "05": 2, "10": 2, "13": 2, "1E": 6, "22": 1}
    for marker, count in bare.items():
        assert sum(1 for line in text.splitlines()
                   if line.strip() == f"TPD_CODE_PREFIX_{marker};") \
            == count
        assert f"call TPD_CODE_PREFIX_{marker}" not in text
    assert "call TPD_CODE_PREFIX_14" in text


def test_piece_call_args_render(otchlan_bundle):
    """Caller-side argument runs render against callee headers.

    The near-call row's args arm: Byte actuals spell through
    `Byte()` over word/integer cells (probes PCA1/PCA1C; the
    5263 site splits its run and its orphaned jbe falls back
    to data), the self-recursive string call renames past
    the splice (probe PC1S), the main body's global
    far-pointer runs convert (probe PCA2), and temp-depth
    addresses name their value-string parameter (probe
    PCA3B). PREFIX_14 stays BASM (its sites push 6 bytes
    against `ret 8`).
    """
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert text.count("TPD_CODE_PREFIX_17(Byte(G587C));") == 2
    assert text.count("TPD_CODE_PREFIX_17(Byte(L2906));") == 1
    assert "call TPD_CODE_PREFIX_17" not in text
    assert text.count("TPD_CODE_PREFIX_26(L1536);") == 1
    assert text.count("TPD_CODE_PREFIX_26(G027C);") == 2
    assert "call TPD_CODE_PREFIX_26" not in text
    assert "TPD0D57.P22FD(L2817, G0142, G01B0, G0216);" in text
    assert text.count("TPD_CODE_PREFIX_1F(A0, A0);") == 2
    assert "call TPD_CODE_PREFIX_1F" not in text
    assert "TPD0D57.P4FA1(A0, False);" in text
    assert "TPD13ED.P3082(A0, False);" in text
    assert "TPD0D57.P5EBF('wsp:', 'wsp::', A0, A0, L257);" in text
    assert "TPD13ED.P3466(A0, B030D, B030C);" in text
    assert text.count("call TPD_CODE_PREFIX_14") == 2


def test_word_table_shapes_convert(otchlan_bundle):
    """13ED word-table residuals render through the layout.

    The zero-fill store, the indexed store, the RMW read,
    sub-store, and zeroing convert (probes
    STORE1/ZERO1/RMW1/IFBREAK1/GOTO1/WHILE1/IFNEST1); the
    short-if and-fuses with the byte-table guard (pinned
    in test_byte_table_shapes_convert) and the
    jne-over-jmp guard stays BASM (TPC would shorten its
    nest (probe IFNEST1)). A main-program table store
    converts as a bonus.
    """
    text = otchlan_bundle["TPD13ED.PAS"]
    assert text.count("G3732[L257] := 0;") == 1
    assert text.count("G3732[L1538] := L1540;") == 1
    assert text.count("L4 := G3732[L2];") == 1
    assert text.count("G3732[L2] := G3732[L2] - A0;") == 1
    assert text.count("G3732[L2] := 0;") == 1
    assert text.count("cmp word ptr [di + 3732h], 0") == 1
    main = otchlan_bundle["OTCHLAN.PAS"]
    assert main.count("G3F82[L2] := L2;") == 1


def test_lone_inc_spells_inc_call(otchlan_bundle):
    """Lone mem inc/dec on named cells spells Inc()/Dec().

    The zerofill head increment converts ahead of its label
    while the store it feeds converts through the table
    layout; a global-cell increment converts bare (probe
    ARTOP/ARTOPB, vision_incdec.md).
    """
    text = otchlan_bundle["TPD13ED.PAS"]
    assert ("    Inc(L257);\n    L0499:\n"
            "    G3732[L257] := 0;") in text
    assert "Inc(G31E4);" in otchlan_bundle["TPD0D57.PAS"]


def test_word_self_arith_spells_self_add(otchlan_bundle):
    """Frame load/inc/store on named words spells V := V +/- 1.

    Adjacent counter bumps convert in place (locals and the
    A1 value param alike); the direction-key ifs collapse to
    one-liners (probes ARTOP/ARTOPL, vision_wordselfarith.md).
    """
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert ("    L78 := L78 + 1;\n    L90 := L90 + 1;\n") in text
    assert "  if A0 = 'e' then L260 := L260 + 1;" in text
    assert "      A1 := A1 + 1;" in otchlan_bundle["TPD0D57.PAS"]


def test_word_zero_local_spells_zero(otchlan_bundle):
    """Frame xor-zero stores spell V := 0 (probe ARTOPL)."""
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert ("  L90 := 0;\n  L20 := Copy(G01B0, 1, 1);\n") in text
    assert ("  L1038 := 0;\n  Val(A0, L1038, G2D38);\n") \
        in otchlan_bundle["TPD0D57.PAS"]


def test_word_const_frame_spells_const(otchlan_bundle):
    """Frame word const stores spell V := C (probe ARTOPL)."""
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert ("  L292 := 200;\n  goto L0FA3;\n") in text


def test_byte_widen_spells_widen(otchlan_bundle):
    """Byte-to-word widening spells W := B (probe ARTOPL)."""
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert ("  L7 := 0;\n  G58CA[1].F0000 := A0;\n") in text
    assert ("      WriteLn(L2596, ' rzuca sie na Ciebie!!!');\n"
            "      G587C := L1281;\n") in otchlan_bundle["TPD17C6.PAS"]


def test_word_copy_frame_spells_copy(otchlan_bundle):
    """Frame word copies spell D := S (probe ARTOPL matrix)."""
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert text.count("  L258 := G02FA;\n  L260 := G02FC;\n"
                     "  L262 := G02FE;\n  L264 := G0300;\n") == 2
    assert ("    G02FA := L2828;\n    G02FC := L2830;\n"
            "    G02FE := L2832;\n    G0300 := L2834;\n") in text
    unit = otchlan_bundle["TPD17C6.PAS"]
    assert "  L1640 := L518;\n" in unit
    assert unit.count("      G587C := L514;\n") == 2
    assert "  goto L290B;\n" in unit


def test_ifield_zero_store_spells_zero(otchlan_bundle):
    """Scaled record-field zero stores spell T[i].F := 0 (T581/T582)."""
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert ("  G58CA[L1567].F0002 := 0;\n"
            "  G58CA[L1566].F0000 := 0;\n"
            "  G58CA[L1567].F0000 := 0;\n"
            "  G58CA[L1566].F0002 := 0;\n") in text
    assert text.count("G58CA[L1566].F0000 := 0;") == 5
    assert text.count("G58CA[L1566].F0002 := 0;") == 4
    unit = otchlan_bundle["TPD17C6.PAS"]
    assert "  G46D0[L257 + 200].F0002 := 0;\n" in unit
    assert "  G46D0[L257 + 200].F0000 := 0;\n" in unit
    assert "    G46D0[L1].F0004 := 0;\n" in unit
    assert "  G58CA[L1].F0002 := 0;\n" in unit


def test_ifield_word_if_spells_if(otchlan_bundle):
    """Scaled record-field word compares spell ifs (T581/T582)."""
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert ("  if G46D0[A0].F0004 <> 0 then begin\n"
            "    L520 := '';\n"
            "    Str(G46D0[A0].F0004, L2094);\n"
            "  end;\n") in text
    assert ("  if G46D0[A0].F0004 <> 0 then "
            "TPD0D57.P595B(L264, G01B0);\n") in text
    assert "  goto L36FC;\n" in otchlan_bundle["TPD17C6.PAS"]


def test_ifield_word_read_spells_read(otchlan_bundle):
    """Scaled record-field reads spell W := T[i].F (T581/T582)."""
    text = otchlan_bundle["OTCHLAN.PAS"]
    assert "  L1554 := G46D0[A0].F0002;\n" in text
    assert "  L1564 := G46D0[A0].F0000;\n" in text


def test_byte_table_adjust_spells_adjust(otchlan_bundle):
    """Byte tables take single-add counters T[C + K] (BTCA battery)."""
    unit = otchlan_bundle["TPD17C6.PAS"]
    assert "    G37AD[L1 + 1000] := 0;\n" in unit
    assert "    G37AD[L1 + 1000] := 1;\n" in unit
    assert unit.count("    if (G37AD[L770 + 1000] <> 0) and "
                     "(not TPD13ED.P3645('w', L768)) then begin\n") == 3
    assert ("  if (G46D0[L513].F0006 = A1) and "
            "(G37AD[L513 + 1000] <> 0) then begin\n") in unit
    text = otchlan_bundle["TPD0D57.PAS"]
    assert ("  if (G46D0[L1546].F0006 = A4) and "
            "(G37AD[L1546 + 1000] <> 0) and "
            "(TPD13ED.P3645('s', L1536)) then begin\n") in text


def test_ifield_byte_field_spells_byte(otchlan_bundle):
    """Scaled record byte fields spell compares/stores (T583/T584)."""
    text = otchlan_bundle["TPD13ED.PAS"]
    assert "    if G31EA[L259].F0001 > 100 then begin\n" in text
    assert ("    if (G31EA[L259].F0001 < 100) and (L261 = 1) "
            "then begin\n") in text
    assert "    if G31EA[L516].F0001 >= 75 then goto L33F0;\n" in text
    assert "    G31EA[L257].F0001 := 1;\n" in text
    assert "    G31EA[L1].F0021 := 0;\n" in text


def test_byte_table_shapes_convert(otchlan_bundle):
    """37ADh byte-table residuals render through the union layout.

    The scalar-host overlay carve declares the table
    absolute over its anchor filler while the overlapped
    ShortInt flags keep their decls; stores, short-ifs,
    and and-fused guards convert (probes BYTE1). The one
    exit-jump to unconverted bytes stays BASM.
    """
    text = otchlan_bundle["TPD13ED.PAS"]
    assert text.count("G37AD[L1538] := 1;") == 1
    assert text.count("G37AD[L1544] := 0;") == 1
    assert text.count("G37AD[L1538] := 0;") == 1
    assert text.count("if (A0) and (G37AD[L1538] = 0) then begin") == 1
    assert text.count("if G37AD[L1544] <> 0 then begin") == 1
    assert text.count("if (not A0) and (G37AD[L1538] <> 0) then begin") \
        == 1
    assert text.count("if (G3732[L2] < 0) and (G37AD[L2] <> 0) then "
                      "begin") == 1
    assert text.count("cmp byte ptr [di + 37ADh], 0") == 1
    data = otchlan_bundle["TPD0D57.PAS"]
    assert data.count("G37AD: array[0..60] of Byte absolute F37AD;") \
        == 1
    assert data.count("B37AE: ShortInt;") == 1
