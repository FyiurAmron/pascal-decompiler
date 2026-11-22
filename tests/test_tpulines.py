"""TPU line-table decoder and break-recovery segmentation (see tpulines)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from helpers import corpus
from tpdecomp.disasm import Insn
from tpdecomp.reconstruct import _Line
from tpdecomp.tpulines import ProcLines, decode_line_table, reflow_body


def _stmt(text, nbytes):
    return _Line(text, stmt=True, nbytes=nbytes)


def _struct(text):
    return _Line(text, stmt=True)


def _table(entries, nlines=None):
    n = len(entries) + 2 if nlines is None else nlines
    return ProcLines(a=0, c=1, eoff=0, begin=2, nlines=n,
                     prologue=10, entries=tuple(entries))


def _raw(name):
    return corpus("BOMBKI", name).read_bytes()


def test_decode_monstra_table_exact():
    """MONSTRA's single record decodes field- and entry-exact."""
    total, recs = decode_line_table(_raw("MONSTRA.TPU"))
    assert total == 53
    assert len(recs) == 1
    r = recs[0]
    assert (r.a, r.c, r.eoff, r.begin, r.nlines, r.prologue) == \
        (726, 9, 555, 10, 42, 10)
    assert r.entries == tuple([5, 6] + [28] * 14 + [0] + [9] * 20
                                + [28, 12, 5])


def test_decode_przedm_two_byte_sizes():
    """Entries at/above 128 span two bytes, high bit set on the first."""
    total, recs = decode_line_table(_raw("PRZEDM.TPU"))
    assert total == 1575
    assert len(recs) == 34
    por = next(r for r in recs if r.c == 384)
    assert (por.begin, por.nlines) == (385, 88)
    assert len(por.entries) == 86
    assert por.entries[16] == 176
    assert por.entries[23] == 259
    assert por.entries[47] == 236
    assert por.entries[54] == 139
    assert max(por.entries) == 259


def test_decode_covers_begin_plus_one_to_end_minus_one():
    """Every record covers exactly nlines-2 lines on all three units."""
    for name in ("MONSTRA", "PRZEDM", "SWIAT"):
        _, recs = decode_line_table(_raw(name + ".TPU"))
        assert recs
        for r in recs:
            assert len(r.entries) == r.nlines - 2, (name, r.c)


def test_decode_declines_framed_record():
    """A prologue variant with a locals tail is not a plain record."""
    from tpdecomp.tpulines import decode_section
    sec = (b"\x00\x00\x00\x00\x0d\x00"
           b"\x35\x01\x00\x00\x06\x00\x00\x00\x08\x00\x04\x00"
           b"\x0e\x05\x06\x04\x00\x00\x00\x00\x01\x00\x00\x00"
           b"\x0c\x00\x02\x00\x0a\x02")
    with pytest.raises(ValueError):
        decode_section(sec, nprocs=1, has_init=True)


def test_reflow_identity():
    """Matching statements stand on their own lines."""
    lines = [_stmt("  A := 1;", 6), _stmt("  B := 2;", 6)]
    assert reflow_body(lines, _table([6, 6])) == ["  A := 1;", "  B := 2;"]


def test_reflow_inserts_blanks_for_zero_runs():
    """Zeros ahead of a statement become blank lines."""
    lines = [_stmt("  A := 1;", 6), _stmt("  B := 2;", 6)]
    assert reflow_body(lines, _table([6, 0, 0, 6])) == \
        ["  A := 1;", "", "", "  B := 2;"]


def test_reflow_structural_lines_take_zeros():
    """begin/end/repeat consume zero entries in place."""
    lines = [_stmt("  if C then Exit;", 10), _struct("  begin"),
             _stmt("    A := 1;", 6), _struct("  end;")]
    assert reflow_body(lines, _table([10, 0, 6, 0])) == \
        ["  if C then Exit;", "  begin", "    A := 1;", "  end;"]


def test_reflow_merges_structural_onto_previous():
    """A structural line past its zero merges onto the line above."""
    lines = [_stmt("  if C then", 10), _struct("  begin"),
             _stmt("    A := 1;", 6), _struct("  end;")]
    assert reflow_body(lines, _table([10, 6, 0])) == \
        ["  if C then begin", "    A := 1;", "  end;"]


def test_reflow_packs_statement_onto_leading_structural():
    """With no line above, a structural packs forward onto a sum."""
    lines = [_struct("  repeat"), _stmt("    A := 1;", 5)]
    assert reflow_body(lines, _table([5, 0])) == ["  repeat A := 1;", ""]


def test_reflow_packs_statements_to_a_sum():
    """An entry above one statement packs the run onto one line."""
    lines = [_stmt("  A := 1;", 6), _stmt("  B := 2;", 6)]
    assert reflow_body(lines, _table([12])) == ["  A := 1; B := 2;"]


def test_reflow_folds_long_statements():
    """A statement past 127 columns folds; leftover zeros go blank."""
    long = "  if (AAAA = 1) or (BBBB = 2) or (CCCC = 3) or (DDDD = 4) or " \
        "(EEEE = 5) or (FFFF = 6) or (GGGG = 7) or (HHHH = 8) or " \
        "(IIII = 9) then X := 1;"
    assert len(long) > 127
    lines = [_stmt(long, 90)]
    out = reflow_body(lines, _table([90, 0, 0]))
    assert out is not None and len(out) == 3
    assert all(len(ln) <= 127 for ln in out)
    assert out[0].startswith("  if (AAAA")
    assert " ".join(ln.strip() for ln in out[:2]) == long.strip()


def test_reflow_declines_over_budget():
    """Statements left with no entry decline the whole body."""
    lines = [_stmt("  A := 1;", 6), _stmt("  B := 2;", 6)]
    assert reflow_body(lines, _table([6])) is None


def test_reflow_declines_size_mismatch():
    """A statement bigger than its entry cannot split its bytes."""
    assert reflow_body([_stmt("  A := 1;", 99)], _table([6])) is None


def test_reflow_retro_packs_trailing_structural():
    """Structs past the last zero merge onto the previous struct line."""
    lines = [_struct("  begin"), _stmt("    A := 1;", 6),
             _struct("  end;"), _struct("  end;")]
    assert reflow_body(lines, _table([0, 6, 0])) == \
        ["  begin", "    A := 1;", "  end; end;"]


def test_reflow_keeps_asm_blocks_verbatim():
    """Fixed asm lines consume one size plus zeros or decline."""
    ins = lambda n: Insn(n, b"\x90", "nop", "")
    asm = [_struct("  asm"), _Line("    nop", stmt=True, nbytes=1, insn=ins(0)),
           _Line("    nop", stmt=True, nbytes=1, insn=ins(1)),
           _struct("  end;")]
    assert reflow_body(asm, _table([2, 0, 0, 0])) == \
        ["  asm", "    nop", "    nop", "  end;"]
    assert reflow_body(asm, _table([2, 0, 5, 0])) is None


def test_reflow_tolerates_boundary_bytes():
    """Span sizes within a few bytes of the entry still align."""
    assert reflow_body([_stmt("  A := 1;", 24)], _table([28])) == ["  A := 1;"]
    assert reflow_body([_stmt("  A := 1;", 10)], _table([28])) is None


def _fused(text, nbytes, parts):
    return _Line(text, stmt=True, nbytes=nbytes, and_parts=tuple(parts))


def test_reflow_keeps_fused_header_on_single_entry():
    """A fused `and` chain stands whole when one entry covers it."""
    lines = [_fused("  if (A = 1) and (B = 2) then begin", 33,
                   ["A = 1", "B = 2"]),
             _stmt("    X := 1;", 6), _struct("  end;")]
    assert reflow_body(lines, _table([33, 6, 0])) == \
        ["  if (A = 1) and (B = 2) then begin", "    X := 1;", "  end;"]


def test_reflow_splits_fused_header_on_two_entries():
    """Two entries split the fused header back into nested ifs."""
    lines = [_fused("  if (A = 1) and (B = 2) then begin", 30,
                   ["A = 1", "B = 2"]),
             _stmt("    X := 1;", 6), _struct("  end;")]
    assert reflow_body(lines, _table([12, 18, 6, 0])) == \
        ["  if (A = 1) then begin", "    if (B = 2) then begin",
         "    X := 1;", "    end; end;"]


def test_reflow_unbraces_single_if_to_pack():
    """A merged begin strips when the braced pack overflows."""
    tail = "X := '" + "p" * 104 + "';"
    assert len("if C then begin " + tail) > 127
    assert len("  if C then " + tail) <= 127
    lines = [_stmt("  if C then begin", 26), _stmt("    " + tail, 28),
             _struct("  end;")]
    assert reflow_body(lines, _table([54])) == ["  if C then " + tail]


def test_reflow_unbraces_separate_begin_end():
    """Separate begin/end items drop with the packed statements."""
    lines = [_stmt("  if C then", 20), _struct("  begin"),
             _stmt("    X := 1;", 28), _struct("  end;")]
    assert reflow_body(lines, _table([48])) == ["  if C then X := 1;"]


def test_reflow_declines_unbalanced_unbrace():
    """An end; closing outside the run never drops."""
    lines = [_stmt("  X := 1;", 6), _struct("  end;"),
             _stmt("  Y := 2;", 6)]
    assert reflow_body(lines, _table([12])) is None


def test_reflow_packs_at_column_zero_to_fit():
    """A pack past the limit retries stripped, like the original."""
    stmt = "if (wpisz = 'ZACHOD') and (PRZEPUSTKA = 0) then " \
        "WriteLn('QUEST-MASTER MOWI CI : BARDZO MI PRZYKRO ALE MUSISZ " \
        "MIEC PRZEPUSTKE');"
    assert len(stmt) == 127
    head, tail = stmt.split(" then ")
    lines = [_stmt("  " + head + " then begin", 26),
             _stmt("    " + tail, 28), _struct("  end;")]
    assert reflow_body(lines, _table([54])) == [stmt]


def test_reflow_end_else_begin_carries_jump_bytes():
    """The else-jump attributes to its own line (probe UE)."""
    lines = [_stmt("  if A > 1 then", 7), _struct("  begin"),
             _stmt("    A := 2;", 6),
             _Line("  end else begin", stmt=True, nbytes=2),
             _stmt("    B := 3;", 6), _struct("  end;")]
    assert reflow_body(lines, _table([7, 0, 6, 2, 6, 0])) == \
        ["  if A > 1 then", "  begin", "    A := 2;", "  end else begin",
         "    B := 3;", "  end;"]


@pytest.mark.slow
def test_direct_tpu_rebuild_matches_modulo_build_stamp():
    """Rebuilt direct decompiles match their TPU modulo the 4-byte stamp.

    The fresh compile regenerates every line-table record
    field-exact (per-line sizes included), so the kept tables
    prove the recovered break layout equals the original; the
    full-byte compare then pins the whole TPU modulo the DOS
    file-record stamp TPC takes from the source mtime.
    """
    from tpdecomp import emu
    from tpdecomp.tpu import _sibling_tpus, parse_tpu, reconstruct_unit
    from tpdecomp.tpulines import decode_tables
    if emu.dosbox_cmd() is None or \
            emu.compiler_dir("7.01") is None:
        pytest.skip("DOSBox-X and/or Turbo Pascal 7.01 unavailable")
    units = ("MONSTRA", "PRZEDM", "SWIAT")
    texts = {}
    for unit in units:
        path = corpus("BOMBKI", unit + ".TPU")
        sibs, _ = _sibling_tpus(str(path))
        texts[unit] = reconstruct_unit(path.read_bytes(),
                                       unit + ".TPU", siblings=sibs)
    out = emu.compile_all("7.01", texts, timeout=300)
    for unit in units:
        raw = corpus("BOMBKI", unit + ".TPU").read_bytes()
        assert unit + ".TPU" in out, \
            out.get(unit + ".LOG", b"")[:400]
        fresh = out[unit + ".TPU"]
        tag = bytes([len(unit) + 4]) + unit.encode("ascii") + b".PAS"
        at = raw.find(tag)
        assert len(fresh) == len(raw)
        assert at > 4
        diffs = [i for i in range(len(raw)) if fresh[i] != raw[i]]
        assert diffs == list(range(at - 4, at)), diffs[:8]
        _, want = decode_tables(parse_tpu(raw), raw)
        _, got = decode_tables(parse_tpu(fresh), fresh)
        assert [r.c for r in got] == [r.c for r in want]
        for x, y in zip(sorted(want, key=lambda r: r.c),
                        sorted(got, key=lambda r: r.c)):
            assert (y.begin, y.nlines, y.prologue,
                    y.entries) == \
                (x.begin, x.nlines, x.prologue, x.entries)


def test_decode_single_line_bodies_are_bare_headers():
    """nlines=1 records carry no entries and no 02 (UNIT4, TP 7.0)."""
    from tpdecomp.tpulines import decode_section
    sec = bytes.fromhex(
        "000000000800"
        "aa010000060000000600010006"
        "07010000070000000700010008"
        "00000000010000000800010006")
    total, recs = decode_section(sec, 2, True)
    assert total == 8
    assert [(r.a, r.c, r.eoff, r.begin, r.nlines, r.prologue,
             r.entries) for r in recs] == [
        (426, 6, 0, 6, 1, 6, ()),
        (263, 7, 0, 7, 1, 8, ()),
        (0, 1, 0, 8, 1, 6, ()),
    ]


def test_decode_two_line_body_terminates_empty():
    """nlines=2 keeps the 02 with zero entry bytes (probe U, TP 7.0)."""
    from tpdecomp.tpulines import decode_section
    sec = bytes.fromhex("0000000008000301000005000000060002000a02")
    total, recs = decode_section(sec, 1, False)
    assert total == 8
    assert [(r.a, r.c, r.begin, r.nlines, r.entries)
            for r in recs] == [(259, 5, 6, 2, ())]


def _fit_tpu(*specs):
    """Fake TPU with vars (name, block, offset, size)."""
    from types import SimpleNamespace
    return SimpleNamespace(
        vars=[SimpleNamespace(name=n, block=b, offset=o, size=s)
              for n, b, o, s in specs])


def test_fit_joins_block_drops_comments():
    """Banners and synthetic comments drop, block decls join."""
    from tpdecomp.tpunames import _fit_interface_budget
    text = ("{ TPU symbols from U.TPU }\n"
            "{ original paragraph 1BC4h }\n"
            "unit U;\n"
            "interface\n"
            "uses crt;\n"
            "var\n"
            "  { Synthetic globals reproduce x;\n"
            "    more words. }\n"
            "  A: Integer; { ds:0100h }\n"
            "  B: Integer; { ds:0102h }\n"
            "procedure P;\n"
            "implementation\n"
            "procedure P;\n"
            "begin\n"
            "end.\n")
    tpu = _fit_tpu(("A", 0, 0, 2), ("B", 0, 2, 2))
    got = _fit_interface_budget(text, tpu, {0: 0x100}, 7)
    assert got is not None
    assert got.splitlines()[:8] == [
        "unit U; { original paragraph 1BC4h } "
        "{ TPU symbols from U.TPU }",
        "interface", "uses crt;",
        "var A, B: Integer;", "procedure P;",
        "implementation", "procedure P;", "begin"]


def test_fit_unit_line_drops_lowest_priority():
    """Overlong banner trails shed reconstructed-from first."""
    from tpdecomp.tpunames import _trail_banners
    unit = "unit " + "U" * 60 + ";"
    notes = ["{ original paragraph 1BC4h }",
             "{ TPU symbols from U.TPU }",
             "{ tpdecomp: reconstructed from X.EXE (Turbo Pascal 7.0) }"]
    got = _trail_banners(unit, notes)
    assert "{ original paragraph 1BC4h }" in got
    assert "{ TPU symbols from U.TPU }" in got
    assert "reconstructed from" not in got
    assert len(got) <= 127


def test_fit_pads_short_interface():
    """Blank lines ahead of `implementation` fill the budget."""
    from tpdecomp.tpunames import _fit_interface_budget
    text = ("unit U;\n"
            "interface\n"
            "procedure P;\n"
            "implementation\n"
            "procedure P;\n"
            "begin\n"
            "end.\n")
    tpu = _fit_tpu()
    got = _fit_interface_budget(text, tpu, {}, 8)
    assert got is not None
    assert got.splitlines()[:8] == [
        "unit U;", "interface", "procedure P;", "", "", "",
        "implementation", "procedure P;"]


def test_fit_aborts_over_budget():
    """Fixed lines past the budget keep the input."""
    from tpdecomp.tpunames import _fit_interface_budget
    text = ("unit U;\n"
            "interface\n"
            "procedure P;\n"
            "implementation\n"
            "procedure P;\n"
            "begin\n"
            "end.\n")
    tpu = _fit_tpu()
    assert _fit_interface_budget(text, tpu, {}, 2) is None


def test_fit_keeps_unmapped_verbatim():
    """Filler without ds comment stays per-cell under `var`."""
    from tpdecomp.tpunames import _fit_interface_budget
    text = ("unit U;\n"
            "interface\n"
            "var\n"
            "  F00: array[0..3] of Byte;\n"
            "procedure P;\n"
            "implementation\n"
            "procedure P;\n"
            "begin\n"
            "end.\n")
    tpu = _fit_tpu()
    got = _fit_interface_budget(text, tpu, {}, 8)
    assert got is not None
    assert "var F00: array[0..3] of Byte;" in got.splitlines()


def test_fit_declines_long_join():
    """A joined line past 127 columns keeps the input."""
    from tpdecomp.tpunames import _fit_interface_budget
    names = ", ".join("V%04d" % i for i in range(30))
    text = ("unit U;\n"
            "interface\n"
            "var\n" +
            "".join("  V%04d: Integer; { ds:%04Xh }\n" % (i, i * 2)
                    for i in range(30)) +
            "procedure P;\n"
            "implementation\n"
            "procedure P;\n"
            "begin\n"
            "end.\n")
    assert len("var " + names + ": Integer;") > 127
    tpu = _fit_tpu(*[("V%04d" % i, 0, i * 2, 2)
                     for i in range(30)])
    assert _fit_interface_budget(text, tpu, {0: 0}, 9) is None


def test_pad_to_total_pads_pre_end():
    """Blanks land ahead of the final end up to the total."""
    from tpdecomp.tpunames import _pad_to_total
    assert _pad_to_total("a\nend.\n", 4) == "a\n\n\nend.\n"
    assert _pad_to_total("a\nend.\n", 2) == "a\nend.\n"
    assert _pad_to_total("a\nend.\n", 1) == "a\nend.\n"
    assert _pad_to_total("a\nend;", 4) == "a\nend;"
