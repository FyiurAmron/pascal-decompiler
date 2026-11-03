"""Compile real sources with Turbo Pascal in DOSBox-X, then check the reverse direction.

Runs once per compiler (7.0, 5.5); a compiler that is not installed is skipped.
"""
import pytest

import dosbox
import re
from collections import Counter
from pathlib import Path
from samples import PROGRAMS, ROUNDTRIP_UNITS, ROUNDTRIPPABLE, UNITS

from tpdecomp import detect, reconstruct
from tpdecomp.detect import detect_build
from tpdecomp.mapfile import parse_map
from tpdecomp.mz import parse_mz
from tpdecomp.project import link_objects, reconstruct_bundle, workdir_files
from tpdecomp.helpers import shape_offsets
from tpdecomp.ledger import doc_only_name
from tpdecomp.segments import analyse_unit, qualify_segments
from tpdecomp.reconstruct import (
    _bareread_sites, _body_write_sites, _byte_arrays, _byte_cell_names,
    _cond_sites,
    _file_sites,
    _longdiv_sites, _plain_spans,
    _lsubrand_sites,
    _pre_entry_listing, _pre_entry_segments, _procedure_spans,
    _qualify_chunk_assign_sites,
    _qualify_chunk_write_stmts,
    _qualify_file_sites, _qualify_shape_sites,
    _qualify_plain_lsubrand_sites, _qualify_shape_sites,
    _qualify_writeln_sites, _random_sites,
    _readint_sites, _readln_sites, _readstr_sites, _strassign_sites,
    _var_items,
    _var_name_map, _write_stmt_sites, _writemix_sites, _writeln_sites, analyse, body_bytes,
    code_ratio, normalized_body, render_data_inline, set_drop_padding,
    frame_of,
)
from tpdecomp.disasm import (close_call, disassemble, long_random_assign,
                           random_add_call,
                           random_call, random_sub_call, read_int_call,
                           readln_call, str_const_assign,
                           str_eq_cmp, write_stmt)
from tpdecomp.tpu import init_body_texts, parse_tpu, unit_body_texts, _block_insns

pytestmark = [pytest.mark.dosbox, pytest.mark.slow]


def get(tp, file):
    version, out = tp
    assert file in out, f"{file} did not compile with TP {version}: {out.get(file.split('.')[0] + '.LOG', b'')!r}"
    return out[file]


def test_pascal_shortstring_data_literal_compiles(tp):
    text = b"A" * 119 + b"\xe0\x01'{}" + b"B" * 131
    raw = bytes([len(text)]) + text
    if tp[0] == "7.0":
        data_lines = _pre_entry_listing(raw)
        block = "  asm\n" + "\n".join(data_lines) + "\n  end;"
    else:
        block = "\n".join(render_data_inline(raw, "  "))
    source = "program StringDb;\nbegin\n" + block + "\nend.\n"
    assert max(map(len, source.splitlines())) <= 120
    output = dosbox.compile_all(tp[0], {"STRINGDB": source})
    assert "STRINGDB.EXE" in output, output.get("STRINGDB.LOG", b"").decode("latin1")
    assert raw in parse_mz(output["STRINGDB.EXE"]).image


@pytest.mark.parametrize("tp", ["7.0"], indirect=True)
def test_pascal_writeln_literal_character_codes_compile(tp):
    """A native WriteLn literal may mix quoted runs and #byte codes.

    TP 7.0 only: the hoisted literal-record shape below is the
    7.0 emitter's.
    """
    source = ("program LITESC;\nvar T: Text;\nbegin\n"
              "  WriteLn(T, 'A'#1'B'#128#255);\nend.\n")
    output = dosbox.compile_all(tp[0], {"LITESC": source})
    assert "LITESC.EXE" in output, output.get("LITESC.LOG", b"").decode("latin1")
    # TPC hoists one length-prefixed code-segment record, preserving all
    # control and high bytes used by the source literal.
    assert bytes((5, 65, 1, 66, 128, 255)) in parse_mz(
        output["LITESC.EXE"]).image


@pytest.mark.parametrize("version", ["7.0", "7.01"])
def test_common_unreferenced_gap_scalar_types_compile(version):
    """The conventional scalar spellings selected for size-only gaps are TP-valid."""
    if dosbox.compiler_dir(version) is None or dosbox.dosbox_cmd() is None:
        pytest.skip(f"DOSBox-X and/or Turbo Pascal {version} compiler not available")
    from tpdecomp.reconstruct import _emit_var_section
    from tpdecomp.unit_reconstruct import _global_record
    items = [
        ("filler", 0x52, 1), ("filler", 0x53, 2),
        ("filler", 0x55, 4), ("filler", 0x59, 6),
        ("filler", 0x5F, 8), ("filler", 0x67, 10),
    ]
    declarations = _emit_var_section(items)
    program = "program GapVars;\n" + declarations + "begin\nend.\n"
    fields, _, size = _global_record(items, base=0x52)
    unit = ("unit GapTypes;\ninterface\n"
            "type TGap = packed record\n" + "\n".join(fields)
            + "\nend;\nvar G: TGap;\nimplementation\nend.\n")
    output = dosbox.compile_all(version, {"GAPVARS": program,
                                          "GAPTYPES": unit})
    assert "GAPVARS.EXE" in output, output.get("GAPVARS.LOG", b"").decode("latin1")
    assert "GAPTYPES.TPU" in output, output.get("GAPTYPES.LOG", b"").decode("latin1")
    # The unit's variable block rounds its final odd byte count to a word.
    padded_size = (size + 1) & ~1
    assert parse_tpu(output["GAPTYPES.TPU"]).var_size == padded_size == 32


@pytest.mark.parametrize("version", ["7.0", "7.01"])
def test_dropped_alignment_filler_is_byte_neutral(version):
    """TPC regenerates a one-byte pad before an aligned global.

    A one-byte filler at an odd offset before a Word or string is
    the compiler's alignment pad, not a separate variable. The two
    sources differ only by that unreferenced declaration; their
    EXEs must match byte for byte, which is the safety gate for
    `[output] drop_padding` in fully-Pascal output.
    """
    if dosbox.compiler_dir(version) is None or dosbox.dosbox_cmd() is None:
        pytest.skip(f"DOSBox-X and/or Turbo Pascal {version} compiler not available")
    sources = {
        "U1": ("unit U1;\ninterface\nvar\n  B: Byte;\n  F: ShortInt;\n"
               "  S: string[3];\nimplementation\nend.\n"),
        "U0": ("unit U0;\ninterface\nvar\n  B: Byte;\n  S: string[3];\n"
               "implementation\nend.\n"),
        "PADW1": ("program PADW1;\nvar\n  B: Byte;\n  F: ShortInt;\n"
                  "  W: Word;\nbegin\n  B := 1;\n  W := 2;\nend.\n"),
        "PADW0": ("program PADW0;\nvar\n  B: Byte;\n  W: Word;\n"
                  "begin\n  B := 1;\n  W := 2;\nend.\n"),
        "PADS1": ("program PADS1;\nvar\n  B: Byte;\n  F: ShortInt;\n"
                  "  S: string[3];\nbegin\n  B := 1;\n"
                  "  S := 'abc';\nend.\n"),
        "PADS0": ("program PADS0;\nvar\n  B: Byte;\n  S: string[3];\n"
                  "begin\n  B := 1;\n  S := 'abc';\nend.\n"),
        "PADU1": ("program PADU1;\nuses U1;\nbegin\n  B := 1;\n"
                  "  S := 'abc';\nend.\n"),
        "PADU0": ("program PADU0;\nuses U0;\nbegin\n  B := 1;\n"
                  "  S := 'abc';\nend.\n"),
    }
    output = dosbox.compile_all(version, sources)
    for name in sources:
        suffix = ".TPU" if name.startswith("U") else ".EXE"
        assert name + suffix in output, (
            output.get(name + ".LOG", b"").decode("latin1"))
    assert output["PADW1.EXE"] == output["PADW0.EXE"]
    assert output["PADS1.EXE"] == output["PADS0.EXE"]
    assert output["PADU1.EXE"] == output["PADU0.EXE"]


@pytest.mark.parametrize("version", ["7.0", "7.01"])
def test_alignment_filler_drop_end_to_end(version):
    """A pure reconstructed source drops the pad and still rebuilds.

    The source has B:F:W; the decompiler models B at 50h, the
    unreferenced F at 51h and W at 52h. The default render removes
    F0051 as exact padding; compiling it must reproduce the
    original EXE. `drop_padding = no` keeps the annotated field and
    compiles to the same bytes.
    """
    if dosbox.compiler_dir(version) is None or dosbox.dosbox_cmd() is None:
        pytest.skip(f"DOSBox-X and/or Turbo Pascal {version} compiler not available")
    source = ("program PADW1;\nvar\n  B: Byte;\n  F: ShortInt;\n"
              "  W: Word;\nbegin\n  B := 1;\n  W := 2;\nend.\n")
    original = dosbox.compile_all(version, {"PADW1": source})
    assert "PADW1.EXE" in original, (
        original.get("PADW1.LOG", b"").decode("latin1"))
    text = reconstruct(original["PADW1.EXE"], "PADW1.EXE")
    assert "F0051" not in text
    assert code_ratio(text)[1] == 0
    rebuilt = dosbox.compile_all(version, {"PADW1": text})
    assert rebuilt["PADW1.EXE"] == original["PADW1.EXE"]
    try:
        set_drop_padding(False)
        kept = reconstruct(original["PADW1.EXE"], "PADW1.EXE")
    finally:
        set_drop_padding(True)
    assert ("  F0051: ShortInt; { unreferenced gap at ds:0051h;"
            " possibly padding }") in kept
    rebuilt = dosbox.compile_all(version, {"PADW1": kept})
    assert rebuilt["PADW1.EXE"] == original["PADW1.EXE"]


@pytest.mark.parametrize("version", ["7.0", "7.01"])
def test_far_assembler_routines_append_plain_far_return(version):
    """TPC appends RETF even when BASM code already ends with RETF N."""
    if dosbox.compiler_dir(version) is None or dosbox.dosbox_cmd() is None:
        pytest.skip(f"DOSBox-X and/or Turbo Pascal {version} compiler not available")
    source = """unit RETTEST;
interface
procedure PLAIN; far;
procedure POPARGS; far;
implementation
procedure PLAIN; assembler;
asm
  db $AA, $BB
end;
procedure POPARGS; assembler;
asm
  db $CC
  retf 2
end;
end.
"""
    output = dosbox.compile_all(version, {"RETTEST": source})
    assert "RETTEST.TPU" in output, output.get("RETTEST.LOG", b"").decode("latin1")
    unit = parse_tpu(output["RETTEST.TPU"])
    assert [block.code for block in unit.blocks] == [
        bytes.fromhex("aabbcb"), bytes.fromhex("ccca0200cb")]


@pytest.mark.parametrize("name", list(PROGRAMS))
def test_exe_version_detected(tp, name):
    assert detect(get(tp, f"{name}.EXE")).version == tp[0]


@pytest.mark.parametrize("name", list(UNITS))
def test_tpu_version_detected(tp, name):
    assert detect(get(tp, f"{name}.TPU")).version == tp[0]


@pytest.mark.parametrize("name", list(PROGRAMS))
def test_compiler_glue_recognised_and_dropped(tp, name):
    """Generated structure: init call + frame [+ stack check] ... [mov sp,bp] pop bp, Halt."""
    version = tp[0]
    _, split, _, _, _ = analyse(get(tp, f"{name}.EXE"))
    assert split.matched
    assert split.prologue[0].far_call is not None
    assert [i.text for i in split.prologue[1:3]] == ["push bp", "mov bp, sp"]
    assert split.epilogue[-1].far_call is not None and split.epilogue[-2].text == "xor ax, ax"
    assert split.epilogue[-3].text == "pop bp"
    if version == "7.0":
        assert (len(split.prologue) == 5) == (name != "NOSC")          # {$S-} drops the check
    else:
        assert len(split.prologue) == 3                                 # 5.5 main: never
        assert split.epilogue[0].text == "mov sp, bp"                   # 5.5 main: always


@pytest.mark.parametrize("name", [n for n, d in PROGRAMS.items() if d["body"] is not None])
def test_program_source_to_binary_equivalence(tp, name):
    assert normalized_body(get(tp, f"{name}.EXE")) == PROGRAMS[name]["body"]


@pytest.mark.parametrize("name", [n for n, d in UNITS.items() if d["procs"] is not None])
def test_unit_source_to_binary_equivalence(tp, name):
    data = get(tp, f"{name}.TPU")
    low = lambda d: {k.lower(): [x.lower() for x in v] for k, v in d.items()}   # 5.5 upper-cases names
    assert low(unit_body_texts(data)) == low(UNITS[name]["procs"])
    assert init_body_texts(data) == UNITS[name]["init"]


def test_unit_constants(tp):
    assert parse_tpu(get(tp, "UNIT3.TPU")).consts == UNITS["UNIT3"]["consts"]


def test_interface_vs_implementation_symbols(tp):
    t = parse_tpu(get(tp, "UNIT4.TPU"))
    assert {p.name.lower() for p in t.procs if p.in_interface} == {"outer"}
    assert {p.name.lower() for p in t.procs if not p.in_interface} == {"inner"}


def test_reconstruction_is_stable_across_recompiles(tp):
    """Compiling the same source twice gives the same reconstruction."""
    version, out = tp
    again = dosbox.compile_all(version, {k: d[version] for k, d in {**PROGRAMS, **UNITS}.items()})
    for f, data in out.items():
        assert reconstruct(data, f) == reconstruct(again[f], f)


def test_programs_round_trip(tp):
    """EXE -> reconstructed PAS -> EXE': identical main-block bytes; PAS is a fixed point."""
    version, out = tp
    recon = {f"R{n}": reconstruct(out[f"{n}.EXE"], f"{n}.EXE") for n in ROUNDTRIPPABLE}
    again = dosbox.compile_all(version, recon)
    for n in ROUNDTRIPPABLE:
        key = f"R{n}.EXE"
        assert key in again, f"reconstructed {n} does not compile:\n{recon['R' + n]}\n{again.get('R' + n + '.LOG')}"
        assert body_bytes(out[f"{n}.EXE"]) == body_bytes(again[key])
        assert reconstruct(out[f"{n}.EXE"], f"{n}.EXE") == reconstruct(again[key], f"{n}.EXE")


def _shape(data):
    """Everything INTRFC-visible that source-level reconstruction must preserve."""
    t = parse_tpu(data)
    return dict(
        name=t.name.lower(),
        procs=[(p.name.lower(), p.entry, p.in_interface, p.num_args, p.code_type) for p in t.procs],
        entries=[(e.block, e.offset) for e in t.entries],
        blocks=[(b.code, [(r.unit_num, r.rtype, r.rblock, r.roffset, r.offset) for r in b.relocs])
                for b in t.blocks],
        consts=t.consts,
        consts_named=[(c.name.lower(), c.size, c.in_interface) for c in t.const_blocks],
        vars=[(v.name.lower(), v.size, v.in_interface) for v in t.var_blocks],
        var_size=t.var_size,
    )


def test_units_round_trip(tp):
    """TPU -> reconstructed unit -> TPU': same names, entries, code bytes and relocations."""
    version, out = tp
    recon = {}
    for n in ROUNDTRIP_UNITS:
        text = reconstruct(out[f"{n}.TPU"], f"{n}.TPU")
        recon[n] = text.replace(f"unit {parse_tpu(out[f'{n}.TPU']).name};", f"unit {n};", 1) \
            if False else text
    again = dosbox.compile_all(version, recon)
    for n in ROUNDTRIP_UNITS:
        key = f"{n}.TPU"
        assert key in again, f"reconstructed {n} does not compile:\n{recon[n]}\n{again.get(n + '.LOG')}"
        assert _shape(out[key]) == _shape(again[key]), f"{n}\n{recon[n]}"
        assert reconstruct(out[key], key) == reconstruct(again[key], key)     # fixed point


def test_dos_unit_bundle_annotates_code_match():
    """A `uses Dos` program demotes the date/time block to stock Dos.

    The Dos unit segment carries no init, so only the code matcher
    fires; the fully renamed entry set demotes the wrapper to
    doc-only (never linked - stock Dos links from the TPL), the
    stub comment names the match, and the observed GetTime entry
    uses its real name in the stub and in the main program,
    which the rebuild links with the block byte-identical.
    """
    _require_toolchain("7.01")
    output = dosbox.compile_all("7.01", {"DU": (
        "program DU;\nuses Dos;\nvar H, M, S, C: Word;\n"
        "begin\n  GetTime(H, M, S, C);\nend.\n")})
    assert "DU.EXE" in output, output.get("DU.LOG", b"").decode("latin1")
    original_data = output["DU.EXE"]
    bundle = reconstruct_bundle(original_data, "DU.EXE")
    stubs = [name for name in bundle if name.startswith("_TPD")
             and name.endswith(".PAS")]
    dos_stubs = [name for name in stubs
                 if "{ stock code match: Dos (" in bundle[name]]
    assert len(dos_stubs) == 1
    unit = dos_stubs[0]
    assert "procedure GetTime;" in bundle[unit] \
        or "procedure GetTime(var" in bundle[unit]
    assert "procedure P0036" not in bundle[unit]
    assert unit.replace("_TPD", "TPD").replace(".PAS", ".OBJ") \
        not in link_objects(bundle)
    mains = [name for name in bundle if name.endswith(".PAS")
             and not name.startswith("TPD") and not name.startswith("_TPD")]
    assert len(mains) == 1
    assert "GetTime" in bundle[mains[0]]
    assert ", Dos;" in bundle[mains[0]] or "uses Dos;" in bundle[mains[0]]
    sources = {filename[:-4]: contents for filename, contents in bundle.items()
               if filename.endswith(".PAS")}
    objects = link_objects(bundle)
    rebuilt = dosbox.compile_all("7.01", sources, objects=objects)
    assert "DU.EXE" in rebuilt, rebuilt.get("DU.LOG", b"").decode("latin1")
    original = parse_mz(original_data)
    new = parse_mz(rebuilt["DU.EXE"])
    (para,) = [seg.paragraph for seg in qualify_segments(original_data)
               if seg.kind == "unit"]
    link_map = parse_map(rebuilt["DU.MAP"].decode("latin1"))
    linked = next(segment for segment, name in link_map.segments.items()
                  if name == "Dos")
    assert original.image[para * 16:para * 16 + 128] == \
        new.image[linked * 16:linked * 16 + 128]


def test_cyclic_pair_roundtrip():
    """A 2-cycle relinks as separate units with identical code bytes.

    Turbo Pascal spells mutual references with one direction in
    an implementation uses clause (probes ORD/ORDEXT in
    build/tmp/ordprobe: the impl-user links first; an OBJ
    external never resolves without a uses edge, Error 46).
    The bundle keeps UA and UB separate with that spelling
    instead of collapsing them, so `tpc /M` relinks both
    unit segments byte-identical.
    """
    _require_toolchain("7.01")
    sources = {
        "UA": ("unit UA;\ninterface\nprocedure PA(n: integer);\n"
               "implementation\nuses UB;\n"
               "procedure PA(n: integer);\nbegin\n"
               "  if n > 0 then PB(n - 1);\nend;\nend.\n"),
        "UB": ("unit UB;\ninterface\nuses UA;\nprocedure PB(n: integer);\n"
               "implementation\nprocedure PB(n: integer);\nbegin\n"
               "  if n > 0 then PA(n - 1);\nend;\nend.\n"),
        "MAINP": ("program MainP;\nuses UA, UB;\nbegin\n"
                  "  PA(3);\nend.\n"),
    }
    built = dosbox.compile_make("7.01", sources, "MAINP")
    assert "MAINP.EXE" in built, built.get("MAINP.LOG", b"").decode("latin1")
    original = built["MAINP.EXE"]
    bundle = reconstruct_bundle(original, "MAINP.EXE")
    names = sorted(bundle)
    assert "TPD0002.PAS" in names and "TPD0004.PAS" in names
    relinked = dosbox.compile_make(
        "7.01", {fn[:-4]: c for fn, c in bundle.items()
                 if fn.endswith(".PAS")},
        "MAINP", objects=link_objects(bundle))
    assert "MAINP.EXE" in relinked, \
        relinked.get("MAINP.LOG", b"").decode("latin1")
    from tpdecomp.mz import parse_mz
    old_mz, new_mz = parse_mz(original), parse_mz(relinked["MAINP.EXE"])
    old_ranges = old_mz.relocation_segment_ranges()
    new_ranges = new_mz.relocation_segment_ranges()
    assert [hi - lo for lo, hi in old_ranges[1:3]] == \
        [hi - lo for lo, hi in new_ranges[1:3]]
    for (lo, hi), (nlo, nhi) in zip(old_ranges[1:3], new_ranges[1:3]):
        assert old_mz.image[lo * 16:hi * 16] == \
            new_mz.image[nlo * 16:nhi * 16]


def test_otchlan_bundle_links_split_units():
    """The OTCHLAN bundle compiles and links under stock TPC 7.01.

    Its 0xD57 and 0x13ED segments call each other, so the bundle
    keeps them as separate units with the interface/
    implementation split (lower-para member takes
    implementation-uses); 0x17C6 stays separate with honest
    uses edges. The build needs `tpc /M` (single-pass
    compilation cannot order the cycle), links every
    cross-OBJ fixup, lands the cycle pair in original
    relative order, and regenerates both startup init calls
    (System's plus the 1B4C unit init from its init section).
    """
    _require_toolchain("7.01")
    original_data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    bundle = reconstruct_bundle(original_data, "OTCHLAN.EXE")
    sources = {filename[:-4]: contents for filename, contents in bundle.items()
               if filename.endswith(".PAS")}
    rebuilt = dosbox.compile_make("7.01", sources, "OTCHLAN",
                                  objects=workdir_files(bundle, "7.01"))
    assert "OTCHLAN.EXE" in rebuilt, rebuilt.get("OTCHLAN.LOG", b"").decode("latin1")
    assert "TPD0D57.TPU" in rebuilt
    assert "TPD13ED.TPU" in rebuilt
    assert "Crt.TPU" in rebuilt
    from tpdecomp.ledger import build_ledger
    rows = build_ledger(original_data, bundle, rebuilt["OTCHLAN.EXE"],
                        parse_map(rebuilt["OTCHLAN.MAP"].decode("latin1")))
    main_row = next(row for row in rows
                    if row.filename == "OTCHLAN.PAS")
    # The main segment links byte-identical (loop-top and
    # threaded Copy rows parked; the farray-tail residue
    # went with them). The indexed Str row consumes its
    # index setup (matching at the load orphans the pair
    # and doubles it per site); the pin guards the span as
    # well as the count.
    assert main_row.content_diffs == 0
    # Recovered Word-function interface plus its call sites:
    # ten P66A7 expression statements in the main block
    # (nine plain assigns plus the long-sub, whose pair
    # joins on load evidence), and fused LongInt inits.
    assert "function P66A7(A0: Word): Word;" in sources["TPD0D57"]
    # (ten since A803 converts whole through the unit renderer)
    assert sum(1 for line in sources["OTCHLAN"].splitlines()
               if "P66A7(" in line and ":=" in line) == 10
    assert "G5888 := TPD0D57.P66A7(2) + 16;" in sources["OTCHLAN"]
    assert "G58A8 := G58A8 - P66A7(100);" in sources["OTCHLAN"]
    assert sources["OTCHLAN"].count("G58A8 := 1000;") == 2
    order = [name for _, name in sorted(
        parse_map(rebuilt["OTCHLAN.MAP"].decode("latin1")).segments.items())]
    # Every demand unit compiles, so the link order follows the
    # uses graph (the host's implementation-section edge to 13ED
    # puts 13ED after it). The data-segment head is not a unit:
    # TPDLOW supplies its bytes as typed constants, so no phantom
    # TPD1CDD code segment sits before the stock System.
    # The original's paragraph order since _fix_link_order
    # predicts TPC's DFS (reverse post-order over interface-then-
    # implementation uses).
    assert order == ["Otchlan", "TPD0CFB", "TPD0D57", "TPD13ED",
                     "TPD17C6", "Dos", "Crt", "TPD1BAE", "System"]
    # Every source-emitted unit procedure declares the frame
    # the original carries. The declared pad stops at the
    # deepest evidenced local: TPC's own string-expression
    # workspaces and a function's result slot account for the
    # rest (probes RES/CHAIN in probes/py/frm_probe.py).
    original_mz = parse_mz(original_data)
    checked = 0
    for stem, paragraph in (("TPD0D57", 0x0D57),
                            ("TPD13ED", 0x13ED),
                            ("TPD17C6", 0x17C6),
                            ("TPD0CFB", 0x0CFB)):
        analysis = analyse_unit(original_data, paragraph)
        base = paragraph * 16
        seg = bytes(original_mz.image[base:base + analysis.size])
        wanted = {}
        for start, end in analysis.spans:
            insns = disassemble(seg[start:end], start, set())
            wanted["P%04X" % start] = frame_of(insns).size
        unit = parse_tpu(rebuilt[stem + ".TPU"])
        for proc in unit.procs:
            if proc.name not in wanted:
                continue
            block = unit.block_of(proc)
            # TPU code blocks may carry a two-byte prefix
            # before the frame prologue.
            cut = block.code.find(b"\x55\x89\xe5")
            insns = disassemble(block.code[cut:], 0, set())
            assert frame_of(insns).size == wanted[proc.name], \
                (stem, proc.name)
            checked += 1
    assert checked == 74
    mz = parse_mz(rebuilt["OTCHLAN.EXE"])
    seg = mz.image[mz.cs * 16:]
    head = disassemble(bytes(seg[mz.ip:mz.ip + 32]), mz.ip, set())
    assert head[0].mnemonic == "lcall" and head[0].far_call[1] == 0
    # The startup's second call is the Crt unit's init, at the
    # offset the provided TPU carries (the original's own call
    # target, 0Dh).
    assert head[1].mnemonic == "lcall" and head[1].far_call[1] == 0x0D
    lm = parse_map(rebuilt["OTCHLAN.MAP"].decode("latin1"))
    dos_seg = next(seg for seg, name in lm.segments.items()
                   if name == "Dos")
    assert lm.resolve(dos_seg, 0x36) == ("Dos", "GetTime")
    # The linker keeps every unit procedure: a BASM near call to
    # a same-unit procedure entry names it (`call near ptr
    # Pxxxx`), so 0D57's P4D1E - reached only from the
    # manual-far idiom at 0D57:2800, whose arguments cross a
    # nested call - survives the link like every other procedure
    # (probe DROP in probes/py/farcall_probe.py measures the
    # drop). The near qualifier keeps the 3-byte `E8` form, so
    # the segment sizes to the original's (probe CALSP).
    unit_d57 = next(seg for seg, name in lm.segments.items()
                    if name == "TPD0D57")
    linked = analyse_unit(rebuilt["OTCHLAN.EXE"], unit_d57)
    original = analyse_unit(original_data, 0x0D57)
    assert len(linked.spans) == len(original.spans) == 49
    assert linked.size == original.size == 26976
    # The data head the phantom unit used to duplicate comes from
    # TPDLOW's typed constants: the linked data segment carries
    # the original's bytes exactly.
    def data_segment(image: bytes) -> bytes:
        mz = parse_mz(image)
        target = max(mz.reloc_targets())
        size = (mz.ss - target) * 16
        base = target * 16
        return mz.image[base:base + size].ljust(size, b"\0")
    original_segment = data_segment(original_data)
    assert data_segment(rebuilt["OTCHLAN.EXE"])[:len(original_segment)] \
        == original_segment


def test_otchlan_per_owner_13ed_links(monkeypatch):
    """The per-owner carve source-emits 13ED, 0D57 and 17C6.

    The 13ED source TPU exports `TPDR13ED` by renaming the P3A1E
    entry; its qualified caller in 0D57 follows the rename, so the
    alias changes no code offset. 0D57 source-emits too: the odd-
    start fillers keep their measured offsets and the first string
    buffers are declared at the original ds:16E2h/ds:174Ah. 17C6
    source-emits as well; its scaled-table counter at ds:5870 is
    now a real Word in 0D57's block, so the ES-relative absolute
    alias is gone. The data segment now tiles exactly: TPDLOW's
    typed constant starts at ds:0002h, System's block at
    ds:0088h, and 0D57's first own cell at ds:00D8h (ds:00C4h is
    System.RandSeed, named through an absolute array). Linked
    code still differs on System helper offsets (TODO item 3),
    so this gate pins layout and data equality, not whole-unit
    code equality.
    """
    _require_toolchain("7.01")
    import tpdecomp.project as project
    from tpdecomp.ledger import link_ledger_with_image

    monkeypatch.setattr(project, "_PER_OWNER_LINK", True)
    data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    bundle = reconstruct_bundle(data, "OTCHLAN.EXE", census={})
    assert "TPDLOW.PAS" in bundle
    src = bundle["TPD13ED.PAS"]
    assert "Full reconstruction parked" not in src
    assert "procedure TPDR13ED(A0: Boolean; A1: string);" in src
    assert "P3A1E" not in src
    src = bundle["TPD0D57.PAS"]
    assert "Full reconstruction parked" not in src
    assert "function P6877(A0: string; A1: string): Word;" in src
    # The carved block keeps the original measured offsets even
    # though the linked code still waits on System helper layout.
    assert "G16E2: array[1..30] of T16E2; { ds:16E2h }" in src
    # 174Ah sits one element into the table
    # (16E2h + 104 = 174Ah: element 2), so no scalar
    # shadows it.
    assert "G174A: string[100]; { ds:174Ah }" not in src
    assert "G5870: Word; { ds:5870h }" in src
    assert ("G00C4: array[0..1] of Integer absolute "
            "System.RandSeed;") in src
    src = bundle["TPD17C6.PAS"]
    assert "Full reconstruction parked" not in src
    assert "absolute $" not in src
    assert "{$L TPD17C6.OBJ}" not in src
    assert "K005B[G5870]" in src
    src = bundle["TPD13ED.PAS"]
    # The runtime's standard pair is measured per run and drops
    # from the record, so the unit carries no Text declaration and
    # writes render implicitly.
    assert "G5A02: Text;" not in src.splitlines()
    assert "WriteLn('" in src
    rows, version, note, files, exe = link_ledger_with_image(data, bundle)
    assert version == "7.01"
    assert exe is not None, note
    by_name = {row.filename: row for row in rows}
    # All three demand units now source-emit and link; their
    # remaining diffs are helper offsets and DS placement, not
    # missing entries.
    assert by_name["TPD0D57.PAS"].content_diffs is not None
    assert by_name["TPD13ED.PAS"].content_diffs is not None
    assert by_name["TPD17C6.PAS"].content_diffs is not None
    assert by_name["TPD17C6.PAS"].linked_size > 0
    # The linked data segment is byte-identical to the original:
    # low constant, System block and every unit cell land at the
    # measured offsets even though the code segments still differ.
    def data_segment(image: bytes) -> bytes:
        mz = parse_mz(image)
        target = max(mz.reloc_targets())
        size = (mz.ss - target) * 16
        base = target * 16
        return mz.image[base:base + size].ljust(size, b"\0")

    original_data = data_segment(data)
    assert data_segment(exe)[:len(original_data)] == original_data


def test_library_carries_the_provided_crt_unit():
    """The provided Crt.TPU is the unit the link consumes.

    TPC resolves a standard unit from the library, not from a
    workdir TPU of the same name: measured, a workdir CRT.TPU does
    not shadow the TPL's Crt and the linked unit carries the stock
    code. The library is the only carrier the linker reads, so the
    provided unit image replaces the stock one inside it, and the
    library's other units stay untouched.
    """
    _require_toolchain("7.01")
    from tpdecomp.stockunits import _iter_tpus
    original_data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    bundle = reconstruct_bundle(original_data, "OTCHLAN.EXE")
    work = workdir_files(bundle, "7.01")
    assert "TURBO.TPL" in work
    patched = work["TURBO.TPL"]
    stock = (Path(__file__).parents[1] / "tools" / "tp701" / "TURBO.TPL").read_bytes()
    images = list(_iter_tpus(patched))
    stock_images = list(_iter_tpus(stock))
    assert [unit.name for _, unit in images] == \
        [unit.name for _, unit in stock_images]
    for index, ((offset, unit), (stock_offset, _)) in enumerate(
            zip(images, stock_images)):
        # The provided image may differ in length (a patch that
        # moved relocated code rewrites its relocation entries), so
        # each image is compared at its own offset.
        end = images[index + 1][0] if index + 1 < len(images) else len(patched)
        stock_end = (stock_images[index + 1][0]
                     if index + 1 < len(stock_images) else len(stock))
        if unit.name == "Crt":
            # the provided image, byte for byte
            assert patched[offset:end] == bundle["Crt.TPU"]
            assert stock[stock_offset:stock_end] != bundle["Crt.TPU"]
        else:
            assert patched[offset:end] == stock[stock_offset:stock_end]


def test_linked_crt_carries_the_patched_code():
    """The linked Crt unit is the patched one, patch bytes included.

    The game's own Crt differs from the stock 7.01 unit in the
    recorded patch region (35 bytes over six spans); the link must
    carry the patched image, so the linked Crt code block equals
    the baked TPU's, and every recorded span reads the patched
    bytes - the same bytes the original holds.
    """
    _require_toolchain("7.01")
    from tpdecomp import tpu as _tpu
    from tpdecomp.ledger import origin_paragraph
    from tpdecomp.stockunits import parse_patch_file
    original_data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    bundle = reconstruct_bundle(original_data, "OTCHLAN.EXE")
    work = workdir_files(bundle, "7.01")
    sources = {filename[:-4]: contents for filename, contents in bundle.items()
               if filename.endswith(".PAS")}
    rebuilt = dosbox.compile_make("7.01", sources, "OTCHLAN", objects=work)
    assert "OTCHLAN.EXE" in rebuilt, rebuilt.get("OTCHLAN.LOG", b"").decode("latin1")
    baked = _tpu.parse_tpu(bundle["Crt.TPU"])
    baked_block = baked.blocks[2]
    baked_code = bytes(baked_block.code)

    def code_of(exe: bytes, para: int) -> bytes:
        mz = parse_mz(exe)
        seg = bytes(mz.image[para * 16:para * 16 + 4096])
        start = seg.find(baked_code[:32])
        assert start >= 0, "Crt code block not found in the segment"
        return seg[start:start + len(baked_code)]

    link_map = parse_map(rebuilt["OTCHLAN.MAP"].decode("latin1"))
    linked_para = next(para for para, name in link_map.segments.items()
                       if name == "Crt")
    linked_code = code_of(rebuilt["OTCHLAN.EXE"], linked_para)
    # The linker rebases the unit's own data references, so the
    # linked code matches the image everywhere but the relocation
    # words.
    rebased = set()
    for reloc in baked_block.relocs:
        rebased.update((reloc.offset, reloc.offset + 1))
    assert [pos for pos in range(len(baked_code))
            if pos not in rebased and baked_code[pos] != linked_code[pos]] == []

    original_para = origin_paragraph(bundle.get("_Crt.PAS")
                                      or bundle["Crt.PAS"])
    assert original_para is not None
    game_code = code_of(original_data, original_para)
    record = parse_patch_file(
        (Path(__file__).parents[1] / "tools" / "tp701.patches"
         / "crt.tpu.patch.1").read_text())
    for offset, original, patched_bytes in record.spans:
        # A span byte may now be a relocation word (the patch moves
        # the delay calibration's stores, and the record carries
        # their relocation entries, see crtreloc_probe.py); only
        # the non-relocated span bytes reach the link verbatim.
        for pos in range(offset, offset + len(patched_bytes)):
            if pos in rebased:
                continue
            assert linked_code[pos] == patched_bytes[pos - offset]
            assert game_code[pos] == patched_bytes[pos - offset]
        assert original != patched_bytes
    # The linked unit's relocated words sit where the game's do.
    game_relocs = {off for seg, off in parse_mz(original_data).relocs
                   if seg == original_para}
    game_seg = bytes(parse_mz(original_data).image[
        original_para * 16:original_para * 16 + 1568])
    linked_seg = bytes(parse_mz(rebuilt["OTCHLAN.EXE"]).image[
        linked_para * 16:linked_para * 16 + 1568])
    assert [pos for pos in range(1568)
            if game_seg[pos] != linked_seg[pos]
            and not any(0 <= pos - r < 2 for r in game_relocs)] == []


def test_otchlan_minted_tpu_links_standalone():
    """The provided Crt.TPU links without its PAS+OBJ sources.

    The full build absorbs the verbatim OBJ into the unit TPU;
    relinking with only the TPU preplaced (no Crt.PAS, no
    Crt.OBJ) yields a byte-identical EXE. That is the artifact
    the project dir provides: the unit kind the original build
    consumed, produced here by compilation, not binary surgery.
    Minted TPUs carry one build-stamped byte (src-name area),
    so cross-build TPU equality is not pinned - EXE equality is.
    """
    _require_toolchain("7.01")
    original_data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    bundle = reconstruct_bundle(original_data, "OTCHLAN.EXE")
    sources = {filename[:-4]: contents for filename, contents in bundle.items()
               if filename.endswith(".PAS")}
    ref = dosbox.compile_make("7.01", sources, "OTCHLAN",
                              objects=workdir_files(bundle, "7.01"))
    assert "OTCHLAN.EXE" in ref, ref.get("OTCHLAN.LOG", b"").decode("latin1")
    assert "Crt.TPU" in ref
    tpu = ref["Crt.TPU"]
    from tpdecomp import tpu as _tpu
    assert _tpu.parse_tpu(tpu).name == "Crt"
    src2 = {stem: text for stem, text in sources.items() if stem != "Crt"}
    obj2 = {fn: blob for fn, blob in workdir_files(bundle, "7.01").items()
            if fn != "Crt.OBJ"}
    obj2["Crt.TPU"] = tpu
    again = dosbox.compile_make("7.01", src2, "OTCHLAN", objects=obj2)
    assert "OTCHLAN.EXE" in again, again.get("OTCHLAN.LOG", b"").decode("latin1")
    assert again["OTCHLAN.EXE"] == ref["OTCHLAN.EXE"]


def test_otchlan_link_ledger_applies_tpu_bundle():
    """link_ledger harvests the TPU, underscores the wrapper, rows the TPU.

    End to end on the real bundle: the returned files carry
    Crt.TPU with _Crt.PAS/_Crt.OBJ audit beside it (no
    Crt.PAS/Crt.OBJ), exactly one row names the Crt
    segment (keyed on the TPU, paired at the linked paragraph
    the main segment's size selects), and the linked EXE
    matches the direct PAS+OBJ build byte for byte.
    """
    _require_toolchain("7.01")
    from tpdecomp.ledger import link_ledger
    original_data = (Path(__file__).parent / "OTCHLAN.EXE").read_bytes()
    bundle = reconstruct_bundle(original_data, "OTCHLAN.EXE")
    rows, version, note, files = link_ledger(original_data, bundle)
    assert note is None, note
    assert version == "7.01"
    assert "Crt.TPU" in files
    assert "Crt.PAS" not in files and "Crt.OBJ" not in files
    assert files["_Crt.PAS"].startswith("unit _Crt;\n")
    assert "{$L _Crt.OBJ}" in files["_Crt.PAS"]
    assert "{ patch Crt.1 }" in files["_Crt.PAS"]
    names = sorted(row.filename for row in rows or [])
    assert "Crt.TPU" in names and "Crt.PAS" not in names
    assert "_Crt.PAS" not in names
    row = next(row for row in rows or [] if row.filename == "Crt.TPU")
    # The paragraph follows the source-emitted units: every
    # demand unit compiles now, so the segment before Crt sizes
    # to the rebuilt units. 0D57 keeps all 49 procedures (the
    # BASM near call to P4D1E references it) and its segment
    # sizes to the original 26976 bytes, and the 128-byte Dos
    # stub precedes Crt exactly as the original EXE lays it out
    # (relocation ranges 1B44..1B4C, 1B4C..1BAE).
    assert row.linked_para == 0x1B4C
    # The provided TPU links: the segment is the original's size.
    assert row.orig_size == 1568 and row.linked_size == 1568
    sources = {fn[:-4]: c for fn, c in bundle.items()
               if fn.endswith(".PAS")}
    ref = dosbox.compile_make("7.01", sources, "OTCHLAN",
                              objects=workdir_files(bundle, "7.01"))
    from tpdecomp.ledger import _link_sources
    sources2 = _link_sources(files)
    assert "Crt1" not in sources2 and "_Crt1" not in sources2
    again = dosbox.compile_make("7.01", sources2, "OTCHLAN",
                                objects=workdir_files(files, "7.01"))
    assert again["OTCHLAN.EXE"] == ref["OTCHLAN.EXE"]


def _run_exe(exe: bytes, name: str, stdin_text: bytes, timeout: int = 90):
    """Run an EXE under DOSBox-X with piped stdin, capturing stdout.

    Returns the captured output bytes; raises TimeoutExpired when the
    program does not exit in time (it may be waiting for input the
    script never sends). Headless stdin of the harness itself stays
    detached so only the scripted input reaches the guest.
    """
    import subprocess
    import tempfile
    from pathlib import Path as _Path
    from dosbox import dosbox_cmd as _dosbox_cmd
    cmd = _dosbox_cmd()
    assert cmd is not None, "DOSBox-X is not available"
    import os as _os
    with tempfile.TemporaryDirectory() as td:
        work = _Path(td)
        (work / name).write_bytes(exe)
        (work / "in.txt").write_bytes(stdin_text)
        (work / "run.conf").write_text(
            "[sdl]\noutput=surface\n[cpu]\ncycles=max\n[autoexec]\n"
            f"mount c {work}\nc:\n{name} < in.txt > out.txt\nexit\n")
        env = dict(_os.environ, SDL_VIDEODRIVER="dummy")
        subprocess.run(cmd + ["-conf", str(work / "run.conf"), "-nogui",
                              "-silent", "-exit"],
                       env=env, timeout=timeout, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        out = work / "OUT.TXT"
        assert out.exists(), "no captured stdout"
        return out.read_bytes()


def test_implicit_file_io_runs_clean():
    """Implicit Write/ReadLn runs: TPC's files are always open.

    The game init that opened G06A2h/G07A2h is dead bytes in the
    rebuild, so converted statements name the standard files
    implicitly. This pins the behavior end to end: no Runtime
    error 103/105, stdin flows through, stdout matches exactly.
    """
    _require_toolchain("7.01")
    output = dosbox.compile_all("7.01", {"IOTEST": (
        "program IOTEST;\nvar S: string;\nbegin\n"
        "  WriteLn('hello-title');\n"
        "  WriteLn('num=', 42);\n"
        "  ReadLn(S);\n"
        "  WriteLn('got:', S);\nend.\n")})
    assert "IOTEST.EXE" in output, output.get("IOTEST.LOG", b"").decode("latin1")
    out = _run_exe(output["IOTEST.EXE"], "IOTEST.EXE", b"abc\r\n")
    assert out == b"hello-title\r\nnum=42\r\ngot:abc\r\n"


def test_implicit_integer_read_runs_clean():
    """Implicit ReadLn(Integer) runs: the integer-arm lowering reads.

    Converted `ReadLn(G01Dx)` statements name Input implicitly and
    TPC lowers them through its per-link integer arm (probe RDINT
    in probes/py/rdint_probe.py); this pins the behavior end to
    end alongside the byte gate: stdin parses as a number.
    """
    _require_toolchain("7.01")
    output = dosbox.compile_all("7.01", {"INTTEST": (
        "program INTTEST;\nvar I: Integer;\nbegin\n"
        "  ReadLn(I);\n"
        "  WriteLn(I + 1);\nend.\n")})
    assert "INTTEST.EXE" in output, output.get("INTTEST.LOG", b"").decode("latin1")
    out = _run_exe(output["INTTEST.EXE"], "INTTEST.EXE", b"41\r\n")
    assert out == b"42\r\n"


def test_arithmetic_statements_run_clean():
    """Assignment operators run: zero, add/sub const/var, long ops.

    The converted `W := 0`, `W := A +/- C`, `W := A +/- B`, and
    `L := L +/- C/V` statements rebuild byte-exactly (bundle
    gate); this pins the behavior end to end alongside it, over
    the exact operator set the emitters accept - including the
    inc/dec spellings of `+/-1` and `+/-2`.
    """
    _require_toolchain("7.01")
    output = dosbox.compile_all("7.01", {"ARTRUN": (
        "program ARTRUN;\nvar W, A, B: Word;\nvar L: LongInt;\nbegin\n"
        "  W := 0;\n"
        "  A := 20;\n"
        "  B := 6;\n"
        "  W := A + 1;\n"
        "  WriteLn(W);\n"
        "  W := A - 2;\n"
        "  WriteLn(W);\n"
        "  W := A + 10;\n"
        "  WriteLn(W);\n"
        "  W := A - B;\n"
        "  WriteLn(W);\n"
        "  W := A + B;\n"
        "  WriteLn(W);\n"
        "  L := 0;\n"
        "  L := L + 5000;\n"
        "  WriteLn(L);\n"
        "  L := L - 100;\n"
        "  WriteLn(L);\n"
        "  L := L + A;\n"
        "  WriteLn(L);\nend.\n")})
    assert "ARTRUN.EXE" in output, output.get("ARTRUN.LOG", b"").decode("latin1")
    out = _run_exe(output["ARTRUN.EXE"], "ARTRUN.EXE", b"")
    assert out == (b"21\r\n18\r\n30\r\n14\r\n26\r\n"
                   b"5000\r\n4900\r\n4920\r\n")


def test_numeric_ifs_run_clean():
    """Numeric ifs run: equality, relational, var-var, far then.

    The converted `if A rel B then` statements rebuild
    byte-exactly (bundle gate); this pins the behavior end to
    end alongside it, over every condition shape the emitters
    accept - including the je-over-jmp far lowering and the
    signed/unsigned jump selection.
    """
    _require_toolchain("7.01")
    body = []
    for k in range(60):
        body.append(f"  if W = {k} then")
        body.append("  begin")
        body.append(f"    W := {k + 1};")
        body.append("  end;")
    big = ["  if W = 60 then", "  begin"]
    for k in range(40):
        big.append("    W := 61;")
    big.append("  end;")
    output = dosbox.compile_all("7.01", {"CONDRUN": (
        "program CONDRUN;\nvar W: Word;\nvar I: Integer;\nbegin\n"
        "  W := 14;\n"
        "  if W = 14 then WriteLn('eq');\n"
        "  if W <> 15 then WriteLn('ne');\n"
        "  if W > 10 then WriteLn('gt');\n"
        "  if W >= 14 then WriteLn('ge');\n"
        "  if W < 20 then WriteLn('lt');\n"
        "  if W <= 14 then WriteLn('le');\n"
        "  I := -5;\n"
        "  if I < 0 then WriteLn('neg');\n"
        "  if I > -10 then WriteLn('sgt');\n"
        "  if W = W then WriteLn('vv');\n"
        + "\n".join(body) + "\n"
        + "\n".join(big) + "\n"
        "  WriteLn(W);\nend.\n")})
    assert "CONDRUN.EXE" in output, output.get("CONDRUN.LOG", b"").decode("latin1")
    out = _run_exe(output["CONDRUN.EXE"], "CONDRUN.EXE", b"")
    assert out == (b"eq\r\nne\r\ngt\r\nge\r\nlt\r\nle\r\n"
                   b"neg\r\nsgt\r\nvv\r\n61\r\n")


def test_repeat_loops_run_clean():
    """Repeat loops run: equality, inequality, relational, nested.

    The converted `repeat body until cond` statements rebuild
    byte-exactly (bundle gate); this pins the behavior end to
    end alongside it, over every numeric exit shape the
    emitters accept. The KeyPressed exit has no runtime proof:
    headless stdin cannot signal the BIOS keyboard it tests,
    so an unattended run would hang instead of exiting.
    """
    _require_toolchain("7.01")
    big = ["  repeat"]
    for k in range(29):
        big.append("    W := W + 1;")
    big.append("  until W = 40;")
    output = dosbox.compile_all("7.01", {"REPRUN": (
        "program REPRUN;\nvar W: Word;\nvar I: Integer;\nbegin\n"
        "  W := 0;\n"
        "  repeat\n"
        "    W := W + 1;\n"
        "  until W = 10;\n"
        "  WriteLn(W);\n"
        "  repeat\n"
        "    W := W + 1;\n"
        "  until W <> 12;\n"
        "  WriteLn(W);\n"
        "  I := 0;\n"
        "  repeat\n"
        "    I := I + 1;\n"
        "    if I = 3 then WriteLn('three');\n"
        "  until I = 5;\n"
        "  WriteLn(I);\n"
        + "\n".join(big) + "\n"
        "  WriteLn(W);\nend.\n")})
    assert "REPRUN.EXE" in output, output.get("REPRUN.LOG", b"").decode("latin1")
    out = _run_exe(output["REPRUN.EXE"], "REPRUN.EXE", b"")
    assert out == b"10\r\n11\r\nthree\r\n5\r\n40\r\n"


def test_string_ifs_run_clean():
    """String compares run: equality, inequality, nested, far then.

    The converted `if S = 'lit' then` statements rebuild
    byte-exactly (bundle gate); this pins the behavior end to
    end alongside it. Literals hoist per procedure in the
    rebuild while the originals stay as data - stdout matching
    exactly proves the pairing.
    """
    _require_toolchain("7.01")
    big = ["  if S = 'akwa' then", "  begin"]
    for k in range(40):
        big.append("    W := W + 1;")
    big.append("  end;")
    output = dosbox.compile_all("7.01", {"STRIF": (
        "program STRIF;\nvar S: string;\nvar W: Word;\nbegin\n"
        "  S := 'akwa';\n"
        "  if S = 'akwa' then WriteLn('eq');\n"
        "  if S <> 'zzz' then WriteLn('ne');\n"
        "  if S = 'akwa' then\n"
        "  begin\n"
        "    if W = 0 then WriteLn('nested');\n"
        "  end;\n"
        + "\n".join(big) + "\n"
        "  WriteLn(W);\nend.\n")})
    assert "STRIF.EXE" in output, output.get("STRIF.LOG", b"").decode("latin1")
    out = _run_exe(output["STRIF.EXE"], "STRIF.EXE", b"")
    assert out == b"eq\r\nne\r\nnested\r\n40\r\n"


def _tpc_standard_files(code: bytes, relocs) -> tuple:
    """(Input, Output) data offsets from a linked System init.

    TPC opens its standard files in the System init (Assign + Reset
    for Input, Assign + Rewrite for Output, in that order); each
    file variable rides along as `mov r16, imm` ahead of a
    `push ds`. The offsets move per link (they follow unit and
    program data), so the bundle gate discovers them instead of
    pinning them.
    """
    from tpdecomp.disasm import disassemble
    from tpdecomp.helpers import shape_offsets as _shapes
    bodies = {off for off, shape in _shapes(code).items()
              if shape.name in ("file_open_reset", "file_open_rewrite")}
    found = []
    insns = list(disassemble(code[:0x200], 0,
                             {o for o in relocs if o < 0x200}))
    for n, ins in enumerate(insns):
        if ins.mnemonic != "call" or ins.branch_target not in bodies:
            continue
        # Nearest setup wins: each open call's file variable is the
        # closest `mov` + `push ds` above it (the name literal in
        # between pushes cs instead).
        for m in range(n - 1, max(0, n - 16) - 1, -1):
            window = insns[m:m + 3]
            if len(window) == 3 and window[0].mnemonic == "mov" \
                    and len(window[0].raw) == 3 \
                    and window[0].raw[0] in (
                        0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF) \
                    and not window[0].reloc \
                    and window[1].raw == b"\x1e" \
                    and window[2].raw in (b"\x50", b"\x57"):
                found.append(int.from_bytes(window[0].raw[1:3], "little"))
                break
    assert len(found) == 2, found
    return found[0], found[1]


def test_bombki_bundle_reproduces_all_relocated_code_segment_bytes(bombki_bundle, bombki_analysis, bombki_segments):
    """The union: Pascal main segment plus source/OMF linked units.

    Every supplied unit lands on its original paragraph, and the
    rebuilt file matches the original byte for byte (raw compare,
    2026-10-19): opaque segments keep their bytes, the source units
    regenerate their native-WriteLn substitutions, and the MZ header,
    relocation table and fillers line up. The per-unit checks below
    still explain each contribution; the final assertion is the
    file-level gate. BOMBKI links the 7.01 toolchain (see detect_build).
    """
    _require_toolchain("7.01")
    original_data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    original = parse_mz(original_data)
    bundle = bombki_bundle
    sources = {filename[:-4]: contents for filename, contents in bundle.items()
               if filename.endswith(".PAS")}
    objects = link_objects(bundle)
    output = dosbox.compile_all("7.01", sources, objects=objects)
    rebuilt = parse_mz(output["BOMBKI.EXE"])
    link_map = parse_map(output["BOMBKI.MAP"].decode("latin1"))
    map_segments = link_map.segments
    main_segment = next(segment for segment, name in map_segments.items()
                        if name.lower() == "bombki")
    # Every far call the linear disassembly resolves (pre-entry and
    # body) becomes a real linkable call. The pre-entry sites sit
    # at the original offsets: the span-aligned procedure blocks
    # add no frame glue (see _span_pieces). Body sites sit off
    # the original's: the body starts where the dropped 33-byte
    # compiler startup glue was. Far calls whose opcodes the
    # disassembly cannot resolve (misclassified string records,
    # misaligned code gaps) stay as db data.
    art, split, original_system_seg, _, pre_relocs = bombki_analysis
    pre_strings, _, code_insns = _pre_entry_segments(
        split.pre_entry, pre_relocs)
    # Body Write/WriteLn sites (item 4) name these
    # pre-entry string records, so their literals drop
    # from the pre-entry db copies (drop+hoist).
    record_text = {s: bytes(t) for kind, s, _, t in pre_strings
                   if kind == "string"}
    resolved_pre = {i.addr + 3 for insns in code_insns.values()
                    for i in insns if i.far_call is not None}
    resolved = (resolved_pre
                | {i.addr + 3 for i in split.body if i.far_call is not None})
    assert resolved <= original.reloc_linear()
    bombki_end = min(segment for segment in map_segments
                     if segment != main_segment) * 16
    # Pairing v2: TPC-regenerated StackCheck prologues have no
    # original counterpart at their positions (and dropped
    # explicit pairs have no rebuilt one), so both sides filter
    # them before the sorted zip below. Order is preserved
    # everywhere else (drops/pools/frames carry no relocs;
    # converted calls keep theirs one-for-one).
    orig_checks = set()
    for insns in code_insns.values():
        ordered = sorted(insns, key=lambda i: i.addr)
        for first, second in zip(ordered, ordered[1:]):
            if second.addr == first.end and first.raw == b"\x31\xC0" \
                    and second.far_call is not None \
                    and second.far_call[0] == original_system_seg:
                orig_checks.add(second.addr + 3)
    assert len(orig_checks) == 19
    # Layout order is entry-last on both sides after the _C split
    # ([chunks][_C0][_C1][main][startup]), so the pre-entry block
    # is a prefix of the sorted relocs: kept/converted calls plus
    # TPC-regenerated checks. The startup tail never enters.
    all_main = sorted(site for site in rebuilt.reloc_linear()
                      if main_segment * 16 <= site < bombki_end)
    assert len(all_main) == 3282
    tpc_checks = set()
    tpc_pat = bytes.fromhex("5589e531c09acd02")
    tpc_sys = next(segment for segment, name in map_segments.items()
                   if name.lower() == "system").to_bytes(2, "little")
    for match in re.finditer(re.escape(tpc_pat),
                             bytes(rebuilt.image[main_segment * 16:bombki_end])):
        pos = main_segment * 16 + match.start() + 8
        if bytes(rebuilt.image[pos:pos + 2]) == tpc_sys \
                and pos in rebuilt.reloc_linear():
            tpc_checks.add(pos)
    assert len(tpc_checks) == 20
    # The entry `Randomize;` has no original counterpart (its call
    # sat in the dropped startup glue, outside every resolved
    # set), so its rebuilt far call is filtered like the checks:
    # TPC's randomize core by fingerprint, segment word aside.
    rb_bounds = dict(
        parse_mz(output["BOMBKI.EXE"]).relocation_segment_ranges())
    sys_para = next(segment for segment, name in map_segments.items()
                    if name.lower() == "system")
    rnd_shapes = shape_offsets(
        rebuilt.image[sys_para * 16:rb_bounds[sys_para] * 16])
    rnd_core = next(offset for offset, shape in rnd_shapes.items()
                    if shape.name == "randomize")
    rnd_sys = sys_para.to_bytes(2, "little")
    rnd_extra = set()
    for site in all_main:
        if site in tpc_checks:
            continue
        if bytes(rebuilt.image[site - 3:site]) == b"\x9A" + \
                rnd_core.to_bytes(2, "little") \
                and bytes(rebuilt.image[site:site + 2]) == rnd_sys \
                and site in rebuilt.reloc_linear():
            rnd_extra.add(site)
    assert len(rnd_extra) == 1
    rebuilt_pre = {site - main_segment * 16 for site in all_main[:1897]
                   if site not in tpc_checks and site not in rnd_extra}
    # Converted mixed procedures insert TPC frames ahead of their
    # bodies (plus hoisted literal pools, minus dropped records),
    # shifting every downstream pre-entry offset; the shift is
    # piecewise-constant with drops going negative (order
    # preserved, counts match exactly - dropped records never
    # overlap relocations), so pair the sorted reloc
    # sites into constant runs.
    assert len(rebuilt_pre) == len(resolved_pre - orig_checks)
    # Exact per-site deltas (a run boundary only says the shift
    # changed somewhere since the previous reloc, so positioned
    # reads anchor at reloc sites below instead of interpolating).
    exact = {orig: new - orig for orig, new in
             sorted(zip(sorted(resolved_pre - orig_checks),
                        sorted(rebuilt_pre)))}
    assert {orig + exact[orig]
            for orig in resolved_pre - orig_checks} == rebuilt_pre

    def pre_shift(addr):
        delta = 0
        for site in sorted(exact):
            if site <= addr:
                delta = exact[site]
            else:
                break
        return delta
    # The observed 1BC4h far entry is exposed by its discovered unit
    # procedure name; the rendered call names that public directly
    # instead of a base symbol plus a numeric offset.
    assert "P022B;" in sources["BOMBKI"]
    # The call itself keeps its bytes; only its segment word
    # follows the link (anchored at that word's own reloc; body
    # _C splits grow the main segment, so the unit paragraphs
    # move and the gate maps them by name).
    unit_1bc4 = next(segment for segment, name in map_segments.items()
                     if name == "TPD1BC4")
    assert 0x16FC in exact
    expected_call = bytearray(original.image[0x16F9:0x16FE])
    expected_call[3:5] = unit_1bc4.to_bytes(2, "little")
    assert rebuilt.image[0x16FC + exact[0x16FC] - 3:
                         0x16FC + exact[0x16FC] + 2] == expected_call
    # Ten pre-entry pieces regenerate natively: 144 WriteLn(Text,
    # literal) shapes in plain pieces plus 81 in mixed chunks, one
    # string assignment, fifteen mixed-arity
    # Writes, and 112 string-compare conditions. The main
    # block's own Write/WriteLn statements convert the same
    # way (item 4, _body_write_sites), taking the source
    # tallies to 612 WriteLn and 45 mixed-arity Writes (one
    # through the chunk multi-write path, two LongInt-pair
    # plus fourteen ShortInt-cast chunk writes new);
    # every helper call moves its fixup to TPC's System
    # segment. TPC uses its own System helpers (WriteStr
    # 0701h matching the original's in this link; bounded
    # copy 07D7h vs 0900h; equality 08AEh vs 09D7h; the
    # long, char, and closer arms matching) and its own
    # System segment; all call-site positions remain exact.
    bounds = dict(original.relocation_segment_ranges())
    helpers = shape_offsets(
        original.image[original_system_seg * 16:bounds[original_system_seg] * 16])
    write_sites, w_literals = _writeln_sites(
        split.pre_entry, pre_relocs, helpers)
    assign_sites, a_literals = _strassign_sites(
        split.pre_entry, pre_relocs, helpers)
    mixed_sites, m_literals = _writemix_sites(
        split.pre_entry, pre_relocs, helpers)
    cond_sites, c_literals = _cond_sites(
        split.pre_entry, pre_relocs, helpers)
    gate_items = _var_items(original_data, split, pre_relocs)
    var_names = _var_name_map(gate_items, None)
    # Same byte-cell rule as the pipeline: byte-array members
    # name `Bxxxx[i]` for the cbw groups.
    for off, entry in _byte_cell_names(gate_items, "").items():
        var_names.setdefault(off, entry)
    gate_arrays = _byte_arrays(gate_items)
    # Body Write/WriteLn sites (item 4): the main block
    # lowers the same shapes the pre-entry pieces convert
    # (see _body_write_sites). Counted for the relocation
    # tally below; each statement's helper calls move their
    # fixups from the original System segment to TPC's.
    body_write_sites, _ = _body_write_sites(
        split, helpers, var_names, record_text)
    text_names = {o: n for o, (n, k) in var_names.items() if k == "text"}
    plain, _ = _plain_spans(
        split.pre_entry, pre_relocs, write_sites,
        {**w_literals, **a_literals, **m_literals, **c_literals},
        text_names, assign_sites,
        {o: n for o, (n, k) in var_names.items() if k == "string"},
        mixed_sites,
        {o: n for o, (n, k) in var_names.items() if k == "integer"},
        cond_sites)
    assert plain == {0x36F4, 0x39BE, 0x3E8E, 0x4ADD, 0x4F53, 0x51C3,
                     0x548A, 0x571E, 0x5923, 0x68BC}
    # A same-line body join can put a call on its `if ... then`
    # header, so count the statement anywhere.
    assert len(re.findall(r"\bWriteLn\(", sources["BOMBKI"])) == 615
    # Fused `and` headers keep every condition text once, so
    # condition tallies count occurrences in non-or `if` lines
    # (game literals never hold ` or ` or ` and `, verified;
    # or-chain disjuncts tally separately below).
    if_lines = [line for line in sources["BOMBKI"].splitlines()
                if re.match(r"^[ \t]*if ", line) and " or " not in line]
    assert "  G0564 := 'PAMIETAJ';" in sources["BOMBKI"]
    assert sources["BOMBKI"].count(
        "  Write(G019C, '%.',"
        " G01D4, '>');") == 45
    # Near `and`-chain heads (BOMKI 291Ch and siblings, then the
    # plain pieces' 3E8Eh/4F53h/548Ah/68BCh heads): the natural
    # wrapper replaces each `if <> there goto join;` row and its
    # db transfer, so the `G0564 = '` heads include the converted
    # sites while their `<>` rows fold in; exit-targeted rows then
    # read as early exits (`if G0564 = 'x' then Exit;`, 13 of
    # them), and the body's far-jump tails stay data (the raw
    # `db 0E9h` form), keeping their `<>` heads. 320 `=` and 25
    # `<>` since the main procedures render through the unit
    # renderer: the 16EF race chain spells its `and` of `<>`
    # guards (and its POL-ELF goto tail) instead of two `=` heads.
    assert sum(line.count("G0564 = '") for line in if_lines) == 320
    # Far-goto exits convert through the suffix rule (stale
    # goto indexes once dissolved them all; re-resolved by
    # site, 27 WYJSCIE gotos convert): a converted jump
    # cannot cross a statement part, so pinning heads yield
    # through far-goto feedback until parts link.
    assert sum(line.count("G0564 <> '") for line in if_lines) == 25
    system_para = next(segment for segment, name in map_segments.items()
                       if name.lower() == "system")
    # Dropped StackCheck prologues (source units compile checked
    # spans under the ambient {$S+}, probe STACKCHECK in
    # probes/py/stackcheck_probe.py): the original pair
    # regenerates with TPC's own 02CDh (same System layout in
    # this link, so no offset substitution), and only the
    # segment word moves, blob to stock System. Spans detected
    # exactly like the emitter (frame, xor, far call into the
    # original System, unanimous per unit).
    dropped_checks: dict[int, list[int]] = {}
    for unit_para in (0x0F5D, 0x129D, 0x1BC4):
        check_spans = analyse_unit(original_data, unit_para)
        check_base = unit_para * 16
        check_code = original.image[check_base:
                                    check_base + check_spans.size]
        check_offs = set()
        pairs = []
        for span_start, _ in check_spans.spans:
            pair = bytes(check_code[span_start:span_start + 10])
            if pair[:3] == b"\x55\x89\xe5" and pair[3:5] == b"\x31\xC0" \
                    and pair[5] == 0x9A and int.from_bytes(
                        pair[8:10], "little") == original_system_seg:
                check_offs.add(int.from_bytes(pair[6:8], "little"))
                pairs.append(span_start)
        assert check_offs == {0x02CD}, (hex(unit_para), check_offs)
        dropped_checks[unit_para] = pairs
    assert {para: len(spans) for para, spans in dropped_checks.items()} == \
        {0x0F5D: 12, 0x129D: 33, 0x1BC4: 1}
    # Plain-span StackCheck prologues (main compiles checked plain
    # procedures under the ambient {$S+}, probe NEARCHECK in
    # probes/py/nearcheck_probe.py): unanimous helper like units;
    # TPC regenerates frame, xor and its own 02CDh (same System
    # layout in this link), so only the segment word moves, blob
    # to stock System. Converted mixed-chunk prologues drop the
    # same way (their TPC frame and check regenerate under the
    # same ambient); the census below covers both.
    plain_dropped = []
    plain_offs = set()
    for span_start in sorted(plain):
        pair = bytes(split.pre_entry[span_start:span_start + 10])
        if pair[:3] == b"\x55\x89\xE5" and pair[3:5] == b"\x31\xC0" \
                and pair[5] == 0x9A and int.from_bytes(
                    pair[8:10], "little") == original_system_seg:
            plain_offs.add(int.from_bytes(pair[6:8], "little"))
            plain_dropped.append(span_start)
    assert plain_offs == {0x02CD}
    assert len(plain_dropped) == 10
    assert sources["BOMBKI"].count("TPDR1C71 + 02CDh") == 0
    for span_start in plain_dropped:
        # Dropped pairs filter out of exact, so anchor at the
        # span's first surviving far call instead: entry code is
        # byte-identical both sides (conversions preserve bytes,
        # drops never land inside span code), and both prologues
        # are 10 bytes, so the rebuilt procedure start falls out.
        assert span_start + 8 in orig_checks
        proc_spans = _procedure_spans(split.pre_entry)
        span_end = next(end for start, end in proc_spans
                        if start == span_start)
        span_relocs = {o for o in pre_relocs
                       if span_start <= o < span_end}
        anchor = None
        for ins in disassemble(split.pre_entry[span_start:span_end],
                               span_start, span_relocs):
            if ins.far_call is not None and ins.addr + 3 in exact:
                anchor = ins.addr + 3
                break
        assert anchor is not None
        base = main_segment * 16 + anchor + exact[anchor]
        proc = base - (anchor - span_start)
        assert bytes(rebuilt.image[proc:proc + 10]) == \
            b"\x55\x89\xE5\x31\xC0\x9A\xCD\x02" + \
            system_para.to_bytes(2, "little")
        assert proc + 8 in rebuilt.reloc_linear()
    spans = _procedure_spans(split.pre_entry)
    def in_plain_span(addr):
        return any(start in plain and start <= addr < end
                   for start, end in spans)
    # Every converted site rebuilds byte-exactly at its original
    # position with TPC's helper targets: WriteLn and mixed arms keep
    # their offsets here, the bounded copy and equality helpers move.
    # TPC's Read pair offsets are discovered, not pinned: the string
    # arm and terminator move per link, IOResult does not.
    read_sites = _readln_sites(split.pre_entry, pre_relocs, helpers)
    assert len(read_sites) == 19
    rebuilt_bounds = dict(
        parse_mz(output["BOMBKI.EXE"]).relocation_segment_ranges())
    new_shapes = shape_offsets(
        rebuilt.image[system_para * 16:rebuilt_bounds[system_para] * 16])
    new_helpers = {}
    for offset, shape in new_shapes.items():
        if shape.name in ("text_read_str", "text_readln", "text_write_close",
                          "io_check"):
            new_helpers.setdefault(shape.name, offset)
    assert set(new_helpers) == {"text_read_str", "text_readln",
                                "text_write_close", "io_check"}
    # Every TPC helper offset in one table (discovered, not
    # pinned): the file quartet, the Read integer arm and its
    # closer, and the LongInt cores.
    tpc_helpers = {}
    for offset, shape in new_shapes.items():
        tpc_helpers.setdefault(shape.name, offset)
    assert {"file_assign", "file_open_reset", "file_open_rewrite",
            "file_close", "io_check", "text_read_int", "text_readln",
            "text_write_close", "long_div", "str_insert", "str_eq",
            "text_write_str", "text_writeln", "text_write_long",
            "text_write_char", "random_limit"} <= set(tpc_helpers)
    file_helpers = {name: tpc_helpers[name]
                    for name in ("file_assign", "file_open_reset",
                                 "file_open_rewrite", "file_close",
                                 "io_check")}
    # Qualified exactly like the emitter (shared helper): the file
    # must name a Text variable, an Assign name a known record, no
    # jump may land inside, the shape within one span.
    raw_sites, file_literals = _file_sites(split.pre_entry, pre_relocs,
                                           helpers)
    file_targets = {i.branch_target for insns in code_insns.values()
                    for i in insns if i.branch_target is not None}
    file_targets |= {i.branch_target for i in split.body
                     if i.branch_target is not None}
    file_spans = _procedure_spans(split.pre_entry)
    qualified = _qualify_file_sites(
        raw_sites, text_names,
        {**w_literals, **a_literals, **m_literals, **c_literals,
         **file_literals},
        file_targets, file_spans)
    assert sorted(qualified) == [0x2BEA, 0x2BF9, 0x355E,
                                 0x7DA7, 0x7DB6, 0x856E]
    assert sources["BOMBKI"].count("Assign(G007E,") == 2
    assert sources["BOMBKI"].count("Reset(G007E);") == 1
    assert sources["BOMBKI"].count("Rewrite(G007E);") == 1
    assert sources["BOMBKI"].count("Close(G007E);") == 2
    file_moves = 0
    for address, (kind, file_off, arg, length) in sorted(qualified.items()):
        # Anchored at the first helper call's own segment-word
        # reloc (exact per-site delta, never interpolated): the
        # contiguous shape read derives its base from it.
        anchor = address + (13 if kind == "assign" else 8)
        assert anchor in exact
        base = main_segment * 16 + anchor + exact[anchor] \
            - (13 if kind == "assign" else 8)
        expected_file = bytearray(split.pre_entry[address:address + length])
        assert expected_file[1:3] == (0x7E).to_bytes(2, "little")
        if kind == "assign":
            expected_file[11:13] = file_helpers["file_assign"].to_bytes(
                2, "little")
            expected_file[13:15] = system_para.to_bytes(2, "little")
            # The name pointer (shape offset +6, second `mov di`)
            # follows TPC's hoisted pool (position discovered,
            # content pinned): patch it like a file word.
            name_at = int.from_bytes(
                bytes(rebuilt.image[base + 6:base + 8]), "little")
            expected_file[6:8] = name_at.to_bytes(2, "little")
            assert bytes(rebuilt.image[main_segment * 16 + name_at:
                                       main_segment * 16 + name_at + 10]) == \
                b"\x09pliki.tpu"
        else:
            core = {"open": file_helpers["file_open_rewrite"]
                    if arg else file_helpers["file_open_reset"],
                    "close": file_helpers["file_close"]}[kind]
            expected_file[6:8] = core.to_bytes(2, "little")
            expected_file[8:10] = system_para.to_bytes(2, "little")
            expected_file[11:13] = file_helpers["io_check"].to_bytes(
                2, "little")
            expected_file[13:15] = system_para.to_bytes(2, "little")
        assert bytes(rebuilt.image[base:base + length]) == expected_file, \
            f"file site {address:04X}h"
        for rel in ([13] if kind == "assign" else [8, 13]):
            assert base + rel in rebuilt.reloc_linear()
        file_moves += 1 + (kind != "assign")
    assert file_moves == 10
    # Converted statements name the standard files implicitly, so TPC
    # binds its own Input/Output (discovered above, link-dependent)
    # where the original pushed 06A2h/07A2h. Every converted site in
    # this bundle uses the pair; anything else would keep bytes the
    # gate cannot predict, so the loops below assert membership.
    tpc_input, tpc_output = _tpc_standard_files(
        rebuilt.image[system_para * 16:rebuilt_bounds[system_para] * 16],
        {o - system_para * 16 for o in rebuilt.reloc_linear()
         if system_para * 16 <= o < rebuilt_bounds[system_para] * 16})
    file_map = {0x06A2: tpc_input, 0x07A2: tpc_output}
    # Every positioned read below anchors at the site's first
    # helper-call segment word (its own reloc, so the per-site
    # delta is exact, never interpolated across a run boundary).
    def anchored(address, rel):
        assert address + rel in exact
        return main_segment * 16 + address + rel \
            + exact[address + rel] - rel

    for address in sorted(read_sites):
        if not in_plain_span(address):
            continue
        assert read_sites[address][0] in file_map
        expected_read = bytearray(split.pre_entry[address:address + 29])
        expected_read[1:3] = file_map[read_sites[address][0]].to_bytes(
            2, "little")
        for rel, helper in (
                (14, new_helpers["text_read_str"]),
                (19, new_helpers["text_readln"]),
                (24, new_helpers["io_check"])):
            expected_read[rel + 1:rel + 3] = helper.to_bytes(2, "little")
            expected_read[rel + 3:rel + 5] = system_para.to_bytes(2, "little")
        base = anchored(address, 17)
        assert bytes(rebuilt.image[base:base + 29]) == expected_read, \
            f"readln site {address:04X}h"
    # Chunk 1-arg WriteLn converts exactly like the plain ones
    # (shared qualifier): their literals join the hoisted set
    # and drop from db, verified per site below with the same
    # 28-byte patching. Plain-span sites stay on the plain path.
    chunk_writes = {
        addr: site for addr, site in _qualify_writeln_sites(
            write_sites, text_names,
            {**w_literals, **a_literals, **m_literals, **c_literals,
             **file_literals},
            file_targets, file_spans).items()
        if not in_plain_span(addr)}
    assert len(chunk_writes) == 86
    # Chunk multi-group Write/WriteLn converts through the shared
    # write_stmt grammar (item 4): each value group plus the
    # closer/terminator and IOResult moves one helper fixup to
    # TPC's System segment, tallied below like the narrow ones.
    stmt_write_sites, stmt_write_literals = _write_stmt_sites(
        split.pre_entry, pre_relocs, helpers)
    chunk_write_stmts = {
        addr: site for addr, site in _qualify_chunk_write_stmts(
            stmt_write_sites, text_names,
            {**w_literals, **a_literals, **m_literals, **c_literals,
             **file_literals, **stmt_write_literals},
            var_names, file_targets, file_spans).items()
        if not in_plain_span(addr)}
    assert len(chunk_write_stmts) == 137
    # Chunk ReadLn/Read converts through the shared read shapes
    # (item 4, probes RD/RD1/RDBARE): the readln and closer
    # forms in chunks, the bare form in its plain span. Each
    # read call plus terminator/closer and IOResult moves one
    # helper fixup to TPC's System segment, tallied below.
    readstr_sites = _readstr_sites(split.pre_entry, pre_relocs, helpers)
    bareread_sites = _bareread_sites(split.pre_entry, pre_relocs, helpers)
    gate_string_names = {o: n for o, (n, k) in var_names.items()
                         if k == "string"}
    # Former chunk_readlns: the old chunk qualifier is retired
    # (unit-renderer convergence), so the gate counts the same
    # rule directly - shared span/jump gates plus the file and
    # string naming - over the site map.
    chunk_readlns = {
        addr: site for addr, site in _qualify_shape_sites(
            read_sites, file_targets, file_spans).items()
        if not in_plain_span(addr)
        and site[0] in text_names
        and site[1] in gate_string_names and site[2] == 0xFF}
    # The closer-form Read and the bare ReadLn render through the
    # unit renderer now (its read_str/readln rows); the gate
    # counts their sites with the same rules.
    chunk_strreads = {
        addr: site for addr, site in _qualify_shape_sites(
            readstr_sites, file_targets, file_spans).items()
        if not in_plain_span(addr) and site[0] in text_names
        and site[1] in gate_string_names and site[2] == 0xFF}
    chunk_barereads = {
        addr: site for addr, site in _qualify_shape_sites(
            bareread_sites, file_targets, file_spans).items()
        if not in_plain_span(addr) and site[0] in text_names}
    assert len(chunk_readlns) == 4 and len(chunk_strreads) == 1 \
        and len(chunk_barereads) == 0
    # Byte-exactness rides the whole-image assert below (the
    # closer form's file is a real file outside file_map, so
    # no per-site patching here); the tally below moves each
    # read call plus terminator/closer and IOResult.
    for address, (file_off, _, _) in sorted(write_sites.items()):
        if not in_plain_span(address) and address not in chunk_writes:
            continue
        assert file_off in file_map
        expected_site = bytearray(split.pre_entry[address:address + 28])
        expected_site[1:3] = file_map[file_off].to_bytes(2, "little")
        for rel, helper in ((13, "text_write_str"),
                            (18, "text_writeln"), (23, "io_check")):
            expected_site[rel + 1:rel + 3] = \
                tpc_helpers[helper].to_bytes(2, "little")
            expected_site[rel + 3:rel + 5] = system_para.to_bytes(2, "little")
        base = anchored(address, 16)
        # The literal pointer follows TPC's hoisted pool (position
        # discovered, content pinned: length byte plus text).
        lit_at = int.from_bytes(
            bytes(rebuilt.image[base + 6:base + 8]), "little")
        expected_site[6:8] = lit_at.to_bytes(2, "little")
        text = w_literals[write_sites[address][1]]
        assert bytes(rebuilt.image[main_segment * 16 + lit_at:
                                   main_segment * 16 + lit_at + 1 + len(text)]) == \
            bytes([len(text)]) + text
        assert bytes(rebuilt.image[base:base + 28]) == expected_site, \
            f"WriteLn site {address:04X}h"
    for address, (_, _, maxlen, _) in sorted(assign_sites.items()):
        if not in_plain_span(address):
            continue
        # Plain-core assigns always carry maxlen FF here (probe
        # MAXLEN: anything else is a sized destination or an
        # Insert through another core, never this statement).
        assert maxlen == 0xFF, f"assign site {address:04X}h"
        expected_assign = bytearray(split.pre_entry[address:address + 19])
        # The literal pointer (shape offset +1, `push cs` pool
        # record) follows TPC's hoisted pool: position discovered,
        # content pinned. The variable word at +6 is data-segment
        # stable.
        base = anchored(address, 17)
        lit_at = int.from_bytes(
            bytes(rebuilt.image[base + 1:base + 3]), "little")
        expected_assign[1:3] = lit_at.to_bytes(2, "little")
        text = a_literals[assign_sites[address][1]]
        assert bytes(rebuilt.image[main_segment * 16 + lit_at:
                                   main_segment * 16 + lit_at + 1 + len(text)]) == \
            bytes([len(text)]) + text
        # The bounded-copy core is discovered by fingerprint: the
        # linked System subset moves with the converted statement
        # set, so its offset is not a constant.
        expected_assign[15:17] = tpc_helpers["str_insert"].to_bytes(
            2, "little")
        expected_assign[17:19] = system_para.to_bytes(2, "little")
        assert bytes(rebuilt.image[base:base + 19]) == expected_assign, \
            f"assign site {address:04X}h"
    mixed_subs = ((14, "text_write_long"), (27, "text_write_str"),
                   (41, "text_write_long"), (52, "text_write_char"),
                   (57, "text_write_close"), (62, "io_check"))
    for address in sorted(mixed_sites):
        if not in_plain_span(address):
            continue
        file_off = mixed_sites[address][0]
        assert file_off in file_map
        expected_mixed = bytearray(split.pre_entry[address:address + 67])
        expected_mixed[1:3] = file_map[file_off].to_bytes(2, "little")
        for rel, helper in mixed_subs:
            expected_mixed[rel + 1:rel + 3] = \
                tpc_helpers[helper].to_bytes(2, "little")
            expected_mixed[rel + 3:rel + 5] = system_para.to_bytes(2, "little")
        base = anchored(address, 17)
        # The literal pointer (shape offset +20, `push cs` pool
        # record) follows TPC's hoisted pool: position discovered,
        # content pinned.
        lit_at = int.from_bytes(
            bytes(rebuilt.image[base + 20:base + 22]), "little")
        expected_mixed[20:22] = lit_at.to_bytes(2, "little")
        text = m_literals[mixed_sites[address][2]]
        assert bytes(rebuilt.image[main_segment * 16 + lit_at:
                                   main_segment * 16 + lit_at + 1 + len(text)]) == \
            bytes([len(text)]) + text
        assert bytes(rebuilt.image[base:base + 67]) == expected_mixed, \
            f"mixed site {address:04X}h"
    for address in sorted(cond_sites):
        if not in_plain_span(address):
            continue
        _, _, _, length, _ = cond_sites[address]
        expected_cond = bytearray(split.pre_entry[address:address + length])
        expected_cond[11:13] = tpc_helpers["str_eq"].to_bytes(
            2, "little")
        expected_cond[13:15] = system_para.to_bytes(2, "little")
        base = anchored(address, 13)
        # The literal pointer (shape offset +6, `push cs` pool
        # record) follows TPC's hoisted pool: position discovered,
        # content pinned.
        lit_at = int.from_bytes(
            bytes(rebuilt.image[base + 6:base + 8]), "little")
        expected_cond[6:8] = lit_at.to_bytes(2, "little")
        text = c_literals[cond_sites[address][1]]
        assert bytes(rebuilt.image[main_segment * 16 + lit_at:
                                   main_segment * 16 + lit_at + 1 + len(text)]) == \
            bytes([len(text)]) + text
        assert bytes(rebuilt.image[base:base + length]) == expected_cond, \
            f"cond site {address:04X}h"
    # Numeric Read sites (probe RDPLAIN): the file word (the
    # game's disk file) and the destination store keep their
    # offsets, while TPC's integer arm, the Write closer and
    # IOResult replace the blob trio. Qualified exactly like the
    # emitter: Text file, modeled Word/Integer destination, byte
    # array member, or modeled LongInt destination.
    gate_word_names = {off: (n, k) for off, (n, k) in var_names.items()
                       if k in ("word", "integer")}
    gate_long_names = {off: n for off, (n, k) in var_names.items()
                       if k == "longint"}
    gate_int_names = {off: n for off, (n, k) in var_names.items()
                      if k == "integer"}
    gate_byte_names = {off: n for off, (n, k) in var_names.items()
                       if k in ("byte", "shortint")}
    # Rendered by the unit renderer's read_int row now; the gate
    # counts the sites its destinations name.
    def read_dest(dest):
        kind, off = dest
        return (kind == "word" and off in gate_word_names
                or kind == "long" and off in gate_long_names
                or kind == "byte" and off in gate_byte_names)
    qualified_reads = {
        addr: site for addr, site in _qualify_shape_sites(
            _readint_sites(split.pre_entry, pre_relocs, helpers),
            file_targets, file_spans).items()
        if site[0] in text_names and read_dest(site[1])}
    assert len(qualified_reads) == 80
    assert sources["BOMBKI"].count("Read(G007E, ") == 80
    assert sources["BOMBKI"].count(
        "ReadLn(G007E, B0261);") == 1
    assert sources["BOMBKI"].count(
        "Read(G007E, G021A);") == 1
    for address, (_, _, terminator, length) in sorted(qualified_reads.items()):
        base = anchored(address, 8)
        expected_read = bytearray(split.pre_entry[address:address + length])
        assert expected_read[1:3] == (0x7E).to_bytes(2, "little")
        expected_read[6:8] = tpc_helpers["text_read_int"].to_bytes(
            2, "little")
        expected_read[8:10] = system_para.to_bytes(2, "little")
        closer = "text_readln" if terminator else "text_write_close"
        # The trailing pair sits at the same distance from the end
        # in both templates (the LongInt store pair only shifts the
        # middle): the calls start at length-10 and length-5, each
        # patching its offset word (+1) and segment word (+3).
        expected_read[length - 9:length - 7] = tpc_helpers[closer].to_bytes(
            2, "little")
        expected_read[length - 7:length - 5] = system_para.to_bytes(2, "little")
        expected_read[length - 4:length - 2] = tpc_helpers["io_check"].to_bytes(
            2, "little")
        expected_read[length - 2:length] = system_para.to_bytes(2, "little")
        assert bytes(rebuilt.image[base:base + length]) == expected_read, \
            f"read site {address:04X}h"
    # The LongInt div-assign (same probe): only the core call
    # words move; both operands and stores keep their offsets.
    qualified_divs = {
        addr: site for addr, site in _qualify_shape_sites(
            _longdiv_sites(split.pre_entry, pre_relocs, helpers),
            file_targets, file_spans).items()
        if site[0] in gate_long_names and site[1] in gate_int_names}
    assert sorted(qualified_divs) == [0x7FA4]
    assert "G021A := G021A div G018C;" \
        in sources["BOMBKI"]
    for address, (_, _, length) in sorted(qualified_divs.items()):
        base = anchored(address, 18)
        expected_div = bytearray(split.pre_entry[address:address + length])
        expected_div[16:18] = tpc_helpers["long_div"].to_bytes(
            2, "little")
        expected_div[18:20] = system_para.to_bytes(2, "little")
        assert bytes(rebuilt.image[base:base + length]) == expected_div, \
            f"div site {address:04X}h"
    # Plain long-sub-Random stores (see long_sub_random_assign):
    # the widened sides store low-only, but the interior
    # Random call still moves its single helper fixup to
    # TPC's System segment, mirroring the body long-random
    # tally. The call sits 19 bytes into the shape.
    qualified_lsubrands = _qualify_plain_lsubrand_sites(
        _lsubrand_sites(split.pre_entry, pre_relocs, helpers),
        var_names, file_targets, file_spans, plain)
    assert sorted(qualified_lsubrands) == [0x37E2]
    assert "G01D4 := G01D4 - 250 + Random(50) - " \
        "5 * B025C;" in sources["BOMBKI"]
    for address, (_, length, _) in sorted(qualified_lsubrands.items()):
        base = anchored(address, 22)
        expected_lsr = bytearray(split.pre_entry[address:address + length])
        expected_lsr[20:22] = tpc_helpers["random_limit"].to_bytes(
            2, "little")
        expected_lsr[22:24] = system_para.to_bytes(2, "little")
        assert bytes(rebuilt.image[base:base + length]) == expected_lsr, \
            f"lsubrand site {address:04X}h"
    # Per-target check over the whole main segment (the body
    # sites shift with the dropped startup glue, so only counts
    # travel): every resolved far call links against its unit's
    # segment. The thirteen native WriteLn statements replace their
    # original System targets with TPC's three calls per statement, and
    # the native string assignment replaces its single call per statement;
    # the System segment also carries its three startup/Halt calls.
    linked_segments = {}
    kinds = {segment.paragraph: segment.kind
             for segment in bombki_segments}
    for start_para, _ in original.relocation_segment_ranges()[1:]:
        if kinds.get(start_para) == "filler":
            continue
        if f"_TPD{start_para:04X}.PAS" in bundle \
                and start_para != original_system_seg:
            continue
        # The System paragraph links under the toolchain's own
        # `System` segment: the zero-demand stub demotes to the
        # underscore doc-only pair (never linked), and TPC supplies
        # the stock helpers implicitly.
        base_name = "System" if start_para == original_system_seg \
            else f"TPD{start_para:04X}"
        linked_segments[start_para] = next(
            segment for segment, name in map_segments.items()
            if name == base_name)
    # Demoted standard-library units link as the real thing under
    # their own names; their offsets come from the link itself.
    # The System paragraph is not a substitution target: it keeps
    # its own masked byte-window check below (the implicit unit
    # has no per-call interface to rebind here).
    real_segments = {}
    for filename, contents in bundle.items():
        if filename.startswith("_TPD") and filename.endswith(".PAS"):
            real = doc_only_name(contents)
            if real:
                para = int(filename[4:8], 16)
                if para == original_system_seg:
                    continue
                real_segments[para] = next(
                    segment for segment, segname in map_segments.items()
                    if segname == real)
    assert link_map.publics[(linked_segments[0x1BC4], 0x022B)] == "P022B"
    # The Crt entries link under their stock names from the real
    # unit; offsets are link-dependent, names are not.
    crt_segment = real_segments[0x1C0F]
    crt_names = ("ClrScr", "TextColor", "TextBackground", "Delay",
                 "Sound", "NoSound", "KeyPressed", "ReadKey")
    crt_publics = {off: name for (seg, off), name in link_map.publics.items()
                   if seg == crt_segment}
    for entry in crt_names:
        assert entry in crt_publics.values()
    crt_offsets = {name: off for off, name in crt_publics.items()
                   if name in crt_names}
    assert len(crt_offsets) == len(crt_names)
    hosts = {}
    for start_para, _ in original.relocation_segment_ranges()[1:]:
        if kinds.get(start_para) == "filler":
            hosts[start_para] = max(para for para in linked_segments
                                    if para < start_para)
    expected = Counter()

    def linked_target(target):
        if target in real_segments:
            return real_segments[target]
        return linked_segments[hosts.get(target, target)]

    for reloc_segment, reloc_offset in original.relocs:
        site = reloc_segment * 16 + reloc_offset
        if site in resolved:
            target = original.word(site)
            expected[linked_target(target)] += 1
    # Each converted site moves its helper fixups from the original
    # System segment to TPC's: three per WriteLn (plain and chunk),
    # one per assignment,
    # six per mixed Write, one per compare.
    converted = 3 * sum(1 for address in write_sites if in_plain_span(address))
    converted += 3 * len(chunk_writes)
    converted += sum(len(stmt_write_sites[address][1]) + 2
                     for address in chunk_write_stmts)
    # Long-mul groups carry their own helper call besides the
    # WriteLong arm (probe LONGMUL), one extra fixup each.
    converted += sum(1 for address in chunk_write_stmts
                     for group in stmt_write_sites[address][1]
                     if group[0] == "lmul")
    converted += sum(1 for address in assign_sites if in_plain_span(address))
    converted += 6 * sum(1 for address in mixed_sites if in_plain_span(address))
    converted += sum(1 for address in cond_sites if in_plain_span(address))
    # Body Random(limit) statements (see random_call): each moves its
    # single helper fixup to TPC's System segment. Only sites whose
    # result - and, for the variable limit, whose limit - names a
    # known word/integer global convert, mirroring _body_items.
    random_converted = 0
    for n in range(len(split.body)):
        got = random_call(split.body, n, helpers)
        if got is None:
            continue
        var_off, limit, is_var, _, callee, _ = got
        if callee != ("helper", "random_limit"):
            continue
        if var_names.get(var_off, ("", ""))[1] not in ("word", "integer"):
            continue
        if is_var and var_names.get(limit, ("", ""))[1] \
                not in ("word", "integer"):
            continue
        random_converted += 1
    assert random_converted == 20
    # Pre-entry Random assignments convert through the mixed-piece
    # path now (nine sites; the plain families never included
    # one). Each moves its single helper fixup to TPC's System.
    # Rendered by the unit renderer's random row; the gate counts
    # the sites whose destination (and variable limit) it names.
    qualified_randoms = {
        addr: site for addr, site in _qualify_shape_sites(
            _random_sites(split.pre_entry, pre_relocs, helpers),
            file_targets, file_spans).items()
        if site[0] in gate_word_names
        and (not site[2] or site[1] in gate_word_names)
        and site[4] == ("helper", "random_limit")}
    assert len(qualified_randoms) == 9
    assert sources["BOMBKI"].count(":= Random(") == 29
    for address, (_, _, _, _, _, length) in sorted(qualified_randoms.items()):
        base = anchored(address, 7)
        expected_rnd = bytearray(split.pre_entry[address:address + length])
        expected_rnd[5:7] = tpc_helpers["random_limit"].to_bytes(
            2, "little")
        expected_rnd[7:9] = system_para.to_bytes(2, "little")
        assert bytes(rebuilt.image[base:base + length]) == expected_rnd, \
            f"random site {address:04X}h"
    converted += random_converted + len(qualified_randoms)
    # Body Integer-plus-Random assignments (see long_random_assign):
    # the widened addend stores low-only, but the interior Random
    # call still moves its single helper fixup to TPC's System.
    # The slot is signature-wide (probe SIGRAND); only the helper
    # callee renders, like below.
    long_random_converted = 0
    for n in range(len(split.body)):
        got = long_random_assign(split.body, n, helpers)
        if got is None:
            continue
        dst, lim, callee, _ = got
        if callee != ("helper", "random_limit"):
            continue
        if var_names.get(dst, ("", ""))[1] != "integer":
            continue
        if var_names.get(lim, ("", ""))[1] != "integer":
            continue
        long_random_converted += 1
    assert long_random_converted == 1
    converted += long_random_converted
    # Body ReadLn(Text, string) statements (see readln_call): each
    # moves three helper fixups (string arm, terminator, IOResult)
    # to TPC's System segment, mirroring _body_items.
    readln_text = {o for o, (n, k) in var_names.items() if k == "text"}
    readln_string = {o for o, (n, k) in var_names.items()
                     if k == "string"}
    readln_converted = 0
    for n in range(len(split.body)):
        got = readln_call(split.body, n, helpers)
        if got is None:
            continue
        file_off, str_off, maxlen, _ = got
        if maxlen != 0xFF or file_off not in readln_text \
                or str_off not in readln_string:
            continue
        readln_converted += 1
    assert readln_converted == 30
    assert sources["BOMBKI"].count("ReadLn(G0564);") == 49
    # Body ReadLn(Input, integer) statements (see read_int_call):
    # the same file setup, integer arm, word store, terminator, and
    # IOResult as the string form, so three fixups each - but the
    # arm is the game's own 072Dh where TPC links its per-link
    # integer arm (probe RDINT in probes/py/rdint_probe.py: same
    # 23-byte shape, per-link System-data pointer), substituted by
    # fingerprint name exactly like every other helper move. The
    # destination must name a known word/integer global, mirroring
    # _body_items (the game's LongInt and byte reads live in
    # assembler-only pre-entry, never in the body).
    readint_converted = 0
    for n in range(len(split.body)):
        got = read_int_call(split.body, n, helpers)
        if got is None:
            continue
        file_off, dest, terminator, _ = got
        if file_off not in readln_text or not terminator:
            continue
        if dest[0] != "word" or var_names.get(dest[1], ("", ""))[1] \
                not in ("word", "integer"):
            continue
        readint_converted += 1
    assert readint_converted == 3
    assert sources["BOMBKI"].count("ReadLn(") == 53
    for dest in ("G01CA", "G01CC", "G01D0"):
        assert f"ReadLn({dest});" in sources["BOMBKI"]
    converted += 3 * readln_converted + 3 * readint_converted
    # Chunk and plain-piece Read/ReadLn statements (item 4,
    # probes RD/RD1/RDBARE): four ReadLn(Text, s) plus one
    # closer-form Read(Text, s) in chunks (three fixups each:
    # string arm, terminator/closer, IOResult) and one bare
    # ReadLn(file) in its plain span (two fixups: terminator,
    # IOResult).
    converted += 3 * (len(chunk_readlns) + len(chunk_strreads)) + 2
    # Chunk string assignments (item 4, probes ASGSTR/MIXU):
    # the bounded-copy core moves one fixup each.
    chunk_assigns = {
        addr: site for addr, site in _qualify_chunk_assign_sites(
            assign_sites, {**w_literals, **a_literals, **m_literals,
                           **c_literals, **file_literals},
            gate_string_names, file_targets, file_spans).items()
        if not in_plain_span(addr)}
    assert len(chunk_assigns) == 1
    converted += len(chunk_assigns)
    # Body string-compare statements (see str_eq_cmp): the setup and
    # jump carry no fixups, so each moves exactly one - the equality
    # call, System to System. Pre-entry sites are counted above with
    # their own per-site byte checks; body sites are counted here by
    # emitted text (each emission consumes the whole one-call
    # shape), minus the pre-entry ones tallied from cond_sites.
    pre_strif = sum(1 for address in cond_sites
                    if in_plain_span(address))
    assert pre_strif == 112
    strif_converted = (
        sum(line.count("G0564 = '") for line in if_lines)
        + sum(line.count("G0564 <> '") for line in if_lines)
        - pre_strif)
    # Far goto-dispatch exits dissolve back to assembler bytes
    # (see _BlockedByFarGoto): the `=` total keeps only plain
    # then-block compares, each consuming the same one-call shape
    # and moving the same single equality-call fixup.
    assert strif_converted == 233
    converted += strif_converted
    # Chunk string-compare goto-ifs on other string variables
    # (item 4, _qualify_chunk_cond_sites - the tallies above
    # count G0564 only): each moves the same single
    # equality-call fixup.
    # Empty-literal compares (`G0264 = ''`, probe LEN2) lower to a
    # direct length-byte test with no equality call, so they move
    # no fixup and stay out of the tally.
    other_strif = sum(
        len(re.findall(r"G0264 (?:<>|=) '(?!')", line))
        for line in if_lines)
    assert other_strif == 4
    converted += other_strif
    # The single body string assignment (see str_const_assign):
    # the setup carries no fixups, so it moves only its
    # bounded-copy call to TPC's System segment, mirroring
    # _body_items. Its literal pools per procedure exactly
    # like the compares above.
    assert sources["BOMBKI"].count(
        "G0564 := 'ZDOLNOSCI';") == 1
    converted += 1
    # Converted pre-entry ReadLn sites move three fixups each, exactly
    # like the body ones; the per-site loop above already verified
    # their bytes with TPC's helper targets.
    converted += 3 * sum(1 for address in read_sites
                         if in_plain_span(address))
    # Dropped plain-span StackCheck prologues move one fixup each.
    converted += len(plain_dropped)
    # Dropped mixed-chunk prologues move one fixup each, exactly
    # like the plain ones (their xor sits outside every plain
    # span by construction).
    mixed_dropped = [reloc for reloc in orig_checks
                     if not in_plain_span(reloc - 5)]
    assert len(mixed_dropped) == 9
    converted += len(mixed_dropped)
    # Dropped file statements move one fixup per helper call from
    # the blob to TPC's System segment (Assign one, opens and
    # closes two each with their I/O checks).
    converted += file_moves
    # Converted numeric Reads move three fixups each (integer
    # arm, closer, IOResult); the div-assign moves its one core
    # call.
    converted += 3 * len(qualified_reads) + len(qualified_divs)
    # Plain long-sub-Random stores move their one interior
    # Random call each.
    converted += len(qualified_lsubrands)
    # Randomize moves its one core call from the blob to TPC's
    # System segment (probe RANDRKEY: one bare far call). The
    # main-start bare ReadKey converts through the existing Crt
    # machinery (same probe); both are single-statement pins.
    assert sources["BOMBKI"].count("  Randomize;") == 1
    assert sources["BOMBKI"].count("  ReadKey;") == 1
    converted += 1
    # Converted body Write/WriteLn statements (item 4):
    # every helper call in the statement's shape moves its
    # fixup from the original System segment to TPC's - one
    # per argument group plus the closer and the IOResult
    # check (groups + 2 per statement), matching the
    # pre-entry WriteLn (3) and mixed Write (6) arms.
    converted += sum(len(groups) + 2
                     for _, groups, _, _, _, _
                     in body_write_sites.values())
    # Groups with interior helper calls (long-mul, random-minus)
    # move one extra fixup each beyond the WriteLong arm. The
    # normalized metric keeps one entry per group, so count the
    # taken calls directly: every taken far call into System
    # moves, and the grammar admits no other calls.
    body_insns = {ins.addr: ins for ins in split.body}
    converted += sum(
        sum(1 for addr in taken
            if body_insns.get(addr) is not None
            and body_insns[addr].mnemonic == "lcall"
            and body_insns[addr].far_call is not None
            and body_insns[addr].far_call[0] == original_system_seg)
        - (len(groups) + 2)
        for _, groups, _, _, taken, _
        in body_write_sites.values())
    # Or-chain disjuncts move one str_eq fixup each from the blob
    # to TPC's System segment (probe ORCHAIN: je-to-body per `=`
    # disjunct, jne-to-join terminal). Parenthesized disjuncts
    # never trip the single-if tallies above.
    or_disjuncts = sum(line.count("(G0564 = '")
                        for line in sources["BOMBKI"].splitlines()
                        if " and " not in line)
    assert or_disjuncts == 10
    converted += or_disjuncts
    expected[linked_segments[original_system_seg]] -= converted
    expected[system_para] += 3 + converted
    # Real Crt links with its initialization: TPC's startup calls it
    # once (the documentation stub had none), one more startup fixup
    # to its segment.
    expected[crt_segment] += 1
    rebuilt_targets = Counter(
        rebuilt.word(site) for site in rebuilt.reloc_linear()
        if main_segment * 16 <= site < main_segment * 16 + bombki_end)
    assert rebuilt_targets == expected
    # Every supplied unit lands on its original paragraph: the var
    # carve adds only forward uses edges (earlier consumer to later
    # owner), so none of the reverse-uses links move. The supplied
    # units keep their paragraphs (0F5Dh/129Dh/1BC4h/1C71h).
    ordered = [linked_segments[para] for para in sorted(linked_segments)]
    assert ordered == [3933, 4765, 7108, 7281]
    ranges = original.relocation_segment_ranges()[1:]
    crt_entries = {0x01CC: "ClrScr", 0x0263: "TextColor",
                   0x027D: "TextBackground", 0x02A8: "Delay",
                   0x02D4: "Sound", 0x0301: "NoSound",
                   0x0308: "KeyPressed", 0x031A: "ReadKey"}
    for index, (start_para, end_para) in enumerate(ranges):
        if kinds.get(start_para) == "filler":
            continue
        if start_para in real_segments and start_para != original_system_seg:
            continue
        while index + 1 < len(ranges) and kinds.get(ranges[index + 1][0]) == "filler":
            end_para = ranges[index + 1][1]
            index += 1
        unit = f"TPD{start_para:04X}"
        linked_segment = linked_segments[start_para]
        segment_start = start_para * 16
        expected = bytearray(original.image[segment_start:end_para * 16])
        for reloc_segment, reloc_offset in original.relocs:
            site = reloc_segment * 16 + reloc_offset
            if segment_start <= site and site + 2 <= end_para * 16:
                target = hosts.get(original.word(site), original.word(site))
                relative_site = site - segment_start
                if target in real_segments:
                    # Real standard-library calls substitute the
                    # per-link offsets discovered from the linked
                    # unit's publics; data words only move segments.
                    if site >= 3 and original.image[site - 3] == 0x9A:
                        entry = int.from_bytes(
                            original.image[site - 2:site], "little")
                        expected[relative_site - 2:relative_site] = \
                            crt_offsets[crt_entries[entry]].to_bytes(
                                2, "little")
                    expected[relative_site:relative_site + 2] = \
                        real_segments[target].to_bytes(2, "little")
                    assert linked_segment * 16 + relative_site \
                        in rebuilt.reloc_linear()
                elif target in linked_segments:
                    expected[relative_site:relative_site + 2] = \
                        linked_segments[target].to_bytes(2, "little")
                    assert linked_segment * 16 + relative_site in rebuilt.reloc_linear()
        if start_para == 0x1BC4:
            # The source-emitted title-screen procedure regenerates its
            # 15 hoisted records and all call sites. TPC's WriteStr helper
            # is 0701h in this link, matching the input's; native WriteLn
            # calls target TPC's System segment instead of the opaque
            # input unit.
            unit_writes = (0x0240, 0x025C, 0x0278, 0x0294, 0x02B0,
                           0x02CC, 0x02E8, 0x0304, 0x0320, 0x033C,
                           0x0358, 0x0374, 0x0390, 0x03AC, 0x047C)
            for address in unit_writes:
                # Implicit Output: TPC binds its own file where the
                # original pushed 07A2h (all 15 pilot sites do).
                assert expected[address + 1:address + 3] == \
                    (0x07A2).to_bytes(2, "little")
                expected[address + 1:address + 3] = \
                    file_map[0x07A2].to_bytes(2, "little")
                for relative, helper in ((13, 0x0701), (18, 0x05DD),
                                         (23, 0x0291)):
                    expected[address + relative + 1:address + relative + 3] = \
                        helper.to_bytes(2, "little")
                    expected[address + relative + 3:address + relative + 5] = \
                        system_para.to_bytes(2, "little")
                    assert linked_segment * 16 + address + relative + 3 \
                        in rebuilt.reloc_linear()
            # Dropped StackCheck prologue (see above): only the
            # segment word moves.
            assert dropped_checks[start_para] == [0x022B]
            expected[0x022B + 8:0x022B + 10] = \
                system_para.to_bytes(2, "little")
            assert linked_segment * 16 + 0x022B + 8 in rebuilt.reloc_linear()
        if start_para == 0x0F5D:
            # The source-emitted game unit regenerates its 12
            # per-procedure literal runs and every converted call
            # site. Converted statements target TPC's System segment
            # instead of the opaque input unit: file words become
            # TPC's always-open pair (discovered, link-dependent),
            # helper offsets become TPC's (fingerprinted, so no link
            # dependence), helper segments become TPC's System. All
            # other bytes - hoisted literals, BASM-kept instructions,
            # absolute data words, stub-helper calls - are identical.
            unit_helpers = {}
            for offset, shape in new_shapes.items():
                unit_helpers.setdefault(shape.name, offset)
            unit_spans = analyse_unit(original_data, start_para)
            unit_base = start_para * 16
            unit_code = original.image[unit_base:unit_base + unit_spans.size]
            unit_relocs = {offset for holder, offset in original.relocs
                           if holder == start_para}
            converted_counts = {}
            for span_start, span_end in unit_spans.spans:
                body_start, body_end = span_start + 3, span_end - 2
                body = disassemble(
                    unit_code[body_start:body_end], body_start,
                    {offset for offset in unit_relocs
                     if body_start <= offset < body_end})
                if span_start in dropped_checks[start_para]:
                    # Dropped StackCheck prologue (see above):
                    # TPC regenerates frame, xor and its own far
                    # call, so only the segment word moves.
                    assert body[0].raw == b"\x31\xC0"
                    assert body[1].raw[:3] == b"\x9A\xCD\x02"
                    expected[span_start + 8:span_start + 10] = \
                        system_para.to_bytes(2, "little")
                    assert linked_segment * 16 + span_start + 8 \
                        in rebuilt.reloc_linear()
                index = 0
                while index < len(body):
                    byte_length = 0
                    stmt = write_stmt(body, index, helpers)
                    if stmt is not None:
                        old_file = int.from_bytes(
                            expected[body[index].addr + 1:
                                     body[index].addr + 3], "little")
                        assert old_file in file_map
                        expected[body[index].addr + 1:
                                 body[index].addr + 3] = \
                            file_map[old_file].to_bytes(2, "little")
                        converted_counts["write"] = \
                            converted_counts.get("write", 0) + 1
                        byte_length = stmt[3]
                    else:
                        cond = str_eq_cmp(body, index, helpers)
                        if cond is not None:
                            converted_counts["cond"] = \
                                converted_counts.get("cond", 0) + 1
                            byte_length = cond[3]
                        else:
                            for recognizer, tag in (
                                    (str_const_assign, "strassign"),
                                    (random_call, "random"),
                                    (random_add_call, "random_add"),
                                    (random_sub_call, "random_sub"),
                                    (readln_call, "readln"),
                                    (read_int_call, "readint")):
                                found = recognizer(body, index, helpers)
                                if found is None:
                                    continue
                                if tag in ("readln", "readint"):
                                    old_file = int.from_bytes(
                                        expected[body[index].addr + 1:
                                                 body[index].addr + 3],
                                        "little")
                                    assert old_file in file_map
                                    expected[body[index].addr + 1:
                                             body[index].addr + 3] = \
                                        file_map[old_file].to_bytes(
                                            2, "little")
                                converted_counts[tag] = \
                                    converted_counts.get(tag, 0) + 1
                                byte_length = found[-1]
                                break
                    if not byte_length:
                        index += 1
                        continue
                    total = 0
                    while total < byte_length:
                        ins = body[index]
                        if ins.far_call is not None:
                            helper_name = helpers[ins.far_call[1]].name
                            expected[ins.addr + 1:ins.addr + 3] = \
                                unit_helpers[helper_name].to_bytes(2, "little")
                            expected[ins.addr + 3:ins.addr + 5] = \
                                system_para.to_bytes(2, "little")
                            assert linked_segment * 16 + ins.addr + 3 \
                                in rebuilt.reloc_linear()
                        total += len(ins.raw)
                        index += 1
                    assert total == byte_length
            assert converted_counts == {"write": 141, "cond": 93,
                                        "readln": 15, "random": 4}, \
                converted_counts
        if start_para == 0x129D:
            # The second source-emitted game unit: 33 spans as far
            # procedures in segment order (30 observed entries public,
            # 3 private spans keep `far` on their implementation
            # definition), each hoisting its literal run. Converted
            # statements substitute file words and helper calls like
            # 0F5Dh above; near calls between spans rebuild as the
            # original `push cs` plus near-call manual far calls
            # (probe FC), and absolute data words match untouched.
            assert sum(1 for (segment, _) in link_map.publics
                       if segment == linked_segments[start_para]) == 30
            unit_helpers = {}
            for offset, shape in new_shapes.items():
                unit_helpers.setdefault(shape.name, offset)
            unit_spans = analyse_unit(original_data, start_para)
            unit_base = start_para * 16
            unit_code = original.image[unit_base:unit_base + unit_spans.size]
            unit_relocs = {offset for holder, offset in original.relocs
                           if holder == start_para}
            converted_counts = {}
            for span_start, span_end in unit_spans.spans:
                body_start, body_end = span_start + 3, span_end - 2
                body = disassemble(
                    unit_code[body_start:body_end], body_start,
                    {offset for offset in unit_relocs
                     if body_start <= offset < body_end})
                if span_start in dropped_checks[start_para]:
                    # Dropped StackCheck prologue (see above):
                    # TPC regenerates frame, xor and its own far
                    # call, so only the segment word moves.
                    assert body[0].raw == b"\x31\xC0"
                    assert body[1].raw[:3] == b"\x9A\xCD\x02"
                    expected[span_start + 8:span_start + 10] = \
                        system_para.to_bytes(2, "little")
                    assert linked_segment * 16 + span_start + 8 \
                        in rebuilt.reloc_linear()
                index = 0
                while index < len(body):
                    byte_length = 0
                    stmt = write_stmt(body, index, helpers)
                    if stmt is not None:
                        old_file = int.from_bytes(
                            expected[body[index].addr + 1:
                                     body[index].addr + 3], "little")
                        assert old_file in file_map
                        expected[body[index].addr + 1:
                                 body[index].addr + 3] = \
                            file_map[old_file].to_bytes(2, "little")
                        converted_counts["write"] = \
                            converted_counts.get("write", 0) + 1
                        byte_length = stmt[3]
                    else:
                        cond = str_eq_cmp(body, index, helpers)
                        if cond is not None:
                            converted_counts["cond"] = \
                                converted_counts.get("cond", 0) + 1
                            byte_length = cond[3]
                        else:
                            for recognizer, tag in (
                                    (str_const_assign, "strassign"),
                                    (random_call, "random"),
                                    (random_add_call, "random_add"),
                                    (random_sub_call, "random_sub"),
                                    (readln_call, "readln"),
                                    (read_int_call, "readint")):
                                found = recognizer(body, index, helpers)
                                if found is None:
                                    continue
                                if tag in ("readln", "readint"):
                                    old_file = int.from_bytes(
                                        expected[body[index].addr + 1:
                                                 body[index].addr + 3],
                                        "little")
                                    assert old_file in file_map
                                    expected[body[index].addr + 1:
                                             body[index].addr + 3] = \
                                        file_map[old_file].to_bytes(
                                            2, "little")
                                converted_counts[tag] = \
                                    converted_counts.get(tag, 0) + 1
                                byte_length = found[-1]
                                break
                    if not byte_length:
                        index += 1
                        continue
                    total = 0
                    while total < byte_length:
                        ins = body[index]
                        if ins.far_call is not None:
                            helper_name = helpers[ins.far_call[1]].name
                            expected[ins.addr + 1:ins.addr + 3] = \
                                unit_helpers[helper_name].to_bytes(2, "little")
                            expected[ins.addr + 3:ins.addr + 5] = \
                                system_para.to_bytes(2, "little")
                            assert linked_segment * 16 + ins.addr + 3 \
                                in rebuilt.reloc_linear()
                        total += len(ins.raw)
                        index += 1
                    assert total == byte_length
            assert converted_counts == {"write": 274, "cond": 164,
                                        "readln": 2, "random": 166,
                                        "random_add": 1, "random_sub": 2,
                                        "strassign": 10, "readint": 2}, \
                converted_counts
        start = linked_segment * 16
        if unit == "TPD1C71":
            # The demoted System stub never reaches the linker; the
            # paragraph links the toolchain's own stock System
            # (same 3456 bytes): its code is byte-identical to the
            # original's System segment up to relocation words,
            # which follow the link (the System data segment moves),
            # so compare the whole original segment window with
            # relocations masked.
            end_para = next(end for begin, end in ranges
                            if begin == original_system_seg)
            orig_lo = original_system_seg * 16
            want = bytearray(original.image[orig_lo:end_para * 16])
            got = bytearray(rebuilt.image[start:start + len(want)])
            for site in rebuilt.reloc_linear():
                pos = site - start
                if 0 <= pos + 1 < len(got):
                    got[pos] = got[pos + 1] = 0
            for holder, offset in original.relocs:
                if holder == original_system_seg \
                        and 0 <= offset + 1 < len(want):
                    want[offset] = want[offset + 1] = 0
            assert got == want, unit
        else:
            assert rebuilt.image[start:start + len(expected)] == expected, unit
    # Per-unit masking is no longer the whole story: every supplied
    # segment sits at its original paragraph, so the rebuilt file -
    # MZ header, relocation table, image and trailing bytes - is
    # identical to the input (raw compare, 2026-10-19).
    assert output["BOMBKI.EXE"] == original_data


def _require_toolchain(version):
    if dosbox.compiler_dir(version) is None or dosbox.dosbox_cmd() is None:
        pytest.skip(f"DOSBox-X and/or Turbo Pascal {version} compiler not available")


def _shift_calls(exe):
    from tpdecomp.reconstruct import _verified_code, analyse
    art, split, sys_seg, _, relocs = analyse(exe)
    assert sys_seg is not None
    return [i.far_call for i in _verified_code(split, relocs)
            if i.far_call is not None and i.far_call[0] == sys_seg]


def _check_shift_matrix(exe, shl, shr):
    assert exe is not None, "SHLMAT did not compile"
    calls = _shift_calls(exe)
    assert len(calls) == 88
    for position, (segment, offset) in enumerate(calls):
        part = position % 4
        if part == 0:
            # shl statements come first in each pair, then shr
            assert offset == (shl if (position // 4) % 2 == 0 else shr)
        elif part == 1:
            assert offset == 0x691
        elif part == 2:
            assert offset == 0x5DD
        else:
            assert offset == 0x291


def _check_range_checks(exe):
    from collections import Counter
    from tpdecomp.reconstruct import _verified_code, analyse
    assert exe is not None, "RNGCHK did not compile"
    art, split, sys_seg, _, relocs = analyse(exe)
    code = _verified_code(split, relocs)
    tags = Counter()
    overflows = 0
    for first, second in zip(code, code[1:]):
        if second.mnemonic == "lcall" and second.far_call is not None \
                and second.far_call[0] == sys_seg:
            if second.far_call[1] == 0x29F and first.text.startswith("mov di, "):
                tags[int(first.text.split(", ")[1], 16)] += 1
            if second.far_call[1] == 0x2C7:
                assert first.text.startswith("jno")
                overflows += 1
    assert tags == {0: 5, 8: 5, 7: 1}
    assert overflows == 2


def _check_hibyte(exe, fixed):
    """`R := Word(Hi(W))` reads Hi zero-extended (7.01) or with its
    neighbour byte (7.0): anchored on the `W := $1234` store."""
    assert exe is not None, "HIBYTE did not compile"
    stores = list(re.finditer(rb"\xc7\x06..\x34\x12", exe, re.DOTALL))
    assert len(stores) == 1
    var = int.from_bytes(stores[0].group(0)[2:4], "little")
    read = (var + 1).to_bytes(2, "little")
    if fixed:
        at = exe.find(b"\xa0" + read)
        assert at >= 0 and exe[at + 3:at + 5] == b"\x30\xe4"
    else:
        assert b"\xa1" + read in exe
        assert b"\x30\xe4" not in exe


def _check_decdd(exe, fixed):
    """BASM `DD 666777` keeps the full dword (7.01) or only the
    low word (7.0): anchored on JMP-over-data into `mov ax, cs:`."""
    assert exe is not None, "DECDD did not compile"
    sites = [m.start() for m in re.finditer(rb"\xeb\x04....\x2e\xa1", exe, re.DOTALL)]
    assert len(sites) == 1
    dword = exe[sites[0] + 2:sites[0] + 6]
    assert dword == (b"\x99\x2c\x0a\x00" if fixed else b"\x99\x2c\x00\x00")


def test_bundled_toolchain_helper_fingerprint_70():
    """Behavioral fingerprint of the default (7.0) toolchain."""
    from probes import DECDD_SRC, HIBYTE_SRC, RNGCHK_SRC, SHLMAT_SRC
    _require_toolchain("7.0")
    out = dosbox.compile_all("7.0", {"SHLMAT": SHLMAT_SRC,
                                      "RNGCHK": RNGCHK_SRC,
                                      "HIBYTE": HIBYTE_SRC,
                                      "DECDD": DECDD_SRC})
    _check_shift_matrix(out.get("SHLMAT.EXE"), 0x7C1, 0x7A8)
    _check_range_checks(out.get("RNGCHK.EXE"))
    _check_hibyte(out.get("HIBYTE.EXE"), fixed=False)
    _check_decdd(out.get("DECDD.EXE"), fixed=False)


def test_bundled_toolchain_helper_fingerprint_701():
    """Same fingerprint against the 7.01 toolchain."""
    from probes import ASNSHF_SRC, DECDD_SRC, HIBYTE_SRC, RNGCHK_SRC, SHLMAT_SRC
    _require_toolchain("7.01")
    out = dosbox.compile_all("7.01", {"SHLMAT": SHLMAT_SRC,
                                       "RNGCHK": RNGCHK_SRC,
                                       "ASNSHF": ASNSHF_SRC,
                                       "HIBYTE": HIBYTE_SRC,
                                       "DECDD": DECDD_SRC})
    _check_shift_matrix(out.get("SHLMAT.EXE"), 0x7CB, 0x7A8)
    _check_range_checks(out.get("RNGCHK.EXE"))
    _check_hibyte(out.get("HIBYTE.EXE"), fixed=True)
    _check_decdd(out.get("DECDD.EXE"), fixed=True)
    _check_shift_matrix(out.get("SHLMAT.EXE"), 0x7CB, 0x7A8)
    _check_range_checks(out.get("RNGCHK.EXE"))
    exe = out.get("ASNSHF.EXE")
    assert exe is not None, "ASNSHF did not compile"
    from tpdecomp.reconstruct import _verified_code, analyse
    art, split, sys_seg, _, relocs = analyse(exe)
    stored = [i.far_call[1] for i in _verified_code(split, relocs)
              if i.far_call is not None and i.far_call[0] == sys_seg]
    assert stored == [0x59F, 0x57C]


def test_shift_form_identifies_genuine_70():
    """A 7.0-built program self-identifies via SHLD shift helpers."""
    _require_toolchain("7.0")
    src = ("program SHF70;\nvar L, R: LongInt;\n"
           "procedure P(a: Integer);\nvar X, Y: Integer;\n"
           "begin\n  X := a + 1;\n  Y := X * 2;\n  if Y > 100 then X := Y;\nend;\n"
           "begin\n  L := $12345678;\n  R := L shl 17;\n  R := L shr 17;\n  P(5);\nend.\n")
    out = dosbox.compile_all("7.0", {"SHF70": src})
    exe = out.get("SHF70.EXE")
    assert exe is not None, "SHF70 did not compile"
    assert detect_build(exe) == "7.0"


def test_frame_recovery_matches_declared_signatures():
    """frame_of() reproduces declared params/locals from the compiled bytes."""
    from probes import FRAME_SRC
    from tpdecomp.disasm import disassemble
    from tpdecomp.reconstruct import _procedure_spans, frame_of
    _require_toolchain("7.0")
    out = dosbox.compile_all("7.0", {"FRAME": FRAME_SRC})
    exe = out.get("FRAME.EXE")
    assert exe is not None, "FRAME did not compile"
    art, split, _, _, relocs = analyse(exe)
    spans = _procedure_spans(split.pre_entry)
    frames = [frame_of(disassemble(split.pre_entry[s:e], s, set(relocs)))
              for s, e in spans]
    # (params, locals, StackCheck frame size, callee-popped `ret N` bytes)
    expected = [
        ("NOARG", ([], [], 0, 0)),
        ("PWORD1", ([(4, 2)], [], 0, 2)),
        ("PWORD2", ([(6, 2), (4, 2)], [], 0, 4)),
        ("PMIX1", ([(6, 1), (4, 2)], [], 0, 4)),
        ("PMIX2", ([(6, 2), (4, 1)], [], 0, 4)),
        ("PBYTE3", ([(8, 1), (6, 1), (4, 1)], [], 0, 6)),
        ("PSTR2", ([(8, 4), (4, 4)], [(-256, 2), (-512, 2)], 512, 8)),
        ("PVAR", ([(4, 4)], [], 0, 4)),  # var param: far pointer, `les` + `ret 4`
        ("LWORD2", ([], [(-2, 2), (-4, 2)], 4, 0)),
        ("LSTR1", ([], [(-256, 2)], 256, 0)),
        ("LBYTE3", ([], [(-1, 1), (-2, 1), (-3, 1)], 4, 0)),
        ("LMIX", ([(6, 1), (4, 2)], [(-1, 1)], 2, 4)),
    ]
    assert len(frames) == len(expected), f"{len(frames)} spans recovered"
    for (name, want), frame in zip(expected, frames):
        got = (frame.params, frame.locals, frame.size, frame.param_bytes)
        assert got == want, f"{name}: {got}"


@pytest.mark.parametrize("tp", ["7.0"], indirect=True)
def test_bombki_bundle_system_names_keep_bytes(tp):
    """System names are comments only: the named project rebuilds
    the byte-identical EXE (readability without byte cost).

    TP 7.0 only: the BOMBKI input is a 7.0 artifact.
    """
    from tpdecomp.tpu import load_system_symbols
    syms = load_system_symbols()
    if not syms:
        pytest.skip("bundled TP 7.0 symbols unavailable")
    original_data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    exes = {}
    for tag, names in (("plain", None), ("named", syms)):
        bundle = reconstruct_bundle(original_data, "BOMBKI.EXE",
                                    far_names=names)
        main = bundle["BOMBKI.PAS"]
        # All ParamCount sites converted (demand zero), so no
        # raw System far-call remains to name; the provenance
        # header below still distinguishes the named bundle.
        assert "System.ParamCount" not in main
        if tag == "named":
            assert f"sha256:{syms.sha256}" in main
        sources = {filename[:-4]: contents
                   for filename, contents in bundle.items()
                   if filename.endswith(".PAS")}
        objects = link_objects(bundle)
        output = dosbox.compile_all("7.0", sources, objects=objects)
        exes[tag] = output["BOMBKI.EXE"]
    assert exes["named"] == exes["plain"]


def test_param_corpus_pins_prologue_epilogue_call_bytes():
    """TPC 7.01 parameter/frame/call codegen, byte-pinned per shape.

    PARAM_SRC declares one routine per parameter/result/frame
    shape; every callee-cleaned epilogue (`ret N`) must equal
    the pushed argument bytes, call sites carry nothing after
    the call, and far/nested/string/function forms keep their
    own prologue, result and static-link spellings. This is the
    corpus the ret-N parameter recovery targets.
    """
    _require_toolchain("7.01")
    from probes import PARAM_SRC
    from tpdecomp.disasm import disassemble
    from tpdecomp.mz import parse_mz
    out = dosbox.compile_make("7.01", {"PARAM": PARAM_SRC}, "PARAM",
                              timeout=600)
    exe = out.get("PARAM.EXE")
    assert exe is not None, "PARAM did not compile"
    mz = parse_mz(exe)
    img = mz.image
    code = img[mz.cs * 16:]
    import re
    starts = [m.start() for m in
              re.finditer(b"\x55\x89\xe5", code)]
    # 26 routines (nested Inner emitted before Outer) plus main.
    assert len(starts) == 28, len(starts)
    spans = []
    for k, s in enumerate(starts):
        e = starts[k + 1] if k + 1 < len(starts) else len(code)
        spans.append((s, e))
    # TPC emits FS2 before FP (declaration order is FP, FS2;
    # cause unknown - pinned as observed).
    order = ["VB", "VI", "VW", "VL", "VR", "VB2", "VC", "WV",
             "WL", "WS", "VS", "VS20", "PM", "FB", "FW", "FL",
             "FR", "FS", "FS2", "FP", "FFar", "FFarF", "LP",
             "Inner", "Outer", "PC", "PU", "main"]
    bodies = {}
    for (s, e), name in zip(spans, order):
        chunk = code[s:e]
        insns = disassemble(chunk, s, set())
        # cut the body at the first procedure-closing return
        # (a nested callee cannot intervene: emission order
        # keeps each body contiguous here)
        kept = []
        for ins in insns:
            kept.append(ins)
            if ins.mnemonic in ("ret", "retf", "lret", "iret"):
                break
        bodies[name] = kept

    def raw(name):
        return b"".join(i.raw for i in bodies[name])

    # (ret mnemonic, ret imm, sub imm or None) per routine.
    expected = {
        "VB": ("ret", 2, None), "VI": ("ret", 2, None),
        "VW": ("ret", 2, None), "VL": ("ret", 4, None),
        "VR": ("ret", 6, None), "VB2": ("ret", 2, None),
        "VC": ("ret", 2, None), "WV": ("ret", 4, None),
        "WL": ("ret", 4, None), "WS": ("ret", 4, None),
        "VS": ("ret", 4, 0x100), "VS20": ("ret", 4, 0x16),
        "PM": ("ret", 0xC, 0x100), "FB": ("ret", None, 2),
        "FW": ("ret", None, 2), "FL": ("ret", None, 4),
        "FR": ("ret", None, 6), "FS": ("ret", None, None),
        "FP": ("ret", None, 4), "FS2": ("ret", 2, None),
        "FFar": ("retf", 6, None),
        "FFarF": ("retf", 2, 4), "LP": ("ret", 4, 4),
        "Inner": ("ret", 4, None), "Outer": ("ret", 2, None),
        "PC": ("ret", 2, None), "PU": ("ret", 4, None),
    }
    for name, (mnemonic, imm, sub) in expected.items():
        insns = bodies[name]
        tail = insns[-1]
        assert tail.mnemonic == mnemonic, (name, tail.text)
        if imm is None:
            assert tail.raw in (b"\xc3",), (name, tail.raw.hex(" "))
            assert tail.text == "ret", (name, tail.text)
        else:
            want = {"ret": b"\xc2", "retf": b"\xca"}[mnemonic]
            assert tail.raw[:1] == want, (name, tail.raw.hex(" "))
            assert int.from_bytes(tail.raw[1:3], "little") == imm, \
                (name, tail.raw.hex(" "))
        blob = raw(name)
        if sub is None:
            assert b"\x83\xec" not in blob and b"\x81\xec" not in blob, \
                (name, "unexpected sub sp")
        else:
            assert sub.to_bytes(1 if sub < 256 else 2, "little") in blob, \
                (name, hex(sub))

    # Value string copy prologue: load length, store, rep movsb.
    vs = raw("VS")
    assert b"\x8d\xbe\x00\xff" in vs            # lea di, [bp-0x100]
    assert b"\xc5\x76\x04" in vs                # lds si, [bp+4]
    assert b"\xac\xaa\x91\x30\xed\xf3\xa4" in vs  # lodsb/stosb/rep movsb
    vs20 = raw("VS20")
    assert b"\x3c\x14\x72\x02\xb0\x14" in vs20  # clamp length to 20

    # String function: hidden result pointer at [bp+4], no frame.
    fs = raw("FS")
    assert b"\xc4\x7e\x04" in fs                # les di, [bp+4]
    # With user params the hidden pointer sits after them
    # ([bp+6] here); ret covers user bytes only.
    fs2 = raw("FS2")
    assert b"\xc4\x7e\x06" in fs2               # les di, [bp+6]
    assert b"\x83\x7e\x04\x00" in fs2           # cmp word [bp+4], 0

    # Far frames shift params by 2 (near ret address 2 bytes plus
    # the caller-pushed cs); same-segment far calls push cs so the
    # callee's retf finds a far return address.
    ffar = raw("FFar")
    assert b"\x8b\x46\x0a" in ffar              # a: Word at [bp+0xA]
    assert b"\xc4\x7e\x06" in ffar              # var l at [bp+6]
    main = raw("main")
    assert main.count(b"\x0e") >= 2             # push cs before far calls
    assert b"\x83\xc4" not in main             # never caller-cleaned

    # No caller cleanup anywhere in the program's own code
    # (the two 83 C4 hits past cs+0x500 are System RTL).
    prog = code[:starts[-1] + 0x120]
    assert b"\x83\xc4" not in prog

    # Nested: Inner emitted before Outer; the nested call passes
    # the parent frame, and Inner reads through ss:.
    assert bodies["Inner"][0].addr < bodies["Outer"][0].addr
    inner = raw("Inner")
    assert b"\x36\x8b\x45\x04" in inner          # mov ax, ss:[di+4]
    outer = raw("Outer")
    assert b"\xff\x76\x04\x55" in outer     # push [bp+4]; push bp link


def test_param_recovery_matches_declared_signatures():
    """recover_params() reproduces declared params from compiled bytes.

    Each PARAM_SRC routine recovers its declared parameter list
    (sizes, order, var vs value, string capacity, link and hidden
    result slots); caller pushes corroborate every `ret N`.
    Conservative renames stay byte-identical: Integer without
    signed context recovers as Word, untyped `var u` as
    var Word, `const` as value - all same slot widths, so TPC
    regenerates the same callee-cleaned epilogue.
    """
    _require_toolchain("7.01")
    from probes import PARAM_SRC
    from tpdecomp.disasm import disassemble
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import analyse, recover_params
    from tpdecomp.helpers import shape_offsets
    out = dosbox.compile_make("7.01", {"PARAM": PARAM_SRC}, "PARAM",
                              timeout=600)
    exe = out.get("PARAM.EXE")
    assert exe is not None, "PARAM did not compile"
    mz = parse_mz(exe)
    img = mz.image
    bounds = dict(mz.relocation_segment_ranges())
    _, _, system_seg, _, _ = analyse(exe)
    helpers = shape_offsets(img[system_seg * 16:bounds[system_seg] * 16])
    code = img[mz.cs * 16:]
    import re
    starts = [m.start() for m in
              re.finditer(b"\x55\x89\xe5", code)]
    assert len(starts) == 28, len(starts)
    order = ["VB", "VI", "VW", "VL", "VR", "VB2", "VC", "WV",
             "WL", "WS", "VS", "VS20", "PM", "FB", "FW", "FL",
             "FR", "FS", "FS2", "FP", "FFar", "FFarF", "LP",
             "Inner", "Outer", "PC", "PU", "main"]
    spans = []
    for k, s in enumerate(starts):
        e = starts[k + 1] if k + 1 < len(starts) else len(code)
        spans.append((s, e))
    bodies = {}
    tails = {}
    for (s, e), name in zip(spans, order):
        chunk = code[s:e]
        insns = disassemble(chunk, s, set())
        kept = []
        for ins in insns:
            kept.append(ins)
            if ins.mnemonic in ("ret", "retf", "lret", "iret"):
                break
        bodies[name] = kept
        tails[name] = kept[-1]
    variables = {0x52: ("GW", "word"), 0x54: ("GL", "longint"),
                 0x58: ("GR", "bytes"), 0x5A: ("GB", "bytes")}
    # (offset, size, is_var, typename, capacity, is_link, is_result).
    expected = {
        "VB": [(4, 2, False, "Byte", None, False, False)],
        "VI": [(4, 2, False, "Word", None, False, False)],
        "VW": [(4, 2, False, "Word", None, False, False)],
        "VL": [(4, 4, False, "LongInt", None, False, False)],
        "VR": [(4, 6, False, "Real", None, False, False)],
        "VB2": [(4, 2, False, "Boolean", None, False, False)],
        "VC": [(4, 2, False, "Char", None, False, False)],
        "WV": [(4, 4, True, "Word", None, False, False)],
        "WL": [(4, 4, True, "LongInt", None, False, False)],
        "WS": [(4, 4, True, "string", None, False, False)],
        "VS": [(4, 4, False, "string", None, False, False)],
        "VS20": [(4, 4, False, "string", 20, False, False)],
        "PM": [(14, 2, False, "Word", None, False, False),
               (12, 2, False, "Word", None, False, False),
               (8, 4, True, "LongInt", None, False, False),
               (4, 4, False, "string", None, False, False)],
        "FB": [], "FW": [], "FL": [], "FR": [], "FP": [],
        "FS": [(4, 4, False, "string", None, False, True)],
        "FS2": [(6, 4, False, "string", None, False, True),
                (4, 2, False, "Word", None, False, False)],
        "FFar": [(10, 2, False, "Word", None, False, False),
                 (6, 4, True, "LongInt", None, False, False)],
        "FFarF": [(6, 2, False, "Integer", None, False, False)],
        "LP": [(6, 2, False, "Word", None, False, False),
               (4, 2, False, "Byte", None, False, False)],
        "Inner": [(6, 2, False, "Word", None, False, False),
                  (4, 2, False, "Word", None, True, False)],
        "Outer": [(4, 2, False, "Word", None, False, False)],
        "PC": [(4, 2, False, "Word", None, False, False)],
        "PU": [(4, 4, True, "Word", None, False, False)],
    }
    mains, maine = spans[-1]
    main_ins = disassemble(code[mains:maine], mains, set())
    flow = ("call", "lcall", "jmp", "ja", "jae", "jb", "jbe", "jc",
            "je", "jg", "jge", "jl", "jle", "jna", "jnae", "jnb",
            "jnbe", "jnc", "jne", "jng", "jnge", "jnl", "jnle",
            "jno", "jnp", "jns", "jnz", "jo", "jp", "jpe", "jpo",
            "js", "jz", "loop", "loope", "loopne", "ret", "retf",
            "lret", "iret")

    def pushes_to(n, far):
        total, k, steps = 0, n - 1, 0
        while k >= 0 and steps < 40:
            if main_ins[k].mnemonic in flow:
                break
            if main_ins[k].mnemonic == "push":
                total += 2
            k -= 1
            steps += 1
        if far and main_ins[n - 1].text == "push cs":
            total -= 2
        return total

    far_of = {}
    for name in order:
        if name == "main":
            continue
        far_of[name] = tails[name].mnemonic == "retf"
    calls = {}
    for n, ins in enumerate(main_ins):
        if ins.mnemonic == "call" and ins.branch_target is not None:
            for (s, _), name in zip(spans, order):
                if s == ins.branch_target and name != "main":
                    calls.setdefault(name, []).append(
                        pushes_to(n, far_of[name]))
    for name, want in expected.items():
        tail = tails[name]
        far = tail.mnemonic == "retf"
        ret_bytes = int.from_bytes(tail.raw[1:3], "little") \
            if len(tail.raw) == 3 else 0
        body = [i for i in bodies[name][2:]
                if i.addr < tail.addr - 1]
        got, reason = recover_params(body, ret_bytes, far,
                                     calls.get(name, []),
                                     variables, helpers)
        assert got is not None, (name, reason)
        flat = [(p.offset, p.size, p.is_var, p.typename,
                 p.capacity, p.is_link, p.is_result) for p in got]
        assert flat == want, (name, flat, reason)


# Per-segment link ratchet caps: (size-delta cap, masked-diffs
# cap). Every linked row sits at zero; the caps pin current best
# and may only go down (tighten a cap when its row improves,
# never loosen one). Doc-only (TPDLOW) and link-only (System)
# rows stay out; a row that stops linking fails.
_LINK_RATCHET = {
    ("OTCHLAN.EXE", "Crt.TPU"): (0, 0),
    ("OTCHLAN.EXE", "OTCHLAN.PAS"): (0, 0),
    ("OTCHLAN.EXE", "TPD0CFB.PAS"): (0, 0),
    ("OTCHLAN.EXE", "TPD0D57.PAS"): (0, 0),
    ("OTCHLAN.EXE", "TPD13ED.PAS"): (0, 0),
    ("OTCHLAN.EXE", "TPD17C6.PAS"): (0, 0),
    ("OTCHLAN.EXE", "TPD1BAE.PAS"): (0, 0),
    ("OTCHLAN.EXE", "_TPD1B44.PAS"): (0, 0),
    ("BOMBKI.EXE", "BOMBKI.PAS"): (0, 0),
    ("BOMBKI.EXE", "TPD0F5D.PAS"): (0, 0),
    ("BOMBKI.EXE", "TPD129D.PAS"): (0, 0),
    ("BOMBKI.EXE", "TPD1BC4.PAS"): (0, 0),
    ("BOMBKI.EXE", "_TPD1C0F.PAS"): (0, 0),
    ("DIGIWARR.EXE", "DIGIWARR.PAS"): (0, 0),
    ("DIGIWARR.EXE", "TPD0176.PAS"): (0, 0),
    ("DIGIWARR.EXE", "TPD0BB0.PAS"): (0, 0),
    ("DIGIWARR.EXE", "TPD0C6B.TPU"): (0, 0),
    ("DIGIWARR.EXE", "TPD174C.PAS"): (0, 0),
    ("DIGIWARR.EXE", "TPD19FF.PAS"): (0, 0),
    ("DIGIWARR.EXE", "TPD1A2A.PAS"): (0, 0),
    ("DIGIWARR.EXE", "TPD1A34.PAS"): (0, 0),
    ("DIGIWARR.EXE", "_TPD1A11.PAS"): (0, 0),
}


def test_link_ratchet_only_improves():
    """Per-segment size delta and masked diffs may only go down."""
    _require_toolchain("7.01")
    from tpdecomp.project import build_verified_bundle
    seen = set()
    for game in ("OTCHLAN.EXE", "BOMBKI.EXE", "DIGIWARR.EXE"):
        data = (Path(__file__).parent / game).read_bytes()
        rows, version, note, files, exe, report = build_verified_bundle(
            data, game)
        assert version == "7.01"
        assert exe is not None, note
        assert report["verified"], report
        by_name = {row.filename: row for row in rows}
        for (g, filename), (size_cap, diff_cap) in _LINK_RATCHET.items():
            if g != game:
                continue
            assert filename in by_name, filename
            row = by_name[filename]
            assert row.linked_size is not None, filename
            assert row.orig_size is not None, filename
            delta = abs(row.orig_size - row.linked_size)
            assert delta <= size_cap, (filename, delta)
            assert (row.content_diffs or 0) <= diff_cap, (
                filename, row.content_diffs)
            seen.add((g, filename))
    assert seen == set(_LINK_RATCHET)
