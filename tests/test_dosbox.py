"""Compile real sources with Turbo Pascal in DOSBox-X, then check the reverse direction.

Runs once per compiler (7.0, 5.5); a compiler that is not installed is skipped.
"""
import pytest

import dosbox
from collections import Counter
from pathlib import Path
from samples import PROGRAMS, ROUNDTRIP_UNITS, ROUNDTRIPPABLE, UNITS

from tpdecomp import detect, reconstruct
from tpdecomp.mapfile import parse_map
from tpdecomp.mz import parse_mz
from tpdecomp.project import reconstruct_bundle
from tpdecomp.reconstruct import (
    _pre_entry_listing, _pre_entry_segments, analyse, body_bytes,
    normalized_body, render_data_inline,
)
from tpdecomp.tpu import init_body_texts, parse_tpu, unit_body_texts

pytestmark = pytest.mark.dosbox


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


def test_bombki_bundle_reproduces_all_relocated_code_segment_bytes(tp):
    """The union: Pascal main segment plus OMF-bundled linked segments.

    Every relocation-delimited segment beyond the main one is preserved
    byte-for-byte (after rewriting relocated segment words to the
    paragraphs the linker chose), and the pre-entry relocation sites
    of the reconstructed main segment match the original's.
    """
    if tp[0] != "7.0":
        pytest.skip("BOMBKI.EXE is a TP 7.0 artifact")
    original_data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    original = parse_mz(original_data)
    bundle = reconstruct_bundle(original_data, "BOMBKI.EXE")
    sources = {filename[:-4]: contents for filename, contents in bundle.items()
               if filename.endswith(".PAS")}
    objects = {filename: contents for filename, contents in bundle.items()
               if filename.endswith(".OBJ")}
    output = dosbox.compile_all("7.0", sources, objects=objects)
    rebuilt = parse_mz(output["BOMBKI.EXE"])
    map_segments = parse_map(output["BOMBKI.MAP"].decode("latin1")).segments
    main_segment = next(segment for segment, name in map_segments.items()
                        if name.lower() == "bombki")
    # Every far call the linear disassembly resolves (pre-entry and
    # body) becomes a real linkable call. The pre-entry sites sit
    # at the original offsets: the RET-aligned chunk procedures
    # add no frame glue (see _chunk_bounds). Body sites sit off
    # the original's: the body starts where the dropped 33-byte
    # compiler startup glue was. Far calls whose opcodes the
    # disassembly cannot resolve (misclassified string records,
    # misaligned code gaps) stay as db data.
    art, split, _, _, pre_relocs = analyse(original_data)
    _, _, code_insns = _pre_entry_segments(split.pre_entry, pre_relocs)
    resolved_pre = {i.addr + 3 for insns in code_insns.values()
                    for i in insns if i.far_call is not None}
    resolved = (resolved_pre
                | {i.addr + 3 for i in split.body if i.far_call is not None})
    assert resolved <= original.reloc_linear()
    bombki_end = min(segment for segment in map_segments
                     if segment != main_segment) * 16
    rebuilt_pre = {site - main_segment * 16
                   for site in rebuilt.reloc_linear()
                   if main_segment * 16 <= site
                   < main_segment * 16 + original.ip}
    assert rebuilt_pre == resolved_pre
    # Per-target check over the whole main segment (the body
    # sites shift with the dropped startup glue, so only counts
    # travel): every resolved far call links against its unit's
    # segment, and the fresh System segment carries exactly the
    # three calls TPC generates itself (startup init and
    # StackCheck, epilogue Halt).
    linked_segments = {
        start_para: next(segment for segment, name in map_segments.items()
                         if name == f"TPD{start_para:04X}")
        for start_para, _ in original.relocation_segment_ranges()[1:]
    }
    expected = Counter()
    for reloc_segment, reloc_offset in original.relocs:
        site = reloc_segment * 16 + reloc_offset
        if site in resolved:
            expected[linked_segments[original.word(site)]] += 1
    system_para = next(segment for segment, name in map_segments.items()
                       if name.lower() == "system")
    expected[system_para] += 3
    rebuilt_targets = Counter(
        rebuilt.word(site) for site in rebuilt.reloc_linear()
        if main_segment * 16 <= site < main_segment * 16 + bombki_end)
    assert rebuilt_targets == expected
    for start_para, end_para in original.relocation_segment_ranges()[1:]:
        unit = f"TPD{start_para:04X}"
        linked_segment = linked_segments[start_para]
        segment_start = start_para * 16
        expected = bytearray(original.image[segment_start:end_para * 16])
        for reloc_segment, reloc_offset in original.relocs:
            site = reloc_segment * 16 + reloc_offset
            if segment_start <= site and site + 2 <= end_para * 16:
                target = original.word(site)
                if target in linked_segments:
                    relative_site = site - segment_start
                    expected[relative_site:relative_site + 2] = \
                        linked_segments[target].to_bytes(2, "little")
                    assert linked_segment * 16 + relative_site in rebuilt.reloc_linear()
        start = linked_segment * 16
        assert rebuilt.image[start:start + len(expected)] == expected, unit


def test_bombki_bundle_system_names_keep_bytes(tp):
    """System names are comments only: the named project rebuilds
    the byte-identical EXE (readability without byte cost)."""
    from tpdecomp.tpu import load_system_symbols
    if tp[0] != "7.0":
        pytest.skip("BOMBKI.EXE is a TP 7.0 artifact")
    syms = load_system_symbols()
    if not syms:
        pytest.skip("bundled TP 7.0 symbols unavailable")
    original_data = (Path(__file__).parent / "BOMBKI.EXE").read_bytes()
    exes = {}
    for tag, names in (("plain", None), ("named", syms)):
        bundle = reconstruct_bundle(original_data, "BOMBKI.EXE",
                                    far_names=names)
        main = bundle["BOMBKI.PAS"]
        assert ("System.ParamCount" in main) == (tag == "named")
        if tag == "named":
            assert f"sha256:{syms.sha256}" in main
        sources = {filename[:-4]: contents
                   for filename, contents in bundle.items()
                   if filename.endswith(".PAS")}
        objects = {filename: contents
                   for filename, contents in bundle.items()
                   if filename.endswith(".OBJ")}
        output = dosbox.compile_all("7.0", sources, objects=objects)
        exes[tag] = output["BOMBKI.EXE"]
    assert exes["named"] == exes["plain"]
