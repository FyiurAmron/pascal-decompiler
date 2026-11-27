"""Compile real sources with Turbo Pascal in DOSBox-X, then check the reverse direction: toolchain, roundtrip and harness tests.

Runs once per compiler (7.0, 5.5); a compiler that is not installed is skipped."""

import re
from pathlib import Path

import emu
import pytest

from samples import (PROGRAMS, ROUNDTRIPPABLE, ROUNDTRIP_UNITS, UNITS)
from tpdecomp import (detect, reconstruct)
from tpdecomp.detect import detect_build
from tpdecomp.mapfile import parse_map
from tpdecomp.mz import parse_mz
from tpdecomp.project import (link_objects, reconstruct_bundle)
from tpdecomp.reconstruct import (_pre_entry_listing, analyse, body_bytes, code_ratio,
                                  normalized_body, render_data_inline, set_drop_padding)
from tpdecomp.segments import qualify_segments
from tpdecomp.tpu import (init_body_texts, parse_tpu, unit_body_texts)
from helpers import _require_toolchain, game_data, stable_text

pytestmark = [pytest.mark.dosbox, pytest.mark.slow]


def get(tp, file):
    version, out = tp
    assert file in out, f"{file} did not compile with TP {version}: {out.get(file.split('.')[0] + '.LOG', b'')!r}"
    return out[file]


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
    from emu import dosbox_cmd as _dosbox_cmd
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


_LINK_RATCHET = {
    ("OTCHLAN.EXE", "Crt.TPU"): (0, 0),
    ("OTCHLAN.EXE", "OTCHLAN.PAS"): (0, 0),
    ("OTCHLAN.EXE", "TPD0CFB.PAS"): (0, 0),
    ("OTCHLAN.EXE", "TPD0D57.PAS"): (0, 0),
    ("OTCHLAN.EXE", "TPD13ED.PAS"): (0, 0),
    ("OTCHLAN.EXE", "TPD17C6.PAS"): (0, 0),
    ("OTCHLAN.EXE", "_TPD1B44.PAS"): (0, 0),
    ("BOMBKI.EXE", "BOMBKI.PAS"): (0, 0),
    ("BOMBKI.EXE", "TPD0F5D.PAS"): (0, 0),
    ("BOMBKI.EXE", "TPD129D.PAS"): (0, 0),
    ("BOMBKI.EXE", "TPD1BC4.PAS"): (0, 0),
    ("BOMBKI.EXE", "_TPD1C0F.PAS"): (0, 0),
    ("DIGIWARR.EXE", "DIGIWARR.PAS"): (0, 0),
    ("DIGIWARR.EXE", "TPD0176.PAS"): (0, 0),
    ("DIGIWARR.EXE", "TPD0BB0.PAS"): (0, 0),
    ("DIGIWARR.EXE", "TPD0C6B.PAS"): (0, 0),
    ("DIGIWARR.EXE", "TPD174C.PAS"): (0, 0),
    ("DIGIWARR.EXE", "TPD19FF.PAS"): (0, 0),
    ("DIGIWARR.EXE", "TPD1A2A.PAS"): (0, 0),
    ("DIGIWARR.EXE", "SYSTEM.TPU"): (0, 0),
    ("DIGIWARR.EXE", "_TPD1A11.PAS"): (0, 0),
}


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
    output = emu.compile_all(tp[0], {"STRINGDB": source})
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
    output = emu.compile_all(tp[0], {"LITESC": source})
    assert "LITESC.EXE" in output, output.get("LITESC.LOG", b"").decode("latin1")
    # TPC hoists one length-prefixed code-segment record, preserving all
    # control and high bytes used by the source literal.
    assert bytes((5, 65, 1, 66, 128, 255)) in parse_mz(
        output["LITESC.EXE"]).image


@pytest.mark.parametrize("version", ["7.0", "7.01"])
def test_common_unreferenced_gap_scalar_types_compile(version):
    """The conventional scalar spellings selected for size-only gaps are TP-valid."""
    if emu.compiler_dir(version) is None or emu.dosbox_cmd() is None:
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
    output = emu.compile_all(version, {"GAPVARS": program,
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
    if emu.compiler_dir(version) is None or emu.dosbox_cmd() is None:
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
    output = emu.compile_all(version, sources)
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
    if emu.compiler_dir(version) is None or emu.dosbox_cmd() is None:
        pytest.skip(f"DOSBox-X and/or Turbo Pascal {version} compiler not available")
    source = ("program PADW1;\nvar\n  B: Byte;\n  F: ShortInt;\n"
              "  W: Word;\nbegin\n  B := 1;\n  W := 2;\nend.\n")
    original = emu.compile_all(version, {"PADW1": source})
    assert "PADW1.EXE" in original, (
        original.get("PADW1.LOG", b"").decode("latin1"))
    text = reconstruct(original["PADW1.EXE"], "PADW1.EXE")
    assert "F0051" not in text
    assert code_ratio(text)[1] == 0
    rebuilt = emu.compile_all(version, {"PADW1": text})
    assert rebuilt["PADW1.EXE"] == original["PADW1.EXE"]
    try:
        set_drop_padding(False)
        kept = reconstruct(original["PADW1.EXE"], "PADW1.EXE")
    finally:
        set_drop_padding(True)
    assert ("  F0051: ShortInt; { unreferenced gap at ds:0051h;"
            " possibly padding }") in kept
    rebuilt = emu.compile_all(version, {"PADW1": kept})
    assert rebuilt["PADW1.EXE"] == original["PADW1.EXE"]


@pytest.mark.parametrize("version", ["7.0", "7.01"])
def test_far_assembler_routines_append_plain_far_return(version):
    """TPC appends RETF even when BASM code already ends with RETF N."""
    if emu.compiler_dir(version) is None or emu.dosbox_cmd() is None:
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
    output = emu.compile_all(version, {"RETTEST": source})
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
    again = emu.compile_all(version, {k: d[version] for k, d in {**PROGRAMS, **UNITS}.items()})
    for f, data in out.items():
        assert stable_text(reconstruct(data, f)) == stable_text(reconstruct(again[f], f))


def test_programs_round_trip(tp):
    """EXE -> reconstructed PAS -> EXE': identical main-block bytes; PAS is a fixed point."""
    version, out = tp
    recon = {f"R{n}": reconstruct(out[f"{n}.EXE"], f"{n}.EXE") for n in ROUNDTRIPPABLE}
    again = emu.compile_all(version, recon)
    for n in ROUNDTRIPPABLE:
        key = f"R{n}.EXE"
        assert key in again, f"reconstructed {n} does not compile:\n{recon['R' + n]}\n{again.get('R' + n + '.LOG')}"
        assert body_bytes(out[f"{n}.EXE"]) == body_bytes(again[key])
        assert reconstruct(out[f"{n}.EXE"], f"{n}.EXE") == reconstruct(again[key], f"{n}.EXE")


def test_units_round_trip(tp):
    """TPU -> reconstructed unit -> TPU': same names, entries, code bytes and relocations."""
    version, out = tp
    recon = {}
    for n in ROUNDTRIP_UNITS:
        text = reconstruct(out[f"{n}.TPU"], f"{n}.TPU")
        recon[n] = text.replace(f"unit {parse_tpu(out[f'{n}.TPU']).name};", f"unit {n};", 1) \
            if False else text
    again = emu.compile_all(version, recon)
    for n in ROUNDTRIP_UNITS:
        key = f"{n}.TPU"
        assert key in again, f"reconstructed {n} does not compile:\n{recon[n]}\n{again.get(n + '.LOG')}"
        assert _shape(out[key]) == _shape(again[key]), f"{n}\n{recon[n]}"
        assert stable_text(reconstruct(out[key], key)) == stable_text(reconstruct(again[key], key))     # fixed point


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
    output = emu.compile_all("7.01", {"DU": (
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
    rebuilt = emu.compile_all("7.01", sources, objects=objects)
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
    built = emu.compile_make("7.01", sources, "MAINP")
    assert "MAINP.EXE" in built, built.get("MAINP.LOG", b"").decode("latin1")
    original = built["MAINP.EXE"]
    bundle = reconstruct_bundle(original, "MAINP.EXE")
    names = sorted(bundle)
    assert "TPD0002.PAS" in names and "TPD0004.PAS" in names
    relinked = emu.compile_make(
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


def test_implicit_file_io_runs_clean():
    """Implicit Write/ReadLn runs: TPC's files are always open.

    The game init that opened G06A2h/G07A2h is dead bytes in the
    rebuild, so converted statements name the standard files
    implicitly. This pins the behavior end to end: no Runtime
    error 103/105, stdin flows through, stdout matches exactly.
    """
    _require_toolchain("7.01")
    output = emu.compile_all("7.01", {"IOTEST": (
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
    output = emu.compile_all("7.01", {"INTTEST": (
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
    output = emu.compile_all("7.01", {"ARTRUN": (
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
    output = emu.compile_all("7.01", {"CONDRUN": (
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
    output = emu.compile_all("7.01", {"REPRUN": (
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
    output = emu.compile_all("7.01", {"STRIF": (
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


def test_bundled_toolchain_helper_fingerprint_70():
    """Behavioral fingerprint of the default (7.0) toolchain."""
    from probes import DECDD_SRC, HIBYTE_SRC, RNGCHK_SRC, SHLMAT_SRC
    _require_toolchain("7.0")
    out = emu.compile_all("7.0", {"SHLMAT": SHLMAT_SRC,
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
    out = emu.compile_all("7.01", {"SHLMAT": SHLMAT_SRC,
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
    out = emu.compile_all("7.0", {"SHF70": src})
    exe = out.get("SHF70.EXE")
    assert exe is not None, "SHF70 did not compile"
    assert detect_build(exe) == "7.0"


def test_frame_recovery_matches_declared_signatures():
    """frame_of() reproduces declared params/locals from the compiled bytes."""
    from probes import FRAME_SRC
    from tpdecomp.disasm import disassemble
    from tpdecomp.reconstruct import _procedure_spans, frame_of
    _require_toolchain("7.0")
    out = emu.compile_all("7.0", {"FRAME": FRAME_SRC})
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
    out = emu.compile_make("7.01", {"PARAM": PARAM_SRC}, "PARAM",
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
    (sizes, order, var vs value, string capacity, hidden result
    slots); caller pushes corroborate every `ret N`. The nested
    static link recovers as a plain Word (machine code cannot
    record nesting; see recover_params).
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
    out = emu.compile_make("7.01", {"PARAM": PARAM_SRC}, "PARAM",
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
                  (4, 2, False, "Word", None, False, False)],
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


@pytest.mark.extra
def test_link_ratchet_only_improves(capsys):
    """Per-segment size delta and masked diffs may only go down."""
    _require_toolchain("7.01")
    _require_toolchain("7.0")
    from tpdecomp.project import build_verified_bundle
    seen = set()
    want_version = {"OTCHLAN.EXE": "7.01", "BOMBKI.EXE": "7.01",
                    "DIGIWARR.EXE": "7.0"}
    for game in ("OTCHLAN.EXE", "BOMBKI.EXE", "DIGIWARR.EXE"):
        data = game_data(game)
        rows, version, note, files, exe, report = build_verified_bundle(
            data, game)
        assert version == want_version[game]
        assert exe is not None, note
        assert report["verified"], report
        if game == "DIGIWARR.EXE":
            # Full comparison includes System call segment words masked by
            # the ledger, and the initialized data and MZ header.
            assert exe == bytes(data)
            assert report["rounds"] == 1
            assert not report["rtl_unsafe"]
            stock = report["stock_system"]
            assert (stock["kept"], stock["required"]) == (11, 26)
            assert (stock["calls_to_missing"], stock["calls"]) == (166, 1027)
            assert not stock["byte_perfect"]
            assert "SYSLINK.PAS" in files and "TPD1A34.PAS" not in files
            assert not any(row.filename == "SYSLINK.PAS" for row in rows)
            system = next(row for row in rows if row.filename == "SYSTEM.TPU")
            assert system.orig_relocs == system.new_relocs == 7
            from tpdecomp.cli import _bundle_table, _TPU_HUE_INDEX, _hue_text
            _bundle_table(files, rows, color=True)
            table = capsys.readouterr().err
            assert "SYSLINK.PAS" not in table
            marker = "[TPU req due to 11/26 blocks used]"
            assert _hue_text(marker, _TPU_HUE_INDEX) in table
            from tpdecomp._accel import _enabled, _rust
            if _enabled():
                _rust.bundle_table(files, rows, color=True)
                assert capsys.readouterr().err == table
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
