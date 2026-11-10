"""DOSBox-X link tests over OTCHLAN.EXE reconstruction."""

from pathlib import Path

import dosbox
import pytest

from tpdecomp.disasm import disassemble
from tpdecomp.mapfile import parse_map
from tpdecomp.mz import parse_mz
from tpdecomp.project import (reconstruct_bundle, workdir_files)
from tpdecomp.reconstruct import frame_of
from tpdecomp.segments import analyse_unit
from tpdecomp.tpu import parse_tpu
from helpers import _require_toolchain, assert_byte_perfect, game_data

pytestmark = [pytest.mark.dosbox, pytest.mark.slow]


def test_otchlan_cracked_bundle_is_byte_perfect():
    """The cracked bundle links back to the identical file.

    Its System shim keeps four raw Random calls (the crack
    NOPped their combine cores), so the shim links as a
    symbol-only alias and the stock System provides the
    bytes at its address.
    """
    assert_byte_perfect("OTCHLAN.CRACKED.EXE")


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
    original_data = game_data("OTCHLAN.EXE")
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
    # (eleven since the pushleaf row converts the stashed
    # `Trunc + P66A7(Trunc)` combine whole)
    assert sum(1 for line in sources["OTCHLAN"].splitlines()
               if "P66A7(" in line and ":=" in line) == 11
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
    # implementation uses). No raw System call site remains, so
    # the unreferenced extraction demotes to a doc-only stub
    # and TPC's stock System takes the slot instead.
    assert order == ["Otchlan", "TPD0CFB", "TPD0D57", "TPD13ED",
                     "TPD17C6", "Dos", "Crt", "System"]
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
    data = game_data("OTCHLAN.EXE")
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
    # 5870h is read only through `G := G -/+ 1` and a table
    # index (both kind-free, no unsigned marker), so the
    # computed-store evidence carves the generic Integer and
    # outranks the absolute-counter Word default.
    assert "G5870: Integer; { ds:5870h }" in src
    assert "G586E: Word; { ds:586Eh }" in src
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
    original_data = game_data("OTCHLAN.EXE")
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
    original_data = game_data("OTCHLAN.EXE")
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
    original_data = game_data("OTCHLAN.EXE")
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
    original_data = game_data("OTCHLAN.EXE")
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
