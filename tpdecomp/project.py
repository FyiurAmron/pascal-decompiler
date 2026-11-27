"""Multi-file TP 7.0 reconstruction for linked executable segments."""
from __future__ import annotations

import os
import re
import struct
from bisect import bisect_right
from dataclasses import dataclass
from typing import (TYPE_CHECKING, Callable, Dict, FrozenSet, List, Optional,
                    Sequence, Set, Tuple, Union)

from ._accel import _enabled, _rust
from .detect import detect
from .disasm import Insn, JCC_SKIP, disassemble
from .extract_signatures_from_tpus import signature_text, signatures_for, signatures_for_segment
from .mz import parse_mz
from .omf import make_binary_object
from .reconstruct import (_byte_kind_weights, _collect_ds_refs,
                          _integer_refs, _pascal_ident,
                          _undeclared_data, _unsigned_word_refs, _var_items,
                          _var_items_unit_anchored, _verified_code, analyse,
                          drop_padding_from_sources, reconstruct,
                          set_source_context, set_standard_files,
                          visible_file_io_text)
from .segments import (analyse_unit, proc_name, qualify_segments,
                       unit_init_entries)
from .stockunits import (PatchedUnit, identify_stock_unit,
                         match_stock_code, patched_unit_code,
                         scan_stock_windows, stock_entry_names,
                         whole_code_hits, window_entry_names)
from .unit_reconstruct import (UnitSource, code_val_evidence,
                               RecordLayout, _layout_lo,
                               low_data_unit_source,
                               fold_straddled_records,
                               reconstruct_linked_unit,
                               refine_global_items, scrub_var_evidence,
                               sweep_absolute_tables, sweep_absolute_vars,
                               sweep_buf_offsets, sweep_data_tables,
                               sweep_file_offsets,
                               sweep_pointer_fields, sweep_record_tables,
                               sweep_overlay_tables, sweep_byte_overlays,
                               sweep_string_capacities,
                               sweep_untyped_offsets, unit_data_refs,
                               unit_var_evidence)
from capstone.x86_const import (X86_INS_CMP, X86_INS_LCALL, X86_INS_MOV, X86_INS_PUSH)

if TYPE_CHECKING:
    from .extract_signatures_from_tpus import Signature
    from .reconstruct import Split
    from .stockunits import StockCodeHit
    from .tpu import SystemSymbols

#: Experimental per-owner source link (see TODO phase 1). The
#: default bundle keeps parked OBJ-backed owners until the
#: DS-relative model reproduces the original data offsets.
_PER_OWNER_LINK = os.environ.get("TPDECOMP_PER_OWNER_LINK") == "1"

#: Initialized TP 7.x System data fingerprint: SelectorInc through
#: FileMode. TPC places typed constants at ds:0002h and the System
#: block immediately after them, so the fingerprint locates the
#: System base even when a table sweep pads into System's zero run.
_SYSTEM_DATA_PATTERN = bytes.fromhex(
    "00 10 40 00 00 a0 00 b0 00 b8 00 00 02 00")
_SYSTEM_DATA_SELECTOR = 0x40


def _system_data_range(image: bytes, ds_base: int,
                       data_size: int) -> Optional[Tuple[int, int]]:
    if _enabled():
        return _rust.system_data_range(image, ds_base, data_size)
    return _system_data_range_py(image, ds_base, data_size)


def _system_data_range_py(image: bytes, ds_base: int,
                          data_size: int) -> Optional[Tuple[int, int]]:
    """(start, end) DS offsets of the TP 7.x System data block.

    The fingerprint is the probe-verified SelectorInc..FileMode
    initialized run. Returns None when it is absent or lands
    outside the data segment, leaving the caller on the old
    first-named-global boundary.
    """
    limit = min(len(image), ds_base + max(2, data_size))
    pos = image.find(_SYSTEM_DATA_PATTERN, ds_base + 2, limit)
    if pos < 0:
        return None
    base = pos - ds_base - _SYSTEM_DATA_SELECTOR
    if not 2 <= base < limit - ds_base:
        return None
    return base, pos - ds_base + len(_SYSTEM_DATA_PATTERN)


def _clip_var_carve(carve: "VarCarve", unit_start: int
                    ) -> Optional["VarCarve"]:
    if _enabled():
        return _rust.clip_var_carve(carve, unit_start)
    return _clip_var_carve_py(carve, unit_start)


def _clip_var_carve_py(carve: "VarCarve", unit_start: int
                       ) -> Optional["VarCarve"]:
    """Drop the low-constant/System prefix from a var carve.

    The dynamic partition ran with the original record so its
    ownership and boundaries stay as chosen; this only removes the
    cells TPDLOW and System now supply and opens the first unit
    block at `unit_start`.
    """
    segments = [(max(lo, unit_start), hi, owner)
                for lo, hi, owner in carve.segments if hi > unit_start]
    if not segments or segments[0][0] != unit_start:
        return None
    for before, after in zip(segments, segments[1:]):
        if before[1] != after[0]:
            return None
    return VarCarve(min(lo for lo, _, _ in segments), carve.model_end,
                    tuple(segments), legacy=carve.legacy, edges=carve.edges)


# NOTE: _system_aliases stays Python: tiny body, the twin loses
# to FFI (bench proj-aliases, info only).
def _system_aliases(system_items: Sequence[Tuple[str, int, int]],
                    system_range: Optional[Tuple[int, int]],
                    refs: Set[int],
                    ) -> Tuple[Dict[int, Tuple[str, str]], List[str]]:
    """Absolute views for referenced cells in System's data block.

    TP 7 lays RandSeed at System base+003Ch. A two-Integer array
    overlaid on `System.RandSeed` names its halves without
    allocating bytes; a unit whose code names them keeps Pascal
    assignments at the original operand addresses.
    """
    if not system_items or system_range is None:
        return {}, []
    base, _ = system_range
    cells = {off: (kind, size) for kind, off, size in system_items}
    lo, hi = base + 0x3C, base + 0x3E
    if lo not in cells or hi not in cells:
        return {}, []
    if cells[lo][0] not in ("word", "integer") \
            or cells[hi][0] not in ("word", "integer"):
        return {}, []
    if lo not in refs and hi not in refs:
        return {}, []
    name = f"G{lo:04X}"
    names = {lo: (f"{name}[0]", "integer"),
             hi: (f"{name}[1]", "integer")}
    return names, [
        f"  {name}: array[0..1] of Integer absolute System.RandSeed;"]


def _trim_system_items(items: Sequence[Tuple[str, int, int]],
                       start: int, end: int,
                       base: int = 0,
                       ) -> Tuple[List[Tuple[str, int, int]],
                                  List[Tuple[str, int, int]]]:
    if _enabled():
        return _rust.trim_system_items(items, start, end, base)
    return _trim_system_items_py(items, start, end, base)


def _trim_system_items_py(items: Sequence[Tuple[str, int, int]],
                          start: int, end: int,
                          base: int = 0,
                          ) -> Tuple[List[Tuple[str, int, int]],
                                     List[Tuple[str, int, int]]]:
    """Split the synthetic record around the System data block.

    Returns (kept, system): `system` holds non-filler cells wholly
    inside the block (they need absolute aliases instead of
    storage), while `kept` keeps everything outside and any
    filler tail starting at `end` so the first unit block still
    tiles from the System boundary. A tail below the record's
    own base (`base`, the first declared item's offset) is not
    emitted: TPC places the first declaration at the base, so
    such a filler would shift every declared cell up by its
    size.
    """
    kept: List[Tuple[str, int, int]] = []
    system: List[Tuple[str, int, int]] = []
    for kind, off, size in items:
        stop = off + size
        if off < end and stop > start:
            if kind not in ("filler", "bytes", "shbytes") \
                    and start <= off and stop <= end:
                system.append((kind, off, size))
            if off < start:
                kept.append((kind, off, start - off))
            if stop > end:
                # A filler crossing the boundary keeps only its
                # post-System tail; a real cell cannot straddle
                # the block.
                kept.append(("filler", end, stop - end)
                            if kind in ("filler", "bytes", "shbytes")
                            else (kind, end, stop - end))
        else:
            kept.append((kind, off, size))
    kept.sort(key=lambda item: item[1])
    next_off = min((off for _, off, _ in kept if off >= end),
                   default=end)
    if next_off > end and end >= base and not any(
            off <= end and off + size >= next_off
            for _, off, size in kept):
        kept.append(("filler", end, next_off - end))
        kept.sort(key=lambda item: item[1])
    # TPC opens the next data block at a four-byte boundary. When
    # the measured first cell sits exactly there, the boundary pad
    # is the compiler's, not a declared variable: drop the filler
    # so it is not emitted (and shifted) by the first unit.
    first = min((off for kind, off, _ in kept
                 if off >= end and kind not in
                 ("filler", "bytes", "shbytes")), default=end)
    aligned = (end + 3) & ~3
    if first == aligned and first > end:
        kept = [item for item in kept
                if not (item[0] in ("filler", "bytes", "shbytes")
                        and end <= item[1] < first)]
    return kept, system


# NOTE: apply_minted_tpus stays Python: the twin loses (~1.6x;
# the C-speed replaces dominate both paths, the twin adds UTF-8
# transcoding plus per-op overhead (bench proj-minted, info only)).
def apply_minted_tpus(files: Dict[str, Union[str, bytes]],
                      tpus: Dict[str, bytes]) -> Dict[str, Union[str, bytes]]:
    """Bundle with minted patched-unit TPUs applied.

    Each `Stem.TPU` joins the files while its `Stem.PAS` /
    `Stem.OBJ` wrapper drops to underscore-prefixed side
    artifacts (`_Stem.PAS` / `_Stem.OBJ`): still shipped for
    audit, never linked (see link_objects). The side PAS is
    retargeted at its own filename (`unit _Stem;`,
    `{$L _Stem.OBJ}`) so it stays compilable standalone -
    a stale `unit Stem;` inside `_Stem.PAS` would be TPC
    Error 69 if anything ever compiled it. Patch tag and
    origin-paragraph note survive untouched for ledger
    pairing and grading.
    """
    out = dict(files)
    # A TPU the bundle already carries (the provided patched
    # unit's own TPU) is what links; its wrapper and object drop
    # to the audit side as well, so neither compiles nor links.
    provided = {fn for fn in out if fn.endswith(".TPU")}
    for tpu_name, tpu_bytes in list(tpus.items()) + [
            (fn, out[fn]) for fn in sorted(provided)
            if fn not in tpus]:
        if not tpu_name.endswith(".TPU"):
            continue
        stem = tpu_name[:-4]
        pas_name, obj_name = stem + ".PAS", stem + ".OBJ"
        text = out.get(pas_name)
        if isinstance(text, str):
            del out[pas_name]
            retargeted = text.replace(f"unit {stem};", f"unit _{stem};", 1)
            retargeted = retargeted.replace("{$L " + stem + ".OBJ}",
                                            "{$L _" + stem + ".OBJ}")
            out["_" + pas_name] = retargeted
            blob = out.get(obj_name)
            if isinstance(blob, bytes):
                del out[obj_name]
                out["_" + obj_name] = blob
        out[tpu_name] = tpu_bytes
    return out


def link_objects(files: Dict[str, Union[str, bytes]]) -> Dict[str, bytes]:
    if _enabled():
        return _rust.link_objects(files)
    return link_objects_py(files)


def link_objects_py(files: Dict[str, Union[str, bytes]]) -> Dict[str, bytes]:
    """Bundle objects actually linked: documentation-only units excluded.

    Units renamed with a leading underscore document an extracted
    segment (currently stock standard-library equivalents) instead
    of contributing code, so their objects never reach the linker.
    Prebuilt unit TPUs (minted patched units, e.g. Crt1.TPU)
    travel alongside their PAS sources and are preplaced in the
    workdir so TPC consumes them instead of recompiling.
    """
    # A stem with a TPU in the bundle links from the TPU: its
    # object would be a second copy of the same unit.
    backed = {fn[:-4].lower() for fn in files if fn.endswith(".TPU")}
    out = {}
    for filename, contents in files.items():
        if filename.startswith("_") or not isinstance(contents, bytes):
            continue
        if filename.endswith(".TPU"):
            # TPC looks the unit up by its upper-case file name
            # (CRT.TPU), and the toolchain's own copy has exactly
            # that name: the provided TPU has to overwrite it,
            # or the link keeps the stock unit.
            out[filename.upper()] = contents
        elif filename.endswith(".OBJ") \
                and filename[:-4].lower() not in backed:
            out[filename] = contents
    return out


def workdir_files(files: Dict[str, Union[str, bytes]],
                  version: str) -> Dict[str, bytes]:
    """The workdir files a link needs: objects, unit TPUs, library.

    `link_objects` gives the files that carry code; this adds the
    library itself when a provided unit TPU has to be the one that
    links. TPC resolves a standard unit from the library, not from
    a project-local TPU of the same name: measured, a workdir
    CRT.TPU does not shadow the TPL's Crt and the linked unit
    carries the stock code. The library is the only carrier the
    linker reads, so a provided unit image replaces the stock one
    inside the toolchain's TURBO.TPL copy. A unit the library does
    not hold (a game's own unit) needs no splice.
    """
    from .emu import compiler_dir
    from .stockunits import splice_unit_tpu
    from .tpu import parse_tpu
    out = link_objects(files)
    toolchain = compiler_dir(version)
    if toolchain is None:
        return out
    try:
        tpl = (toolchain / "TURBO.TPL").read_bytes()
    except OSError:
        return out
    for filename, contents in sorted(files.items()):
        if not filename.endswith(".TPU") or not isinstance(contents, bytes):
            continue
        try:
            unit = parse_tpu(contents)
        except ValueError:
            continue
        patched = splice_unit_tpu(tpl, unit.name, contents)
        if patched is None:
            continue
        tpl = patched
        out["TURBO.TPL"] = patched
    return out


def _propagate_eq_integers(data: bytes, paragraphs: List[int],
                           body: List[Insn],
                           items: List[Tuple[str, int, int]],
                           kinds: Dict[int, str]
                           ) -> Dict[int, str]:
    """Integer kinds through plain same-kind reg-compares, to fixpoint.

    A plain `mov ax, [A]` / `cmp ax, [B]` / short conditional
    triple with no widening traffic proves same-kindness (probe
    MIXEQ in probes/py/mixeq_probe.py: mixed Integer/Word
    equality widens to 32 bits in both orders and relations;
    probes COND1/COND2 map the same reg-mem shape for every
    common idiom, so all skip jumps count, not just
    equality), so an Integer-known side evidences Integer for
    the other. Only word/unknown targets upgrade; longint/text/string
    members and byte arrays await their compare lowerings (their compares
    stay bytes meanwhile). Main body plus decoded units feed the scan
    (pre-entry keeps its own gates); units the emitter rejects
    stay out, so the evidence never outruns it - same bar as
    unit_var_evidence. Bounded by the offset count (each round
    upgrades at least one).
    """
    mz = parse_mz(data)

    def triples(insns):
        out = []
        for n in range(len(insns) - 2):
            mov, cmp, jcc = insns[n], insns[n + 1], insns[n + 2]
            if mov.reloc or cmp.reloc or jcc.reloc:
                continue
            if not (mov.id == X86_INS_MOV and mov.raw[:1] == b"\xa1"
                    and len(mov.raw) == 3):
                continue
            if not (cmp.id == X86_INS_CMP and cmp.raw[:2] == b"\x3b\x06"
                    and len(cmp.raw) == 4):
                continue
            if len(jcc.raw) != 2 \
                    or JCC_SKIP.get(jcc.mnemonic or "") is None:
                continue
            out.append((struct.unpack("<H", mov.raw[1:3])[0],
                        struct.unpack("<H", cmp.raw[2:4])[0]))
        return out

    pairs = list(triples(body))
    for paragraph in paragraphs:
        analysis = analyse_unit(data, paragraph)
        base = paragraph * 16
        segment = bytes(mz.image[base:base + analysis.size])
        relocs = {o for h, o in mz.relocs if h == paragraph}
        insns = []
        for start, end in analysis.spans:
            insns.extend(disassemble(segment[start + 3:end - 2],
                                     start + 3,
                                     {o for o in relocs
                                      if start + 3 <= o < end - 2}))
        pairs.extend(triples(sorted(insns, key=lambda i: i.addr)))
    layout = {}
    for kind, off, size in items:
        for o in range(off, off + size):
            layout[o] = kind
    grown = dict(kinds)
    while True:
        advanced = False
        for a, b in pairs:
            ka = grown.get(a, layout.get(a, "unknown"))
            kb = grown.get(b, layout.get(b, "unknown"))
            if ka == "integer" and kb in ("word", "unknown"):
                grown[b] = "integer"
                advanced = True
            elif kb == "integer" and ka in ("word", "unknown"):
                grown[a] = "integer"
                advanced = True
        if not advanced:
            return grown


#: Linked System-kind note: symbol-only alias, stock provides the bytes.
_SYSTEM_ALIAS_NOTE = ("{ System unit segment: symbol-only alias, "
                      "stock System provides the bytes }")


# NOTE: _demote_unreferenced_system stays Python: the twin loses
# badly on small inputs and saves negligibly at scale (bench
# proj-demote, info only).
def _demote_unreferenced_system(
        files: Dict[str, Union[str, bytes]],
        code_units: Dict[int, Tuple[str, str]],
        kinds: Dict[int, str],
        extra_publics: Dict[int, Dict[str, int]],
        pinned: Set[str] = frozenset(),
        try_alias: bool = False,
        no_alias: FrozenSet[str] = frozenset(),
        ) -> Dict[str, Union[str, bytes]]:
    """Demote the System unit no emitted source references to doc-only.

    Units in `pinned` survive regardless of text demand: their
    publics are referenced from linked OBJs' OMF externals,
    which no conversion can spell away (a uses-only edge with
    no converted reference still needs the link).

    The system kind is the System segment: the segment holding
    the main program's System far-call target, or a TPL-verified
    code window (`qualify_segments`). Both routes have only ever
    produced System (stock or foreign-build) - pristine stock Crt
    provably stays unit (probes/py/crtscope_probe.py), so the
    doc-only header names the System unit outright.

    The linker provides the standard library implicitly: every
    `call TPDRxxxx + offh` the converters replace with a Pascal
    statement lowers to a call against that implicit unit, so a
    stock System segment is only linked while raw references to
    it remain. Demand is the count of its public names (the
    segment-base symbol plus any merged filler publics, and
    qualified `UNIT.` references) in every other emitted PAS
    file; the unit's own stub declares them and never counts.
    At zero the pair keeps its bytes under an underscore
    prefix for debugging reference (`_TPDxxxx.PAS`/
    `_TPDxxxx.OBJ`, never linked - the Crt precedent:
    `link_objects` excludes underscore objects and the stub
    carries the doc-only header), while its unit name leaves
    every uses clause (generated from the original image's
    relocations, which outlive converted references).

    Only system-kind segments are candidates: app units keep
    their objects while any structural reference exists, and
    doc-only demoted units are already excluded from the link.
    No BASM/Pascal spelling names implicit System internals
    (fresh SYSDROP probes: `uses System` is Duplicate
    identifier, `unit System` needs SYSTEM.TPS, a bare
    `external` without an OBJ is Error 46; sysname SN/INL
    probes: BASM `call` and inline symbolic elements cannot
    name implicit routines either), so references can only
    vanish through conversion, never by repointing.

    With try_alias, a still-referenced System unit whose
    stock evidence names System alone, that no OBJ pins, no
    Pascal `UNIT.` reference names, and that carries no extra
    publics, links as a symbol-only alias instead: its OBJ
    keeps just the segment-base public with zero-width code,
    so TPC places it at the next unit's address (the linked
    stock System, whose bytes the references then read). The
    link verdict keeps or reverts the attempt (see
    build_verified_bundle); no_alias skips reverted units.
    """
    candidates = [para for para in code_units
                  if kinds.get(para) == "system"]
    if not candidates:
        return files
    wanted: Dict[int, Set[str]] = {}
    for para in candidates:
        unit_name, symbol = code_units[para]
        wanted[para] = {symbol, unit_name + "."} | set(
            extra_publics.get(para, {}))
    others = {fn: content for fn, content in files.items()
              if isinstance(content, str)}
    demote: Dict[str, str] = {}
    for para in candidates:
        unit_name, _ = code_units[para]
        if unit_name in pinned:
            continue
        own = unit_name + ".PAS"
        if any(name in text
               for fn, text in others.items() if fn != own
               for name in wanted[para]):
            continue
        demote[unit_name] = "_" + unit_name
    alias: Dict[str, str] = {}
    if try_alias:
        from .ledger import stock_evidence_units
        for para in candidates:
            unit_name, symbol = code_units[para]
            if unit_name in demote or unit_name in pinned \
                    or unit_name in no_alias:
                continue
            if extra_publics.get(para):
                continue
            own = unit_name + ".PAS"
            text = others.get(own, "")
            if not isinstance(text, str):
                continue
            units = stock_evidence_units(text)
            if set(units) != {"System"}:
                continue
            if any((unit_name + ".") in text2
                   for fn, text2 in others.items() if fn != own):
                continue
            alias[unit_name] = symbol
    if not demote and not alias:
        return files
    kept: Dict[str, Union[str, bytes]] = {}
    for fn, content in files.items():
        own = next((old for old in demote
                    if fn in (old + ".PAS", old + ".OBJ")), None)
        if own is not None:
            fn = demote[own] + fn[len(own):]
        als = next((old for old in alias
                    if fn in (old + ".PAS", old + ".OBJ")), None)
        if als is not None and fn == als + ".OBJ":
            content = make_binary_object(b"", alias[als])
        if isinstance(content, str):
            lines = []
            for line in content.splitlines():
                match = re.match(r"^(\s*)uses\s+(.*?);\s*$", line)
                if match:
                    remaining = [entry for entry in
                                 (part.strip() for part in
                                  match.group(2).split(","))
                                 if entry and entry not in demote]
                    if not remaining:
                        continue
                    line = f"{match.group(1)}uses " + \
                        ", ".join(remaining) + ";"
                    lines.append(line)
                    continue
                if own is not None:
                    if line == f"unit {own};":
                        line = f"unit {demote[own]};"
                    elif line == f"{{$L {own}.OBJ}}":
                        line = f"{{$L {demote[own]}.OBJ}}"
                    elif line == ("{ System unit segment: binary object "
                                  "kept for linking, never decoded }"):
                        line = ("{ documentation only: System unit "
                                "equivalent, never linked }")
                elif als is not None and line == (
                        "{ System unit segment: binary object "
                        "kept for linking, never decoded }"):
                    line = _SYSTEM_ALIAS_NOTE
                lines.append(line)
            content = "\n".join(lines) + "\n"
        kept[fn] = content
    return kept


def _member_stock_note(data: bytes, para: int, kinds: Dict[int, str],
                       code_hits: Dict[int, List["StockCodeHit"]]) -> str:
    """Stock-match note lines for one bundle segment, as emitted."""
    if kinds.get(para) not in ("unit", "system"):
        return ""
    hits = identify_stock_unit(data, para)
    if hits:
        units = ", ".join(sorted({hit.unit for hit in hits}))
        builds = ", ".join(sorted({hit.build for hit in hits}))
        return f"{{ stock init match: {units} ({builds}) }}\n"
    hits_here = code_hits.get(para, [])
    if not hits_here:
        return ""
    by_unit: Dict[str, Set[str]] = {}
    for hit in hits_here:
        by_unit.setdefault(hit.unit.lower(),
                           (hit.unit, set()))[1].add(hit.build)
    return ("{ stock code match: " + ", ".join(
        f"{unit} ({', '.join(sorted(unit_builds))})"
        for unit, unit_builds in sorted(
            by_unit.values())) + " }\n")


def _startup_init_call(paragraph: int, inits: Dict[int, int],
                       unit_entries: Dict[int, Dict[int, str]],
                       kinds: Dict[int, str], demoted: Dict[int, str],
                       declared: Set[str],
                       patched: Set[int]) -> Optional[str]:
    """Name of the startup-called init entry, if the unit needs an init section.

    The original startup calls each unit's init directly; TPC
    regenerates that call only from a `begin...end.` init
    section. System-kind and demoted units are covered already
    (TPC's own System, the linked stock unit) and stay
    init-less. Only renamed-patch units gain the section here:
    their final link is the provided patched TPU, whose own
    init entry already names the traced offset, so the wrapper
    section documents the call without reaching the image. A
    verbatim PAS+OBJ app unit must not gain one: TPC compiles
    the section into a hop routine ahead of the OBJ bytes,
    shifting the whole segment (measured +16 bytes per unit).
    Its wrapper instead carries an
    init-entry marker comment and the compiled TPU gets its
    entry 0 repointed at link time (see ledger and
    tpu.repoint_init), regenerating the startup call with no
    segment shift.
    """
    if kinds.get(paragraph) != "unit" or paragraph in demoted \
            or paragraph not in patched:
        return None
    return _init_entry_name(paragraph, inits, unit_entries, declared)


def _init_entry_name(paragraph: int, inits: Dict[int, int],
                     unit_entries: Dict[int, Dict[int, str]],
                     declared: Set[str]) -> Optional[str]:
    """Declared public name at the unit's traced init offset, if any."""
    init_off = inits.get(paragraph)
    if init_off is None:
        return None
    name = (unit_entries.get(paragraph) or {}).get(init_off)
    if name is None or name not in declared:
        return None
    return name


# NOTE: _init_tail stays Python: tiny body, the twin loses to
# FFI plus dict conversions (bench proj-inittail, info only).
def _init_tail(paragraphs: List[int], inits: Dict[int, int],
               unit_entries: Dict[int, Dict[int, str]],
               kinds: Dict[int, str], demoted: Dict[int, str],
               extra_publics: Dict[int, Dict[str, int]],
               patched: Set[int]) -> str:
    """Closing `begin...end.` when a member owns the startup init call, else `end.`."""
    for paragraph in paragraphs:
        call = _startup_init_call(
            paragraph, inits, unit_entries, kinds, demoted,
            set(extra_publics.get(paragraph, ())), patched)
        if call is not None:
            return ("{ startup calls " + call + " as this unit's init "
                    "(see unit_init_entries): the init section makes TPC "
                    "regenerate that call }\n"
                    f"begin\n  {call};\nend.\n")
    for paragraph in paragraphs:
        if kinds.get(paragraph) != "unit" or paragraph in demoted:
            continue
        entry = _init_entry_name(
            paragraph, inits, unit_entries,
            set(extra_publics.get(paragraph, ())))
        if entry is not None:
            # Verbatim unit: no section (the +16 hop above);
            # the marker tells the link ledger to repoint
            # the compiled TPU's entry 0 at this public.
            return f"{{ tpdecomp init-entry: {entry} }}\nend.\n"
    return "end.\n"


def _cycle_impl_edges(members: List[int],
                      edges: Dict[int, Set[int]]) -> Dict[int, Set[int]]:
    if _enabled():
        return _rust.cycle_impl_edges(members, edges)
    return _cycle_impl_edges_py(members, edges)


def _cycle_impl_edges_py(members: List[int],
                      edges: Dict[int, Set[int]]) -> Dict[int, Set[int]]:
    """Member -> partners demoted to implementation-uses, deterministically.

    Each returned edge leaves the member's interface uses for its
    implementation uses; the kept interface edges must be acyclic
    (a bare circular interface-uses is uncompilable). For a
    2-cycle the lower-para member takes implementation-uses:
    probes UA/UB + UC/UD in build/tmp/cycprobe show the impl-user
    links first independent of main uses order, reproducing
    image order. Larger SCCs take minimal feedback-arc sets
    (fewest impl edges), lexicographic tie-break; the
    trial-link gate validates the layout.
    """
    inner = sorted((source, target)
                   for source in members
                   for target in edges.get(source, ())
                   if target in members and target != source)
    scope = set(members)

    def acyclic(removed: Set[Tuple[int, int]]) -> bool:
        seen: Dict[int, int] = {}
        order = 0

        def visit(node: int, stack: Set[int]) -> bool:
            if node in stack:
                return False
            if node in seen:
                return True
            stack.add(node)
            for target in sorted(edges.get(node, ())):
                if target not in scope or (node, target) in removed:
                    continue
                if not visit(target, stack):
                    return False
            stack.discard(node)
            seen[node] = order
            return True

        return all(visit(node, set()) for node in sorted(scope))

    from itertools import combinations
    for size in range(len(inner) + 1):
        for combo in combinations(inner, size):
            if acyclic(set(combo)):
                out: Dict[int, Set[int]] = {}
                for source, target in combo:
                    out.setdefault(source, set()).add(target)
                return out
    raise ValueError("no implementation-uses split acyclicizes the cycle")


def _entry_renames(paragraphs: List[int],
                   unit_entries: Dict[int, Dict[int, str]],
                   keep: Optional[Set[int]] = None
                   ) -> Dict[Tuple[int, str], str]:
    if _enabled():
        return _rust.entry_renames(paragraphs, unit_entries, keep)
    return _entry_renames_py(paragraphs, unit_entries, keep)


def _entry_renames_py(paragraphs: List[int],
                      unit_entries: Dict[int, Dict[int, str]],
                      keep: Optional[Set[int]] = None
                      ) -> Dict[Tuple[int, str], str]:
    """(para, base name) -> link-unique entry name.

    OMF publics share one link namespace, so two linked units
    cannot define the same P-numbered entry (the minimal cyclic
    pair has P0000 twice). The lowest-para unit keeps the base
    name, the rest gain a unit suffix. Deterministic;
    uncollided names map to themselves (DAG inputs unaffected).
    Units in `keep` (renamed patched units, whose stock names
    are authoritative) own their names but are never suffixed;
    collisions resolve against the others instead.
    """
    keep = keep or set()
    owners: Dict[str, List[int]] = {}
    for para in paragraphs:
        for name in set(unit_entries.get(para, {}).values()):
            owners.setdefault(name, []).append(para)
    renames: Dict[Tuple[int, str], str] = {}
    for name, paras in owners.items():
        if any(para in keep for para in paras):
            losers = [para for para in sorted(paras)
                      if para not in keep]
        else:
            losers = sorted(paras)[1:]
        for para in losers:
            renames[(para, name)] = f"{name}_U{para:04X}"
    return renames


def _uses_clause(code_units: Dict[int, Tuple[str, str]],
                  deps: Set[int], impl: Set[int], interface: bool,
                  demoted: Dict[int, str]) -> str:
    if _enabled():
        return _rust.uses_clause(code_units, deps, impl, interface,
                                 demoted)
    return _uses_clause_py(code_units, deps, impl, interface, demoted)


def _uses_clause_py(code_units: Dict[int, Tuple[str, str]],
                    deps: Set[int], impl: Set[int], interface: bool,
                    demoted: Dict[int, str]) -> str:
    """One side of the interface/implementation uses split.

    `deps` are partner paragraphs, `impl` the subset referenced
    from the implementation section. interface=True renders the
    rest for the interface section and vice versa; an empty side
    renders "" (no clause). Partners naming demoted stock units
    use the real unit name. Non-cycle members keep every edge
    in the implementation clause exactly as before.
    """
    side = sorted(set(deps) - set(impl)) if interface else sorted(impl)
    if not side:
        return ""
    return "uses " + ", ".join(dict.fromkeys(
        demoted.get(target, code_units[target][0])
        for target in side)) + ";\n"


#: Preferred stock build order when several toolchains spell one
#: unit's name differently (Pascal is case-insensitive: `Dos`
#: in 7.x TPUs, `DOS` in 5.5). Anything else ranks last,
#: lexicographic tie-break - deterministic either way.
_STOCK_BUILD_PREFERENCE = ("7.01", "7.0", "5.5")


def _stock_unit_name(units: List[str], builds: List[str]) -> str:
    if _enabled():
        return _rust.stock_unit_name(units, builds)
    return _stock_unit_name_py(units, builds)


def _stock_unit_name_py(units: List[str], builds: List[str]) -> str:
    """Deterministic demoted name for one stock unit's spellings."""
    ranked = sorted(
        {( _STOCK_BUILD_PREFERENCE.index(build)
           if build in _STOCK_BUILD_PREFERENCE else 99, unit)
         for unit, build in zip(units, builds)})
    return ranked[0][1]


def _demotable_refs(data: bytes, mz, paragraph: int,
                    code_units: Dict[int, Tuple[str, str]],
                    kinds: Dict[int, str], vanishing: Set[int],
                    unit_entries: Dict[int, Dict[int, str]]
                    ) -> Optional[Dict[Tuple[int, int], str]]:
    if _enabled():
        return _rust.demotable_refs(data, mz, paragraph, code_units, kinds, vanishing, unit_entries)
    return _demotable_refs_py(data, mz, paragraph, code_units, kinds, vanishing, unit_entries)


def _demotable_refs_py(data: bytes, mz, paragraph: int,
                    code_units: Dict[int, Tuple[str, str]],
                    kinds: Dict[int, str], vanishing: Set[int],
                    unit_entries: Dict[int, Dict[int, str]]
                    ) -> Optional[Dict[Tuple[int, int], str]]:
    """Repoints for OMF references into a demotion candidate, or None.

    Each linked OBJ naming the candidate's segment must be a far
    call or jump (opcodes 9Ah/0EAh three bytes before the segment
    word) into a stock-named entry: its fixup repoints at the
    entry public (same linked offset - the stock blocks place
    whole), while data words and anonymous entries cannot, and
    block the demotion. References from vanishing OBJs (never
    linked) and from the main program (Pascal-level, renamed
    through uses) need nothing. Keys are (holder paragraph,
    absolute site).
    """
    image = mz.image
    entries = unit_entries.get(paragraph, {})
    repoints: Dict[Tuple[int, int], str] = {}
    for holder_seg, offset in mz.relocs:
        site = holder_seg * 16 + offset
        if site + 2 > len(image) or mz.word(site) != paragraph:
            continue
        if holder_seg == paragraph or holder_seg not in code_units:
            continue
        if holder_seg in vanishing:
            continue
        if kinds.get(holder_seg) not in ("unit", "system"):
            continue
        if offset < 3 or image[site - 3] not in (0x9A, 0xEA):
            return None
        target = int.from_bytes(image[site - 2:site], "little")
        name = entries.get(target)
        if name is None or name == proc_name(target):
            return None
        repoints[(holder_seg, site)] = name
    return repoints


def _strongly_connected(dependencies: Dict[int, Set[int]]) -> List[List[int]]:
    if _enabled():
        return _rust.strongly_connected(dependencies)
    return _strongly_connected_py(dependencies)


def _strongly_connected_py(dependencies: Dict[int, Set[int]]) -> List[List[int]]:
    """Strongly connected paragraph groups of the uses graph.

    Mutual reachability is an equivalence, so grouping by it
    partitions the graph; each group must compile as one unit.
    Tiny graphs (a handful of segments), so plain DFS pairing
    beats Tarjan here.
    """
    reach: Dict[int, Set[int]] = {}
    for node in dependencies:
        seen: Set[int] = set()
        stack = [node]
        while stack:
            cur = stack.pop()
            for nxt in dependencies.get(cur, ()):
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        reach[node] = seen
    groups = []
    used = set()
    for node in sorted(dependencies):
        if node in used:
            continue
        group = sorted(n for n in dependencies
                       if n == node or (n in reach[node]
                                       and node in reach[n]))
        used.update(group)
        groups.append(group)
    return groups


def _fold_long_headers(source: str) -> str:
    if _enabled():
        return _rust.fold_long_headers(source)
    return _fold_long_headers_py(source)


def _fold_long_headers_py(source: str) -> str:
    """Wrap overlong procedure headers, whitespace-only.

    A recovered 21-parameter entry exceeds
    TPC's 127-column Error 11 limit on one line; headers
    carry no string literals, so splitting the parameter
    list at "; " boundaries with 2-space continuations is
    byte-transparent (declarations emit no code).
    Non-header long lines never occur (statements cap at
    127 by construction) and pass through untouched.
    """
    out: List[str] = []
    for line in source.split("\n"):
        if len(line) <= 127:
            out.append(line)
            continue
        match = re.match(r"^(\s*procedure \w+\()(.*)"
                         r"(\)\s*;\s*(?:(?:external|far)\s*;)?\s*)$",
                         line)
        if match is None:
            out.append(line)
            continue
        head, inner, tail = match.groups()
        params = [part.strip() for part in inner.split(";")]
        params = [part for part in params if part]
        if not params:
            out.append(line)
            continue
        chunk = head
        for pos, part in enumerate(params):
            piece = part + (";" if pos < len(params) - 1 else "")
            if chunk != head \
                    and len(chunk) + 1 + len(piece) > 127:
                out.append(chunk)
                chunk = "  " + piece
            else:
                chunk += ("" if chunk == head else " ") + piece
        # The tail closes the final line: when it would push the
        # chunk past the limit, move the last parameter onto a
        # continuation of its own. (A recovered 8-parameter
        # external exceeded the check that
        # only looked at pieces.)
        if len(chunk) + len(tail) > 127 and chunk != head \
                and chunk != "  " + params[-1]:
            cut = chunk.rsplit(" ", 1)
            out.append(cut[0])
            chunk = "  " + cut[1]
        out.append(chunk + tail)
    return "\n".join(out)


def _record_census(census: Dict[str, Tuple[int, int, Optional[str]]],
                   unit_name: str, data: bytes, paragraph: int,
                   hits: list) -> None:
    """Summarize one paragraph's span census for the CLI table.

    hits collects (span start or None, gate) from a
    span_census rlu drive, in processing order; totals come
    from the span map itself. Value is (converted, total,
    first gate or None): fully decoded units read N/N with
    no gate, parked ones their share plus the blocker.
    """
    from .segments import analyse_unit
    try:
        total = len(analyse_unit(data, paragraph).spans)
    except Exception:
        total = 0
    seg_gate = next((gate for start, gate in hits
                     if start is None), None)
    failed = {start for start, _ in hits if start is not None}
    if seg_gate is not None:
        census[unit_name + ".PAS"] = (0, total, seg_gate)
        return
    first = min(failed) if failed else None
    gate = None
    if first is not None:
        gate = next(gate for start, gate in hits if start == first)
    census[unit_name + ".PAS"] = (total - len(failed), total, gate)


def _audit_comment(source: str, converted: int, total: int,
                   gate: Optional[str], parked_full: bool = False,
                   reason: str = "absolute data view") -> str:
    if _enabled():
        return _rust.audit_comment(source, converted, total, gate,
                                   parked_full, reason)
    return _audit_comment_py(source, converted, total, gate, parked_full,
                             reason)


def _audit_comment_py(source: str, converted: int, total: int,
                      gate: Optional[str], parked_full: bool = False,
                      reason: str = "absolute data view") -> str:
    """Partial reconstruction as audit comment text.

    `{` opens a comment through the next `}`, so content
    braces substitute to `]` (counted in the banner when
    nonzero) - the linked bytes never change either way.
    Empty source yields the banner alone. `parked_full` marks a
    complete conversion kept OBJ-backed; `reason` names the
    structural blocker (absolute data view or host uses cycle).
    """
    changed = sum(line.count("{") + line.count("}")
                  for line in source.splitlines())
    if parked_full:
        banner = (f"{{ Full reconstruction parked: {converted}/{total} "
                  f"spans convert; {reason}, OBJ-backed "
                  f"audit copy, not compiled"
                  + (f"; braces substituted: {changed}" if changed else "")
                  + ". }")
    else:
        banner = (f"{{ Partial reconstruction: {converted}/{total} "
                  f"spans convert (first gate: {gate}); OBJ-backed "
                  f"audit copy, not compiled"
                  + (f"; braces substituted: {changed}" if changed else "")
                  + ". }")
    body = [line.replace("{", "[").replace("}", "]")
            for line in source.splitlines()]
    if not body:
        return banner + "\n"
    return banner + "\n{ " + "\n".join(body) + "\n}\n"


def _interface_data_declarations(source: str) -> str:
    if _enabled():
        return _rust.interface_data_declarations(source)
    return _interface_data_declarations_py(source)


def _interface_data_declarations_py(source: str) -> str:
    """Interface `type`/`var` text of a reconstructed unit, else "".

    Parked block owners keep their OBJ code but still have to expose
    the shared record cells that source-emitted neighbours name.
    """
    lines = source.splitlines()
    try:
        start = lines.index("interface") + 1
    except ValueError:
        return ""
    out: List[str] = []
    seen_data = False
    for line in lines[start:]:
        if line == "implementation":
            break
        if line.startswith(("procedure ", "function ")) and seen_data:
            break
        if line.startswith(("type", "var")):
            seen_data = True
        if seen_data:
            out.append(line)
    return "\n".join(out) + "\n" if out else ""


def _code_only_text(source: str) -> str:
    if _enabled():
        return _rust.code_only_text(source)
    return _code_only_text_py(source)


def _code_only_text_py(source: str) -> str:
    """Pascal source with comments and string literals blanked.

    String literals never cross a line break. An apostrophe that is
    not part of a literal (for example in BASM text) must not pair
    with a quote on a later line and blank the code between them.
    """
    source = re.sub(r"\{.*?\}", " ", source, flags=re.DOTALL)
    source = re.sub(r"\(\*.*?\*\)", " ", source, flags=re.DOTALL)
    source = re.sub(r"//[^\n]*", " ", source)
    source = re.sub(r"'(?:''|[^'\n])*'", " ", source)
    return source


def _rename_identifier(text: str, old: str, new: str) -> str:
    if _enabled():
        return _rust.rename_identifier(text, old, new)
    return _rename_identifier_py(text, old, new)


def _rename_identifier_py(text: str, old: str, new: str) -> str:
    """Rename one Pascal identifier occurrence-wise."""
    return re.sub(rf"\b{re.escape(old)}\b", new, text)


_USES_LINE = re.compile(r"^uses\s+([^;]*);", re.M | re.I)
_IMPL_LINE = re.compile(r"^implementation[ \t]*\n", re.M | re.I)
_DECL_NAME = re.compile(
    r"^\s*(?:procedure|function)\s+(\w+)|^\s+(\w+)\s*:", re.M | re.I)


def _unit_uses(text: str) -> Tuple[List[str], List[str], str]:
    if _enabled():
        return _rust.unit_uses(text)
    return _unit_uses_py(text)


def _unit_uses_py(text: str) -> Tuple[List[str], List[str], str]:
    """(interface uses, implementation uses, interface text) of a unit source."""
    found = _IMPL_LINE.search(text)
    head = text[:found.start()] if found else text
    tail = text[found.start():] if found else ""

    def names(part: str) -> List[str]:
        hit = _USES_LINE.search(part)
        return [n.strip() for n in hit.group(1).split(",")] if hit else []
    return names(head), names(tail), head


# NOTE: _predicted_link_order stays Python standalone (marginal
# FFI wash; bench proj-linkorder, info only). The native core
# serves fix_link_order/startup_uses_order directly.
def _predicted_link_order(main_uses: Sequence[str],
                          graph: Dict[str, Tuple[List[str], List[str]]]
                          ) -> List[str]:
    """Unit link order TPC produces for a program's uses graph.

    TPC compiles a unit's interface uses, then its implementation
    uses, depth-first from the program's uses clause, and links the
    units in reverse of that post-order (probes LINKORDER and the
    ORD/cycprobe battery; tried link orders are logged in
    docs/analysis-log.md 2026-10-24). A unit already
    in progress is skipped, which is what lets an implementation-uses
    cycle compile.
    """
    seen: Set[str] = set()
    post: List[str] = []

    def visit(name: str) -> None:
        key = name.lower()
        if key in seen:
            return
        seen.add(key)
        intf, impl = graph.get(key, ([], []))
        for dep in intf + impl:
            visit(dep)
        post.append(name)

    for name in main_uses:
        visit(name)
    return list(reversed(post))


def _startup_uses_order(main_split, code_units: Dict[int, Tuple[str, str]],
                        demoted: Dict[int, str],
                        dependencies: Dict[int, Set[int]],
                        impl_partners: Dict[int, Set[int]],
                        system_seg: int) -> Optional[List[int]]:
    if _enabled():
        return _rust.startup_uses_order(main_split, code_units, demoted, dependencies, impl_partners, system_seg)
    return _startup_uses_order_py(main_split, code_units, demoted, dependencies, impl_partners, system_seg)


def _startup_uses_order_py(main_split, code_units: Dict[int, Tuple[str, str]],
                        demoted: Dict[int, str],
                        dependencies: Dict[int, Set[int]],
                        impl_partners: Dict[int, Set[int]],
                        system_seg: int) -> Optional[List[int]]:
    """Main uses order from the startup init-call run, else None.

    The startup glue calls each uses-unit with an init section
    in init order (see segments.startup_init_order); TPC inits
    in uses order deps-first and links in reverse init order
    (probes ORD/ORDEXT), so that run is the link post-order
    and constrains the program's uses order. Init-less units
    merge by constrained topo-sort: descending-paragraph scan
    (today's heuristic order), fixed init relative order, each
    unit waiting for its dependency edges - interface and
    implementation alike, since both kinds order inits (probe
    IO_IMPL in probes/py/initorder_probe.py); a deadlocked
    merge retries over interface edges only (implementation
    edges are the cycle-breakers). The measured run outranks
    inferred edges: a relocation-derived dependency
    contradicting it is spurious, not a uses edge, so edges
    between placed units never constrain the merge. The
    prediction models what TPC sees: the raw emitted graph,
    unfiltered. Adopted only when the predicted link order
    reproduces the original paragraph map exactly and the
    predicted post-order preserves the measured init run;
    anything unmapped, cyclic, or mispredicted declines to
    the descending-paragraph heuristic.
    """
    from .segments import startup_init_order
    inits = startup_init_order(main_split.prologue, system_seg)
    if inits is None:
        return None
    members = set(code_units)
    placed = []
    for seg in inits:
        if seg not in members or seg in placed:
            if seg not in members:
                return None
            continue
        placed.append(seg)
    pos_of = {para: k for k, para in enumerate(placed)}

    def merge(intf_only: bool) -> Optional[List[int]]:
        merged: List[int] = []
        emitted: Set[int] = set()
        todo = sorted(code_units, reverse=True)
        while todo:
            progressed = False
            for para in list(todo):
                # Edges between placed units never constrain:
                # the measured init order already fixed them
                # (a contradicting relocation edge is
                # spurious, not a uses edge). All other
                # member edges must hold.
                deps = {dep for dep in dependencies.get(para, ())
                        if dep in members
                        and (dep not in pos_of or para not in pos_of)}
                if intf_only:
                    impl = set(impl_partners.get(para, ()))
                    deps = {dep for dep in deps if dep not in impl}
                if not deps <= emitted:
                    continue
                if para in pos_of:
                    earlier = [other for other in placed[:pos_of[para]]
                               if other in todo]
                    if earlier:
                        continue
                merged.append(para)
                emitted.add(para)
                todo.remove(para)
                progressed = True
                break
            if not progressed:
                return None
        return merged

    names = {para: demoted.get(para, code_units[para][0])
             for para in members}
    para_of: Dict[str, int] = {}
    for para in sorted(code_units):
        para_of.setdefault(names[para].lower(), para)
    uses_set = {names[para].lower() for para in members}
    want = sorted((n for n in para_of if n in uses_set),
                  key=lambda n: para_of[n])
    for intf_only in (False, True):
        merged = merge(intf_only)
        if merged is None:
            continue
        seen: Set[str] = set()
        uses_names: List[str] = []
        for para in merged:
            if names[para].lower() not in seen:
                seen.add(names[para].lower())
                uses_names.append(names[para])
        graph = {}
        for para in members:
            deps = sorted(dependencies.get(para, ()))
            impl = sorted(set(impl_partners.get(para, ())) & set(deps))
            intf = [dep for dep in deps if dep not in impl]
            key = names[para].lower()
            graph[key] = ([names[dep] for dep in intf if dep in names],
                          [names[dep] for dep in impl if dep in names])
        got = [n.lower() for n in _predicted_link_order(uses_names, graph)
               if n.lower() in para_of]
        if got != want:
            continue
        post = list(reversed(got))
        cursor = 0
        for seg in placed:
            low = names[seg].lower()
            try:
                cursor = post.index(low, cursor) + 1
            except ValueError:
                break
        else:
            return merged
    return None


def _fix_link_order(unit_sources: Dict[str, str], main_source: str,
                    code_units: Dict[int, Tuple[str, str]],
                    demoted: Dict[int, str]
                    ) -> Tuple[Dict[str, str], str, bool]:
    if _enabled():
        return _rust.fix_link_order(unit_sources, main_source, code_units, demoted)
    return _fix_link_order_py(unit_sources, main_source, code_units, demoted)


def _fix_link_order_py(unit_sources: Dict[str, str], main_source: str,
                    code_units: Dict[int, Tuple[str, str]],
                    demoted: Dict[int, str]
                    ) -> Tuple[Dict[str, str], str, bool]:
    """Make the generated units link in original paragraph order.

    When the uses graph predicts another order (see
    _predicted_link_order), the misplaced units are listed in link
    order and each gains an implementation-uses edge to its
    successor where the graph lacks one; edges the order does not
    need are dropped again. The added unit goes first in the clause
    (later units shadow earlier ones), and the change is refused if
    it would make any name the sources declare resolve elsewhere,
    or if the model still predicts a different order. Returns the
    (possibly unchanged)
    sources and whether anything changed. Only the window of units
    whose predicted place is wrong moves, inside its own slots of
    the program's uses clause.
    """
    para_of: Dict[str, int] = {}
    for para in sorted(code_units):
        para_of.setdefault(demoted.get(para, code_units[para][0]).lower(),
                           para)
    found = _USES_LINE.search(main_source)
    if found is None:
        return unit_sources, main_source, False
    main_uses = [n.strip() for n in found.group(1).split(",")]
    files = {stem[:-4].lower(): stem for stem in unit_sources
             if stem.upper().endswith(".PAS")}
    graph = {name: _unit_uses(unit_sources[stem])[:2]
             for name, stem in files.items()}

    def linked(order: List[str]) -> List[str]:
        return [n.lower() for n in order if n.lower() in para_of]

    want = sorted((n for n in para_of
                   if n in {u.lower() for u in main_uses}),
                  key=lambda n: para_of[n])
    got = linked(_predicted_link_order(main_uses, graph))
    if got == want or sorted(got) != sorted(want):
        return unit_sources, main_source, False
    # Only the window of units whose predicted place is wrong moves:
    # they take their own slots in the program's uses clause in link
    # order, and each gains an edge to its successor.
    wrong = [k for k, (g, w) in enumerate(zip(got, want)) if g != w]
    chain = want[wrong[0]:wrong[-1] + 1]
    # A chain member with no bundle source (a demoted stock
    # unit like Dos) still takes its permuted slot in the
    # program's uses clause; it just cannot gain the
    # successor edge below - the trial prediction refuses
    # the whole fix if the order then stays wrong.
    chain_names = {n: next(u for u in main_uses if u.lower() == n)
                   for n in chain}
    slots = [k for k, u in enumerate(main_uses) if u.lower() in chain]
    new_main = list(main_uses)
    for k, n in zip(slots, chain):
        new_main[k] = chain_names[n]
    added: List[Tuple[str, str]] = []
    trial = {k: (list(v[0]), list(v[1])) for k, v in graph.items()}
    sourced: Optional[str] = None
    for here, after in zip(chain, chain[1:]):
        if here in trial:
            sourced = here
        elif sourced is None:
            continue
        # An unsourced member's successor edge slides back
        # to the previous sourced unit: pulling the
        # successor's visit into that unit's subtree nests
        # the DFS post-order the same way (front insertion
        # keeps chain order), and the trial check below
        # still refuses the fix when it does not.
        intf, impl = trial[sourced]
        if after not in {d.lower() for d in intf + impl}:
            impl.insert(0, chain_names[after])
            added.append((sourced, after))
    if linked(_predicted_link_order(new_main, trial)) != want:
        return unit_sources, main_source, False
    for edge in list(added):
        here, after = edge
        trial[here][1].remove(chain_names[after])
        if linked(_predicted_link_order(new_main, trial)) == want:
            added.remove(edge)
        else:
            trial[here][1].insert(0, chain_names[after])

    def winners(order: Sequence[str],
                graph_: Dict[str, Tuple[List[str], List[str]]]
                ) -> Dict[str, Dict[str, str]]:
        # Per scope (each unit and the program), which unit a name
        # declared in some interface resolves to: the last one in
        # the uses list that declares it. Record blocks are
        # stripped first: field names (`F0000`) are
        # record-scoped and never compete flatly (carved tables
        # in several units share them), while gap fillers
        # (`F58BE`) live in var sections and still count.
        declared: Dict[str, Set[str]] = {}
        for name, stem in files.items():
            head = _unit_uses(unit_sources[stem])[2]
            head = re.sub(r"\brecord\b.*?\bend;", "", head,
                          flags=re.S | re.I)
            declared[name] = {(a or b).lower()
                              for a, b in _DECL_NAME.findall(head)}
        scopes = {"": list(order)}
        for name, (intf, impl) in graph_.items():
            scopes[name] = intf + impl
        out: Dict[str, Dict[str, str]] = {}
        for scope, uses in scopes.items():
            table: Dict[str, str] = {}
            for unit in uses:
                for ident in declared.get(unit.lower(), ()):
                    table[ident] = unit.lower()
            out[scope] = table
        return out

    before = winners(main_uses, graph)
    after_w = winners(new_main, trial)
    for scope, table in before.items():
        for ident, unit in table.items():
            if after_w.get(scope, {}).get(ident, unit) != unit:
                return unit_sources, main_source, False
    sources = dict(unit_sources)
    for here, after in added:
        stem = files[here]
        text = sources[stem]
        impl = _IMPL_LINE.search(text)
        if impl is None:
            return unit_sources, main_source, False
        rest = text[impl.end():]
        existing = re.match(r"uses\s+", rest, re.I)
        if existing:
            text = (text[:impl.end()] + rest[:existing.end()]
                    + chain_names[after] + ", " + rest[existing.end():])
        else:
            text = (text[:impl.end()] + f"uses {chain_names[after]};\n"
                    + rest)
        sources[stem] = text
    main_out = (main_source[:found.start()] + "uses "
                + ", ".join(new_main) + ";" + main_source[found.end():])
    return sources, main_out, True


# NOTE: _alias_unit_base_publics stays Python: the standalone twin
# loses on small inputs and wins marginally at best on real ones
# (both paths share the C-speed scans; bench proj-aliaspub, info
# only). The text engines it uses are routed separately.
def _alias_unit_base_publics(
        unit_sources: Dict[str, str], main_source: str,
        decoded_units: Dict[int, UnitSource],
        unit_entries: Dict[int, Dict[int, str]],
        code_units: Dict[int, Tuple[str, str]],
        segment_relocations: Dict[int, Dict[int, Optional[str]]],
        allow_rewrite: bool = False,
        ) -> Tuple[List[Tuple[int, str, str]], str]:
    """Give a source TPU the segment-base public linked OBJs expect.

    Turbo Pascal emits no `TPDRxxxx` public for a compiled unit, but
    an OBJ caller's segment-base fixup names it. Rename one observed
    entry; the entry stays at the same code offset, so the linked
    bytes are unchanged.

    A free entry (one no other source names) is preferred. When
    every entry is already named and `allow_rewrite` is set, the
    least-referenced entry is renamed and its qualified callers are
    updated as well. OBJ callers only name the segment base, so the
    per-procedure name is a compile-time detail of the sources.
    Entries a parked (OBJ-backed) unit names keep their names:
    the OBJ's OMF externals are binary and no rewrite can reach
    them, so renaming one breaks the link (Error 46). Such an
    entry never becomes the alias victim.
    """
    obj_named = {target.lower()
                 for holder, relocs in segment_relocations.items()
                 if holder not in decoded_units
                 for target in relocs.values()
                 if target is not None}
    texts = {name: _code_only_text(text)
             for name, text in unit_sources.items()}
    texts["__main__"] = _code_only_text(main_source)
    raw = dict(unit_sources)
    raw["__main__"] = main_source

    word_re = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*")
    ident_re = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")

    def word_counts(mapping):
        out = {}
        for key, value in mapping.items():
            counts = {}
            for word in word_re.findall(value):
                key2 = word.lower()
                counts[key2] = counts.get(key2, 0) + 1
            out[key] = counts
        return out

    text_counts = word_counts(texts)
    raw_counts = word_counts(raw)
    aliases: List[Tuple[int, str, str]] = []
    for paragraph, emission in sorted(decoded_units.items()):
        unit_name, symbol = code_units[paragraph]
        filename = unit_name + ".PAS"
        source = unit_sources.get(filename)
        if source is None:
            continue
        referenced = any(
            symbol == target
            for holder, relocs in segment_relocations.items()
            if holder != paragraph
            for target in relocs.values())
        if not referenced:
            continue
        if re.search(rf"\b(?:procedure|function)\s+{symbol}\b",
                     source, re.IGNORECASE):
            continue
        candidates: List[Tuple[int, str]] = []
        for name in dict.fromkeys(unit_entries.get(paragraph, {}).values()):
            if name == symbol or name in (c[1] for c in candidates):
                continue
            if name.lower() in obj_named:
                # Named by a parked OBJ's OMF externals: the
                # binary reference survives no rename.
                continue
            ident = ident_re.match(name) is not None
            if ident and not raw_counts[filename].get(name.lower()):
                continue
            if not re.search(
                    rf"\b(?:procedure|function)\s+{re.escape(name)}\b",
                    source, re.IGNORECASE):
                continue
            refs = 0
            literal = 0
            for other, text in texts.items():
                if other == filename:
                    continue
                if ident:
                    total = text_counts[other].get(name.lower(), 0)
                    literal += raw_counts[other].get(
                        name.lower(), 0) - total
                else:
                    total = len(re.findall(
                        rf"\b{re.escape(name)}\b", text,
                        re.IGNORECASE))
                    literal += len(re.findall(
                        rf"\b{re.escape(name)}\b", raw[other],
                        re.IGNORECASE)) - total
                if not total:
                    continue
                q = len(re.findall(
                    rf"\b{re.escape(unit_name)}\s*\.\s*"
                    rf"{re.escape(name)}\b", text, re.IGNORECASE))
                if q != total:
                    # An unqualified use may be another unit's entry
                    # with the same generated name.
                    refs = -1
                    break
                refs += q
            if refs < 0:
                continue
            if ident:
                own_raw = raw_counts[filename].get(name.lower(), 0)
                own_code = text_counts[filename].get(name.lower(), 0)
            else:
                own_raw = len(re.findall(
                    rf"\b{re.escape(name)}\b", source, re.IGNORECASE))
                own_code = len(re.findall(
                    rf"\b{re.escape(name)}\b", texts[filename],
                    re.IGNORECASE))
            if own_raw != own_code:
                continue
            candidates.append((refs, literal, name))
        free = [name for refs, _, name in candidates if refs == 0]
        if free:
            alias = free[-1]
            rewrite_callers = False
        elif allow_rewrite and candidates:
            usable = [(refs, name) for refs, literal, name in candidates
                      if literal == 0]
            if not usable:
                continue
            best = min(refs for refs, _ in usable)
            alias = [name for refs, name in usable if refs == best][-1]
            rewrite_callers = True
        else:
            continue
        renamed = _rename_identifier(source, alias, symbol)
        if renamed == source:
            continue
        unit_sources[filename] = renamed
        texts[filename] = _code_only_text(renamed)
        # Free entries have no callers. The fallback rename updates
        # the qualified references (checked above) so the callers
        # compile against the renamed interface entry.
        if rewrite_callers:
            for other in list(unit_sources):
                if other == filename:
                    continue
                updated = _rename_identifier(unit_sources[other], alias,
                                             symbol)
                if updated != unit_sources[other]:
                    unit_sources[other] = updated
                    texts[other] = _code_only_text(updated)
            updated_main = _rename_identifier(main_source, alias, symbol)
            if updated_main != main_source:
                main_source = updated_main
                texts["__main__"] = _code_only_text(main_source)
        aliases.append((paragraph, alias, symbol))
    return aliases, main_source


@dataclass(frozen=True)
class VarCarve:
    """Resolved split of the synthetic data record among declarations.

    `segments` holds (start, end, paragraph) blocks in data-segment
    order; every item from `cut` on lies in exactly one block. The
    main declares the prefix below `cut` and every unit declares its
    block in its own interface. `legacy` marks the historical
    single-host fallback, where the host takes the whole range and
    guests spell its cells qualified. `edges` lists the extra uses
    edges (consumer, owner) the split needs; they are applied after
    the layout evidence so the host-cycle filter keeps reading the
    original code graph.
    """
    cut: int
    model_end: int
    segments: Tuple[Tuple[int, int, int], ...]
    legacy: bool = False
    edges: Tuple[Tuple[int, int], ...] = ()


#: The kept dataclass under its fallback name (the class keeps
#: its `VarCarve` name, so reprs never change).
_VarCarve_py = VarCarve

#: Uniform carve type: the Rust twin when the extension
#: has it (both paths construct the same class, so carves
#: always compare), else the kept dataclass.
VarCarve = _rust.VarCarve \
    if _rust is not None and hasattr(_rust, "VarCarve") \
    else _VarCarve_py


def _var_carve_partition(data: bytes,
                         global_items: Sequence[Tuple[str, int, int]],
                         main_split: "Split",
                         main_relocs: Set[int],
                         ordered: List[int],
                         kinds: Dict[int, str],
                         demoted: Optional[Dict[int, str]],
                         renamed: Dict[int, str],
                         dependencies: Dict[int, Set[int]],
                         excluded: Set[int] = frozenset(),
                         ) -> Optional[VarCarve]:
    """Split the synthetic data record into per-owner blocks.

    Cells only the main code references own the data prefix; unit-side
    items are partitioned into one contiguous block per candidate
    unit, in data-segment order (ascending paragraph, the reverse of
    the main's uses list - probes q1probe and LINKORDER). A dynamic
    program picks the boundaries that declare each cell as close to
    its consumers as the uses graph allows: a reference renders bare
    when the owner is the referencing unit or one of its uses, so the
    optimizer minimizes the reference cost (own cell, existing uses
    edge, added edge) and, on ties, cells owned by a unit that does
    not reference them. A block containing a cell
    its consumer cannot see is rejected; the historical single-host
    carve is the fallback when no such partition exists.

    Returns None (the historical host-lump shape) unless the evidence
    tiles cleanly:

    - the first unit-referenced cell opens the shared range and
      every cell before it is main-only (or unreferenced filler),
    - no main-only cell straddles or trails past the cut,
    - a valid owner sequence exists (or the last candidate is a legal
      single host: no reference source sits in its dependency set).
    """
    from .unit_reconstruct import unit_data_refs

    if not global_items:
        return None
    word, byte, sites = _collect_ds_refs(
        _verified_code(main_split, main_relocs))
    main_refs = word | byte | {off for off, _ in sites}
    unit_refs: Dict[int, Set[int]] = {}
    for paragraph in ordered:
        if kinds.get(paragraph) != "unit" or paragraph in demoted \
                or paragraph in renamed:
            continue
        refs = unit_data_refs(data, paragraph)
        if refs:
            unit_refs[paragraph] = refs
    if not unit_refs:
        return None
    return _var_carve_optimize(global_items, main_refs, unit_refs,
                               ordered, dependencies, excluded)


def _var_carve_optimize(global_items, main_refs, unit_refs, ordered,
                        dependencies, excluded=frozenset()):
    if _enabled():
        return _rust.var_carve_optimize(global_items, main_refs,
                                        unit_refs, ordered, dependencies,
                                        excluded)
    return _var_carve_optimize_py(global_items, main_refs, unit_refs,
                                  ordered, dependencies, excluded)


def _var_carve_optimize_py(global_items, main_refs, unit_refs, ordered,
                           dependencies, excluded=frozenset()):
    if not global_items:
        return None
    model_end = max(off + size for _, off, size in global_items)

    def covers(lo: int, hi: int, pool: Set[int]) -> bool:
        return any(lo <= ref < hi for ref in pool)

    top = None
    for kind, off, size in global_items:
        tags = {para for para, refs in unit_refs.items()
                if covers(off, off + size, refs)}
        if tags:
            top = off
            break
    if top is None:
        return None
    for kind, off, size in global_items:
        if off >= top:
            continue
        if covers(off, off + size, main_refs) \
                and any(covers(off, off + size, refs)
                        for refs in unit_refs.values()):
            return None
        if any(covers(off, off + size, refs)
               for refs in unit_refs.values()):
            return None
        if off + size > top:
            return None

    def legacy_host() -> Optional[VarCarve]:
        """Historical carve: the last candidate hosts the whole range."""
        owner = max(ordered)
        sources = {para for para, refs in unit_refs.items()
                   if any(covers(off, off + size, refs)
                          for kind, off, size in global_items
                          if off >= top)}
        sources.discard(owner)
        if any(source in dependencies.get(owner, ())
               for source in sources):
            return None
        return VarCarve(top, model_end, ((top, model_end, owner),),
                        legacy=True)

    # A block belongs to a source-emitted unit, so merged members
    # (kept as OMF objects) cannot own one. Units with no data
    # references never need a block of their own.
    carve_units = sorted(para for para in unit_refs
                         if para not in excluded)
    if not carve_units:
        return legacy_host()
    sub = [item for item in global_items if item[1] >= top]
    if not sub or sub[0][1] != top:
        return legacy_host()
    starts = [off for _, off, _ in sub]
    count = len(sub)

    # Consumer set per item (the units whose code names any byte of
    # it). A reference outside the modeled items is I/O/System data
    # and imposes no ownership constraint here.
    consumers: List[Set[int]] = [set() for _ in range(count)]
    for para in carve_units:
        for ref in unit_refs[para]:
            pos = bisect_right(starts, ref) - 1
            if pos < 0:
                continue
            _, off, size = sub[pos]
            if off <= ref < off + size:
                consumers[pos].add(para)
    # Visibility follows the emitted uses clauses. A unit sees its
    # own cells and those of every partner it already names; a new
    # direct edge is legal whenever the reverse path does not exist
    # (the old host-lump shape adds exactly such edges). References
    # cost 0 on the declaring unit, 1 through an existing edge, 2
    # through an added one; an owner the consumer can reach is
    # invalid because that edge would close a cycle.
    deps_of = {para: set(dependencies.get(para, ()))
               for para in carve_units}

    def reaches(start: int, target: int) -> bool:
        stack = list(dependencies.get(start, ()))
        seen: Set[int] = set()
        while stack:
            node = stack.pop()
            if node == target:
                return True
            if node in seen:
                continue
            seen.add(node)
            stack.extend(dependencies.get(node, ()))
        return False

    addable: Dict[int, Set[int]] = {}
    for para in carve_units:
        visible = {para} | deps_of[para]
        # New var edges keep the original host direction: a guest
        # may use a later block owner (the forward link order),
        # never pull the fixed paragraph order backward.
        addable[para] = {owner for owner in carve_units
                         if owner in visible
                         or (owner > para and not reaches(owner, para))}

    # Per-owner block costs, as prefix sums: reference cost (self,
    # existing edge, added edge) and referenced cells the owner
    # does not consume (the tie-break). An item the owner's
    # consumers cannot name makes the range invalid.
    cost_pref: Dict[int, List[int]] = {}
    forced_pref: Dict[int, List[int]] = {}
    valid_pref: Dict[int, List[int]] = {}
    for owner in carve_units:
        costs = [0]
        forced = [0]
        valid = [0]
        for refs in consumers:
            ok = all(ref == owner or owner in addable[ref]
                     for ref in refs)
            valid.append(valid[-1] + (0 if ok else 1))
            weight = sum(0 if ref == owner
                         else 1 if owner in deps_of[ref] else 2
                         for ref in refs)
            costs.append(costs[-1] + weight)
            forced.append(forced[-1]
                          + (1 if refs and owner not in refs else 0))
        cost_pref[owner] = costs
        forced_pref[owner] = forced
        valid_pref[owner] = valid

    # dp[k][i]: best (reference cost, forced cells) after the first
    # k units, with unit k's block starting at item i.
    dp: List[Dict[int, Tuple[int, int, int]]] = [dict() for _ in range(
        len(carve_units) + 1)]
    dp[0][0] = (0, 0, -1)
    for layer, owner in enumerate(carve_units):
        costs = cost_pref[owner]
        forced = forced_pref[owner]
        valid = valid_pref[owner]
        for start, (cost, force, _) in list(dp[layer].items()):
            base_valid = valid[start]
            for end in range(start, count + 1):
                if valid[end] != base_valid:
                    continue
                value = (cost + costs[end] - costs[start],
                         force + forced[end] - forced[start], start)
                current = dp[layer + 1].get(end)
                if current is None or value[:2] < current[:2]:
                    dp[layer + 1][end] = value
    if count not in dp[-1]:
        return legacy_host()

    bounds = [count]
    position = count
    for layer in range(len(carve_units), 0, -1):
        start = dp[layer][position][2]
        if start < 0:
            return legacy_host()
        bounds.append(start)
        position = start
    bounds.reverse()

    segments: List[Tuple[int, int, int]] = []
    for index, owner in enumerate(carve_units):
        begin, end = bounds[index], bounds[index + 1]
        if begin == end:
            continue
        last_kind, last_off, last_size = sub[end - 1]
        segments.append((sub[begin][1], last_off + last_size, owner))
    if not segments or segments[0][0] != top \
            or segments[-1][1] != model_end:
        return legacy_host()
    for before, after in zip(segments, segments[1:]):
        if before[1] != after[0]:
            return legacy_host()
    additions: Set[Tuple[int, int]] = set()
    for index, owner in enumerate(carve_units):
        for item_index in range(bounds[index], bounds[index + 1]):
            for ref in consumers[item_index]:
                if ref != owner and owner not in deps_of[ref]:
                    additions.add((ref, owner))
    graph = {para: set(targets)
             for para, targets in dependencies.items()}

    def graph_reaches(start: int, target: int) -> bool:
        stack = list(graph.get(start, ()))
        seen: Set[int] = set()
        while stack:
            node = stack.pop()
            if node == target:
                return True
            if node in seen:
                continue
            seen.add(node)
            stack.extend(graph.get(node, ()))
        return False

    for source, target in sorted(additions):
        if target in graph.get(source, ()):
            continue
        if graph_reaches(target, source):
            return legacy_host()
        graph.setdefault(source, set()).add(target)
    return VarCarve(top, model_end, tuple(segments),
                    edges=tuple(sorted(additions)))


def main_program_file(name: str) -> str:
    """The bundle's file name for the main program of input `name`."""
    return _pascal_ident(name).upper() + ".PAS"


def _unit_jobs_count() -> int:
    raw = os.environ.get("TPDECOMP_JOBS", "")
    if raw:
        try:
            return max(1, int(raw))
        except ValueError:
            pass
    return os.cpu_count() or 1


def _make_name_prefix(segments, code_units, visible, paragraph):
    """The per-owner name qualifier for one unit's references.

    Cells the unit owns itself render bare. Foreign cells
    render bare when the owner sits in uses, except file,
    buffer and byte operands, which always qualify
    explicitly: rows match on explicit scope there (a bare
    foreign name declines), and TPC resolves both spellings.
    """

    def name_prefix(off: int, kind: str) -> str:
        for lo, hi, owner_para in segments:
            if not lo <= off < hi:
                continue
            if owner_para == paragraph:
                return ""
            owner = code_units[owner_para][0]
            if kind in ("file", "bytes", "byte", "pointer"):
                return f"{owner}."
            return "" if owner in visible else f"{owner}."
        return ""

    return name_prefix


def _linked_unit_job(job):
    """One reconstruct_linked_unit call, worker-side.

    The name_prefix closure cannot cross a process boundary,
    so jobs carry its parts and the worker rebuilds it.
    """
    paragraph, args, kwargs = job
    parts = kwargs.pop("_prefix_parts", None)
    if parts is not None:
        segments, visible = parts
        kwargs["name_prefix"] = _make_name_prefix(
            segments, args[4], visible, paragraph)
    return paragraph, reconstruct_linked_unit(*args, **kwargs)


def _unit_job_cache_key(paragraph, args, kwargs):
    """Span-cache partition for one unit job, or None to abstain.

    The partition is the job shape minus the inputs a
    retry flips (item kinds, slot votes, cross
    interfaces): those are exactly what the per-span
    snapshot re-validates, so both retry attempts of one
    job share payloads. Different job modes (harvest vs
    decode) build different namespaces, so they never
    share: one partition per mode keeps each pickle small.
    Census jobs abstain (their census list mutates under
    them).
    """
    if "span_census" in kwargs:
        return None
    import hashlib
    import pickle
    stripped = {key: value for key, value in kwargs.items()
                if key not in ("slot_votes", "cross_ifaces",
                               "span_cache")}
    try:
        blob = pickle.dumps((args[:-1], stripped), protocol=4)
    except Exception:
        return None
    return paragraph, hashlib.sha1(blob).hexdigest()


# Fork pools pay spin-up/teardown per call: below four jobs the
# tax exceeds the work (measured: 3-unit BOMBKI decodes run
# faster in-process), so small fleets stay serial. Results key
# by paragraph either way, so scheduling never shows.
_MIN_POOL_JOBS = 4


def _run_unit_jobs(jobs, span_cache_bag=None, serial=False
                   ) -> Dict[int, Optional[UnitSource]]:
    """Run linked-unit jobs, in-process or over a worker pool.

    Results key by paragraph; callers merge in their own
    order, so the outcome never depends on scheduling.
    With a span-cache bag, each job rents its partition
    and returns its fresh payloads into it (see
    _unit_job_cache_key).
    """
    keys = {}
    if span_cache_bag is not None:
        armed = []
        for paragraph, args, kwargs in jobs:
            key = _unit_job_cache_key(paragraph, args, kwargs)
            keys[paragraph] = key
            if key is not None:
                kwargs = dict(kwargs)
                kwargs["span_cache"] = span_cache_bag.get(key, {})
            armed.append((paragraph, args, kwargs))
        jobs = armed
    count = 1 if serial else _unit_jobs_count()
    if count <= 1 or len(jobs) < _MIN_POOL_JOBS:
        out = dict(_linked_unit_job(job) for job in jobs)
    else:
        from concurrent.futures import ProcessPoolExecutor
        from multiprocessing import get_context
        try:
            with ProcessPoolExecutor(
                    max_workers=min(count, len(jobs)),
                    mp_context=get_context("fork")) as pool:
                out = dict(pool.map(_linked_unit_job, jobs))
        except OSError:
            # The environment refuses worker processes; the
            # serial pass computes the identical result.
            out = dict(_linked_unit_job(job) for job in jobs)
    if span_cache_bag is not None:
        for paragraph, emission in out.items():
            key = keys.get(paragraph)
            if key is not None and emission is not None \
                    and emission.span_cache:
                span_cache_bag.setdefault(key, {}).update(
                    dict(emission.span_cache))
    return out



def _merged_byte_weights(main_code: Sequence[Insn],
                         unit_code: Sequence[Insn]
                         ) -> Dict[int, Tuple[int, int, int]]:
    """Per-cell (signed, unsigned, widened) weights, main+units.

    The same merge _var_items uses for its short-cell
    decision: a unit-side compare counts toward the cell's
    kind exactly like a main-side one.
    """
    weights = dict(_byte_kind_weights(main_code))
    for off, (signed_w, unsigned_w,
              widened) in _byte_kind_weights(unit_code).items():
        cur = weights.get(off, (0, 0, 0))
        weights[off] = (cur[0] + signed_w, cur[1] + unsigned_w,
                        cur[2] + widened)
    return weights


# NOTE: _select_kind_votes stays Python: the twin loses to the
# per-vote getattr tax (bench proj-votes, info only).
def _select_kind_votes(votes: Sequence[Tuple],
                       items: Sequence[Tuple[str, int, int]],
                       byte_weights: Dict[int, Tuple[int, int, int]],
                       signed_words: Set[int],
                       unsigned_words: Set[int],
                       merged: Dict[int, str]
                       ) -> Tuple[Dict[int, str],
                                  Dict[Tuple[int, int, int], str]]:
    """Firing kind votes: (var offset -> kind, slot key -> kind).

    A vote (see _SpanCtx.vsink) names a global a call site
    passes to a `var` slot of another scalar kind; TPC
    enforces exact type identity there (probe
    varsign_probe.py S1..S4), so the call site proves one
    side's kind. A var-vote fires when it names a carved
    scalar cell of its own width whose kind differs and no
    positive evidence contradicts it: conflicts (two call
    sites demanding different kinds - an impossible source,
    so at least one slot mis-recovered), width crossings,
    structural cells, already-agreeing cells, and cells
    with a signedness measurement against the vote stay
    out, their rows staying BASM. The evidence bar is the
    point: sign flips are byte-neutral only where casts
    compensate (compares render ShortInt()/Integer()), but
    widening spellings do not (a `cwd` Write row declines
    a Word cell outright), so var-votes resolve
    default-only ambiguity and never override a
    measurement. A slot-vote fires instead when the actual
    is measured Integer (a default-Word slot against one
    is the mis-recovered side): the two directions exclude
    each other through the actual's evidence, so a var and
    its slot never flip against each other. Main-proc
    pseudo-paragraph slots stay out (their recovery has no
    adoption point); a mixed-evidence slot (measured and
    default actuals together) flips the slot and may
    strand the default actual's row, which stays BASM.
    """
    by_off: Dict[int, Set[str]] = {}
    by_slot: Dict[Tuple[int, int, int], Set[Tuple[str, int]]] = {}
    for vote in votes:
        if vote[0] == "var":
            _, off, kind = vote
            by_off.setdefault(off, set()).add(kind)
        elif vote[0] == "slot":
            _, seg, tgt, soff, kind, var_off = vote
            by_slot.setdefault((seg, tgt, soff),
                               set()).add((kind, var_off))
    layout = {off: (kind, size) for kind, off, size in items}
    firing: Dict[int, str] = {}
    for off, kinds in by_off.items():
        if len(kinds) != 1:
            continue
        (kind,) = kinds
        if kind not in ("byte", "shortint", "word", "integer"):
            continue
        cell = layout.get(off)
        if cell is None:
            continue
        have, size = cell
        if have not in ("byte", "shortint", "word", "integer"):
            continue
        if size != (1 if kind in ("byte", "shortint") else 2):
            continue
        if have == kind:
            continue
        if kind in ("byte", "shortint"):
            signed_w, unsigned_w, widened = byte_weights.get(
                off, (0, 0, 0))
            if kind == "byte" and signed_w + widened > 0:
                continue
            if kind == "shortint" and unsigned_w > 0:
                continue
        elif kind == "word" and (off in signed_words
                                 or merged.get(off) == "integer"):
            continue
        elif kind == "integer" and off in unsigned_words:
            continue
        firing[off] = kind
    slot_firing: Dict[Tuple[int, int, int], str] = {}
    for key, wants in by_slot.items():
        kinds = {kind for kind, _ in wants}
        if len(kinds) != 1:
            continue
        (kind,) = kinds
        if kind != "Integer" or key[0] < 0:
            continue
        measured = [
            var_off for _, var_off in wants
            if layout.get(var_off) == ("integer", 2)
            and (var_off in signed_words
                 or merged.get(var_off) == "integer")]
        if not measured:
            continue
        slot_firing[key] = kind
    return firing, slot_firing


# NOTE: _subdivide_filler stays Python standalone: tiny body,
# the twin loses to FFI (bench proj-subdiv, info only). The
# native core serves the apply_* twins directly.
def _subdivide_filler(items: List[Tuple[str, int, int]],
                      off: int, size: int) -> bool:
    """Subdivide the filler covering (off, size), else False.

    Shared by the record-host and scalar-host overlay
    appliers: only a fully covering filler subdivides (an
    exact filler counts as applied); anything else keeps
    the items whole so the overlay drops instead of
    spelling a shifted layout.
    """
    for n, (kind, o, s) in enumerate(items):
        if kind != "filler" or o > off or off + size > o + s:
            continue
        if (o, s) == (off, size):
            return True
        repl = []
        if o < off:
            repl.append(("filler", o, off - o))
        repl.append(("filler", off, size))
        if off + size < o + s:
            repl.append(("filler", off + size, o + s - off - size))
        items[n:n + 1] = repl
        return True
    return False


# NOTE: _apply_scalar_splits stays Python: marginal tiny-body
# win with noisy min-luck readings (bench proj-splits, info
# only). The native core stays for a future bigger slice.
def _apply_scalar_splits(
        refined_items: List[Tuple[str, int, int]],
        splits: List[Tuple[int, int]],
        overlays: Dict[int, Tuple[int, int, str, Optional[int]]]
        ) -> Tuple[List[Tuple[str, int, int]],
                   Dict[int, Tuple[int, int, str, Optional[int]]]]:
    """Split items and kept scalar-host overlays, else dropped.

    Mirrors _apply_overlay_truncations without hosts: each
    anchor split subdivides the filler at its overlay base
    (the per-owner carve turns it into the absolute
    declaration's anchor); a split the items refuse drops
    its overlay, so rows decline instead of spelling a
    carve that lost its item. Deterministic in (items,
    splits): every decoded unit carves the same cells.
    """
    trial = list(refined_items)
    applied: Set[int] = set()
    for off, size in sorted(splits):
        if _subdivide_filler(trial, off, size):
            applied.add(off)
    kept = {base: layout for base, layout in overlays.items()
            if base in applied}
    if not kept:
        return refined_items, {}
    new_items = list(refined_items)
    for off, size in sorted(splits):
        if off in kept:
            _subdivide_filler(new_items, off, size)
    return new_items, kept


# NOTE: _apply_overlay_truncations stays Python: marginal tiny-body
# win with noisy readings (bench proj-trunc, info only).
def _apply_overlay_truncations(
        record_layouts: Dict[int, Tuple[int, int, tuple]],
        refined_items: List[Tuple[str, int, int]],
        truncations: Dict[int, int],
        splits: List[Tuple[int, int]],
        overlays: Dict[int, Tuple[int, int, str, Optional[int]]]
        ) -> Tuple[Dict[int, Tuple[int, int, tuple]],
                   List[Tuple[str, int, int]],
                   Dict[int, Tuple[int, int, str, Optional[int]]]]:
    """Truncated records, split items, and kept overlays, else dropped.

    Applies one sweep_overlay_tables result against the refined
    var-model items: each host truncates to its surviving cells
    and the tail splits subdivide the covering filler, with
    the anchor split at each overlay base (the per-owner
    carve then turns the head filler into the truncated
    record and leaves the tail fillers to anchor the
    absolute declaration). A split subdivides only a
    fully covering filler (an exact filler counts as
    applied); anything else (no container, a
    non-filler container, a host without its layout)
    drops that overlay and keeps its host whole, so
    rows decline instead of spelling a shifted layout.
    Splits map to overlays by base (an anchor split
    sits at its overlay base, a tail split abuts it).
    Deterministic in (items, splits): every decoded
    unit carves the same cells.
    """
    if not truncations:
        return record_layouts, refined_items, overlays
    host_of: Dict[Tuple[int, int], int] = {}
    for host in truncations:
        layout = record_layouts.get(host)
        if layout is None:
            continue
        for off, size in splits:
            if host <= off < host + layout[0] * layout[1]:
                host_of.setdefault((off, size), host)

    trial = list(refined_items)
    applied: Dict[int, List[Tuple[int, int]]] = {}
    for off, size in sorted(splits):
        host = host_of.get((off, size))
        if host is None:
            continue
        if _subdivide_filler(trial, off, size):
            applied.setdefault(host, []).append((off, size))
    ok_hosts: Set[int] = set()
    for host, new_count in truncations.items():
        layout = record_layouts.get(host)
        if layout is None or layout[0] <= new_count:
            continue
        want = [sp for sp in splits if host_of.get(sp) == host]
        if not want or any(sp not in applied.get(host, [])
                           for sp in want):
            continue
        ok_hosts.add(host)
    if not ok_hosts:
        return record_layouts, refined_items, {}
    kept_overlays = {
        base: layout for base, layout in overlays.items()
        if any(host_of.get(sp) in ok_hosts
               for sp in splits if sp[0] == base)}
    new_records = dict(record_layouts)
    for host in ok_hosts:
        _, stride, fields = record_layouts[host]
        new_records[host] = RecordLayout(truncations[host], stride,
                                         fields,
                                         _layout_lo(
                                             record_layouts[host]))
    new_items = list(refined_items)
    for off, size in sorted(splits):
        if host_of.get((off, size)) in ok_hosts:
            _subdivide_filler(new_items, off, size)
    return new_records, new_items, kept_overlays


def _bundle_segment_layout_py(mz, kinds):
    ranges = mz.relocation_segment_ranges()
    referenced_segments = set()
    for segment, offset in mz.relocs:
        site = segment * 16 + offset
        if site + 2 <= len(mz.image):
            target = mz.word(site)
            if site >= 3 and mz.image[site - 3] == 0x9A:
                referenced_segments.add(target)
            elif target > mz.cs:
                referenced_segments.add(target)

    code_units = {}
    segment_bounds = {}
    # The data segment's base is the highest relocation target (the
    # same rule `_low_data_unit` uses for its carve). A
    # relocation-delimited range there is the data head, not code:
    # data pointers into it make it look referenced, but linking it
    # as a unit duplicates the head as a code segment (the phantom
    # TPD1CDD row). TPDLOW carries those bytes as typed constants in
    # the real data segment; skip the range so it is not emitted. A
    # zero filler there is not a unit either - it keeps the existing
    # merge into its host.
    data_para = max(mz.reloc_targets(), default=0)
    for start_para, end_para in ranges:
        if start_para == mz.cs or start_para not in referenced_segments:
            continue
        if start_para >= data_para \
                and kinds.get(start_para) != "filler":
            continue
        start = start_para * 16
        end = min(end_para * 16, len(mz.image))
        unit_name = f"TPD{start_para:04X}"
        symbol = f"TPDR{start_para:04X}"
        code_units[start_para] = (unit_name, symbol)
        segment_bounds[start_para] = (start, end)

    if not code_units:
        raise ValueError("no relocation-delimited linked code segments found")

    extra_publics: Dict[int, Dict[str, int]] = {para: {} for para in code_units}
    host_of: Dict[int, int] = {}
    for start_para in [para for para, _ in ranges
                       if kinds.get(para) == "filler" and para in code_units]:
        hosts = [para for para in code_units if para < start_para]
        if not hosts:
            continue
        host = max(hosts)
        _, filler_end = segment_bounds[start_para]
        host_start, _ = segment_bounds[host]
        segment_bounds[host] = (host_start, filler_end)
        extra_publics[host][f"TPDR{start_para:04X}"] = \
            start_para * 16 - host_start
        host_of[start_para] = host
        del code_units[start_para]
        del segment_bounds[start_para]
        del extra_publics[start_para]

    # Give each observed far-call entry a public Pascal unit name. A far
    # call is direct evidence that the offset is an entry, including the
    # frameless routines in 1C0Fh; the source emitter separately requires
    # a prologue-anchored frame before defining a native Pascal procedure.
    incoming: Dict[int, Set[int]] = {}
    for segment, offset in mz.relocs:
        site = segment * 16 + offset
        if site < 3 or site + 2 > len(mz.image) \
                or mz.image[site - 3] != 0x9A:
            continue
        target_segment = mz.word(site)
        if target_segment not in code_units:
            continue
        target_offset = int.from_bytes(mz.image[site - 2:site], "little")
        incoming.setdefault(target_segment, set()).add(target_offset)

    unit_entries: Dict[int, Dict[int, str]] = {}
    for paragraph in code_units:
        if kinds.get(paragraph) != "unit" or not incoming.get(paragraph):
            continue
        segment_start, segment_end = segment_bounds[paragraph]
        segment_size = segment_end - segment_start
        entries = {offset: proc_name(offset)
                   for offset in sorted(incoming[paragraph])
                   if 0 <= offset < segment_size}
        if entries:
            unit_entries[paragraph] = entries
            extra_publics[paragraph].update(
                {name: offset for offset, name in entries.items()})
    return code_units, segment_bounds, extra_publics, host_of, unit_entries, data_para


def reconstruct_bundle(data: bytes, name: str = "PROG.EXE",
                       far_names: Optional["SystemSymbols"] = None,
                       progress: Optional[Callable[[str], None]] = None,
                       patch_dirs=None,
                       tpu_dir=None,
                       census: Optional[Dict[str, Tuple[int, int,
                                                        Optional[str]]]] = None,
                       _no_carve: bool = False,
                       _carry_partial: Optional[Dict[int, Tuple[
                           str, int, int, Optional[str]]]] = None,
                       _carry_parked_reason: Optional[Dict[int, str]] = None,
                       rtl_unsafe: FrozenSet[int] = frozenset(),
                       _carry_votes: Optional[Dict[int, str]] = None,
                       _carry_slot_votes: Optional[
                           Dict[Tuple[int, int, int], str]] = None,
                       _carry_ifaces: Optional[Dict[Tuple[int, int], tuple]] = None,
                       _carry_span_cache: Optional[Dict] = None,
                       _rename_maps: Optional[Dict[int, Dict[str, str]]] = None,
                       _carry_main: Optional[Tuple[str, List[Tuple]]] = None,
                       try_system_alias: bool = False,
                       no_alias: FrozenSet[str] = frozenset(),
                       ) -> Dict[str, Union[str, bytes]]:
    """Return a compilable multi-file TP 7.0 project with linked code segments.

    The main program is reconstructed as Pascal (see reconstruct()); opaque
    relocation-delimited segments are stored in BINOBJ-compatible OMF objects
    so the compiler cannot add procedure returns or reinterpret embedded
    strings as instructions. A narrowly verified unit procedure may instead
    be source-emitted. References between extracted segments are emitted as
    OMF fixups and unit dependencies. Padding tails
    (see segments.qualify_segments) merge into the preceding object and
    keep their name as an extra public; standard-library segments are
    annotated as never decoded. A selected, probe-verified procedure may
    instead be reconstructed as Pascal and BASM. Units whose
    paragraph sits in `rtl_unsafe` render with rtl_safe=False:
    their helper-fingerprint rows stay BASM (see
    build_verified_bundle, which sets this from the link).
    """
    def note(message: str) -> None:
        if progress is not None:
            progress(message)

    artifact = detect(data)
    if artifact.kind != "exe":
        raise ValueError("project bundles are currently supported for EXE inputs")
    if artifact.version != "7.0":
        raise NotImplementedError("multi-segment project bundles currently require TP 7.0")
    set_source_context(os.path.basename(name), artifact.version)

    mz = parse_mz(data)
    kinds = {segment.paragraph: segment.kind for segment in qualify_segments(data)}
    layout = (_rust.bundle_segment_layout(mz, kinds)
              if _enabled() and hasattr(_rust, "bundle_segment_layout")
              else _bundle_segment_layout_py(mz, kinds))
    code_units, segment_bounds, extra_publics, host_of, unit_entries, data_para = layout
    demoted: Dict[int, str] = {}

    # Name observed entries inside stock-matched blocks with their real
    # procedure names. A code hit places a whole stock block, so its TPU
    # entries rebase to linked offsets (e.g. a Crt block 2 at 003Bh:
    # ClrScr at 01CCh, Delay at 02A8h, ...; a Dos block 1 at
    # zero: GetTime at 0036h). Patched bodies match nothing whole-block
    # (see scan_stock_windows for per-procedure naming) and keep
    # P-numbers; a name claimed by two units stays anonymous as well.
    note("segments: scanning stock windows")
    code_hits = whole_code_hits(data, [p for p in code_units])
    proposed: Dict[int, Dict[int, str]] = {}
    for paragraph in code_units:
        if kinds.get(paragraph) != "unit":
            continue
        hits = code_hits.get(paragraph, [])
        if hits and paragraph in unit_entries:
            proposed[paragraph] = stock_entry_names(hits)
    claimed: Dict[str, int] = {}
    window_spans: Dict[int, List[Tuple[int, int]]] = {}
    live_names: Dict[int, Dict[int, str]] = {}
    for scan in scan_stock_windows(data, code_hits):
        agreed = window_entry_names([(off, name, build)
                                     for off, name, build in scan.names])
        if agreed and scan.paragraph in unit_entries:
            proposed.setdefault(scan.paragraph, {}).update(agreed)
            live_names[scan.paragraph] = agreed
        if scan.spans:
            window_spans.setdefault(scan.paragraph, []).extend(
                (off, length) for off, length, _, _ in scan.spans)
    # Recorded patched TPUs match like stock (see patched_unit_code):
    # a whole-block hit demotes to the renamed unit (Crt1), whose
    # verbatim OBJ links while uses name the new unit. Patched
    # names apply where live windows agree or are silent (a
    # contradiction keeps the P-number instead); stock paths
    # above never see patched hits.
    patched_units = patched_unit_code(patch_dirs)
    patched_by_unit: Dict[str, PatchedUnit] = {}
    for pu in patched_units:
        patched_by_unit.setdefault(pu.unit.lower(), pu)
    patched_hits: Dict[int, list] = {}
    patched_codes = [code for pu in patched_units for code in pu.codes]
    if patched_codes:
        patched_hits = whole_code_hits(
            data, [p for p in code_units], registry=patched_codes)
    for paragraph, hits in patched_hits.items():
        if kinds.get(paragraph) != "unit":
            continue
        live = live_names.get(paragraph, {})
        for hit in hits:
            for entry_name, block_off in hit.entries:
                off = hit.offset + block_off
                if off not in unit_entries.get(paragraph, {}):
                    continue
                if live.get(off, entry_name) != entry_name:
                    continue
                proposed.setdefault(paragraph, {})[off] = entry_name
    for paragraph, names in proposed.items():
        for offset, proc in names.items():
            if offset in unit_entries[paragraph]:
                claimed[proc] = claimed.get(proc, 0) + 1
    for paragraph, names in proposed.items():
        for offset, proc in names.items():
            if offset in unit_entries[paragraph] and claimed[proc] == 1:
                del extra_publics[paragraph][unit_entries[paragraph][offset]]
                unit_entries[paragraph][offset] = proc
                extra_publics[paragraph][proc] = offset

    # Stock library units whose every observed entry resolves to a
    # stock name link as the real thing: decoded and main code name
    # the real unit directly, while the extracted OBJ+PAS pair
    # survives under an underscore name as documentation only
    # (never linked). The traced init call needs no name (startup
    # invokes it by offset, and the real unit runs its own); any
    # other P-numbered entry - unit internals, patched bodies -
    # keeps the segment OMF-backed, since only a real name links.
    # No library is listed: system segments never enter
    # demotion candidacy (their entries name segment bases for
    # raw call sites, not routines, so no stock name can
    # resolve them). A patched body keeps its unit OBJ-backed
    # while its spans have no link effect (see scan_stock_windows
    # and stock patch entries): demoting would silently revert
    # the patch to stock bytes.
    note(f"  segments: {len(code_units)} code units")
    note("entries: deriving unit entries")
    inits = unit_init_entries(data)
    provisional: List[int] = []
    for paragraph in code_units:
        if kinds.get(paragraph) != "unit":
            continue
        units = {hit.unit for hit in code_hits.get(paragraph, [])}
        # Pascal identifiers are case-insensitive: the same
        # unit is spelled `Dos` in 7.x TPUs and `DOS` in 5.5.
        if len({unit.lower() for unit in units}) != 1:
            continue
        if window_spans.get(paragraph):
            continue
        entries = unit_entries.get(paragraph, {})
        init_off = inits.get(paragraph)
        if any(off != init_off and name == proc_name(off)
               for off, name in entries.items()):
            continue
        provisional.append(paragraph)
    # OMF references from linked OBJs into a demotion candidate
    # must repoint at stock entry publics (see _demotable_refs):
    # the candidate's segment symbol vanishes with its OBJ.
    # Anything unrepointable keeps its unit OBJ-backed. Holders
    # that stay linked count their references, so blocking runs
    # to a fixpoint (references only grow as fewer OBJs vanish).
    vanishing = set(provisional)
    found: Dict[int, Dict[Tuple[int, int], str]] = {}
    while True:
        blocked = set()
        for paragraph in vanishing:
            refs = _demotable_refs(data, mz, paragraph, code_units,
                                   kinds, vanishing, unit_entries)
            if refs is None:
                blocked.add(paragraph)
            else:
                found[paragraph] = refs
        if not blocked:
            break
        vanishing -= blocked
        for paragraph in blocked:
            found.pop(paragraph, None)
    repoints: Dict[Tuple[int, int], str] = {}
    for paragraph in vanishing:
        repoints.update(found[paragraph])
        demoted[paragraph] = _stock_unit_name(
            [hit.unit for hit in code_hits.get(paragraph, [])],
            [hit.build for hit in code_hits.get(paragraph, [])])
        unit_name, symbol = code_units[paragraph]
        code_units[paragraph] = ("_" + unit_name, symbol)

    # Recorded patches demote to renamed units (Crt1): a
    # whole-block patched hit proves the bytes, the entries
    # above carry stock names, and the verbatim OBJ links
    # under the new name while uses name it (no TPU surgery,
    # no precedence gamble - TPL wins over project-local
    # TPUs and file/unit mismatch is Error 69, both probed).
    # This static phase still emits the PAS+OBJ wrapper; the
    # ledger link then harvests the TPC-minted Stem.TPU and
    # apply_minted_tpus drops the wrapper to underscore side
    # artifacts, so the TPU is what finally links. No OMF
    # gate (symbols and offsets stay - nothing vanishes), and
    # no decode (recompiling would translate the patch away).
    renamed: Dict[int, str] = {}
    renamed_patch: Dict[int, Tuple[str, int]] = {}
    # paragraph -> the provided patched TPU's bytes (the unit
    # links against this file, not against a minted one).
    provided_tpus: Dict[int, bytes] = {}
    for paragraph in code_units:
        if kinds.get(paragraph) != "unit":
            continue
        if paragraph in demoted:
            continue
        hits = patched_hits.get(paragraph, [])
        if not hits:
            continue
        units = {hit.unit for hit in hits}
        if len({unit.lower() for unit in units}) != 1:
            continue
        entries = unit_entries.get(paragraph, {})
        init_off = inits.get(paragraph)
        if any(off != init_off and name == proc_name(off)
               for off, name in entries.items()):
            continue
        pu = patched_by_unit.get(next(iter(units)).lower())
        if pu is None:
            continue
        # The patched unit keeps its own name: the TPU declares
        # "Crt", and that TPU is what the link must use, so the
        # bundle's name has to match the TPU's unit name (a
        # renamed "Crt1" would make TPC mint its own TPU and the
        # patch would translate away).
        renamed[paragraph] = pu.base
        renamed_patch[paragraph] = (pu.base, pu.index)
        _, symbol = code_units[paragraph]
        code_units[paragraph] = (pu.base, symbol)
        # The provided patched TPU: the record whose code the
        # segment matched (the same discipline as the whole-code
        # hit), read from its provider file.
        for hit in hits:
            for code in patched_codes:
                if code.unit != hit.unit or code.build != hit.build \
                        or code.block != hit.block:
                    continue
                from .toolchain import repo_root
                path = repo_root() / code.source
                try:
                    provided_tpus[paragraph] = path.read_bytes()
                except OSError:
                    pass

    # OMF publics share one link namespace: rename colliding
    # P-numbered entries link-unique (see _entry_renames) before
    # anything consumes them. Demoted units never link, so only
    # linked unit/system segments participate. Renamed patched
    # units own their stock names (never suffixed) while still
    # anchoring collisions against the others.
    linked = [para for para in code_units
              if kinds.get(para) in ("unit", "system")
              and para not in demoted]
    renames = _entry_renames(linked, unit_entries,
                             keep=set(renamed))
    if renames:
        for para in linked:
            entries = unit_entries.get(para)
            if entries:
                unit_entries[para] = {
                    off: renames.get((para, name), name)
                    for off, name in entries.items()}
            extras = extra_publics.get(para)
            if extras:
                extra_publics[para] = {
                    renames.get((para, name), name): off
                    for name, off in extras.items()}

    # Per-segment extracted signatures, keyed like unit_entries:
    # matchers resolve arity and return types from call addresses
    # through these, never from name catalogues. A renamed
    # patched unit (Crt1) keeps its stock interface, so its
    # signatures resolve under the TPU-declared base name
    # (Crt) - the bundle name has no library record, and
    # without this every stock-named entry of a patched unit
    # loses backing (the main block converts trivial calls
    # only signature-backed, so byte-identical sites can
    # still differ in conversion between builds).
    # Corroboration stays shape-first: signatures only confirm
    # the observed argument count and callee cleanup, and a
    # patch that changed either would already mismatch them.
    seg_sigs: Dict[int, Dict[int, "Signature"]] = {}
    for paragraph in code_units:
        true_unit = demoted.get(paragraph, code_units[paragraph][0])
        if paragraph in renamed_patch:
            true_unit = renamed_patch[paragraph][0]
        seg_sigs[paragraph] = signatures_for_segment(
            true_unit, unit_entries.get(paragraph, {}))

    symbols = {para: code_units[para][1] for para in code_units}
    symbols.update({para: f"TPDR{para:04X}" for para in host_of})
    dependencies = {segment: set() for segment in code_units}
    segment_relocations = {segment: {} for segment in code_units}
    for source_segment, (start, end) in segment_bounds.items():
        for relocation_segment, relocation_offset in mz.relocs:
            site = relocation_segment * 16 + relocation_offset
            if not start <= site or site + 2 > end:
                continue
            target_segment = mz.word(site)
            if target_segment not in symbols:
                continue
            segment_relocations[source_segment][site - start] = \
                symbols[target_segment]
            dep = host_of.get(target_segment, target_segment)
            if dep != source_segment and dep in code_units:
                dependencies[source_segment].add(dep)

    # Fixups into demoted units repoint at stock entry publics
    # (see _demotable_refs): the segment symbol vanishes with
    # the unlinked OBJ, while the entry keeps its linked
    # offset - the stock blocks place whole.
    for (holder, site), entry_name in repoints.items():
        start, _ = segment_bounds[holder]
        if site - start in segment_relocations.get(holder, {}):
            segment_relocations[holder][site - start] = entry_name

    # True cycles (mutual reachability) split into separate units
    # below via interface/implementation uses (see
    # _cycle_impl_edges): a bare circular interface-uses is
    # uncompilable, but one direction in the implementation
    # section is legal Pascal. References touching a true cycle
    # stay honest uses edges of separate units (callers link
    # before cycle members, callees after). DAG inputs collapse
    # to singletons and behave exactly as before.
    scc_groups = _strongly_connected(dependencies)
    cycles = [sorted(group) for group in scc_groups if len(group) > 1]
    in_cycle = {para for group in cycles for para in group}
    # Backward references between non-cycle members join their
    # ends into one group (union-find): under TPC's verified
    # order (probes ORD/ORDEXT in build/tmp/ordprobe: init in
    # uses order deps-first, link in reverse init order, and an
    # OBJ external never resolves without a uses edge) a unit
    # links strictly before the units it uses, so such ends
    # cannot be separate units - keeping the edge misorders
    # them, dropping it fails the compile (Error 46).
    # Intra-group OMF externals resolve in the merged unit's own
    # scope, so no uses edge is needed for them.
    parent = {para: para for para in code_units}

    def find(paragraph: int) -> int:
        while parent[paragraph] != paragraph:
            parent[paragraph] = parent[parent[paragraph]]
            paragraph = parent[paragraph]
        return paragraph

    for source, targets in dependencies.items():
        if source in in_cycle:
            continue
        for target in targets:
            if target < source and target not in in_cycle:
                other, here = find(target), find(source)
                parent[max(other, here)] = min(other, here)
    joined: Dict[int, List[int]] = {}
    for para in code_units:
        if para not in in_cycle:
            joined.setdefault(find(para), []).append(para)
    groups = [sorted(members) for members in joined.values()]
    rep_of: Dict[int, int] = {}
    for group in groups:
        rep = min(group)
        for para in group:
            rep_of[para] = rep
    for para in in_cycle:
        rep_of[para] = para
    # Which cycle partners each member references from its
    # implementation section (the rest stays interface):
    # deterministic per _cycle_impl_edges, validated by the
    # trial-link gate.
    impl_partners: Dict[int, Set[int]] = {}
    for members in cycles:
        inner = {member: {target for target in dependencies[member]
                          if target in members}
                 for member in members}
        for source, partners in _cycle_impl_edges(members, inner).items():
            impl_partners.setdefault(source, set()).update(partners)
    # References within one merged group never reach a uses
    # clause (same unit scope); everything else does, with
    # cycle partners partitioned into interface and
    # implementation uses at emission.
    dependencies = {
        source: {target for target in targets
                 if rep_of[target] != rep_of[source]}
        for source, targets in dependencies.items()
    }
    for members in cycles:
        if any(para in demoted for para in members):
            raise ValueError(
                "cyclic references involving a demoted stock unit")
        if any(kinds.get(para) != "unit" for para in members):
            raise ValueError(
                "cyclic references involving a non-unit segment")
    merged_members: Set[int] = set()
    for group in groups:
        if len(group) < 2:
            continue
        if any(para in demoted for para in group):
            raise ValueError(
                "merged segment group involving a demoted stock unit")
        if any(kinds.get(para) != "unit" for para in group):
            raise ValueError(
                "merged segment group involving a non-unit segment")
        members_sorted = sorted(group)
        for index, para in enumerate(members_sorted[:-1]):
            if segment_bounds[para][1] != segment_bounds[members_sorted[index + 1]][0]:
                raise ValueError(
                    "merged segment group spanning non-adjacent segments")
        merged_name = code_units[min(group)][0]
        seen: Set[str] = set()
        for para in members_sorted:
            for public in [code_units[para][1]] + list(
                    extra_publics.get(para, ())):
                if public in seen:
                    raise ValueError(
                        "merged segment group with a shared public name")
                seen.add(public)
        if merged_name in seen:
            raise ValueError(
                "merged segment group with a shared public name")
        for para in group:
            code_units[para] = (merged_name, code_units[para][1])
        merged_members.update(group)

    # Source-decode every unit whose literal runs and far procedures
    # pass the conservative emitter. The var-carve decides each
    # data cell's home before any emission: cells only the main
    # references own the data prefix (declared plainly in the main
    # block), and the last candidate unit in fixed segment order
    # hosts everything from the first unit-referenced cell on.
    # TPC links that unit's data block right after the main's own
    # (probe-verified order: System blob, program globals, then
    # units' data in reverse uses order), so empty earlier blocks
    # leave the tiling exact. The last slot also keeps every
    # generated uses edge forward: a guest naming the host links
    # before it, which is the fixed order, while the host may
    # declare cells only earlier units reference. Without a clean
    # tiling (unit-only cells outside the host range, main cells
    # past the cut, a host that depends on a referencing unit)
    # the historical host-lump shape runs instead. Guests
    # reference the shared vars qualified and gain a uses edge to
    # the host.
    note(f"  entries: {sum(len(v) for v in unit_entries.values())} "
         "unit entries")
    note("analyse: disassembling segments")
    _, main_split, system_seg, _, main_relocs = analyse(data)
    # Unit spans reference the shared cells too: hand their code
    # to the model so cell kinds (cast minimization) and run
    # membership see unit-side uses.
    unit_code: List[Insn] = []
    mz_model = parse_mz(data)
    model_helpers: Dict[int, object] = {}
    if system_seg is not None:
        from .helpers import shape_offsets
        bounds_model = dict(mz_model.relocation_segment_ranges())
        if system_seg in bounds_model:
            model_helpers = shape_offsets(
                mz_model.image[system_seg * 16:
                               bounds_model[system_seg] * 16])
    for para in code_units:
        if kinds.get(para) != "unit" or para in demoted:
            continue
        try:
            unit = analyse_unit(data, para)
        except Exception:
            continue
        base = para * 16
        seg = bytes(mz_model.image[base:base + unit.size])
        rel = {o for h, o in mz_model.relocs if h == para}
        for s, e in unit.spans:
            unit_code.extend(disassemble(seg[s:e], s,
                                         {o for o in rel if s <= o < e}))
    note(f"  analyse: {len(main_split.body)} body insns, "
         f"{len(unit_code)} unit insns")
    note("var model: sweeping data segment")
    global_items = _var_items(data, main_split, main_relocs,
                              kind_code=unit_code)
    unit_anchored = False
    if not global_items and unit_code:
        # A main that names no data must not starve the units;
        # model the unit spans' refs instead so the decode phase
        # still runs. Only when the main pool is empty - a main
        # that names data keeps its own model (or its all-stub
        # fallback when that model fails).
        main_word, main_byte, main_sites = _collect_ds_refs(
            _verified_code(main_split, main_relocs))
        if not (main_word or main_byte or main_sites):
            global_items = _var_items_unit_anchored(data, unit_code)
            unit_anchored = bool(global_items)
    if global_items:
        note(f"  var model: {len(global_items)} items"
             + (" (unit-anchored)" if unit_anchored else ""))
    # Per-owner links carve the low typed constants into TPDLOW.
    # System's data block sits between them and the first unit
    # block, so its cells must not be owned by a source unit:
    # drop them from the synthetic record and alias the few the
    # code names (RandSeed) by their System names.
    system_items: List[Tuple[str, int, int]] = []
    system_range: Optional[Tuple[int, int]] = None
    _targets = mz_model.reloc_targets()
    if _targets:
        _ds_base = max(_targets) * 16
        _data_size = (mz_model.ss - max(_targets)) * 16
        system_range = _system_data_range(
            mz_model.image, _ds_base,
            _data_size or len(mz_model.image) - _ds_base)
    var_carve: Optional[VarCarve] = None
    carve_ranges: Dict[int, Tuple[int, int]] = {}
    refined_items: Optional[List[Tuple[str, int, int]]] = None
    slot_flip: Dict[Tuple[int, int, int], str] = {}
    # Span-conversion cache (see convert_span): fresh per
    # bundle, carried only into the kind-vote retry, whose
    # flips are exactly what each payload's snapshot
    # re-validates. The carve retry starts a fresh bag (its
    # layouts differ, not just kinds).
    span_bag: Dict = _carry_span_cache \
        if _carry_span_cache is not None else {"units": {},
                                               "main": {}}
    # Second pass replays cache-fed: jobs finish in-process
    # faster than a fork pool spins up, so pin serial there.
    second_pass = _rename_maps is not None

    def _span_direct(key) -> Dict:
        return span_bag["units"].setdefault(key, {})

    def _span_merge(key, emission) -> None:
        if emission is not None and emission.span_cache:
            _span_direct(key).update(dict(emission.span_cache))

    decoded_units: Dict[int, UnitSource] = {}
    partial_sources: Dict[int, Tuple[str, int, int, Optional[str]]] = \
        dict(_carry_partial or {})
    parked_full: Set[int] = set()
    parked_reason: Dict[int, str] = dict(_carry_parked_reason or {})
    # Recovered unit interfaces for declaration synthesis and
    # cross-unit callers: (paragraph, offset) -> (name, params
    # text, result or None, argument words, recovered slots),
    # from each unit's own recovered headers (Word results need
    # probe FUNCRES). Library signatures always win; recovered
    # fills only gaps where the stock catalogue is silent (user
    # P-numbers). The slots re-spell cross-unit caller arguments
    # slot-exactly (see reconstruct_linked_unit's cross maps).
    recovered_ifaces: Dict[Tuple[int, int],
                           Tuple[str, str, Optional[str], int, tuple]] = {}
    # (paragraph, offset) cross callees whose renders came out of
    # a COMPILED unit (decoded emissions only): their externals
    # spell the recovered params (see _extra_decl); audit-only
    # contributions never sharpen a declaration, because the
    # pre-existing bare/asm call sites would not recompile.
    hot_cross: Set[Tuple[int, int]] = set()

    def _harvest_ifaces(paragraph: int, emission) -> None:
        if emission is None:
            return
        for off, name, header, funct, argwords, callee_slots \
                in emission.signatures:
            recovered_ifaces[(paragraph, off)] = (
                name, header, funct, argwords, tuple(callee_slots))
    record_layouts = None
    # Sweep results keep empty defaults for the paths that skip the
    # var-model block (a cyclic pair without global items); the
    # main render then gets no capacity/table evidence, not a
    # NameError.
    string_caps: Dict[int, int] = {}
    table_layouts: Dict[int, Tuple[int, int, str, Optional[int]]] = {}
    overlay_layouts: Dict[int, Tuple[int, int, str, Optional[int]]] = {}
    pointer_layouts: Dict[int, Dict[int, Tuple[str, Optional[int]]]] = {}
    low_all: Dict[int, Tuple[int, int]] = {}
    low_unit_name = "TPDLOW"
    low_tables_by_para: Dict[int, Dict[int, Tuple[int, int]]] = {}
    low_unit_source: Optional[str] = None

    # Pristine front state for the kind-vote retry (see the
    # loop below): the back mutates these while rendering,
    # so the second attempt restores them instead of
    # recomputing the whole evidence front.
    _snap_dependencies = {k: set(v) for k, v in dependencies.items()}
    _snap_extra_publics = {k: dict(v) for k, v in extra_publics.items()}
    _snap_impl_partners = {k: set(v) for k, v in impl_partners.items()}
    _snap_segment_relocs = {k: dict(v)
                             for k, v in segment_relocations.items()}
    _snap_parked_reason = dict(parked_reason)
    _snap_partial_sources = dict(partial_sources)
    _snap_system_range = system_range
    _snap_carve = None
    _snap_first_unit = None
    _votes_now, _slot_votes_now = _carry_votes, _carry_slot_votes
    # The kind-vote retry re-renders only: widths never move,
    # so the evidence, layouts and carve above read identically
    # on the second attempt and run once (attempt 0). The back
    # re-renders with flipped kinds over a warm span cache;
    # unaffected spans rent their first-attempt conversions.
    for _attempt in (0, 1):
        if global_items:
            # Attempt 0 only (see the retry loop): the
            # evidence, layouts and carve never move under
            # kind flips, so the second attempt reuses them.
            if _attempt == 0:
                carve_probe = not _no_carve
                candidates = []
                for paragraph, entries in unit_entries.items():
                    if paragraph in demoted:
                        continue
                    if paragraph in renamed:
                        # Verbatim bytes carry the recorded patch;
                        # decoding would recompile it away.
                        continue
                    if kinds.get(paragraph) != "unit":
                        continue
                    if set(extra_publics[paragraph]) != set(entries.values()):
                        continue
                    main_targets = []
                    for holder, offset in mz.relocs:
                        site = holder * 16 + offset
                        if site + 2 > len(mz.image) or mz.word(site) != paragraph:
                            continue
                        target_offset = int.from_bytes(mz.image[site - 2:site], "little")
                        if holder == mz.cs:
                            main_targets.append((site, target_offset))
                    # Calls from other units are fine (their references
                    # resolve through the bundle's uses edges either way);
                    # at least one main call keeps the entries live.
                    if not main_targets:
                        continue
                    if any(site < 3 or mz.image[site - 3] != 0x9A
                           or target not in entries for site, target in main_targets):
                        continue
                    candidates.append(paragraph)
                # The title unit keeps hosting the shared vars when it
                # decodes (main already names it); otherwise the first
                # decoded unit in paragraph order hosts.
                ordered = sorted(candidates)
                if 0x1BC4 in ordered:
                    ordered.remove(0x1BC4)
                    ordered.insert(0, 0x1BC4)
                # The var-carve decides the shares before any emission; a
                # None keeps the historical host-lump shape below.
                var_carve = None if _no_carve else _var_carve_partition(
                    data, global_items, main_split, main_relocs, ordered,
                    kinds, demoted, renamed, dependencies,
                    excluded=merged_members)
                if system_range is not None:
                    # The System block sits inside the synthetic record: its
                    # cells must leave the record (the linked System supplies
                    # them) and the few the code names become absolute views
                    # (see _system_aliases). The clip opens the carve at the
                    # System boundary: best-effort in the default model, and
                    # mandatory for the per-owner tiling.
                    global_items, system_items = _trim_system_items(
                        global_items, *system_range,
                        base=min((off for _, off, _ in global_items), default=0))
                    if var_carve is not None:
                        first_unit = min(
                            (off for _, off, _ in global_items
                             if off >= system_range[1]),
                            default=system_range[1])
                        _snap_carve, _snap_first_unit = \
                            var_carve, first_unit
                        clipped = _clip_var_carve(var_carve, first_unit)
                        if clipped is not None:
                            var_carve = clipped
                        elif _PER_OWNER_LINK:
                            # The per-owner tiling opens at the System
                            # boundary; an unclean clip cannot tile, so
                            # fall back to the single host.
                            var_carve = None
                if var_carve is not None:
                    carve_ranges = {paragraph: (lo, hi)
                                    for lo, hi, paragraph in var_carve.segments}


                def _fields_range(paragraph: int) -> Optional[Tuple[int, int]]:
                    return carve_ranges.get(paragraph)

                host_name: Optional[str] = None
                host_para: Optional[int] = None
                if var_carve is not None and var_carve.legacy:
                    host_para = var_carve.segments[0][2]
                    host_name = code_units[host_para][0]
                # Unit-evidenced word/integer kinds refine filler gaps upfront
                # so every emission (host included) shares one record. Units
                # the host-to-be would cycle on stay out of the evidence.
                cycled = set(dependencies.get(0x1BC4, ())) \
                    if 0x1BC4 in ordered else set()
                merged: Dict[int, str] = {}
                for paragraph in ordered:
                    if paragraph in cycled:
                        continue
                    for offset, kind in (
                            unit_var_evidence(data, paragraph) or {}).items():
                        if kind == "integer" or offset not in merged:
                            merged[offset] = kind
                        elif merged[offset] == "byte" \
                                and kind in ("word", "integer"):
                            # A wider kind wins over a byte note: the byte
                            # access addresses the low half of the wider
                            # cell, so the cell keeps its width.
                            merged[offset] = kind
                # The main program's pieces use the same shapes, and their
                # Val arguments name word cells no direct reference reaches
                # (see code_val_evidence). Main evidence never overrides a
                # unit's airtight kind.
                if model_helpers:
                    for offset, kind in code_val_evidence(
                            _verified_code(main_split, main_relocs),
                            model_helpers).items():
                        if kind == "integer" or offset not in merged:
                            merged[offset] = kind
                        elif merged[offset] == "byte" \
                                and kind in ("word", "integer"):
                            merged[offset] = kind
                # Plain same-kind compares propagate Integer across units
                # (see _propagate_eq_integers): guests see the host's
                # interface types, so every emission must share them.
                merged = _propagate_eq_integers(
                    data, [para for para in ordered if para not in cycled],
                    list(main_split.body), global_items, merged)
                # Evidence no carve can honor (odd offsets, string
                # extents, uncovered gaps) would fail the whole
                # refinement, vetoing every honest cell - scrub it
                # first (see scrub_var_evidence).
                merged = scrub_var_evidence(global_items, merged)
                # A scaled-table counter used by one unit can live in a
                # foreign owner's filler. Declare such a counter as a real
                # owner-side cell so guests can name it qualified instead of
                # an ES-relative absolute alias; the carve splits the filler
                # without moving any bytes.
                absolute_word_cells: Set[int] = set()
                for paragraph in ordered:
                    if paragraph in cycled or kinds.get(paragraph) != "unit" \
                            or paragraph in demoted or paragraph in renamed:
                        continue
                    for offset, (_name, kind, _type) in sweep_absolute_vars(
                            data, paragraph, {}).items():
                        width = 1 if kind == "byte" else 2
                        if offset in merged:
                            # Existing evidence keeps its generic Integer
                            # spelling; only a counter no evidence covers
                            # becomes a new owner-side cell.
                            continue
                        if kind == "word" and offset % 2:
                            continue
                        for item_kind, item_off, item_size in global_items:
                            if item_kind == "filler" \
                                    and item_off <= offset \
                                    and offset + width <= item_off + item_size:
                                merged[offset] = kind
                                if kind == "word":
                                    absolute_word_cells.add(offset)
                                break
                # Word is emitted only where unsigned code forces it; every
                # other 2-byte cell (stores, copies, equality) defaults to
                # Integer. The unit-evidenced carves below read the same
                # main+unit evidence _var_items used for the main model.
                main_code = _verified_code(main_split, main_relocs)
                signed_words = _integer_refs(main_code) | _integer_refs(unit_code)
                unsigned_words = _unsigned_word_refs(main_code) \
                    | _unsigned_word_refs(unit_code)
                word_cells = (unsigned_words - signed_words) \
                    | absolute_word_cells
                # The string, table and record models own their extents, so
                # a byte cell may not carve into one: the byte evidence
                # names a cell the record has not claimed, and the record's
                # own extents win (the carve would otherwise split a string
                # and lose it).
                note("  var model: sweeping layouts")
                pointer_layouts = sweep_pointer_fields(
                    data, [para for para in ordered if para not in cycled],
                    list(main_split.body))
                string_caps = sweep_string_capacities(
                    data, [para for para in ordered if para not in cycled],
                    list(main_split.body), main_split.pre_entry, main_relocs)
                table_layouts = sweep_data_tables(
                    data, [para for para in ordered if para not in cycled],
                    list(main_split.body), main_split.pre_entry, main_relocs)
                record_layouts = sweep_record_tables(
                    data, [para for para in ordered if para not in cycled],
                    list(main_split.body), table_layouts,
                    main_split.pre_entry, main_relocs)
                # A 1-based array carved at its folded code address
                # lands inside an evidenced scalar cell and cannot
                # declare; reposition such layouts at their folded
                # base before anything consumes their extents (see
                # fold_straddled_records). Graded by the current
                # evidence (the byte scrub runs later, so this stays
                # fail-safe toward folding, never misdeclaring).
                refined_early = refine_global_items(
                    global_items, merged, word_cells) or list(global_items)
                record_layouts = fold_straddled_records(record_layouts,
                                                        refined_early)
                # File-I/O overlays (see sweep_overlay_tables)
                # carve past both sweeps: their extents alias
                # live bytes, so they stay out of the
                # unanimous tables (and the scrub below)
                # while their host truncations apply with
                # the splits once refined_items exists.
                overlay_layouts, overlay_truncs, overlay_splits = \
                    sweep_overlay_tables(
                        data,
                        [para for para in ordered if para not in cycled],
                        list(main_split.body), table_layouts,
                        record_layouts, main_split.pre_entry,
                        main_relocs)
                file_offsets = sweep_file_offsets(
                    data, [para for para in ordered if para not in cycled],
                    list(main_split.body))
                untyped_offsets = sweep_untyped_offsets(
                    data, [para for para in ordered if para not in cycled],
                    list(main_split.body))
                buf_arrays, buf_pointers = sweep_buf_offsets(
                    data, [para for para in ordered if para not in cycled],
                    list(main_split.body))
                reserved: Set[int] = set()
                for off, cap in string_caps.items():
                    reserved.update(range(off, off + cap + 1))
                for base, layout in table_layouts.items():
                    count, factor = layout[0], layout[1]
                    reserved.update(range(base, base + count * factor))
                for base, layout in record_layouts.items():
                    count, stride = layout[0], layout[1]
                    reserved.update(range(base, base + count * stride))
                for off in pointer_layouts:
                    reserved.update(range(off, off + 4))
                for off, extent in buf_arrays.items():
                    reserved.update(range(off, off + extent))
                for off in buf_pointers:
                    reserved.update(range(off, off + 4))
                merged = scrub_var_evidence(global_items, merged, reserved)
                refined_items = refine_global_items(global_items, merged,
                                                    word_cells) \
                    or list(global_items)
                # Overlay hosts truncate and their tails split
                # once the final items exist; splits the items
                # refuse drop their overlay (see
                # _apply_overlay_truncations).
                record_layouts, refined_items, overlay_layouts = \
                    _apply_overlay_truncations(
                        record_layouts, refined_items,
                        overlay_truncs, overlay_splits,
                        overlay_layouts)
                # Scalar-hosted byte tables (see
                # sweep_byte_overlays) union over live
                # scalars: only their anchor splits apply,
                # refused anchors drop their overlay.
                byte_overlays, byte_splits = sweep_byte_overlays(
                    data,
                    [para for para in ordered if para not in cycled],
                    list(main_split.body), table_layouts,
                    record_layouts, main_split.pre_entry,
                    main_relocs)
                refined_items, byte_overlays = _apply_scalar_splits(
                    refined_items, byte_splits, byte_overlays)
                overlay_layouts = {**overlay_layouts,
                                   **byte_overlays}
                _snap_host = (host_name, host_para)
            if _votes_now or _slot_votes_now:
                # Retry attempt: firing var-parameter kind votes
                # flip their scalar cells' signs, and firing
                # slot-votes ride to the unit emissions (see
                # _select_kind_votes). The votes are already
                # selected (the carve is deterministic, so its
                # evidence reads identically here); adoption
                # re-gates slots through the taint scan. Widths
                # never move, so every layout, extent and
                # offset below reads exactly as in the first
                # attempt.
                firing = {off: kind for off, kind in
                          (_votes_now or {}).items()
                          if kind in ("byte", "shortint", "word",
                                      "integer")}
                if firing:
                    refined_items = [
                        (firing.get(off, kind), off, size)
                        for kind, off, size in refined_items]
                    note("  var model: kind votes flip "
                         + ", ".join(f"{off:04X}->{kind}"
                                     for off, kind in sorted(firing.items())))
                slot_flip = {key: kind for key, kind in
                             (_slot_votes_now or {}).items()
                             if kind == "Integer"}
                if slot_flip:
                    note("  var model: slot votes flip "
                         + ", ".join(f"{seg:04X}:{tgt:04X}+{soff}"
                                     f"->{kind}"
                                     for (seg, tgt, soff), kind
                                     in sorted(slot_flip.items())))

            # Linked low tables (below the first named global) become
            # one shared typed constant instead of per-unit absolute
            # views. TPC puts typed constants at ds:0002h and all
            # units share the one data segment (probes V/G in
            # probes/py/lowaddr_probe.py); guests can only `uses`
            # units, never the main program, so tables read by
            # unit-span code must live in a unit (see
            # low_data_unit_source, forced 1-based by
            # probes/py/lowtwin_probe.py: only lo=1 with field at
            # base + stride - 2 emits the game bases). A local
            # `absolute $0000:$off` view cannot spell a DGROUP
            # address at all: TPC loads physical segment zero for it
            # (probe case A). The legacy host-lump model needs it as
            # much as the per-owner carve.
            if var_carve is None or not var_carve.legacy:
                low_limit = min(
                    (off for kind, off, size in refined_items
                     if kind not in ("filler", "bytes", "shbytes")),
                    default=0x52)
                # Only layouts that can declare suppress a low
                # view: no G declaration exists below the var
                # block, so a carved base down there (OTCHLAN's
                # base-0 str_eq TABLE) keeps its K view instead
                # of shadowing it with an undeclared name.
                known_low = {base for base in
                             set(table_layouts) | set(record_layouts)
                             if base >= low_limit}
                low_all: Dict[int, Tuple[int, int]] = {}
                low_ok = True
                for paragraph in ordered:
                    tables = sweep_absolute_tables(
                        data, paragraph, low_limit, known_low)
                    if not tables:
                        continue
                    low_tables_by_para[paragraph] = tables
                    for base, layout in tables.items():
                        if low_all.setdefault(base, layout) != layout:
                            low_ok = False
                if low_ok and low_all:
                    end = max(base + count * factor
                              for base, (count, factor)
                              in low_all.items())
                    ds_base = max(mz.reloc_targets()) * 16
                    # The sweep pads a table's last view to the first
                    # named global, which can run into System's zero
                    # cells. Cut at the System fingerprint and clamp
                    # every view to the remaining typed-constant bytes.
                    data_size = (mz.ss - max(mz.reloc_targets())) * 16
                    system_range = _system_data_range(
                        mz.image, ds_base, data_size or len(mz.image) - ds_base)
                    system_base = system_range[0] if system_range else None
                    if system_base is not None and 2 < system_base < end:
                        end = system_base
                        low_all = {
                            base: ((end - base) // factor, factor)
                            for base, (_, factor) in low_all.items()
                            if base + factor <= end}
                    raw = mz.image[ds_base + 2:ds_base + end]
                    if len(raw) == end - 2:
                        low_unit_source = low_data_unit_source(
                            raw, low_all, low_unit_name)
                if low_unit_source is None:
                    low_tables_by_para.clear()

            if _snap_carve is not None and low_unit_source is None:
                # No low unit will supply the clipped prefix: if it
                # holds kept filler, the main cannot either (TPC
                # drops unreferenced program-scope vars), so the
                # bytes would orphan (DIGIWARR lost [0052..03B8)).
                # Restore the carve top instead; referenced cells
                # stay with main, which allocates what it uses.
                low_kept = [kind for kind, off, _
                            in global_items if off < _snap_first_unit]
                if low_kept and all(kind == "filler" for kind in low_kept):
                    var_carve = _snap_carve
                    carve_ranges = {paragraph: (lo, hi)
                                    for lo, hi, paragraph
                                    in var_carve.segments}

            def source_extras(paragraph: int) -> Dict[int, str]:
                # Span-named extra publics (P6877) that the far-call
                # census missed: source emission must export them or
                # the main's far call cannot resolve.
                return {off: name
                        for name, off in extra_publics.get(paragraph, {}).items()
                        if name == proc_name(off)}

            def collect_partial(paragraph: int, deps: List[str]) -> None:
                # Audit reconstruction for a parked unit with
                # partial span progress (see
                # reconstruct_linked_unit partial mode): converted
                # spans as Pascal, the rest as BASM, embedded in
                # the wrapper's comment. Zero-progress and
                # complete units, verbatim/recorded units, and
                # doc-only demotions keep today's output exactly.
                entry = (census or {}).get(
                    code_units[paragraph][0] + ".PAS")
                if entry is None:
                    return
                full = entry[0] == entry[1]
                if full and paragraph not in parked_full:
                    return
                if not full and not 0 < entry[0] < entry[1]:
                    return
                if kinds.get(paragraph) != "unit" \
                        or paragraph in renamed_patch \
                        or paragraph in demoted:
                    return
                partial = reconstruct_linked_unit(
                    data, paragraph, code_units[paragraph][0], deps,
                    code_units, unit_entries, refined_items,
                    globals_host=host_name, sigs=seg_sigs,
                    skip_vars=unit_skip_vars,
                    pointer_layouts=pointer_layouts,
                    string_caps=string_caps,
                    table_layouts=table_layouts,
                    record_layouts=record_layouts,
                    overlay_layouts=overlay_layouts,
                    file_offsets=file_offsets,
                    untyped_offsets=untyped_offsets,
                    buf_arrays=buf_arrays,
                    buf_pointers=buf_pointers,
                    partial=True, cross_ifaces=recovered_ifaces,
                    rtl_safe=paragraph not in rtl_unsafe,
                    fields_range=_fields_range(paragraph),
                    dep_paras=frozenset(dependencies.get(paragraph, ())),
                    low_unit=low_unit_name
                    if low_tables_by_para.get(paragraph) else None,
                    extra_entries=source_extras(paragraph) or None,
                    slot_votes=slot_flip,
                    line_tables=para_line_tables.get(paragraph),
                    span_cache=_span_direct(
                        ("collect", paragraph, host_name, tuple(deps))))
                _span_merge(("collect", paragraph, host_name,
                             tuple(deps)), partial)
                if partial is not None:
                    partial_sources[paragraph] = (
                        partial.source, entry[0], entry[1],
                        None if full else entry[2])
                    _harvest_ifaces(paragraph, partial)
            # Entries TPC provides itself stay undeclared: the standard
            # files (application Texts are always Assigned; the pair never is)
            # and foreign-unit data inside filler gaps (see
            # _undeclared_data). Names keep resolving (implicit files,
            # numeric absolutes); only the host var block drops bytes.
            skip_vars: Set[int] = set()
            unblocked: Set[int] = set()
            if system_seg is not None:
                from .helpers import shape_offsets
                bounds = dict(mz.relocation_segment_ranges())
                if system_seg in bounds:
                    helpers = shape_offsets(
                        mz.image[system_seg * 16:bounds[system_seg] * 16])
                    # A renamed unit keeps its verbatim bytes and links
                    # from the provided patched TPU, so its data block
                    # comes from that link exactly like a library's.
                    # Counting its references as application ones keeps
                    # a trailing filler declared and pushes that linked
                    # block, plus every block behind it, past its
                    # measured address.
                    app_paras = [para for para in code_units
                                  if kinds.get(para) == "unit"
                                  and para not in demoted
                                  and para not in renamed]
                    foreign_paras = [para for para in code_units
                                     if kinds.get(para) != "unit"
                                     or para in demoted or para in renamed]
                    skip_vars, standard_files, refined_items, unblocked = \
                        _undeclared_data(
                            data, main_split, main_relocs,
                            refined_items, app_paras,
                            foreign_paras, helpers,
                            (system_seg, system_range),
                            demoted=frozenset(demoted))
                    set_standard_files(standard_files)
            # A per-owner source declares its whole carved data block,
            # so foreign-referenced filler bytes stay in that unit's
            # `var` section. Skipping them (the shared-host model)
            # shortens the block and moves every later owner's data.
            # Standard-file Text entries still drop; TPC links those.
            # So do filler spans a demoted write unblocked: their bytes
            # belong to the linked library, and keeping them
            # double-allocates (game DosError at ds:0C828h stayed at
            # ds:0C92Ah while Dos code cleared ds:0C828h).
            unit_skip_vars = skip_vars
            if _PER_OWNER_LINK and var_carve is not None \
                    and not var_carve.legacy:
                filler = {o for kind, off, size in refined_items
                          if kind == "filler"
                          for o in range(off, off + size)}
                unit_skip_vars = (skip_vars - filler) | unblocked
            # Recovered interfaces of every candidate unit, harvested
            # up front so cross-unit call sites in earlier paragraphs
            # see callees paragraph order would not have reached
            # (one unit's calls target a later paragraph while
            # paragraph order runs its own first; item 5
            # cross-unit call emission). The drive is
            # partial (not census): a partially failing span list
            # still returns a UnitSource whose signatures carry every
            # converted span's recovered slots, which census mode
            # never assembles (it returns None on any failure).
            if _attempt == 0:
                if _carry_ifaces is not None:
                    # Retry-invariant harvest: the harvest jobs
                    # take no carve shape (no host, prefix, or
                    # fields range), and every other input is
                    # rebuilt identically, so the first pass's
                    # harvest still holds - reuse it instead of
                    # re-running (see _carry_ifaces).
                    recovered_ifaces.update(_carry_ifaces)
                    note("units: harvesting interfaces (reused)")
                else:
                    note("units: harvesting interfaces")
                    harvest_jobs = [
                        (paragraph,
                         (data, paragraph, code_units[paragraph][0], [],
                          code_units, unit_entries, refined_items),
                         dict(sigs=seg_sigs, skip_vars=unit_skip_vars,
                              pointer_layouts=pointer_layouts,
                              string_caps=string_caps,
                              table_layouts=table_layouts,
                              record_layouts=record_layouts,
                              overlay_layouts=overlay_layouts,
                              file_offsets=file_offsets,
                              untyped_offsets=untyped_offsets,
                              buf_arrays=buf_arrays,
                              buf_pointers=buf_pointers,
                              partial=True,
                              rtl_safe=paragraph not in rtl_unsafe))
                        for paragraph in ordered]
                    harvested = _run_unit_jobs(
                        harvest_jobs,
                        span_cache_bag=span_bag["units"],
                        serial=second_pass)
                    for paragraph in ordered:
                        _harvest_ifaces(paragraph, harvested[paragraph])
                _snap_harvest_ifaces = dict(recovered_ifaces)
            else:
                # Retry-invariant harvest: recover_params reads
                # variable kinds only through a =="longint" test
                # (see _classify_long_pair), and kind flips never
                # touch longints (nor names, which are
                # width-based), so the first attempt's harvest
                # still holds - reuse it instead of re-running.
                recovered_ifaces.clear()
                recovered_ifaces.update(_snap_harvest_ifaces)
            if var_carve is not None and not var_carve.legacy:
                # Per-owner blocks add only the uses edges their
                # references need (validated acyclic by the carve);
                # the legacy host edge is added during emission.
                # Apply them after the var evidence/sweeps, so the
                # host-cycle filter there keeps reading the original
                # code dependencies.
                for source, target in var_carve.edges:
                    dependencies.setdefault(source, set()).add(target)

            def _decode_prep(paragraph: int):
                deps = list(dict.fromkeys(
                    demoted.get(target, code_units[target][0])
                    for target in sorted(dependencies[paragraph])))
                ideps: List[str] = []
                impl = impl_partners.get(paragraph, set())
                if impl:
                    # Split cycle member: implementation partners
                    # resolve lazily, the rest stays interface.
                    ideps = list(dict.fromkeys(
                        demoted.get(target, code_units[target][0])
                        for target in sorted(dependencies[paragraph])
                        if target not in impl))
                    deps = list(dict.fromkeys(
                        demoted.get(target, code_units[target][0])
                        for target in sorted(impl)))
                if host_name is not None and host_para != paragraph \
                        and host_name not in deps:
                    deps = deps + [host_name]
                if low_unit_source is not None \
                        and low_tables_by_para.get(paragraph):
                    deps = list(dict.fromkeys(deps + [low_unit_name]))
                prefix_parts = None
                if var_carve is not None and not var_carve.legacy:
                    visible = set(deps) | set(ideps)
                    visible.add(code_units[paragraph][0])
                    prefix_parts = (var_carve.segments, visible)
                sys_cells, sys_lines = _system_aliases(
                    system_items, system_range,
                    unit_data_refs(data, paragraph))
                return deps, ideps, prefix_parts, sys_cells, sys_lines

            # Decodes are independent once the harvest is in: run
            # them over the pool and merge in paragraph order. The
            # census drive (in-place span census) and the legacy
            # host-edge walk stay serial - both mutate loop state.
            para_line_tables = {}
            if tpu_dir is not None:
                from .tpunames import tpu_line_tables
                unit_segs = {para: segment_bounds[para]
                             for para in code_units
                             if para in segment_bounds}
                para_line_tables = tpu_line_tables(
                    tpu_dir, mz.image, mz.reloc_linear(), unit_segs,
                    unit_entries)
            note("  units: decoding")
            decode_parallel = census is None and var_carve is not None
            emissions: Dict[int, Optional[UnitSource]] = {}
            preps: Dict[int, tuple] = {}
            if decode_parallel:
                jobs = []
                for paragraph in ordered:
                    if paragraph in merged_members:
                        continue
                    prep = _decode_prep(paragraph)
                    preps[paragraph] = prep
                    deps, ideps, prefix_parts, sys_cells, sys_lines = prep
                    jobs.append((paragraph, (
                        data, paragraph, code_units[paragraph][0], deps,
                        code_units, unit_entries, refined_items), dict(
                            globals_host=None if prefix_parts is not None
                            else host_name,
                            _prefix_parts=prefix_parts, sigs=seg_sigs,
                            skip_vars=unit_skip_vars,
                            interface_deps=ideps,
                            pointer_layouts=pointer_layouts,
                            string_caps=string_caps,
                            table_layouts=table_layouts,
                            record_layouts=record_layouts,
                            overlay_layouts=overlay_layouts,
                            file_offsets=file_offsets,
                            untyped_offsets=untyped_offsets,
                            buf_arrays=buf_arrays,
                            buf_pointers=buf_pointers,
                            cross_ifaces=dict(recovered_ifaces),
                            fields_range=_fields_range(paragraph),
                            dep_paras=frozenset(
                                dependencies.get(paragraph, ())),
                            low_unit=low_unit_name
                            if low_tables_by_para.get(paragraph) else None,
                            extra_entries=source_extras(paragraph) or None,
                            rtl_safe=paragraph not in rtl_unsafe,
                            absolute_cells=sys_cells or None,
                            absolute_lines=sys_lines,
                            line_tables=para_line_tables.get(paragraph),
                            rename_map=_rename_maps.get(paragraph)
                            if _rename_maps else None,
                            slot_votes=slot_flip)))
                emissions = _run_unit_jobs(jobs,
                                           span_cache_bag=span_bag["units"],
                                           serial=second_pass)
            for paragraph in ordered:
                # Members of a merged group stay OMF-backed too:
                # decoding half a unit would orphan the other
                # half's bytes (its OBJ is never emitted for
                # decoded units).
                if paragraph in merged_members:
                    if census is not None:
                        guest_hits = []
                        _harvest_ifaces(paragraph, reconstruct_linked_unit(
                            data, paragraph, code_units[paragraph][0], [],
                            code_units, unit_entries, refined_items,
                            sigs=seg_sigs, skip_vars=unit_skip_vars,
                            pointer_layouts=pointer_layouts,
                            string_caps=string_caps,
                            table_layouts=table_layouts,
                            record_layouts=record_layouts,
                            overlay_layouts=overlay_layouts,
                            file_offsets=file_offsets,
                            untyped_offsets=untyped_offsets,
                            buf_arrays=buf_arrays,
                            buf_pointers=buf_pointers,
                            span_census=guest_hits,
                            rtl_safe=paragraph not in rtl_unsafe,
                            cross_ifaces=recovered_ifaces,
                            fields_range=_fields_range(paragraph),
                            dep_paras=frozenset(dependencies.get(paragraph, ())),
                            slot_votes=slot_flip))
                        _record_census(census, code_units[paragraph][0],
                                       data, paragraph, guest_hits)
                        collect_partial(paragraph, [])
                    else:
                        _merged_emission = reconstruct_linked_unit(
                            data, paragraph, code_units[paragraph][0], [],
                            code_units, unit_entries, refined_items,
                            sigs=seg_sigs, skip_vars=unit_skip_vars,
                            pointer_layouts=pointer_layouts,
                            string_caps=string_caps,
                            table_layouts=table_layouts,
                            record_layouts=record_layouts,
                            overlay_layouts=overlay_layouts,
                            file_offsets=file_offsets,
                            untyped_offsets=untyped_offsets,
                            buf_arrays=buf_arrays,
                            buf_pointers=buf_pointers,
                            partial=True, cross_ifaces=recovered_ifaces,
                            rtl_safe=paragraph not in rtl_unsafe,
                            fields_range=_fields_range(paragraph),
                            dep_paras=frozenset(dependencies.get(paragraph, ())),
                            slot_votes=slot_flip,
                            line_tables=para_line_tables.get(paragraph),
                            rename_map=_rename_maps.get(paragraph)
                            if _rename_maps else None,
                            span_cache=_span_direct(
                                ("merged", paragraph)))
                        _span_merge(("merged", paragraph),
                                     _merged_emission)
                        _harvest_ifaces(paragraph, _merged_emission)
                    continue
                hits: Optional[list] = None
                if decode_parallel:
                    deps, ideps, prefix_parts, sys_cells, sys_lines = \
                        preps[paragraph]
                    emission = emissions[paragraph]
                else:
                    deps, ideps, prefix_parts, sys_cells, sys_lines = \
                        _decode_prep(paragraph)
                    hits = [] if census is not None else None
                    _serial_key = ("serial", paragraph,
                                   None if prefix_parts is not None
                                   else host_name,
                                   tuple(deps), tuple(ideps),
                                   prefix_parts is not None,
                                   bool(low_tables_by_para.get(paragraph)))
                    emission = reconstruct_linked_unit(
                        data, paragraph, code_units[paragraph][0], deps,
                        code_units, unit_entries, refined_items,
                        globals_host=None if prefix_parts is not None
                        else host_name,
                        name_prefix=_make_name_prefix(
                            prefix_parts[0], code_units, prefix_parts[1],
                            paragraph) if prefix_parts is not None else None,
                        sigs=seg_sigs,
                        skip_vars=unit_skip_vars, interface_deps=ideps,
                        pointer_layouts=pointer_layouts,
                        string_caps=string_caps,
                        table_layouts=table_layouts,
                        record_layouts=record_layouts,
                        overlay_layouts=overlay_layouts,
                        file_offsets=file_offsets,
                        untyped_offsets=untyped_offsets,
                        buf_arrays=buf_arrays,
                        buf_pointers=buf_pointers,
                        span_census=hits, cross_ifaces=recovered_ifaces,
                        fields_range=_fields_range(paragraph),
                        dep_paras=frozenset(dependencies.get(paragraph, ())),
                        low_unit=low_unit_name
                        if low_tables_by_para.get(paragraph) else None,
                        extra_entries=source_extras(paragraph) or None,
                        rtl_safe=paragraph not in rtl_unsafe,
                        absolute_cells=sys_cells or None,
                        absolute_lines=sys_lines,
                        slot_votes=slot_flip,
                        line_tables=para_line_tables.get(paragraph),
                        rename_map=_rename_maps.get(paragraph)
                        if _rename_maps else None,
                        span_cache=_span_direct(_serial_key)
                        if hits is None else None)
                    if hits is None:
                        _span_merge(_serial_key, emission)
                if census is not None:
                    _record_census(census, code_units[paragraph][0],
                                   data, paragraph, hits or [])
                if emission is not None and emission.byte_unsafe:
                    # A complete conversion whose absolute data view
                    # cannot link byte-identically (see
                    # sweep_absolute_tables) keeps its OBJ; the full
                    # source rides the wrapper's audit comment.
                    parked_full.add(paragraph)
                    parked_reason.setdefault(paragraph, "absolute data view")
                    collect_partial(paragraph, deps)
                elif emission is not None:
                    decoded_units[paragraph] = emission
                    _harvest_ifaces(paragraph, emission)
                    # Compiled statements: their cross-unit callees'
                    # externals spell the recovered params (see
                    # _extra_decl) so every rendered call recompiles.
                    hot_cross.update(emission.cross_calls)
                    if var_carve is None:
                        if host_name is None:
                            host_name = code_units[paragraph][0]
                            host_para = paragraph
                        elif host_para is not None and paragraph != host_para:
                            # A guest gains the host uses edge; the host
                            # already resolves its own record in scope
                            # (a self-edge is Error 4 Duplicate). The
                            # edge rides the implementation section
                            # (the guest's interface stays free of the
                            # host): the host calls the guest, so an
                            # interface edge both ways is a circular
                            # unit reference (Error 68), while the
                            # implementation edge the compiler
                            # resolves lazily (probe
                            # probes/py/hostcycle_probe.py: the
                            # host-interface shape builds on 7.0 and
                            # 7.01). The compile order reads the same
                            # split, so the interface graph stays
                            # acyclic.
                            dependencies[paragraph].add(host_para)
                            impl_partners.setdefault(
                                paragraph, set()).add(host_para)
                else:
                    # Failed real emission: the census entry above
                    # already gates partial progress.
                    collect_partial(paragraph, deps)
            for paragraph, emission in decoded_units.items():
                for entry_name in unit_entries[paragraph].values():
                    extra_publics[paragraph].pop(entry_name, None)
                for entry_name in source_extras(paragraph).values():
                    extra_publics[paragraph].pop(entry_name, None)
            note(f"  units: decoded {len(decoded_units)} of "
                 f"{len(ordered)}")
            missing_hosts = ()
            if carve_probe and var_carve is not None:
                missing_hosts = tuple(
                    para for _, _, para in var_carve.segments
                    if para not in decoded_units
                    and not (_PER_OWNER_LINK and not var_carve.legacy
                             and partial_sources.get(para)
                             and _interface_data_declarations(
                                 partial_sources[para][0])))
            if carve_probe and var_carve is not None and missing_hosts:
                # A block owner failed the conservative emitter: names
                # in the emitted units would reference a unit that never
                # became Pascal. Re-run with the historical host-lump
                # shape.
                if progress is not None:
                    progress("var carve: block owner did not decode; "
                             "keeping the shared record in a single "
                             "unit")
                return reconstruct_bundle(
                    data, name, far_names=far_names, progress=progress,
                    patch_dirs=patch_dirs, census=census, _no_carve=True,
                    _carry_partial=partial_sources,
                    _carry_parked_reason=parked_reason,
                    _carry_ifaces=dict(_snap_harvest_ifaces),
                    rtl_unsafe=rtl_unsafe, tpu_dir=tpu_dir,
                    try_system_alias=try_system_alias,
                    no_alias=no_alias)
            if carve_probe and var_carve is not None:
                if progress is not None:
                    if var_carve.legacy:
                        progress(f"var carve: main block to ds:"
                                 f"{var_carve.cut:04X}, "
                                 f"{code_units[var_carve.segments[0][2]][0]} "
                                 f"hosts the rest")
                    else:
                        shares = ", ".join(
                            f"{code_units[para][0]} ds:{lo:04X}..{hi:04X}"
                            for lo, hi, para in var_carve.segments)
                        progress(f"var carve: main block to ds:"
                                 f"{var_carve.cut:04X}, {shares}")

        # Unanimous single-word call sites sharpen a parked unit's
        # bare external into a 1-word declaration: every linked image
        # call to the entry pushes exactly one word, so the declaration
        # the bundle's conversions compile against must take it (a bare
        # decl breaks 1-arg renders with Error 85; a 1-word decl breaks
        # nothing, since bare calls cannot exist where every site
        # pushes). Only singleton parked units qualify (merged groups
        # keep stock-only signatures; decoded units publish recovered
        # interfaces through the harvest, which always wins by lookup
        # order below); stock signatures win the same way. Holders are
        # the main segment plus every linked code unit - data, filler,
        # and demoted bytes never execute, so scanning them would only
        # veto on misdecoded garbage. Published entries join hot_cross
        # directly: unanimity proves every call site pushes the word,
        # so every rendered call must spell it (rows gate on the
        # published arity; anything unnameable stays BASM verbatim).
        published_unary: Set[Tuple[int, int]] = set()
        from .disasm import disassemble as _census_dis
        from .mz import main_segment as _census_main
        from .reconstruct import ParamSlot as _CensusSlot
        _rep_sizes: Dict[int, int] = {}
        for _p in rep_of.values():
            _rep_sizes[_p] = _rep_sizes.get(_p, 0) + 1
        _targets = []
        for _para, _entries in unit_entries.items():
            if kinds.get(_para) != "unit" or _para in demoted \
                    or _para in renamed or _para in decoded_units:
                continue
            if _rep_sizes.get(rep_of.get(_para, _para), 1) != 1:
                continue
            for _off in _entries:
                if (_para, _off) in recovered_ifaces:
                    continue
                if seg_sigs.get(_para, {}).get(_off) is not None:
                    continue
                _targets.append((_para, _off))
        if _targets:
            _lo, _hi = _census_main(mz)
            _holders = [("main", mz.cs, _lo, _hi)]
            for _para in sorted(code_units):
                if _para in demoted or _para in renamed:
                    continue
                _start, _end = segment_bounds[_para]
                _holders.append((_para, _para, _start, _end))
            _wanted = set(_targets)
            _seen: Dict[Tuple[int, int], int] = {}
            _vetoed: Set[Tuple[int, int]] = set()
            for _key, _hseg, _start, _end in _holders:
                _code = bytes(mz.image[_start:_end])
                if _key == "main":
                    _rel = frozenset(
                        _l - _lo for _l in mz.reloc_linear()
                        if _lo <= _l < _hi)
                    _insns = _census_dis(
                        _code, _lo - mz.cs * 16, set(_rel))
                else:
                    _rel = frozenset(
                        _o for _s, _o in mz.relocs if _s == _hseg)
                    _insns = _census_dis(_code, 0, set(_rel))
                for _k, _ins in enumerate(_insns):
                    if _ins.id != X86_INS_LCALL \
                            or _ins.far_call not in _wanted:
                        continue
                    _t = _ins.far_call
                    _seen[_t] = _seen.get(_t, 0) + 1
                    if _k == 0 or _insns[_k - 1].id != X86_INS_PUSH \
                            or (_k >= 2
                                and _insns[_k - 2].id == X86_INS_PUSH):
                        _vetoed.add(_t)
            for _t in sorted(_wanted):
                if _t in _vetoed or not _seen.get(_t):
                    continue
                _seg, _off = _t
                _slot = _CensusSlot(offset=6, size=2, is_var=False,
                                    typename="Word")
                recovered_ifaces[_t] = (
                    unit_entries[_seg][_off], "(A0: Word)", None, 1,
                    (_slot,))
                hot_cross.add(_t)
                published_unary.add(_t)
            if progress is not None and published_unary:
                progress(f"bundle: published {len(published_unary)} "
                         "unanimous 1-word parked entries")

        # TPC resolves OMF external names while compiling a unit, so dependencies
        # must appear earlier in the bundle's source order. Order by
        # collapsed group (members of one group compile as a single
        # unit below, split cycle members as their own); interface
        # edges only - implementation partners resolve lazily, which
        # is what breaks the cycle for the compiler too. DAG inputs
        # order exactly as before.
        members_of: Dict[int, List[int]] = {}
        for group in groups:
            members_of[min(group)] = sorted(group)
        for para in in_cycle:
            members_of[para] = [para]
        collapsed: Dict[int, Set[int]] = {}
        for rep, members in members_of.items():
            eds: Set[int] = set()
            for para in members:
                eds.update(rep_of[d] for d in dependencies[para]
                           if d not in impl_partners.get(para, ()))
            eds.discard(rep)
            collapsed[rep] = eds
        remaining = set(collapsed)
        compile_order = []
        while remaining:
            ready = sorted(rep for rep in remaining
                           if not (collapsed[rep] & remaining))
            if not ready:
                raise ValueError("cyclic references between extracted code segments")
            for rep in ready:
                compile_order.extend(members_of[rep])
            remaining.difference_update(ready)

        # A linked OBJ word holding the data segment (`mov dx, <ds> ; mov
        # ds, dx`) is a loader relocation to the real data segment, not
        # to a code unit: left bare it keeps the original paragraph,
        # which names some other segment once the link lays out
        # differently. An OMF fixup framed by an EXTDEF naming a global
        # of the data-owning unit resolves to the data segment
        # (probes/py/dsfixup_probe.py), provided the wrapper `uses` that
        # unit. The low typed-constant unit is the leaf owner; without
        # one System's Input carries the fixup instead (always linked,
        # always data-resident, and implicitly used so the wrapper
        # needs no new edge - game 1A34's two ds loads).
        data_users: Set[int] = set()
        ds_carrier = "Low" if low_unit_source is not None else "Input"
        for source_segment, (start, end) in segment_bounds.items():
            if source_segment in decoded_units or source_segment in demoted \
                    or source_segment in in_cycle \
                    or len(members_of.get(rep_of[source_segment], ())) != 1:
                continue
            for relocation_segment, relocation_offset in mz.relocs:
                site = relocation_segment * 16 + relocation_offset
                if not start <= site or site + 2 > end \
                        or mz.word(site) != data_para:
                    continue
                segment_relocations[source_segment][site - start] = ds_carrier
                if low_unit_source is not None:
                    data_users.add(source_segment)

        # A linked OBJ's far call into a source-decoded unit must
        # name the entry public, not just the segment base: TPC's
        # smart linker keeps only referenced blocks of a compiled
        # TPU, so a base-only fixup keeps the aliased base entry
        # while the actual callee blocks drop out of the link (and
        # the literal call offsets dangle). Mirrors the demotion
        # repoints (_demotable_refs); data words and offsets that
        # name no public entry keep the base symbol, which still
        # resolves through _alias_unit_base_publics.
        for source_segment, (start, end) in segment_bounds.items():
            if source_segment in decoded_units \
                    or source_segment in demoted:
                continue
            relocs = segment_relocations[source_segment]
            for at, symbol in list(relocs.items()):
                if symbol is None:
                    continue
                site = start + at
                if site < 3 or mz.image[site - 3] not in (0x9A, 0xEA):
                    continue
                target_para = mz.word(site)
                if target_para not in decoded_units \
                        or target_para == source_segment:
                    continue
                target_off = int.from_bytes(
                    mz.image[site - 2:site], "little")
                entry_name = unit_entries.get(
                    target_para, {}).get(target_off)
                if entry_name is not None:
                    relocs[at] = entry_name

        unit_sources = {}
        objects = {}

        def _extra_decl(start_para: int, true_unit: str, extra: str,
                        suffix: str, in_entries: bool) -> str:
            """Interface/external declaration for one extra public.

            Stock library signatures always win; recovered
            interfaces fill gaps where the stock catalogue is
            silent (user P-numbers) so cross-unit
            callers can name them with arguments: a recovered
            function spells its params plus result (probe
            FUNCRES), a recovered procedure spells its params -
            its cross-unit call sites push exactly those slots
            (see reconstruct_linked_unit's cross maps). Anything
            else keeps the historical bare spelling exactly.
            """
            lib = signature_text(true_unit, extra)
            if lib:
                return f"procedure {extra}{lib}; {suffix};\n"
            if in_entries:
                off = next((o for o, n in
                            unit_entries.get(start_para, {}).items()
                            if n == extra), None)
                rec = recovered_ifaces.get((start_para, off)) \
                    if off is not None else None
                if rec is not None and rec[2] is not None:
                    return f"function {extra}{rec[1]}: {rec[2]}; " \
                        f"{suffix};\n"
                if rec is not None and rec[1] \
                        and (start_para, off) in hot_cross:
                    # Recovered procedure params, hot from a rendered
                    # cross-unit call site: every compiled call to
                    # this public pushes exactly these slots. Consumers
                    # outside the compiled text never sharpen the
                    # declaration (bare and asm call sites predate).
                    return f"procedure {extra}{rec[1]}; {suffix};\n"
                return f"procedure {extra}; {suffix};\n"
            return f"procedure {extra};\n"
        for start_para in compile_order:
            unit_name, symbol = code_units[start_para]
            if start_para in decoded_units:
                unit_sources[unit_name + ".PAS"] = decoded_units[start_para].source
                continue
            rep = rep_of[start_para]
            members = members_of[rep]
            if len(members) > 1 and start_para != rep:
                # Absorbed member of a merged group: its OBJ links
                # under the merged unit's PAS (emitted at the
                # representative); no PAS of its own.
                object_name = f"TPD{start_para:04X}.OBJ"
                start, end = segment_bounds[start_para]
                objects[object_name] = make_binary_object(
                    mz.image[start:end], symbol,
                    segment_relocations=segment_relocations[start_para],
                    extra_publics=extra_publics[start_para] or None)
                continue
            if len(members) > 1:
                # One PAS for the whole group: every member keeps
                # its own OBJ (linked in paragraph order, as laid
                # out originally) and its own publics; the uses
                # clause unions the members' external edges.
                # Guards above leave only plain units here, so no
                # system/doc-only notes apply to any member.
                # The representative's own OBJ builds at the
                # shared tail below like a singleton's.
                object_name = unit_name + ".OBJ"
                start, end = segment_bounds[start_para]
                bodies = []
                member_symbols = []
                uses_names: List[str] = []
                for member in members:
                    _, member_symbol = code_units[member]
                    member_symbols.append(member_symbol)
                    member_extras = sorted(extra_publics[member])
                    member_entries = set(
                        unit_entries.get(member, {}).values())
                    member_true = f"TPD{member:04X}"
                    bodies.append("".join(
                        f"procedure {extra}"
                        f"{signature_text(member_true, extra)}; far;\n"
                        if extra in member_entries
                        else f"procedure {extra};\n"
                        for extra in member_extras))
                    for target in sorted(dependencies[member]):
                        target_name = demoted.get(target,
                                                  code_units[target][0])
                        if target_name != unit_name \
                                and target_name not in uses_names:
                            uses_names.append(target_name)
                member_notes = ""
                for member in members:
                    member_notes += _member_stock_note(
                        data, member, kinds, code_hits)
                unit_sources[unit_name + ".PAS"] = (
                    f"unit {unit_name};\n"
                    + member_notes
                    + "interface\n"
                    + "".join(f"procedure {sym};\n" for sym in member_symbols)
                    + "".join(bodies)
                    + "".join(f"{{$L TPD{member:04X}.OBJ}}\n"
                              for member in members)
                    + "implementation\n"
                    + ("uses " + ", ".join(uses_names) + ";\n"
                       if uses_names else "")
                    + "".join(f"procedure {sym}; external;\n"
                              for sym in member_symbols)
                    + "".join(
                        f"procedure {extra}"
                        f"{signature_text(f'TPD{member:04X}', extra)};"
                        f" external;\n"
                        for member in members
                        for extra in sorted(extra_publics[member]))
                    + _init_tail(members, inits, unit_entries, kinds,
                                 demoted, extra_publics, set(renamed_patch))
                    + "".join(
                        _audit_comment(partial_sources[member][0],
                                       *partial_sources[member][1:],
                                       parked_full=(
                                           member in parked_full
                                           or (member in partial_sources
                                               and partial_sources[member][1]
                                               == partial_sources[member][2])),
                                       reason=parked_reason.get(
                                           member, "absolute data view"))
                        for member in members
                        if member in partial_sources)
                )
            else:
                object_name = unit_name + ".OBJ"
                start, end = segment_bounds[start_para]
                extras = sorted(extra_publics[start_para])
                entry_names = set(unit_entries.get(start_para, {}).values())
                true_unit = demoted.get(start_para, unit_name)
                if start_para in renamed_patch:
                    # Same stock-interface rule as seg_sigs above:
                    # the interface header must declare what the
                    # bundle's call sites push (e.g. Crt1's
                    # TextColor(A: Byte)), or main-code conversions
                    # would not recompile against this unit.
                    true_unit = renamed_patch[start_para][0]
                declarations = "".join(
                    _extra_decl(start_para, true_unit, extra, "far",
                                extra in entry_names)
                    for extra in extras)
                external_declarations = "".join(
                    _extra_decl(start_para, true_unit, extra, "external",
                                True)
                    for extra in extras)
                stock_note = ""
                if kinds.get(start_para) in ("unit", "system"):
                    hits = identify_stock_unit(data, start_para)
                    if hits:
                        units = ", ".join(sorted({hit.unit for hit in hits}))
                        builds = ", ".join(sorted({hit.build for hit in hits}))
                        stock_note = f"{{ stock init match: {units} ({builds}) }}\n"
                    else:
                        hits_here = code_hits.get(start_para, [])
                        if hits_here:
                            by_unit: Dict[str, Set[str]] = {}
                            for hit in hits_here:
                                by_unit.setdefault(hit.unit.lower(),
                                                   (hit.unit, set()))[1].add(hit.build)
                            stock_note = ("{ stock code match: " + ", ".join(
                                f"{unit} ({', '.join(sorted(unit_builds))})"
                                for unit, unit_builds in sorted(
                                    by_unit.values())) + " }\n")
                data_decls = ""
                if var_carve is not None and not var_carve.legacy:
                    for _, _, owner in var_carve.segments:
                        if owner != start_para or owner in decoded_units:
                            continue
                        part = partial_sources.get(owner)
                        if part is not None:
                            data_decls = _interface_data_declarations(part[0])
                unit_sources[unit_name + ".PAS"] = (
                    f"unit {unit_name};\n"
                    + (f"{{ patch {renamed_patch[start_para][0]}."
                       f"{renamed_patch[start_para][1]} }}\n"
                       if start_para in renamed_patch else "")
                    + (f"{{ original paragraph {start_para:04X}h }}\n"
                       if start_para in renamed_patch else "")
                    + ("{ System unit segment: binary object kept "
                       "for linking, never decoded }\n"
                       if kinds.get(start_para) == "system" else "")
                    + (f"{{ documentation only: stdlib {demoted[start_para]} "
                       f"equivalent, never linked }}\n"
                       if start_para in demoted else "")
                    + stock_note
                    + "interface\n"
                    + (_uses_clause(code_units, dependencies[start_para],
                                    impl_partners.get(start_para, ()),
                                    interface=True, demoted=demoted)
                       if start_para in in_cycle else "")
                    + data_decls
                    + f"procedure {symbol};\n"
                    + declarations
                    + f"{{$L {object_name}}}\n"
                    "implementation\n"
                    + (_uses_clause(code_units, dependencies[start_para],
                                    impl_partners.get(start_para, ()),
                                    interface=False, demoted=demoted)
                       if start_para in in_cycle
                       else ("uses " + ", ".join(dict.fromkeys(
                           [demoted.get(target, code_units[target][0])
                            for target in sorted(dependencies[start_para])]
                           + ([low_unit_name]
                              if start_para in data_users else []))) + ";\n"
                             if dependencies[start_para]
                             or start_para in data_users else ""))
                    + f"procedure {symbol}; external;\n"
                    + external_declarations
                    + _init_tail([start_para], inits, unit_entries, kinds,
                                 demoted, extra_publics, set(renamed_patch))
                    + (_audit_comment(partial_sources[start_para][0],
                                      *partial_sources[start_para][1:],
                                      parked_full=(
                                          start_para in parked_full
                                          or (start_para in partial_sources
                                              and partial_sources[start_para][1]
                                              == partial_sources[start_para][2])),
                                      reason=parked_reason.get(
                                          start_para, "absolute data view"))
                       if start_para in partial_sources else "")
                )
            objects[object_name] = make_binary_object(
                mz.image[start:end], symbol,
                segment_relocations=segment_relocations[start_para],
                extra_publics=extra_publics[start_para] or None)

        host_name = None
        if var_carve is not None and var_carve.legacy:
            # The carve host stands: its block tiles the shared record.
            host_para = var_carve.segments[0][2]
            host_name = code_units[host_para][0]
        elif var_carve is None and decoded_units:
            host_para = next((para for para in decoded_units if para == 0x1BC4),
                             next(iter(decoded_units)))
            host_name = code_units[host_para][0]
        # OMF-backed units declare their externals bare (see the
        # wrapper texts): a caller sees no parameters there, so the
        # main's arity check (see _trivial_pre_sites) must not read
        # the audit copy's recovered slots for them. Source-emitted
        # units keep the real headers, as do unanimous-arity
        # publications (their parked declarations sharpen above, so
        # the main checks against the same words the calls push) and
        # hot cross-unit callees (decoded units render argument
        # calls against them, so their declarations sharpen in
        # _extra_decl and the main must fold the same arguments -
        # a zeroed entry would render a bare call the sharpened
        # declaration rejects).
        main_ifaces = {
            key: (entry[0], entry[1], entry[2], 0, ())
            if key[0] not in decoded_units and key not in published_unary
            and key not in hot_cross
            else entry
            for key, entry in recovered_ifaces.items()}
        main_votes: List[Tuple] = list(_carry_main[1]) \
            if _carry_main is not None else []
        main_order = _startup_uses_order(
            main_split, code_units, demoted, dependencies,
            impl_partners, system_seg)
        if progress is not None:
            if main_order is None:
                progress("link order: descending-paragraph heuristic")
            else:
                progress("link order: uses from startup init calls")
        main_source = reconstruct(data, name, code_units=code_units,
                                  far_names=far_names, progress=progress,
                                  uses_order=main_order,
                                  unit_entries=unit_entries,
                                  global_unit=host_name, demoted=demoted,
                                  sigs=seg_sigs,
                                  unit_ifaces=recovered_ifaces,
                                  bridge_ifaces=main_ifaces,
                                  refined_items=refined_items,
                                  var_carve=(var_carve.cut, var_carve.model_end,
                                             host_name)
                                  if var_carve is not None else None,
                                  record_layouts=record_layouts,
                                  string_caps=string_caps,
                                  table_layouts=table_layouts,
                                  pointer_layouts=pointer_layouts,
                                  low_tables=low_all
                                  if low_unit_source is not None else None,
                                  low_unit=low_unit_name,
                                  drop_padding=False,
                                  vote_sink=main_votes,
                                  span_cache=span_bag["main"],
                                  _reuse_main=_carry_main[0]
                                  if _carry_main is not None
                                  else None)
        if low_unit_source is not None:
            unit_sources[low_unit_name + ".PAS"] = low_unit_source
        unit_sources = {stem: _fold_long_headers(source)
                        for stem, source in unit_sources.items()}
        # ds:0050h/0052h base pad for a unit-declared record (the
        # main path pads its own var section the same way, see
        # reconstruct._visible_file_io): the original program
        # data starts at 0052h, but if no emitted source performs
        # a live Read/Write transfer TPC links the record at
        # 0050h and every cell lands 2 bytes low. The decision is
        # bundle-wide, so it lands here, after every source is
        # rendered: re-render the one owner whose block opens at
        # 0052h with the pad word declared, and keep the result
        # only when nothing but the pad line moved.
        if refined_items and min(off for _, off, _ in refined_items) == 0x52 \
                and not any(visible_file_io_text(text) for text in
                            list(unit_sources.values()) + [main_source]):
            owners = [para for para in decoded_units
                      if re.search(r"(?m)^  [A-Z]0052:",
                                    unit_sources.get(
                                        code_units[para][0] + ".PAS", ""))]
            if len(owners) == 1:
                para = owners[0]
                stem = code_units[para][0] + ".PAS"
                deps, ideps, prefix_parts, sys_cells, sys_lines = \
                    preps[para] if para in preps else _decode_prep(para)
                # The pad re-decode rents the main emission's span
                # outcomes: the pad only adds one declaration, so
                # spans outside it re-validate identically (see
                # _span_cache_snapshot) instead of re-converting.
                pad_cache_in = dict(decoded_units[para].span_cache)
                padded = reconstruct_linked_unit(
                    data, para, code_units[para][0], deps,
                    code_units, unit_entries, refined_items,
                    globals_host=None if prefix_parts is not None
                    else host_name,
                    name_prefix=_make_name_prefix(
                        prefix_parts[0], code_units, prefix_parts[1],
                        para) if prefix_parts is not None else None,
                    sigs=seg_sigs,
                    skip_vars=unit_skip_vars, interface_deps=ideps,
                    pointer_layouts=pointer_layouts,
                    string_caps=string_caps,
                    table_layouts=table_layouts,
                    record_layouts=record_layouts,
                    overlay_layouts=overlay_layouts,
                    file_offsets=file_offsets,
                    untyped_offsets=untyped_offsets,
                    buf_arrays=buf_arrays,
                    buf_pointers=buf_pointers,
                    cross_ifaces=recovered_ifaces,
                    fields_range=_fields_range(para),
                    dep_paras=frozenset(dependencies.get(para, ())),
                    low_unit=low_unit_name
                    if low_tables_by_para.get(para) else None,
                    extra_entries=source_extras(para) or None,
                    absolute_cells=sys_cells or None,
                    absolute_lines=sys_lines,
                    rtl_safe=para not in rtl_unsafe,
                    pad_base=True, slot_votes=slot_flip,
                    line_tables=para_line_tables.get(para),
                    span_cache=pad_cache_in or _span_direct(
                        ("pad", para,
                         None if prefix_parts is not None else host_name,
                         tuple(deps), tuple(ideps),
                         prefix_parts is not None)))
                _span_merge(("pad", para,
                             None if prefix_parts is not None
                             else host_name,
                             tuple(deps), tuple(ideps),
                             prefix_parts is not None), padded)
                if padded is not None:
                    new_text = _fold_long_headers(padded.source)
                    stripped = [ln for ln in new_text.splitlines()
                                if "P0050: Word;" not in ln]
                    if stripped == unit_sources[stem].splitlines():
                        decoded_units[para] = padded
                        unit_sources[stem] = new_text
                        if progress is not None:
                            progress("  var: ds:0050h pad in "
                                     + code_units[para][0])
        if _attempt == 0 and _carry_votes is None \
                and _carry_slot_votes is None and refined_items:
            # First attempt: decoded units' and the main's kind
            # votes re-carve firing cells and slots and render
            # once more (see _select_kind_votes). Audit-only
            # partials never vote (their rows land no
            # statements). One retry only: the second attempt
            # applies its votes and accepts the rest as BASM.
            cast_votes: List[Tuple] = list(main_votes)
            for emission in decoded_units.values():
                cast_votes.extend(emission.votes)
            firing, slot_firing = _select_kind_votes(
                cast_votes, refined_items,
                _merged_byte_weights(main_code, unit_code),
                signed_words, unsigned_words, merged)
            if firing or slot_firing:
                note("  var model: re-carving on "
                     + ", ".join(f"{off:04X}->{kind}"
                                 for off, kind in sorted(firing.items()))
                     + "".join(f" {seg:04X}:{tgt:04X}+{soff}"
                               f"->{kind}"
                               for (seg, tgt, soff), kind
                               in sorted(slot_firing.items())))
                # Retry in place over the warm span cache: the
                # front above is untouched, so only the
                # back-mutated front state restores (see the
                # snapshots); every other name the back
                # re-derives per attempt.
                decoded_units.clear()
                hot_cross.clear()
                parked_full.clear()
                recovered_ifaces.clear()
                low_tables_by_para.clear()
                parked_reason.clear()
                parked_reason.update(_snap_parked_reason)
                partial_sources.clear()
                partial_sources.update(_snap_partial_sources)
                dependencies.clear()
                dependencies.update({k: set(v)
                                     for k, v in
                                     _snap_dependencies.items()})
                extra_publics.clear()
                extra_publics.update({k: dict(v)
                                      for k, v in
                                      _snap_extra_publics.items()})
                impl_partners.clear()
                impl_partners.update({k: set(v)
                                      for k, v in
                                      _snap_impl_partners.items()})
                segment_relocations.clear()
                segment_relocations.update(
                    {k: dict(v)
                     for k, v in _snap_segment_relocs.items()})
                host_name, host_para = _snap_host
                system_range = _snap_system_range
                low_unit_source = None
                _votes_now, _slot_votes_now = firing, slot_firing
                continue
        break
    aliases, main_source = _alias_unit_base_publics(
        unit_sources, main_source, decoded_units, unit_entries,
        code_units, segment_relocations, allow_rewrite=True)
    unit_sources, main_source, reordered = _fix_link_order(
        unit_sources, main_source, code_units, demoted)
    if progress is not None and (reordered or aliases):
        progress("link order: uses reordered to the original "
                 "paragraphs" if reordered else
                 "link order: aliasing unit base publics")
        for paragraph, old_name, new_name in aliases:
            progress(f"  link order: "
                     f"{code_units[paragraph][0]}.{old_name} "
                     f"-> {new_name}")
    files: Dict[str, Union[str, bytes]] = {
        **unit_sources,
        main_program_file(name): main_source,
        **objects,
    }
    for paragraph, blob in provided_tpus.items():
        files[code_units[paragraph][0] + ".TPU"] = blob
    # System-kind units referenced from linked OBJs' OMF externals
    # can never demote (verbatim bytes no conversion spells away):
    # pin their names for the demand pass below. Demoted OBJs
    # never link, a source-emitted unit's original relocation words
    # are documentation (its converted statements resolve against
    # the implicit unit), a provided unit links from its TPU
    # (spliced into the library, whose System externals resolve
    # inside it), and a system segment's own relocations
    # are internal far calls (the stock System calls itself), so
    # only other linked segments' references pin it.
    owner_of: Dict[str, int] = {}
    for para, (_, symbol) in code_units.items():
        owner_of.setdefault(symbol, para)
        for public in extra_publics.get(para, ()):
            owner_of.setdefault(public, para)
    pinned: Set[str] = set()
    for para, relocs in segment_relocations.items():
        if para in demoted or para in decoded_units \
                or para in provided_tpus:
            continue
        for symbol in relocs.values():
            if symbol is None:
                continue
            owner = owner_of.get(symbol)
            if owner is not None and owner != para \
                    and kinds.get(owner) == "system":
                pinned.add(code_units[owner][0])
    files = _demote_unreferenced_system(files, code_units, kinds,
                                         extra_publics, pinned,
                                         try_system_alias, no_alias)
    if refined_items and not partial_sources:
        blocks: List[List[Tuple[str, int, int]]] = []
        if var_carve is not None:
            cut = var_carve.cut
            main_items = [item for item in refined_items
                          if item[1] < cut]
            end = max((item[1] + item[2] for item in main_items),
                      default=0x50)
            if end < cut:
                main_items.append(("filler", end, cut - end))
            if main_items:
                blocks.append(main_items)
            for lo, hi, _ in var_carve.segments:
                block = [item for item in refined_items
                         if lo <= item[1]
                         and item[1] + item[2] <= hi]
                if block:
                    blocks.append(block)
        else:
            blocks.append(list(refined_items))
        files = drop_padding_from_sources(files, blocks)
    if progress is not None:
        kind_names = sorted({kinds.get(para, "?") for para in segment_bounds})
        progress(f"bundle: {len(code_units)} units "
                 f"({', '.join(kind_names)}), {len(files)} files")
    if tpu_dir is not None:
        from .tpunames import apply_tpu_names
        swaps_out = []
        pre = next(iter(_rename_maps.values())) \
            if _rename_maps else None
        files, renamed = apply_tpu_names(
            files, code_units, mz.image, mz.reloc_linear(),
            segment_bounds, tpu_dir, progress=progress,
            _swaps_out=swaps_out, _pre_renamed=pre)
        if renamed and census is not None:
            for old, new in renamed.items():
                if old in census:
                    census[new] = census.pop(old)
        if _rename_maps is None and swaps_out and para_line_tables:
            # Second pass with TPU names known: relay meters the
            # final spellings (the sequential TPU flow relays finals
            # natively), so both flows align. Spans never see the
            # map (it only retitles relayed lines), hence the span
            # cache carries over; the harvest re-runs pure.
            ident = {old: new for old, new in swaps_out
                     if re.fullmatch(r"[GBP][0-9A-F]{4}", old)}
            if ident:
                return reconstruct_bundle(
                    data, name, far_names=far_names, progress=progress,
                    patch_dirs=patch_dirs, census=census,
                    _no_carve=_no_carve,
                    _carry_partial=partial_sources,
                    _carry_parked_reason=parked_reason,
                    _carry_votes=_carry_votes,
                    _carry_slot_votes=_carry_slot_votes,
                    _carry_span_cache=span_bag,
                    rtl_unsafe=rtl_unsafe, tpu_dir=tpu_dir,
                    try_system_alias=try_system_alias,
                    no_alias=no_alias,
                    _rename_maps={para: ident
                                  for para in para_line_tables},
                    _carry_main=(main_source, list(main_votes))
                    if isinstance(main_source, str) else None)
    return files


_UNIT_PAS = re.compile(r"TPD([0-9A-F]{4})\.PAS$")


# NOTE: _kept_alias_units stays Python: the scan is already C-speed
# memmem in both paths, the twin only adds per-item overhead
# (bench proj-kept, info only).
def _kept_alias_units(files: Dict[str, Union[str, bytes]]) -> Set[str]:
    """Unit names currently linked as System aliases."""
    return {fn[:-4] for fn, content in files.items()
            if fn.endswith(".PAS") and isinstance(content, str)
            and _SYSTEM_ALIAS_NOTE in content}


# NOTE: _red_alias_units stays Python: noisy parity (bench
# proj-red, info only).
def _red_alias_units(files: Dict[str, Union[str, bytes]],
                     rows) -> Set[str]:
    """Alias units whose linked row the ledger disproves.

    An alias keeps only its row green with matching sizes;
    anything else (diffs, size drift, missing row) reverts
    to the full extracted object.
    """
    by_name = {row.filename: row for row in rows}
    red = set()
    for unit in _kept_alias_units(files):
        row = by_name.get(unit + ".PAS")
        if row is None or row.content_diffs \
                or row.orig_size != row.linked_size:
            red.add(unit)
    return red


# NOTE: _plan_demotion stays Python: the twin loses to the
# per-row getattr tax (bench proj-plan, info only).
def _plan_demotion(rows, rtl_unsafe: FrozenSet[int],
                   main_file: Optional[str] = None
                   ) -> Tuple[Set[int], List[str]]:
    """(newly unsafe paras, escalations) for one linked ledger.

    A same-size diffing unit demotes its helper-fingerprint
    rows (rtl_safe=False re-renders them BASM). Main mismatches, minted
    TPU differences, unit size deltas, and differences in demoted units
    are reported rather than demoted again.
    """
    demote: Set[int] = set()
    escalated: List[str] = []
    for row in rows:
        diffs = row.content_diffs or 0
        if not diffs:
            continue
        if main_file is not None and row.filename == main_file:
            escalated.append(f"{row.filename}: {diffs} main diffs")
            continue
        if row.orig_size != row.linked_size:
            escalated.append(f"{row.filename}: size "
                             f"{row.orig_size}/{row.linked_size}")
            continue
        match = _UNIT_PAS.match(row.filename)
        if match is None:
            escalated.append(f"{row.filename}: {diffs} diffs "
                             f"(no row demote)")
            continue
        para = int(match.group(1), 16)
        if para in rtl_unsafe:
            escalated.append(f"{row.filename}: {diffs} diffs "
                             f"while demoted")
        else:
            demote.add(para)
    return demote, escalated


def build_verified_bundle(data: bytes, name: str = "PROG.EXE",
                          far_names=None,
                          progress: Optional[Callable[[str], None]] = None,
                          patch_dirs=None,
                          tpu_dir=None,
                          census: Optional[Dict[str, Tuple[int, int,
                                                           Optional[str]]]] = None,
                          max_rounds: int = 8):
    """Reconstruct and verify a project bundle against its linked image."""
    if _enabled() and type(name) is str and type(max_rounds) is int \
            and -(1 << 63) <= max_rounds < (1 << 63):
        return _rust.build_verified_bundle(
            data, name, far_names, progress, patch_dirs, tpu_dir, census, max_rounds)
    return _build_verified_bundle_py(
        data, name, far_names, progress, patch_dirs, tpu_dir, census, max_rounds)


def _build_verified_bundle_py(data, name, far_names, progress, patch_dirs,
                              tpu_dir, census, max_rounds):
    """Reconstruct, link, and demote misbound helper rows to 0 diffs.

    A recovered System layout is tried on the first round and selected
    only if it reproduces the entire EXE. Otherwise each round
    reconstructs (units in `rtl_unsafe` render
    helper rows BASM), links, and demotes newly diffing
    same-size units; escalations (main, TPU, size delta,
    still-diffing-while-demoted) stop the loop with a
    report instead. Without a toolchain the single
    unverified round stands as today. Returns the
    link_ledger_with_image 5-tuple plus a report dict
    (verified, rounds, rtl_unsafe paras, escalated notes).
    Deterministic: same inputs demote the same paras.
    """
    from .emu import compiler_dir, dosbox_cmd
    from .ledger import (SYSTEM_LINK_FILE, SYSTEM_LINK_NOTE, _link_version,
                         link_ledger_with_image)
    from .system_layout import recovered_bundle, stock_coverage
    unsafe: Set[int] = set()
    escalated: List[str] = []
    no_alias: Set[str] = set()
    rows = version = note = files = exe = None
    for turn in range(max_rounds):
        first = turn == 0
        if progress is not None and not first:
            # Later rounds re-run the whole bundle plus link
            # silently (phase spam stays off), but the round
            # itself must stay visible: silent multi-minute
            # re-runs are undebuggable.
            progress(f"verify: round {turn + 1}/{max_rounds}")
        files = reconstruct_bundle(
            data, name, far_names=far_names,
            progress=progress if first else None,
            patch_dirs=patch_dirs, census=census,
            rtl_unsafe=frozenset(unsafe), tpu_dir=tpu_dir,
            try_system_alias=True, no_alias=frozenset(no_alias))
        aliases = _kept_alias_units(files)
        if first and len(aliases) == 1 and dosbox_cmd() is not None:
            version = _link_version(data)
            compiler = compiler_dir(version) if version else None
            if compiler is not None:
                try:
                    library = (compiler / "TURBO.TPL").read_bytes()
                    candidate = recovered_bundle(
                        data, files, main_program_file(name), next(iter(aliases)),
                        library)
                except (OSError, ValueError):
                    candidate = None
                if candidate is not None:
                    if progress is not None:
                        progress("verify: rebuilding the implicit System layout")
                    trial = link_ledger_with_image(data, candidate)
                    if trial[4] == data:
                        stock_candidate = dict(candidate)
                        del stock_candidate["SYSTEM.TPU"]
                        _, _, _, _, stock_exe = link_ledger_with_image(
                            data, stock_candidate)
                        coverage = None
                        if stock_exe is not None:
                            _, _, stock_para, _, _ = analyse(stock_exe)
                            if stock_para is not None:
                                alias = next(iter(aliases))
                                coverage = stock_coverage(
                                    data, stock_exe, int(alias[3:], 16),
                                    stock_para, library)
                        if coverage is not None:
                            output = trial[3]
                            coverage_note = (
                                "{ Stock System coverage: "
                                f"{coverage['kept']}/{coverage['required']} blocks }}")
                            output[SYSTEM_LINK_FILE] = output[SYSTEM_LINK_FILE].replace(
                                SYSTEM_LINK_NOTE,
                                SYSTEM_LINK_NOTE + "\n" + coverage_note, 1)
                        return (*trial, {"verified": True, "rounds": 1,
                                         "rtl_unsafe": [], "escalated": [],
                                         "aliases": [SYSTEM_LINK_FILE[:-4]],
                                         "alias_reverted": [],
                                         "stock_system": coverage})
        rows, version, note, files, exe = link_ledger_with_image(
            data, files, progress=progress if first else None)
        if rows is None or exe is None:
            return (rows, version, note, files, exe,
                    {"verified": False, "rounds": turn + 1,
                     "rtl_unsafe": sorted(unsafe),
                     "escalated": [note or "no link"],
                     "aliases": [], "alias_reverted": sorted(no_alias)})
        for red_round in range(3):
            red = _red_alias_units(files, rows)
            if not red:
                break
            no_alias |= red
            if progress is not None:
                progress(f"verify: red-alias rebuild "
                         f"{red_round + 1} ({len(red)} units)")
            files = reconstruct_bundle(
                data, name, far_names=far_names,
                progress=None, patch_dirs=patch_dirs, census=census,
                rtl_unsafe=frozenset(unsafe), tpu_dir=tpu_dir,
                try_system_alias=True, no_alias=frozenset(no_alias))
            rows, version, note, files, exe = link_ledger_with_image(
                data, files)
            if rows is None or exe is None:
                return (rows, version, note, files, exe,
                        {"verified": False, "rounds": turn + 1,
                         "rtl_unsafe": sorted(unsafe),
                         "escalated": [note or "no link"],
                         "aliases": [],
                         "alias_reverted": sorted(no_alias)})
        new, esc = _plan_demotion(rows, frozenset(unsafe),
                                  main_program_file(name))
        for item in esc:
            if item not in escalated:
                escalated.append(item)
        if not new and not esc:
            return (rows, version, note, files, exe,
                    {"verified": True, "rounds": turn + 1,
                     "rtl_unsafe": sorted(unsafe), "escalated": [],
                     "aliases": sorted(_kept_alias_units(files)),
                     "alias_reverted": sorted(no_alias)})
        if not new:
            return (rows, version, note, files, exe,
                    {"verified": False, "rounds": turn + 1,
                     "rtl_unsafe": sorted(unsafe),
                     "escalated": escalated,
                     "aliases": sorted(_kept_alias_units(files)),
                     "alias_reverted": sorted(no_alias)})
        unsafe |= new
    return (rows, version, note, files, exe,
            {"verified": False, "rounds": max_rounds,
             "rtl_unsafe": sorted(unsafe),
             "escalated": escalated + ["max rounds reached"],
             "aliases": sorted(_kept_alias_units(files or {})),
             "alias_reverted": sorted(no_alias)})
