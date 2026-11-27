"""Per-file byte-perfection ledger: original vs linked code segments.

Each bundle file that contributes a code segment gets one row:
the original segment size before decompilation, the linked
segment size after compilation, the linked paragraph (start
offset after linking), the content-differing byte count with
relocation-site words masked on both sides (those legitimately
move with the link), and the relocation counts either side.
Linked CODE segments with no original counterpart (the implicit
System next to a demoted stub) get rows with no original size
and no reloc tally - there is nothing to compare against.
Data-only units pair their zero-length MAP segment the same
way, reporting linked size 0 at its paragraph.
Doc-only stubs (`_TPDxxxx`) report their real counterpart
through the `stdlib ... equivalent` note, exactly as the
bundle gate resolves it; the System stub pairs with nothing
(the toolchain supplies that unit implicitly).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple, Union

from ._accel import _enabled, _rust
from .mapfile import LinkMap
from .mz import parse_mz

#: Bundle unit files: TPDxxxx.PAS or _TPDxxxx.PAS.
_UNIT_FILE = re.compile(r"^_?TPD([0-9A-F]{4})\.PAS$")
#: Program declaration line (units declare `unit X;` instead).
_PROGRAM_DECL = re.compile(r"^\s*program\s+\w+\s*;", re.M)
#: Original-paragraph comment on renamed units (a stock-named unit
#: keeps no paragraph in its name, unlike a TPDxxxx.PAS unit).
_ORIGIN_PARAGRAPH = re.compile(r"\{\s*original paragraph ([0-9A-F]{4})h\s*\}")


def is_program(contents: str) -> bool:
    """Whether PAS text declares a program (not a unit)."""
    return _PROGRAM_DECL.search(contents) is not None


def origin_paragraph(contents: str) -> Optional[int]:
    """Segment paragraph from an `{ original paragraph XXXXh }` note."""
    match = _ORIGIN_PARAGRAPH.search(contents)
    if not match:
        return None
    try:
        return int(match.group(1), 16)
    except ValueError:
        return None
#: Doc-only note naming a standard-library equivalent (Crt path).
_STDLIB_EQUIV = re.compile(r"documentation only: stdlib (\w+) equivalent")
#: Doc-only note for the System unit (the system kind's only member).
_SYSTEM_EQUIV = "documentation only: System unit equivalent"
#: Provenance note atop units named from a provided TPU (see tpunames).
_TPU_SYMBOLS_NOTE = re.compile(r"\{\s*TPU symbols from (\S+)\s*\}")
#: Linked System-kind note: kept verbatim, never decoded.
_SYSTEM_KEPT = ("System unit segment: binary object "
               "kept for linking, never decoded")
#: Linked System-kind note: symbol-only alias, stock provides bytes.
_SYSTEM_ALIAS = ("System unit segment: symbol-only alias, "
                 "stock System provides the bytes")
SYSTEM_LINK_FILE = "SYSLINK.PAS"
SYSTEM_LINK_NOTE = "{ Symbol-only link to the recovered SYSTEM.TPU layout }"
SYSTEM_LAYOUT_MARKER = "[TPU: recovered System layout]"
_SYSTEM_COVERAGE = re.compile(r"\{ Stock System coverage: (\d+/\d+) blocks \}")
#: Stock match notes on linked stubs (init match names one unit;
#: code match lists `UNIT (builds)` groups).
_STOCK_INIT_MATCH = re.compile(r"\{ stock init match: ([A-Za-z0-9_, ]+) \(")
_STOCK_CODE_NOTE = re.compile(r"\{ stock code match: ([^\n]+?) \}")
_STOCK_CODE_UNIT = re.compile(r"([A-Za-z_]\w*) \([^()]*\)")
#: Interface/implementation procedure declarations.
_PROC_DECL = re.compile(r"^\s*procedure\s+(\w+)\s*[;(]", re.M)
#: Anonymous P-numbered entries (plus unit-suffixed renames).
_ANON_ENTRY = re.compile(r"^P[0-9A-F]{4}(?:_U[0-9A-F]{4})?$")
#: Segment-base publics are structural, not entries.
_SEGMENT_SYMBOL = re.compile(r"^TPDR[0-9A-F]{4}$")


#: Patch tag on renamed patched units: `{ patch Crt.1 }`.
_PATCH_TAG = re.compile(r"\{\s*patch\s+([A-Za-z_]\w*)\.(\d+)\s*\}")

#: Init-entry marker on verbatim wrappers: the named public is
#: the unit's traced init body; the compiled TPU's entry 0 is
#: repointed at it for the main-only relink (see
#: project._init_tail and tpu.repoint_init).
_INIT_ENTRY_TAG = re.compile(r"\{\s*tpdecomp init-entry:\s*([A-Za-z_]\w*)\s*\}")


def tpu_shadowed(filename: str, bundle) -> bool:
    """Whether a PAS is a TPU-shadowed side artifact.

    `_Stem.PAS` alongside `Stem.TPU` documents the minted
    unit (see project.apply_minted_tpus) but never links. The
    recovered System wrapper links as a symbol only. Both leave
    the ledger and table comparison to the TPU row.
    """
    if filename == SYSTEM_LINK_FILE:
        return bool(system_link_text(bundle))
    if not filename.endswith(".PAS") or not filename.startswith("_"):
        return False
    stem = filename[1:-4].lower()
    return any(fn[:-4].lower() == stem and fn.endswith(".TPU")
               for fn in bundle)


def system_link_text(bundle) -> str:
    """The zero-code wrapper that documents the recovered System TPU."""
    if type(bundle) is dict and _enabled() and hasattr(_rust, "system_link_text"):
        return _rust.system_link_text(bundle)
    return _system_link_text_py(bundle)


def _system_link_text_py(bundle) -> str:
    text = bundle.get(SYSTEM_LINK_FILE)
    if isinstance(bundle.get("SYSTEM.TPU"), bytes) \
            and isinstance(text, str) and SYSTEM_LINK_NOTE in text:
        return text
    return ""


def system_layout_marker(bundle) -> str:
    """Display the control link's coverage in the System row comment."""
    if type(bundle) is dict and _enabled() and hasattr(_rust, "system_layout_marker"):
        return _rust.system_layout_marker(bundle)
    return _system_layout_marker_py(bundle)


def _system_layout_marker_py(bundle) -> str:
    coverage = _SYSTEM_COVERAGE.search(_system_link_text_py(bundle))
    if coverage is None:
        return SYSTEM_LAYOUT_MARKER
    return f"[TPU req due to {coverage[1]} blocks used]"


def tpu_side_text(bundle, stem: str) -> str:
    """Audit text behind a minted unit TPU (patch tag, origin note).

    The underscore side artifact carries both; a same-stem
    PAS is the pre-rename fallback. Anything else is "".
    """
    if stem.lower() == "system":
        text = system_link_text(bundle)
        if text:
            return text
    for candidate in ("_" + stem + ".PAS", stem + ".PAS"):
        text = bundle.get(candidate, "")
        if isinstance(text, str) and text:
            return text
    return ""


def patch_tag_name(contents: str) -> Optional[str]:
    """`Base.N` from a `{ patch Base.N }` tag, else None."""
    match = _PATCH_TAG.search(contents)
    if not match:
        return None
    return f"{match.group(1)}.{match.group(2)}"


def stock_evidence_units(contents: str) -> List[str]:
    """Stock unit names claimed by match notes, deterministic order.

    Init and code notes list alphabetically; case-insensitive
    duplicates (`Dos` vs `DOS`) keep first spelling.
    """
    seen: Dict[str, str] = {}
    for match in _STOCK_INIT_MATCH.finditer(contents):
        for part in match.group(1).split(","):
            name = part.strip()
            if name:
                seen.setdefault(name.lower(), name)
    for span in _STOCK_CODE_NOTE.finditer(contents):
        for name in _STOCK_CODE_UNIT.findall(span.group(1)):
            seen.setdefault(name.lower(), name)
    return [seen[key] for key in sorted(seen)]


def unit_stock_marker(contents: str) -> str:
    """Grading marker for a linked unit stub's stock resemblance.

    A `{ patch Base.N }` tag demotes to the renamed patched
    unit and renders first. Otherwise `!!` names a clearly
    identified unit that cannot demote: System-kind stubs
    (demand keeps them linked) or stubs whose every entry
    already carries a stock name (only unrepointable
    references block them). `??` names partial evidence - an
    init or code match with anonymous entries left, like a
    patched Crt. No evidence renders plain.
    """
    tag = _PATCH_TAG.search(contents)
    if tag:
        return f"[PAS+OBJ == {tag.group(1)}.{tag.group(2)} patch]"
    if _SYSTEM_ALIAS in contents:
        return "[PAS+OBJ: System link references]"
    if _SYSTEM_KEPT in contents:
        return "[PAS+OBJ !! System equiv]"
    units = stock_evidence_units(contents)
    if len(units) != 1:
        if not units:
            return "[PAS+OBJ]"
        return "[PAS+OBJ ?? " + "/".join(units) + " equiv]"
    declared = {name for name in _PROC_DECL.findall(contents)
                if not _SEGMENT_SYMBOL.match(name)}
    if declared and all(not _ANON_ENTRY.match(name) for name in declared):
        return f"[PAS+OBJ !! {units[0]} equiv]"
    return f"[PAS+OBJ ?? {units[0]} equiv]"


def doc_only_name(contents: str) -> Optional[str]:
    """Real unit name behind a doc-only stub note, else None."""
    if _SYSTEM_EQUIV in contents:
        return "System"
    match = _STDLIB_EQUIV.search(contents)
    return match.group(1) if match else None


def tpu_symbols_source(contents: str) -> Optional[str]:
    """Provided TPU file behind a unit's names, else None."""
    match = _TPU_SYMBOLS_NOTE.search(contents)
    return match.group(1) if match else None


def stdlib_shim(contents: str) -> Optional[Tuple[str, bool]]:
    """(library, demoted) for a standard-library equivalence stub.

    A shim documents a stock unit instead of contributing code.
    Demoted shims carry the `documentation only: ...` header and
    never link (underscore files, excluded from the link);
    linked shims keep the binary-object header plus a stock
    equivalence marker. Patched renamed units (Crt1) are real
    units, not shims, and return None.
    """
    name = doc_only_name(contents)
    if name is not None:
        return name, True
    if _SYSTEM_KEPT in contents or _SYSTEM_ALIAS in contents:
        return "System", False
    if unit_stock_marker(contents).endswith(" equiv]"):
        units = stock_evidence_units(contents)
        return (units[0] if units else "?"), False
    return None


@dataclass(frozen=True)
class LedgerRow:
    filename: str               # bundle file the row reports on
    orig_size: Optional[int]    # original segment size, None when link-only
    linked_size: Optional[int]  # linked segment size, None when unlinked
    linked_para: Optional[int]  # linked paragraph, None when unlinked
    content_diffs: Optional[int]  # reloc-masked differing bytes
    orig_relocs: Optional[int]  # relocation sites held, original
    new_relocs: Optional[int]   # relocation sites held, rebuilt


#: The kept dataclass under its fallback name (the class keeps
#: its `LedgerRow` name, so reprs never change).
_LedgerRow_py = LedgerRow

#: Uniform row type: the Rust twin when the extension has it
#: (both paths construct the same class, so rows always
#: compare), else the kept dataclass.
LedgerRow = _rust.LedgerRow \
    if _rust is not None and hasattr(_rust, "LedgerRow") \
    else _LedgerRow_py


def masked_diffs(orig: bytes, orig_sites: List[int],
                 new: bytes, new_sites: List[int]) -> int:
    """Reloc-masked differing byte count over two segment images.

    Two bytes at every relocation site on either side never
    compare (segment words legitimately move with the link);
    bytes past the shorter image all count.
    """
    skip = set()
    for site in orig_sites:
        skip.update((site, site + 1))
    for site in new_sites:
        skip.update((site, site + 1))
    common = min(len(orig), len(new))
    diffs = sum(1 for pos in range(common)
                if pos not in skip and orig[pos] != new[pos])
    return diffs + abs(len(orig) - len(new))


def _sites(relocs: List[Tuple[int, int]], base: int, size: int) -> List[int]:
    """Segment-relative relocation-site offsets held by one segment."""
    out = []
    for holder, offset in relocs:
        site = holder * 16 + offset - base
        if 0 <= site < size:
            out.append(site)
    return out


def build_ledger(data: bytes, bundle: Dict[str, Union[str, bytes]],
                 exe: bytes, link_map: LinkMap) -> List[LedgerRow]:
    """Routes to Rust unless disabled; see `_build_ledger_py`."""
    if _enabled():
        return list(_rust.build_ledger(data, bundle, exe, link_map))
    return build_ledger_py(data, bundle, exe, link_map)


def build_ledger_py(data: bytes, bundle: Dict[str, Union[str, bytes]],
                    exe: bytes, link_map: LinkMap) -> List[LedgerRow]:
    """One row per bundle file plus link-only CODE segments.

    Pairing is by link name, case-insensitively: bundle unit
    names, doc-only real names from the stub note, and the main
    program file stem against the MAP's CODE segment names.
    A minted unit TPU (e.g. Crt1.TPU) carries the row for its
    segment - origin paragraph and patch tag read off its
    side-artifact wrapper - while the underscore PAS beside
    it is skipped like .OBJ files (audit only, never a row).
    A linked segment claimed by a TPU-named PAS unit lists a
    second TPU-named row with the same comparison (the TPU
    row the table paints cyan).
    """
    orig_mz = parse_mz(data)
    new_mz = parse_mz(exe)
    orig_ranges = {start: end for start, end in
                   orig_mz.relocation_segment_ranges()}
    new_ranges = {start: end for start, end in
                  new_mz.relocation_segment_ranges()}
    by_name = {}
    for para, segname in link_map.segments.items():
        by_name.setdefault(segname.lower(), para)
    for name, para in link_map.empty.items():
        by_name.setdefault(name, para)
    rows: List[LedgerRow] = []
    seen_link = set()
    claims: Dict[int, Tuple[int, str]] = {}

    def paired_row(orig_para: int, link_para: int, filename: str) -> LedgerRow:
        """Full segment comparison; both paragraphs are valid."""
        orig_base = orig_para * 16
        orig_size = (orig_ranges[orig_para] - orig_para) * 16
        orig_image = orig_mz.image[orig_base:orig_base + orig_size]
        held = _sites(orig_mz.relocs, orig_base, orig_size)
        new_base = link_para * 16
        new_size = (new_ranges[link_para] - link_para) * 16
        new_image = new_mz.image[new_base:new_base + new_size]
        fresh = _sites(new_mz.relocs, new_base, new_size)
        return LedgerRow(filename, orig_size, new_size, link_para,
                         masked_diffs(bytes(orig_image), held,
                                      bytes(new_image), fresh),
                         len(held), len(fresh))

    def pair(orig_para: Optional[int], link_para: Optional[int],
             filename: str) -> None:
        if orig_para is None or orig_para not in orig_ranges:
            # A link-only segment has no original side: its
            # relocation count compares against nothing, so the
            # row carries no reloc tally (see _bundle_table).
            # A zero-length MAP pairing (a data-only unit)
            # still reports its linked size of 0.
            stem = filename[:-4].lower() if "." in filename \
                else filename.lower()
            size = 0 if link_para is not None \
                and link_map.empty.get(stem) == link_para else None
            rows.append(LedgerRow(filename, None, size, link_para, None,
                                  None, None))
            return
        held = _sites(orig_mz.relocs, orig_para * 16,
                      (orig_ranges[orig_para] - orig_para) * 16)
        if link_para is None or link_para not in new_ranges:
            rows.append(LedgerRow(
                filename, (orig_ranges[orig_para] - orig_para) * 16,
                None, None, None, len(held), 0))
            return
        seen_link.add(link_para)
        claims[link_para] = (orig_para, filename)
        rows.append(paired_row(orig_para, link_para, filename))

    main_file = next((fn for fn in bundle
                      if fn.endswith(".PAS")
                      and isinstance(bundle[fn], str)
                      and is_program(bundle[fn])), None)
    mains = ([main_file] if main_file is not None else [])
    for filename in mains:
        stem = filename[:-4]
        match = by_name.get(stem.lower())
        pair(orig_mz.cs, match, filename)
    for filename in sorted(fn for fn in bundle if _UNIT_FILE.match(fn)):
        para = int(_UNIT_FILE.match(filename).group(1), 16)  # type: ignore[union-attr]
        if filename.startswith("_"):
            contents = bundle[filename]
            text = contents if isinstance(contents, str) else ""
            match = doc_only_name(text)
            if match == "System":
                # The toolchain supplies System implicitly in
                # every build. The demoted stub never reaches
                # the linker, so its row keeps the original
                # segment but no linked side; the implicit
                # System keeps its own link-only row (with no
                # reloc tally - there is nothing to compare).
                link = None
            else:
                link = by_name.get(match.lower()) if match else None
            pair(para if para in orig_ranges else None, link, filename)
        else:
            match = by_name.get(filename[:-4].lower())
            pair(para if para in orig_ranges else None, match, filename)
    for filename in sorted(fn for fn in bundle
                           if fn.endswith(".PAS")
                           and not _UNIT_FILE.match(fn)
                           and not (isinstance(bundle[fn], str)
                                    and is_program(bundle[fn]))):
        if tpu_shadowed(filename, bundle):
            # TPU-shadowed side artifact (see apply_minted_tpus):
            # the TPU row below carries the comparison.
            continue
        # Renamed linked units (Crt1.PAS): no paragraph in the
        # name, so the `{ original paragraph XXXXh }` note pairs
        # the original segment.
        contents = bundle[filename]
        text = contents if isinstance(contents, str) else ""
        para = origin_paragraph(text)
        match = by_name.get(filename[:-4].lower())
        pair(para if para in orig_ranges else None, match, filename)
    for filename in sorted(fn for fn in bundle
                           if fn.endswith(".TPU")
                           and not fn.startswith("_")
                           and isinstance(bundle[fn], bytes)):
        # Minted linked units (Crt1.TPU): the file stem names
        # the MAP segment; origin paragraph and patch tag live
        # on the side-artifact wrapper beside it. A
        # TPDxxxx-stemmed TPU (an init-repointed verbatim
        # unit) carries its paragraph in the stem itself.
        stem = filename[:-4]
        para = origin_paragraph(tpu_side_text(bundle, stem))
        if para is None:
            unit_match = _UNIT_FILE.match(stem + ".PAS")
            if unit_match:
                para = int(unit_match.group(1), 16)
        match = by_name.get(stem.lower())
        pair(para if para in orig_ranges else None, match, filename)
    for para in sorted(set(by_name.values())):
        if para not in new_ranges:
            continue
        if para not in seen_link:
            size = (new_ranges[para] - para) * 16
            rows.append(LedgerRow(link_map.segments[para], None, size,
                                  para, None, None, None))
            continue
        orig_para, claimer = claims[para]
        text = bundle.get(claimer, "")
        if claimer.endswith(".PAS") and isinstance(text, str) \
                and tpu_symbols_source(text) is not None:
            rows.append(paired_row(orig_para, para, claimer[:-4] + ".TPU"))
    return rows


#: Toolchains to try, best first (latest patch grade first,
#: plain 7.0 as fallback). `tpdecomp.ini` `[compiler] toolchains`
#: replaces this through `set_toolchains`.
DEFAULT_TOOLCHAINS = ("7.01", "7.0")
_TOOLCHAINS = DEFAULT_TOOLCHAINS


def set_toolchains(toolchains: Tuple[str, ...]) -> None:
    """Set the ledger's toolchain preference (config `[compiler]`)."""
    global _TOOLCHAINS
    _TOOLCHAINS = tuple(toolchains)


def _link_sources(bundle: Dict[str, Union[str, bytes]]
                ) -> Dict[str, str]:
    """Unit PAS sources for the link, minus TPU-backed units.

    A stem with a prebuilt TPU in the bundle (minted patched
    units, e.g. Crt1) compiles from the TPU: its PAS stays in
    the bundle as documentation and ledger pairing, but never
    reaches TPC, so no timestamp race decides the build. The
    same holds for underscore side artifacts (`_Stem.PAS`
    beside `Stem.TPU`, see project.apply_minted_tpus). The
    main program never has a TPU (programs link to EXE).
    """
    backed = {fn[:-4].lower() for fn in bundle if fn.endswith(".TPU")}
    return {fn[:-4]: contents for fn, contents in bundle.items()
            if fn.endswith(".PAS") and isinstance(contents, str)
            and fn[:-4].lower().lstrip("_") not in backed}


def link_ledger(data: bytes, bundle: Dict[str, Union[str, bytes]]
                ) -> Tuple[Optional[List[LedgerRow]], Optional[str],
                           Optional[str], Dict[str, Union[str, bytes]]]:
    """Compile the bundle and compare its linked segments.

    Returns (rows, toolchain version, skip reason, files): the
    per-file segment rows on success, else None rows with the
    reason no link happened (no toolchain, no DOSBox, TPC
    errors); `files` is the bundle with minted patched-unit
    TPUs applied (wrappers underscored - see
    project.apply_minted_tpus), identical to the input when
    nothing minted. Rows are built from the applied files, so
    the ledger uses the TPU once it enters. Never raises for
    link problems. See link_ledger_with_image for the linked
    EXE bytes.
    """
    rows, version, note, files, _ = link_ledger_with_image(data, bundle)
    return rows, version, note, files


def _link_version(data: bytes) -> Optional[str]:
    from .detect import detect_build
    from .emu import compiler_dir
    detected = detect_build(data)
    if _TOOLCHAINS == DEFAULT_TOOLCHAINS and detected is not None \
            and compiler_dir(detected) is not None:
        # The binary's own build verifies: its codegen and
        # System layout are the ones to match. An explicit
        # toolchain order overrides this; without one, or
        # when detection names nothing installed, the first
        # installed toolchain wins as before.
        return detected
    return next((v for v in _TOOLCHAINS if compiler_dir(v) is not None), None)


def link_ledger_with_image(
        data: bytes, bundle: Dict[str, Union[str, bytes]],
        progress: Optional[Callable[[str], None]] = None
        ) -> Tuple[Optional[List[LedgerRow]], Optional[str], Optional[str],
                   Dict[str, Union[str, bytes]], Optional[bytes]]:
    """link_ledger plus the linked EXE image (None when no link)."""
    if _enabled() and type(bundle) is dict:
        return _rust.link_ledger_with_image(data, bundle, progress)
    return _link_ledger_with_image_py(data, bundle, progress)


def _link_ledger_with_image_py(data, bundle, progress=None):
    from .emu import compile_all, compile_make, dosbox_cmd
    from .mapfile import parse_map
    from .project import apply_minted_tpus, workdir_files
    version = _link_version(data)
    if version is None or dosbox_cmd() is None:
        return (None, None, "no Turbo Pascal toolchain or DOSBox-X",
                bundle, None)
    sources = _link_sources(bundle)
    stems = [fn[:-4] for fn in bundle
             if fn.endswith(".PAS") and isinstance(bundle[fn], str)
             and is_program(bundle[fn])]
    if not stems:
        return (None, version, "link produced no EXE", bundle, None)
    objects = workdir_files(bundle, version)
    if progress is not None:
        progress(f"ledger: compiling {len(sources)} sources "
                 f"(TPC {version}, minting patched TPUs)")
    try:
        out = compile_make(version, sources, stems[0],
                           objects=objects, timeout=600)
    except FileNotFoundError:
        return (None, None, "no Turbo Pascal toolchain or DOSBox-X",
                bundle, None)
    exe = next((out[stem + ".EXE"] for stem in stems
                if stem + ".EXE" in out), None)
    if exe is None:
        errors = []
        for stem in stems:
            log = out.get(stem + ".LOG", b"").decode("latin1")
            errors.extend(line.strip() for line in log.splitlines()
                          if "Error" in line or "Fatal" in line)
        detail = "; ".join(errors[:3]) if errors else "link produced no EXE"
        return (None, version, detail, bundle, None)
    mmap = next((out[stem + ".MAP"] for stem in stems
                 if stem + ".MAP" in out), None)
    if mmap is None:
        return (None, version, "link produced no MAP", bundle, None)
    # Minted init repointing: a verbatim unit's startup call
    # regenerates only when its TPU's entry 0 names the
    # traced init body (probes/py/mintinit_probe.py). Patch
    # the just-compiled TPUs the wrappers mark, then relink
    # the main program alone against them; a failed relink
    # keeps the first link's image.
    init_tpus: Dict[str, bytes] = {}
    from .tpu import repoint_init
    for filename, contents in bundle.items():
        if not filename.endswith(".PAS") or not isinstance(contents, str):
            continue
        mark = _INIT_ENTRY_TAG.search(contents)
        if mark is None:
            continue
        tpu_name = filename[:-4] + ".TPU"
        if tpu_name not in out:
            continue
        patched = repoint_init(out[tpu_name], mark.group(1))
        if patched is not None and patched != out[tpu_name]:
            init_tpus[tpu_name] = patched
    if init_tpus:
        relink_objects = dict(objects)
        for tpu_name, blob in out.items():
            if tpu_name.endswith(".TPU"):
                relink_objects[tpu_name.upper()] = blob
        for tpu_name, blob in init_tpus.items():
            relink_objects[tpu_name.upper()] = blob
        if progress is not None:
            progress(f"  ledger: init-repointed {len(init_tpus)} "
                     "TPU(s), relinking main")
        try:
            out2 = compile_all(version, {stems[0]: sources[stems[0]]},
                               objects=relink_objects, timeout=600)
        except FileNotFoundError:
            out2 = {}
        exe2 = out2.get(stems[0] + ".EXE")
        mmap2 = out2.get(stems[0] + ".MAP")
        if exe2 is not None and mmap2 is not None:
            exe, mmap = exe2, mmap2
        else:
            init_tpus = {}
    tpus: Dict[str, bytes] = {}
    for filename, contents in bundle.items():
        if not filename.endswith(".PAS") or not isinstance(contents, str):
            continue
        if _PATCH_TAG.search(contents) is None:
            continue
        tpu_name = filename[:-4] + ".TPU"
        if tpu_name in out:
            tpus[tpu_name] = out[tpu_name]
    # Init-repointed TPUs that actually relinked ship as the
    # unit's artifact (wrapper to the audit side), like any
    # minted TPU; without the relink they never enter.
    tpus.update(init_tpus)
    applied = apply_minted_tpus(bundle, tpus)
    if progress is not None:
        progress("  ledger: linked, computing diffs")
    return (build_ledger(data, applied, exe, parse_map(mmap)), version, None,
            applied, exe)
