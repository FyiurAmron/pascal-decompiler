"""Literal init matchers for the bundled stock TPUs.

A linked unit segment is identified by the init body it runs: unit
startup sections always link whole, so their bytes are a stable
fingerprint (unlike procedure bodies, which a vendor-patched build
may patch - one analyzed Crt's AssignCrt driver word differs from
stock while its init does not). Comparison is literal with
loader-relocated words
wildcarded on both sides, the same technique segments.py uses for
TPL code windows.

Toolchains live outside git (see toolchain.py); with none installed
the registry is empty and matching finds nothing, exactly like
`tpu.load_system_symbols` degrades. Probe scripts that produced the
reference bytes live under build/tmp/.
"""
from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

from . import tpu
from ._accel import _enabled, _rust
from .mz import parse_mz
from .toolchain import repo_root

_TPU_MAGIC = re.compile(b"TPUQ|TPU9|TPU6")


@dataclass(frozen=True)
class StockInit:
    """One stock unit's init body, with provenance."""
    unit: str                 # TPU-declared name, e.g. "Crt"
    build: str                # "7.0", "7.01", "5.5", "BPL70N16", ...
    source: str               # repo-relative provider file
    sha256: str               # provider file bytes at extraction
    code: bytes               # init block code as stored in the TPU
    masked: FrozenSet[int]    # byte positions to ignore when matching


#: The kept dataclasses under fallback names (the classes keep
#: their names, so reprs never change); the public names below
#: bind the Rust twins when the extension has them, so both
#: paths build one uniform type.
_StockInit_py = StockInit


def _rust_cls(name):
    return getattr(_rust, name) if _rust is not None else None


StockInit = _rust_cls("StockInit") or _StockInit_py


def _mask_positions(code: bytes, relocs) -> FrozenSet[int]:
    """Byte positions a TPU init's relocations excuse from matching.

    Ref kinds follow tpu.Reloc: relative/offset/segment words excuse
    their own two bytes (near-call displacements and absolute data
    addresses both depend on the link), while far pointers excuse all
    four (helper code offsets may differ per build and segment words
    always do). Opcodes stay significant everywhere.
    """
    out = set()
    for offset, rtype in relocs:
        kind = (rtype >> 4) & 3
        width = 4 if kind == 3 else 2
        for pos in range(offset, offset + width):
            if 0 <= pos < len(code):
                out.add(pos)
    return frozenset(out)


def _toolchain_roots() -> List[Tuple[Path, str]]:
    """(directory, build label) providers to scan, when present."""
    roots: List[Tuple[Path, str]] = []
    for env, name, build in (("TP70_DIR", "tp70", "7.0"),
                             ("TP701_DIR", "tp701", "7.01"),
                             ("TP55_DIR", "tp55", "5.5")):
        override = os.environ.get(env)
        if override:
            roots.append((Path(override), build))
        else:
            roots.append((repo_root() / "tools" / name, build))
    # An alternate runtime library (README.DOC: "Borland-Pascal
    # 7.0 Runtime Library Update - Release 1.6", BPL70N16.ZIP), a
    # third-party replacement for the stock 7.0 runtime. It is not
    # a toolchain and no game used it; its units are here only as
    # extra candidates when matching a game's unit.
    alt = repo_root() / "tools" / "bpo701.all" / "Addons" / "BPL70N16"
    roots.append((alt, "BPL70N16"))
    return roots


def _iter_tpus(data: bytes):
    """(offset, parsed TPU) for every unit image in a TPL/TPU file."""
    for match in _TPU_MAGIC.finditer(data):
        try:
            unit = tpu.parse_tpu(data[match.start():])
        except Exception:
            continue
        yield match.start(), unit


def extract_tpl_units(data: bytes) -> List[Tuple[str, int, bytes]]:
    """Split a TPL library into (unit name, offset, TPU bytes).

    A library is a concatenation of unit images: each runs from
    its magic to the next unit's (the last runs to EOF). Every
    slice must re-parse standalone with a matching name, else
    the input is not an honest library. ValueError when no unit
    image is found at all.
    """
    images = list(_iter_tpus(data))
    if not images:
        raise ValueError("not a TPL library: no unit image found")
    out = []
    for index, (offset, image) in enumerate(images):
        end = images[index + 1][0] if index + 1 < len(images) else len(data)
        blob = data[offset:end]
        try:
            back = tpu.parse_tpu(blob)
        except ValueError:
            raise ValueError(
                f"not a TPL library: {image.name} slice "
                f"fails to re-parse") from None
        if back.name.lower() != image.name.lower():
            raise ValueError(
                f"not a TPL library: {image.name} slice "
                f"re-parses as {back.name}")
        out.append((image.name, offset, blob))
    return out


def splice_unit_tpu(tpl: bytes, unit_name: str, tpu_data: bytes
                    ) -> Optional[bytes]:
    """A library with `unit_name`'s image replaced by `tpu_data`.

    TPC resolves a standard unit from the library it was given,
    not from a project-local TPU of the same name: measured, a
    workdir CRT.TPU does not shadow the TPL's Crt, and only a
    library carrying the patched image links the patched code.
    A library is a concatenation of unit images, so a resized
    image (a patch that rewrote relocation entries, see
    _rewrite_block_relocs) splices in as well (probe
    probes/py/crtreloc_probe.py links through such a library).
    None when the unit is not in the library or the result would
    not parse.
    """
    try:
        unit = tpu.parse_tpu(tpu_data)
    except ValueError:
        return None
    if unit.name.lower() != unit_name.lower():
        return None
    images = list(_iter_tpus(tpl))
    for index, (offset, image) in enumerate(images):
        if image.name.lower() != unit_name.lower():
            continue
        end = images[index + 1][0] if index + 1 < len(images) else len(tpl)
        patched = tpl[:offset] + tpu_data + tpl[end:]
        try:
            tpu.parse_tpu(patched[offset:offset + len(tpu_data)])
        except ValueError:
            return None
        return patched
    return None


@lru_cache(maxsize=1)
def stock_unit_inits() -> Tuple[StockInit, ...]:
    """Init bodies of all stock TPUs found in the installed toolchains."""
    if _enabled() and hasattr(_rust, "stock_unit_inits"):
        return _rust.stock_unit_inits()
    return _stock_unit_inits_py()


def _stock_unit_inits_py() -> Tuple[StockInit, ...]:
    found: List[StockInit] = []
    seen: Set[Tuple[str, str, bytes]] = set()
    for root, build in _toolchain_roots():
        for filename in ("TURBO.TPL", "TPP.TPL", "TPW.TPL", "MATH.TPU"):
            path = root / filename
            try:
                data = path.read_bytes()
            except OSError:
                continue
            try:
                repo_relative = str(path.relative_to(repo_root()))
            except ValueError:
                repo_relative = str(path)
            digest = hashlib.sha256(data).hexdigest()
            for _, unit in _iter_tpus(data):
                try:
                    block = unit.init_block()
                except Exception:
                    continue
                if block is None:
                    continue
                key = (unit.name, build, bytes(block.code))
                if key in seen:
                    continue
                seen.add(key)
                found.append(StockInit(
                    unit=unit.name,
                    build=build,
                    source=repo_relative,
                    sha256=digest,
                    code=bytes(block.code),
                    masked=_mask_positions(block.code,
                                           [(r.offset, r.rtype)
                                            for r in block.relocs]),
                ))
    return tuple(found)


def match_stock_init(code: bytes, relocs: Set[int],
                     registry: Optional[Tuple[StockInit, ...]] = None
                     ) -> List[StockInit]:
    """Routes to Rust unless disabled; see `_match_stock_init_py`."""
    if registry is None:
        registry = stock_unit_inits()
    if not _enabled():
        return _match_stock_init_py(code, relocs, registry)
    return list(_rust.match_stock_init(code, relocs, registry))


def _match_stock_init_py(code: bytes, relocs: Set[int],
                         registry: Optional[Tuple[StockInit, ...]] = None
                         ) -> List[StockInit]:
    """Stock inits matching the linked bytes at a unit init offset.

    `code` is the linked segment from the init offset on; `relocs`
    that segment's relocation offsets, rebased to the init offset.
    A registry entry matches when its full length compares equal
    outside masked positions on either side (registry masks plus the
    linked segment's own relocated words). Empty registry (or none
    installed) matches nothing.
    """
    if registry is None:
        registry = stock_unit_inits()
    hits = []
    for entry in registry:
        size = len(entry.code)
        if len(code) < size:
            continue
        masked = set(entry.masked)
        for offset in relocs:
            if 0 <= offset <= size - 2:
                masked.add(offset)
                masked.add(offset + 1)
        if all(code[pos] == entry.code[pos]
               for pos in range(size) if pos not in masked):
            hits.append(entry)
    return hits


def identify_stock_unit(data: bytes, paragraph: int,
                        registry: Optional[Tuple[StockInit, ...]] = None
                        ) -> List[StockInit]:
    """Stock matches for one linked unit segment's init body, if it has one.

    Init-less segments match nothing; anything else compares the bytes
    at the traced init offset (see segments.unit_init_entries).
    """
    from .segments import analyse_unit, unit_init_entries
    try:
        inits = unit_init_entries(data)
    except ValueError:
        return []
    if paragraph not in inits:
        return []
    try:
        analysis = analyse_unit(data, paragraph)
    except ValueError:
        return []
    mz = parse_mz(data)
    base = paragraph * 16
    segment = bytes(mz.image[base:base + analysis.size])
    init = inits[paragraph]
    relocs = {offset - init for holder, offset in mz.relocs
              if holder == paragraph and offset >= init}
    return match_stock_init(segment[init:], relocs)


@dataclass(frozen=True)
class StockCode:
    """One stock unit's code block, with provenance and entry map."""
    unit: str                 # TPU-declared name, e.g. "Dos"
    build: str                # "7.0", "7.01", "5.5", "BPL70N16", ...
    source: str               # repo-relative provider file
    sha256: str               # provider file bytes at extraction
    block: int                # code block index inside the TPU
    code: bytes               # block bytes as stored in the TPU
    masked: FrozenSet[int]    # byte positions to ignore when matching
    procs: Tuple[Tuple[str, int], ...]  # (name, block offset) entries inside


_StockCode_py = StockCode
StockCode = _rust_cls("StockCode") or _StockCode_py


@dataclass(frozen=True)
class StockCodeHit:
    """One placed stock code block inside a linked segment."""
    unit: str
    build: str
    procs: Tuple[str, ...]    # entry names of the matched block
    offset: int               # segment offset the block starts at
    block: int = -1           # code block index inside the TPU
    entries: Tuple[Tuple[str, int], ...] = ()  # (name, block offset) entries


_StockCodeHit_py = StockCodeHit
StockCodeHit = _rust_cls("StockCodeHit") or _StockCodeHit_py


@lru_cache(maxsize=1)
def stock_unit_code() -> Tuple[StockCode, ...]:
    """Every code block of all stock TPUs in the installed toolchains.

    The alternate replacement runtime's units are in here too:
    candidates for matching a game's unit, never a claim that a
    game used them.
    """
    if _enabled() and hasattr(_rust, "stock_unit_code"):
        return _rust.stock_unit_code()
    return _stock_unit_code_py()


def _stock_unit_code_py() -> Tuple[StockCode, ...]:
    found: List[StockCode] = []
    seen: Set[Tuple[str, str, int, bytes]] = set()
    for root, build in _toolchain_roots():
        for filename in ("TURBO.TPL", "TPP.TPL", "TPW.TPL", "MATH.TPU"):
            path = root / filename
            try:
                data = path.read_bytes()
            except OSError:
                continue
            try:
                repo_relative = str(path.relative_to(repo_root()))
            except ValueError:
                repo_relative = str(path)
            digest = hashlib.sha256(data).hexdigest()
            for _, unit in _iter_tpus(data):
                entries: Dict[int, List[Tuple[str, int]]] = {}
                for proc in unit.procs:
                    for entry in unit.entries:
                        if entry.index == proc.entry and entry.block is not None:
                            entries.setdefault(entry.block, []).append(
                                (proc.name, entry.offset))
                for block in unit.blocks:
                    code = bytes(block.code)
                    if not code:
                        continue
                    key = (unit.name, build, block.index, code)
                    if key in seen:
                        continue
                    seen.add(key)
                    found.append(StockCode(
                        unit=unit.name,
                        build=build,
                        source=repo_relative,
                        sha256=digest,
                        block=block.index,
                        code=code,
                        masked=_mask_positions(
                            code, [(r.offset, r.rtype) for r in block.relocs]),
                        procs=tuple(sorted(entries.get(block.index, ()))),
                    ))
    return tuple(found)


def match_stock_code(code: bytes, relocs: Set[int],
                     registry: Optional[Tuple[StockCode, ...]] = None,
                     key_min: int = 24
                     ) -> List[StockCodeHit]:
    """Routes to Rust unless disabled; see `_match_stock_code_py`."""
    if registry is None:
        registry = stock_unit_code()
    if not _enabled():
        return _match_stock_code_py(code, relocs, registry, key_min)
    return list(_rust.match_stock_code(code, relocs, registry, key_min))


def _match_stock_code_py(code: bytes, relocs: Set[int],
                         registry: Optional[Tuple[StockCode, ...]] = None,
                         key_min: int = 24
                         ) -> List[StockCodeHit]:
    """Stock code blocks placed verbatim inside linked bytes.

    `code` is a linked segment (or a slice of one); `relocs` its
    relocation offsets in the same coordinates. A stock block matches
    at the first placement where its full length compares equal outside
    masked positions on either side (registry masks plus the linked
    segment's own relocated words, rebased to the placement). Blocks
    without a long enough clean run never match, so tiny bodies cannot
    coincide by chance. Empty registry matches nothing.
    """
    if registry is None:
        registry = stock_unit_code()
    hits = []
    for entry in registry:
        size = len(entry.code)
        if size <= key_min or len(code) < size:
            continue
        # Longest unmasked run as the search key.
        runs = []
        start = None
        for pos in range(size + 1):
            if pos < size and pos not in entry.masked:
                if start is None:
                    start = pos
            elif start is not None:
                runs.append((start, pos))
                start = None
        runs = [(a, b) for a, b in runs if b - a >= key_min]
        if not runs:
            continue
        key_at, key_end = max(runs, key=lambda run: run[1] - run[0])
        key = entry.code[key_at:key_end]
        masked_here = {r for r in entry.masked}
        masked_here.update(range(key_at, key_end))
        at = code.find(key)
        while at >= 0:
            base = at - key_at
            if base >= 0 and base + size <= len(code):
                masked = set(masked_here)
                for offset in relocs:
                    if base <= offset <= base + size - 2:
                        masked.add(offset - base)
                        masked.add(offset - base + 1)
                if all(entry.code[pos] == code[base + pos]
                       for pos in range(size) if pos not in masked):
                    hits.append(StockCodeHit(
                        unit=entry.unit, build=entry.build,
                        procs=tuple(name for name, _ in entry.procs),
                        offset=base, block=entry.block,
                        entries=entry.procs))
                    break
            at = code.find(key, at + 1)
        # One placement per block is enough: linkers lay blocks whole.
    return hits


def match_stock_windows(code: bytes, relocs: Set[int],
                        entry: StockCode, base: int
                        ) -> Tuple[Dict[int, List[Tuple[str, str]]],
                                   List[Tuple[int, int, bytes, bytes]]]:
    """Routes to Rust unless disabled; see `_match_stock_windows_py`."""
    if not _enabled():
        return _match_stock_windows_py(code, relocs, entry, base)
    names, spans = _rust.match_stock_windows(code, relocs, entry, base)
    return dict(names), list(spans)


def _match_stock_windows_py(code: bytes, relocs: Set[int],
                            entry: StockCode, base: int
                            ) -> Tuple[Dict[int, List[Tuple[str, str]]],
                                       List[Tuple[int, int, bytes, bytes]]]:
    """Per-procedure names and patch spans for one placed stock block.

    `base` is the block's segment offset. Windows run between
    consecutive procedure offsets ([0, first) is the prologue);
    each window compares with masks/relocs wildcarded as in
    match_stock_code (placement is given, so no search key is
    needed). Returns ({segment offset: [(name, build)]},
    [(segment offset, length, original, patched)] failing spans
    with minimal diff runs (masked bytes start nothing).
    """
    bounds = sorted({off for _, off in entry.procs} | {0, len(entry.code)})
    names: Dict[int, List[Tuple[str, str]]] = {}
    spans: List[Tuple[int, int, bytes, bytes]] = []
    for lo, hi in zip(bounds, bounds[1:]):
        if hi <= lo:
            continue
        masked = set(entry.masked)
        for offset in relocs:
            for pos in (offset - base, offset - base + 1):
                if lo <= pos < hi:
                    masked.add(pos)
        if base + hi > len(code):
            spans.append((base + lo, hi - lo, b"", b""))
            continue
        if all(entry.code[pos] == code[base + pos]
               for pos in range(lo, hi) if pos not in masked):
            for name, off in entry.procs:
                if off == lo:
                    names.setdefault(base + lo, []).append(
                        (name, entry.build))
            continue
        # Failing windows record minimal diff runs, not the
        # whole window: masked bytes neither start nor extend
        # a run (the linker owns them).
        run = None
        for pos in range(lo, hi):
            if pos not in masked and entry.code[pos] != code[base + pos]:
                if run is None:
                    run = [pos, pos + 1]
                else:
                    run[1] = pos + 1
            elif run is not None:
                spans.append((base + run[0], run[1] - run[0],
                              bytes(entry.code[run[0]:run[1]]),
                              bytes(code[base + run[0]:
                                         base + run[1]])))
                run = None
        if run is not None:
            spans.append((base + run[0], run[1] - run[0],
                          bytes(entry.code[run[0]:run[1]]),
                          bytes(code[base + run[0]:base + run[1]])))
    return names, spans


def window_entry_names(results: List[Tuple[int, str, str]],
                       builds: Tuple[str, ...] = ("7.01", "7.0")
                       ) -> Dict[int, str]:
    """Linked-offset to procedure name for window matches.

    Same agreement rule as stock_entry_names: an offset is
    named only when every considered build agrees on one name.
    """
    claimed: Dict[int, Dict[str, str]] = {}
    for offset, name, build in results:
        if build not in builds:
            continue
        claimed.setdefault(offset, {})[build] = name
    return {offset: next(iter(names.values()))
            for offset, names in claimed.items()
            if len(set(names.values())) == 1}


@dataclass(frozen=True)
class WindowScan:
    """Anchored per-procedure stock match for one placed block."""
    paragraph: int
    unit: str
    builds: Tuple[str, ...]
    block: int
    base: int
    names: Tuple[Tuple[int, str, str], ...]  # (seg_off, name, build)
    spans: Tuple[Tuple[int, int, bytes, bytes], ...]  # (blk_off, len, orig, new)
    # the game's bytes of the placed block and the block-relative
    # offsets of its loader relocation words (see build_patch_record:
    # a patch that moves code needs its own relocation entries)
    window: bytes = b""
    window_relocs: FrozenSet[int] = frozenset()


_WindowScan_py = WindowScan
WindowScan = _rust_cls("WindowScan") or _WindowScan_py


def whole_code_hits(data: bytes, paragraphs=None, registry=None
                    ) -> Dict[int, List[StockCodeHit]]:
    """Whole-block stock hits per unit/system segment, deterministic.

    `registry` defaults to the installed stock blocks; patched
    records pass their own entries (same matching discipline).
    """
    return _whole_code_hits(data, paragraphs, registry, use_rust=_enabled())


def _whole_code_hits(data, paragraphs, registry, *, use_rust):
    from .segments import qualify_segments
    mz = parse_mz(data)
    bounds = {lo: (lo * 16, min(hi * 16, len(mz.image)))
              for lo, hi in mz.relocation_segment_ranges()}
    kinds = {seg.paragraph: seg.kind for seg in qualify_segments(data)}
    if registry is None:
        registry = stock_unit_code()
    ordered = sorted(paragraphs) if paragraphs is not None else sorted(bounds)
    selected = [para for para in ordered if kinds.get(para) in ("unit", "system")]
    if (use_rust and hasattr(_rust, "whole_code_hits") and isinstance(mz, _rust.Mz)
            and all(type(para) is int for para in selected)):
        return _rust.whole_code_hits(mz, selected, registry)
    out: Dict[int, List[StockCodeHit]] = {}
    for para in selected:
        start, end = bounds[para]
        out[para] = match_stock_code(
            bytes(mz.image[start:end]),
            {offset for holder, offset in mz.relocs
             if holder == para},
            registry=registry)
    return out


def scan_stock_windows(data: bytes, code_hits=None,
                       builds: Tuple[str, ...] = ("7.01", "7.0"),
                       key_min: int = 24) -> List[WindowScan]:
    """Anchored per-procedure stock matches with patch spans.

    For unit-kind segments: anchor placements after matched
    inits and whole-matched blocks, compare each candidate
    stock block's windows there (see match_stock_windows),
    and keep placements with at least `key_min` passing bytes
    (tiny bodies cannot coincide by chance - same scale as
    match_stock_code's search key). Blocks with a whole-block
    hit are skipped (their names come from stock_entry_names).
    Deterministic; segments and blocks that never anchor are
    skipped (no guessing). `code_hits` (paragraph -> whole
    hits) may be passed to avoid rescanning.
    """
    if (_enabled() and hasattr(_rust, "scan_stock_windows")
            and type(data) is bytes and (code_hits is None or type(code_hits) is dict)
            and type(builds) is tuple and all(type(build) is str for build in builds)
            and type(key_min) is int and -(1 << 63) <= key_min < (1 << 63)):
        return _rust.scan_stock_windows(data, code_hits, builds, key_min)
    return _scan_stock_windows_py(data, code_hits, builds, key_min)


def _scan_stock_windows_py(data, code_hits, builds, key_min):
    from .segments import qualify_segments, unit_init_entries
    mz = parse_mz(data)
    bounds = {lo: (lo * 16, min(hi * 16, len(mz.image)))
              for lo, hi in mz.relocation_segment_ranges()}
    kinds = {seg.paragraph: seg.kind for seg in qualify_segments(data)}
    if code_hits is None:
        code_hits = whole_code_hits(data)
    try:
        inits = unit_init_entries(data)
    except ValueError:
        inits = {}
    registry = stock_unit_code()
    out: List[WindowScan] = []
    for para in sorted(bounds):
        if kinds.get(para) != "unit":
            continue
        start, end = bounds[para]
        seg = bytes(mz.image[start:end])
        relocs = {offset for holder, offset in mz.relocs
                  if holder == para}
        whole = {(hit.unit.lower(), hit.block)
                 for hit in code_hits.get(para, [])}
        anchors = set()
        if para in inits:
            for init in identify_stock_unit(data, para):
                if init.build in builds:
                    anchors.add(inits[para] + len(init.code))
        for hit in code_hits.get(para, []):
            for entry in registry:
                if (entry.unit, entry.build, entry.block) == \
                        (hit.unit, hit.build, hit.block):
                    anchors.add(hit.offset + len(entry.code))
                    break
        grouped: Dict[Tuple[str, int], list] = {}
        evidenced = set()
        for init in identify_stock_unit(data, para):
            if init.build in builds:
                evidenced.add(init.unit.lower())
        for hit in code_hits.get(para, []):
            evidenced.add(hit.unit.lower())
        for entry in registry:
            if entry.build in builds \
                    and entry.unit.lower() in evidenced:
                grouped.setdefault(
                    (entry.unit.lower(), entry.block), []).append(entry)
        for (unit_lower, block) in sorted(grouped):
            if (unit_lower, block) in whole:
                continue
            per_build = []
            for entry in sorted(
                    grouped[(unit_lower, block)],
                    key=lambda e: builds.index(e.build)):
                best = None
                for base in sorted(anchors):
                    if base < 0 or base + len(entry.code) > len(seg):
                        continue
                    names, spans = match_stock_windows(
                        seg, relocs, entry, base)
                    passing = sum(
                        1 for pos in range(len(entry.code))
                        if pos not in entry.masked
                        and not any(
                            s <= base + pos < s + 2
                            for s in relocs
                            if base <= s < base + len(entry.code))
                        and entry.code[pos] == seg[base + pos])
                    if passing < key_min:
                        continue
                    if best is None or (-passing, base) < best[0]:
                        best = ((-passing, base), names, spans, base)
                if best is not None:
                    _, names, spans, base = best
                    per_build.append((entry, names, spans, base))
            if not per_build:
                continue
            flat = [(off, name, build)
                    for _, names, _, _ in per_build
                    for off, lst in names.items()
                    for name, build in lst]
            _, _, pref_spans, pref_base = per_build[0]
            block_len = len(per_build[0][0].code)
            out.append(WindowScan(
                paragraph=para, unit=per_build[0][0].unit,
                builds=tuple(entry.build for entry, _, _, _ in per_build),
                block=block, base=pref_base,
                names=tuple(flat),
                spans=tuple(
                    (off - pref_base, length, orig, new)
                    for off, length, orig, new in pref_spans),
                window=bytes(seg[pref_base:pref_base + block_len]),
                window_relocs=frozenset(
                    off - pref_base for off in relocs
                    if pref_base <= off < pref_base + block_len)))
    return out


def stock_entry_names(hits: List[StockCodeHit],
                      builds: Tuple[str, ...] = ("7.01", "7.0")
                      ) -> Dict[int, str]:
    """Linked-offset to procedure name for entries inside matched blocks.

    Each hit places one stock block; its TPU entries rebase to linked
    offsets (`hit.offset + block offset`). A linked offset is named only
    when every considered build agrees on one name there - 7.0 and 7.01
    Crt tables are identical, so this fires, while any patched or
    toolchain-foreign layout keeps its anonymous P-number. Offsets with
    no TPU procedure (init bodies, unclaimed block starts) never map.
    """
    claimed: Dict[int, Dict[str, str]] = {}
    for hit in hits:
        if hit.build not in builds:
            continue
        for name, block_offset in hit.entries:
            claimed.setdefault(hit.offset + block_offset,
                               {})[hit.build] = name
    return {offset: next(iter(names.values()))
            for offset, names in claimed.items()
            if len(set(names.values())) == 1}


def stock_tpu_image(unit: str, build: str
                    ) -> Tuple[bytes, str, str, int]:
    """(TPU bytes, repo-relative source, sha256, file offset).

    Slices the unit image out of its provider TPL (adjacent TPU
    magics delimit extents) and re-parses it for validation.
    Deterministic: first provider in registry order holding it.
    """
    if (_enabled() and hasattr(_rust, "stock_tpu_image")
            and type(unit) is str and type(build) is str):
        return _rust.stock_tpu_image(unit, build)
    return _stock_tpu_image_py(unit, build)


def _stock_tpu_image_py(unit: str, build: str) -> Tuple[bytes, str, str, int]:
    import hashlib
    for root, root_build in _toolchain_roots():
        if root_build != build:
            continue
        for filename in ("TURBO.TPL", "TPP.TPL", "TPW.TPL", "MATH.TPU"):
            path = root / filename
            try:
                data = path.read_bytes()
            except OSError:
                continue
            offs = sorted(off for off, u in _iter_tpus(data)
                          if u.name.lower() == unit.lower())
            if not offs:
                continue
            all_offs = sorted(off for off, _ in _iter_tpus(data))
            for off in offs:
                idx = all_offs.index(off)
                end = all_offs[idx + 1] if idx + 1 < len(all_offs) \
                    else len(data)
                try:
                    from . import tpu as _tpu
                    reparsed = _tpu.parse_tpu(data[off:end])
                except Exception:
                    continue
                if reparsed.name.lower() == unit.lower():
                    try:
                        repo_relative = str(
                            path.relative_to(repo_root()))
                    except ValueError:
                        repo_relative = str(path)
                    return (bytes(data[off:end]), repo_relative,
                            hashlib.sha256(data).hexdigest(), off)
    raise ValueError(f"no stock TPU image for {unit} ({build})")


def stock_patches_dir(version: str, root=None) -> Path:
    """Directory holding stock-unit patch records for one build."""
    from .toolchain import repo_root
    tag = "".join(ch for ch in version if ch.isdigit())
    base = Path(root) if root is not None else repo_root()
    return base / f"tools/tp{tag}.patches"


@dataclass(frozen=True)
class StockPatch:
    """A recorded stock-unit patch (one unit block, minimal spans)."""
    unit: str
    builds: Tuple[str, ...]
    source: str
    source_sha256: str
    tpu_offset: int
    block: int
    block_tpu_offset: int
    base: int
    spans: Tuple[Tuple[int, bytes, bytes], ...]  # (blk_off, orig, new)
    # A patch that moves code also moves the block's relocation
    # entries: inside `reloc_window` (block offsets [lo, hi)) the
    # stock entries are replaced by `relocs`, each (block offset,
    # unit, type, block, offset, placeholder word). Empty when the
    # patch moves no relocated word.
    reloc_window: Optional[Tuple[int, int]] = None
    relocs: Tuple[Tuple[int, int, int, int, int, int], ...] = ()
    # the window's code bytes as the patched TPU holds them (the game
    # bytes, each new relocation field set to its placeholder word):
    # stock relocation slots are masked out of the spans, so the
    # bytes a moving patch puts there only travel here
    reloc_code: bytes = b""


_StockPatch_py = StockPatch
StockPatch = _rust_cls("StockPatch") or _StockPatch_py


def render_patch_file(patch: StockPatch) -> str:
    """Deterministic text form of a patch record (no timestamps)."""
    lines = ["# Stock-unit patch record. Provenance unknown: TPL/TPU",
             "# edit versus post-link EXE patch. Review before use.",
             "[patch]",
             f"unit = {patch.unit}",
             f"builds = {', '.join(patch.builds)}",
             f"source = {patch.source}",
             f"source_sha256 = {patch.source_sha256}",
             f"tpu_offset = 0x{patch.tpu_offset:X}",
             f"block = {patch.block}",
             f"block_tpu_offset = 0x{patch.block_tpu_offset:X}",
             f"base = 0x{patch.base:X}"]
    for pos, (offset, original, new) in enumerate(patch.spans, 1):
        assert len(original) == len(new) and original != new
        lines.append(f"[span.{pos}]")
        lines.append(f"offset = 0x{offset:X}")
        lines.append(f"original = {original.hex()}")
        lines.append(f"patched = {new.hex()}")
    if patch.reloc_window is not None:
        lo, hi = patch.reloc_window
        lines.append("[relocs]")
        lines.append(f"window = 0x{lo:X}..0x{hi:X}")
        lines.append("entries = " + ", ".join(
            f"0x{off:X}:{unit}:0x{rtype:X}:{rblock}:0x{roff:X}:0x{word:04X}"
            for off, unit, rtype, rblock, roff, word in patch.relocs))
        lines.append(f"code = {patch.reloc_code.hex()}")
    return "\n".join(lines) + "\n"


def parse_patch_file(text: str) -> StockPatch:
    """Inverse of render_patch_file; fails loud on any mismatch."""
    import configparser
    parser = configparser.ConfigParser()
    try:
        parser.read_string(text)
        patch = parser["patch"]
        spans = []
        pos = 1
        while f"span.{pos}" in parser:
            section = parser[f"span.{pos}"]
            original = bytes.fromhex(section["original"])
            new = bytes.fromhex(section["patched"])
            if len(original) != len(new) or original == new:
                raise ValueError(f"span.{pos} is not a minimal patch span")
            spans.append((int(section["offset"], 16), original, new))
            pos += 1
        if not spans:
            raise ValueError("patch record holds no spans")
        reloc_window = None
        relocs: List[Tuple[int, int, int, int, int, int]] = []
        if "relocs" in parser:
            section = parser["relocs"]
            lo_text, hi_text = section["window"].split("..")
            reloc_window = (int(lo_text, 16), int(hi_text, 16))
            for item in section.get("entries", "").split(","):
                item = item.strip()
                if not item:
                    continue
                off, unit, rtype, rblock, roff, word = item.split(":")
                relocs.append((int(off, 16), int(unit), int(rtype, 16),
                               int(rblock), int(roff, 16), int(word, 16)))
            reloc_code = bytes.fromhex(section["code"])
            if len(reloc_code) != reloc_window[1] - reloc_window[0]:
                raise ValueError("relocs code does not fill its window")
        else:
            reloc_code = b""
        return StockPatch(
            unit=patch["unit"], builds=tuple(
                part.strip() for part in patch["builds"].split(",")),
            source=patch["source"],
            source_sha256=patch["source_sha256"],
            tpu_offset=int(patch["tpu_offset"], 16),
            block=int(patch["block"]),
            block_tpu_offset=int(patch["block_tpu_offset"], 16),
            base=int(patch["base"], 16),
            spans=tuple(spans), reloc_window=reloc_window,
            relocs=tuple(relocs), reloc_code=reloc_code)
    except (KeyError, configparser.Error, ValueError) as err:
        raise ValueError(f"malformed patch record: {err}")


def recreate_patched_tpu(stock_tpu: bytes, patch: StockPatch) -> bytes:
    """Stock TPU bytes with the patch spans substituted, validated.

    Verifies every original span byte first (a stock TPU that
    drifted fails loud instead of producing a hybrid), then
    re-parses the result (a broken image fails loud too).
    """
    from . import tpu as _tpu
    out = bytearray(stock_tpu)
    for offset, original, new in patch.spans:
        at = patch.block_tpu_offset + offset
        if bytes(out[at:at + len(original)]) != original:
            raise ValueError(
                f"stock TPU drifted at block offset 0x{offset:X}")
        out[at:at + len(original)] = new
    if patch.reloc_window is not None:
        out = bytearray(_rewrite_block_relocs(bytes(out), patch))
    _tpu.parse_tpu(bytes(out))
    return bytes(out)


def _rewrite_block_relocs(image: bytes, patch: StockPatch) -> bytes:
    """`image` with the patched block's relocation entries replaced in-window.

    The linker writes each relocated word at the entry's recorded
    block offset, so code a patch moves must take its entries along
    (probe probes/py/crtreloc_probe.py: the recorded Crt
    patch moves the delay calibration's stores, and the stock
    entries scramble 9 bytes there). Entries outside the window
    stay; the window's are replaced by the record's, each slot
    getting its placeholder word. The relocation area is rebuilt
    (16-byte aligned like TPC's), so the image may shrink or grow.
    """
    import struct
    from . import tpu as _tpu
    unit = _tpu.parse_tpu(image)
    hdr = unit.hdr
    lo, hi = patch.reloc_window
    code_start = _tpu._up16(hdr["sym_size"])
    reloc_start = code_start + _tpu._up16(hdr["code_size"]) \
        + _tpu._up16(hdr["const_size"])
    old_area = _tpu._up16(hdr["reloc_size"])
    out = bytearray(image)
    blocks = []
    for block in unit.blocks:
        relocs = [(r.unit_num, r.rtype, r.rblock, r.roffset, r.offset)
                  for r in block.relocs]
        if block.index == patch.block:
            relocs = [r for r in relocs if not lo <= r[4] < hi]
            block_at = code_start + sum(
                b.size for b in unit.blocks[:block.index])
            out[block_at + lo:block_at + hi] = patch.reloc_code
            for off, unit_num, rtype, rblock, roff, word in patch.relocs:
                if not lo <= off < hi:
                    raise ValueError(
                        f"relocation 0x{off:X} outside its window")
                relocs.append((unit_num, rtype, rblock, roff, off))
                if out[block_at + off:block_at + off + 2] \
                        != word.to_bytes(2, "little"):
                    raise ValueError(
                        f"relocation 0x{off:X} placeholder disagrees")
            relocs.sort(key=lambda r: r[4])
        blocks.append(relocs)
    area = b"".join(struct.pack("<BBHHH", *r)
                    for relocs in blocks for r in relocs)
    size = len(area)
    area += bytes(_tpu._up16(size) - size)
    rest = bytes(out[reloc_start + old_area:])
    out = out[:reloc_start] + bytearray(area) + bytearray(rest)
    struct.pack_into("<H", out, 4 + 2 * _tpu.FIELDS["7.0"].index(
        "reloc_size"), size)
    table = hdr["code_blocks"]
    for index, relocs in enumerate(blocks):
        struct.pack_into("<H", out, table + 8 * index + 4, 8 * len(relocs))
    return bytes(out)


def build_patch_record(scan: WindowScan, stock_tpu: bytes,
                       source: str, source_sha256: str, tpu_offset: int
                       ) -> Tuple[StockPatch, str, bytes]:
    """(record, text, patched-TPU bytes) for a window scan.

    Locates the block's TPU offset by unique search (ambiguous
    placement fails loud), renders the deterministic record
    text and substitutes the spans into a re-parse-validated
    TPU image (drifted stock fails loud). Shared by the
    record writer and the already-recorded pre-check, so the
    offer prompt and the file on disk can never disagree.
    """
    stem = scan.unit.lower()
    block_code = None
    for entry in stock_unit_code():
        if entry.unit.lower() == stem and entry.block == scan.block \
                and entry.build == scan.builds[0]:
            block_code = bytes(entry.code)
            break
    if block_code is None:
        raise ValueError(f"no stock block for {scan.unit} block {scan.block}")
    hits = [pos for pos in range(len(stock_tpu) - len(block_code) + 1)
            if stock_tpu[pos:pos + len(block_code)] == block_code]
    if len(hits) != 1:
        raise ValueError(
            f"stock block placed {len(hits)}x, want exactly once")
    block_tpu_offset = hits[0]
    reloc_window, new_relocs, reloc_code = _patch_relocs(
        scan, stock_tpu, block_tpu_offset)
    patch = StockPatch(
        unit=scan.unit, builds=tuple(sorted(
            {b for _, _, b in scan.names},
            key=lambda b: (scan.builds.index(b)
                           if b in scan.builds else 99))),
        source=source, source_sha256=source_sha256,
        tpu_offset=tpu_offset, block=scan.block,
        block_tpu_offset=block_tpu_offset, base=scan.base,
        spans=tuple((off, orig, new)
                    for off, _, orig, new in scan.spans),
        reloc_window=reloc_window, relocs=new_relocs,
        reloc_code=reloc_code)
    text = render_patch_file(patch)
    return patch, text, recreate_patched_tpu(stock_tpu, patch)


def _patch_relocs(scan: WindowScan, stock_tpu: bytes, block_tpu_offset: int
                  ) -> Tuple[Optional[Tuple[int, int]],
                             Tuple[Tuple[int, int, int, int, int, int], ...],
                             bytes]:
    """(window, entries, window code) for code a patch moves, else empty.

    The window is the patched byte range widened over every stock
    relocation slot it touches. Inside it, each direct memory
    operand of the game's instructions (moffs or a mod 00 / rm 110
    displacement) that holds a value some stock entry outside the
    window resolves to takes that entry's target; anything else
    in the window that still looks relocated fails loud. A patch
    whose bytes touch no relocation slot needs no section.
    """
    from . import tpu as _tpu
    from .disasm import disassemble
    if not scan.window or not scan.spans:
        return None, (), b""
    unit = _tpu.parse_tpu(stock_tpu)
    block = next((b for b in unit.blocks
                  if stock_tpu[block_tpu_offset:block_tpu_offset + b.size]
                  == b.code or b.index == scan.block), None)
    if block is None:
        return None, (), b""
    stock_code = block.code
    changed = set()
    for off, length, _, _ in scan.spans:
        changed.update(range(off, off + length))

    def width(reloc) -> int:
        return 2 if reloc.ref in ("relative", "offset") else 4
    # The spans skip relocation words (the matcher masks them), so
    # a moving patch shows as a relocation slot inside the span
    # range rather than inside a span.
    lo, hi = min(changed), max(changed) + 1
    if not any(r.offset < hi and r.offset + width(r) > lo
               for r in block.relocs):
        return None, (), b""
    grown = True
    while grown:
        grown = False
        for r in block.relocs:
            if r.offset < hi and r.offset + width(r) > lo \
                    and (r.offset < lo or r.offset + width(r) > hi):
                lo, hi = min(lo, r.offset), max(hi, r.offset + width(r))
                grown = True
    if any(lo <= off < hi or lo < off + 2 <= hi for off in scan.window_relocs):
        raise ValueError("a loader relocation sits in the patch window")
    targets: Dict[int, object] = {}
    for r in block.relocs:
        if lo <= r.offset < hi or r.ref != "offset":
            continue
        value = int.from_bytes(scan.window[r.offset:r.offset + 2], "little")
        targets.setdefault(value, r)
    entries = []
    for ins in disassemble(scan.window, 0, set()):
        if ins.end <= lo or ins.addr >= hi:
            continue
        raw = ins.raw
        prefix = 1 if raw[:1] in (b"\x26", b"\x2e", b"\x36", b"\x3e") else 0
        op = raw[prefix:prefix + 1]
        if op and 0xA0 <= op[0] <= 0xA3:
            field = ins.addr + prefix + 1
        elif len(raw) >= prefix + 4 and (raw[prefix + 1] & 0xC7) == 0x06 \
                and op[0] not in (0xE8, 0xE9, 0xEB):
            field = ins.addr + prefix + 2
        else:
            continue
        if not lo <= field < hi:
            continue
        value = int.from_bytes(scan.window[field:field + 2], "little")
        source = targets.get(value)
        if source is None:
            raise ValueError(
                f"unresolved memory operand 0x{value:04X} at 0x{field:X}")
        word = int.from_bytes(stock_code[source.offset:source.offset + 2],
                              "little")
        entries.append((field, source.unit_num, source.rtype,
                        source.rblock, source.roffset, word))
    code = bytearray(scan.window[lo:hi])
    for field, _, _, _, _, word in entries:
        code[field - lo:field - lo + 2] = word.to_bytes(2, "little")
    return (lo, hi), tuple(entries), bytes(code)


def find_matching_record(directory, stem: str, text: str
                         ) -> Optional[Tuple[str, str]]:
    """(patch filename, tpu filename) of an identical record, else None.

    Scans <stem>.tpu.patch.N from 1 upward; a record with equal
    fields reuses its index, anything else keeps looking.
    Comparison is semantic (parsed fields, so comment-only
    differences never fork a duplicate). Missing directories
    simply hold nothing.
    """
    directory = Path(directory)
    try:
        want = parse_patch_file(text)
    except ValueError:
        return None
    index = 1
    while True:
        patch_name = f"{stem}.tpu.patch.{index}"
        try:
            body = (directory / patch_name).read_text()
        except OSError:
            return None
        try:
            if parse_patch_file(body) == want:
                return patch_name, f"{stem}.tpu.{index}"
        except ValueError:
            pass
        index += 1


def write_stock_patch(directory, scan: WindowScan, stock_tpu: bytes,
                      source: str, source_sha256: str, tpu_offset: int
                      ) -> Tuple[str, str, bool]:
    """Write <unit>.tpu.patch.N + <unit>.tpu.N under directory.

    Returns (patch filename, tpu filename, created): identical
    content reuses the existing index (no-op); anything else
    takes max existing index + 1. See build_patch_record for
    the placement and validation rules.
    """
    directory = Path(directory)
    stem = scan.unit.lower()
    _, text, tpu_bytes = build_patch_record(
        scan, stock_tpu, source, source_sha256, tpu_offset)
    found = find_matching_record(directory, stem, text)
    if found is not None:
        return found[0], found[1], False
    index = 1
    while (directory / f"{stem}.tpu.patch.{index}").exists():
        index += 1
    patch_name, tpu_name = f"{stem}.tpu.patch.{index}", f"{stem}.tpu.{index}"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / patch_name).write_text(text)
    (directory / tpu_name).write_bytes(tpu_bytes)
    return patch_name, tpu_name, True


@dataclass(frozen=True)
class PatchedUnit:
    """A recorded patched TPU with its bundle identity."""
    unit: str          # bundle name, e.g. "Crt1" (base + record index)
    base: str          # TPU-declared name, e.g. "Crt"
    index: int         # record sequence number
    source: str        # repo-relative .tpu.N path
    codes: Tuple[StockCode, ...]


_PatchedUnit_py = PatchedUnit
PatchedUnit = _rust_cls("PatchedUnit") or _PatchedUnit_py


def default_patches_dirs() -> List[Path]:
    """Repo tools/tpXYZ.patches directories that exist, sorted."""
    from .toolchain import repo_root
    tools = repo_root() / "tools"
    if not tools.is_dir():
        return []
    return sorted(p for p in tools.iterdir()
                  if p.is_dir() and p.name.endswith(".patches"))


def _toolchain_build(builds: Sequence[str]) -> bool:
    """True when a patch record names a shipped toolchain build.

    The stock runtime builds are the ones a game could have been
    compiled with; an alternate replacement library is not.
    """
    return any(build in ("7.0", "7.01", "5.5") for build in builds)


def _patch_record_index(path: Path) -> Optional[int]:
    """Sequence number from <unit>.tpu.patch.N, else None."""
    match = re.fullmatch(r"(.+)\.tpu\.patch\.(\d+)", path.name)
    if not match:
        return None
    return int(match.group(2))


def patched_unit_code(directories=None) -> Tuple[PatchedUnit, ...]:
    """StockCode entries from recorded patched TPUs, deterministic.

    Each <unit>.tpu.patch.N with a valid sibling <unit>.tpu.N
    contributes its code blocks under the bundle name
    f"{base}{index}" (e.g. Crt1); orphans, malformed records
    and unparseable TPUs are skipped. `directories` defaults
    to the repo tools/tpXYZ.patches set; tests inject tmp dirs.

    A record for a build nobody shipped (the alternate
    replacement runtime's own R200FIX CRT) is not a game's
    patch: such records stay out of this registry, and their
    baked TPUs serve only as matching candidates.
    """
    from . import tpu as _tpu
    if directories is None:
        directories = default_patches_dirs()
    out: List[PatchedUnit] = []
    for directory in sorted(Path(d) for d in directories):
        try:
            files = sorted(directory.iterdir())
        except OSError:
            continue
        for path in files:
            index = _patch_record_index(path)
            if index is None:
                continue
            try:
                patch = parse_patch_file(path.read_text())
            except (OSError, ValueError):
                continue
            if not _toolchain_build(patch.builds):
                # Not a shipped toolchain build: an alternate
                # library's record, not a game's patch.
                continue
            tpu_path = path.with_name(
                f"{path.name[: -len(f'.patch.{index}')]}.{index}")
            try:
                data = tpu_path.read_bytes()
                unit = _tpu.parse_tpu(data)
            except (OSError, ValueError):
                continue
            if unit.name.lower() != patch.unit.lower():
                continue
            entries: Dict[int, List[Tuple[str, int]]] = {}
            for proc in unit.procs:
                for entry in unit.entries:
                    if entry.index == proc.entry and entry.block is not None:
                        entries.setdefault(entry.block, []).append(
                            (proc.name, entry.offset))
            codes = []
            for block in unit.blocks:
                code = bytes(block.code)
                if not code:
                    continue
                codes.append(StockCode(
                    unit=f"{patch.unit}{index}", build="patch",
                    source=str(tpu_path), sha256="",
                    block=block.index, code=code,
                    masked=_mask_positions(
                        code, [(r.offset, r.rtype) for r in block.relocs]),
                    procs=tuple(sorted(entries.get(block.index, ())))))
            out.append(PatchedUnit(
                unit=f"{patch.unit}{index}", base=patch.unit,
                index=index, source=str(tpu_path), codes=tuple(codes)))
    return tuple(out)
