"""Literal init matchers for the bundled stock TPUs.

A linked unit segment is identified by the init body it runs: unit
startup sections always link whole, so their bytes are a stable
fingerprint (unlike procedure bodies, which a game build may patch -
BOMBKI's Crt AssignCrt driver word differs from stock while its init
does not). Comparison is literal with loader-relocated words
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
from .mz import parse_mz
from .toolchain import repo_root

_TPU_MAGIC = re.compile(b"TPUQ|TPU9|TPU6")


@dataclass(frozen=True)
class StockInit:
    """One stock unit's init body, with provenance."""
    unit: str                 # TPU-declared name, e.g. "Crt"
    build: str                # "7.0", "7.01", "5.5", "BPL 1.6", ...
    source: str               # repo-relative provider file
    sha256: str               # provider file bytes at extraction
    code: bytes               # init block code as stored in the TPU
    masked: FrozenSet[int]    # byte positions to ignore when matching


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
    bpl = repo_root() / "tools" / "bpo701.all" / "Addons" / "BPL 1.6"
    roots.append((bpl, "BPL 1.6"))
    return roots


def _iter_tpus(data: bytes):
    """(offset, parsed TPU) for every unit image in a TPL/TPU file."""
    for match in _TPU_MAGIC.finditer(data):
        try:
            unit = tpu.parse_tpu(data[match.start():])
        except Exception:
            continue
        yield match.start(), unit


@lru_cache(maxsize=1)
def stock_unit_inits() -> Tuple[StockInit, ...]:
    """Init bodies of all stock TPUs found in the installed toolchains."""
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
    build: str                # "7.0", "7.01", "5.5", "BPL 1.6", ...
    source: str               # repo-relative provider file
    sha256: str               # provider file bytes at extraction
    block: int                # code block index inside the TPU
    code: bytes               # block bytes as stored in the TPU
    masked: FrozenSet[int]    # byte positions to ignore when matching
    procs: Tuple[Tuple[str, int], ...]  # (name, block offset) entries inside


@dataclass(frozen=True)
class StockCodeHit:
    """One placed stock code block inside a linked segment."""
    unit: str
    build: str
    procs: Tuple[str, ...]    # entry names of the matched block
    offset: int               # segment offset the block starts at
    block: int = -1           # code block index inside the TPU
    entries: Tuple[Tuple[str, int], ...] = ()  # (name, block offset) entries


@lru_cache(maxsize=1)
def stock_unit_code() -> Tuple[StockCode, ...]:
    """Every code block of all stock TPUs in the installed toolchains."""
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


# Parameter lists for stock routines with trivially emittable calls
# (Delay/Sound/TextColor/TextBackground take one word; the armless
# routines take none). A stub interface declaring entries bare makes
# TPC reject any call with arguments (Error 85), so bundle stubs
# spell these out. Pops verified against the linked bodies (retf 2
# for the four, bare retf otherwise); KeyPressed/ReadKey return
# values and are deliberately absent.
STOCK_SIGNATURES: Dict[str, str] = {
    "Delay": "(Ms: Word)",
    "Sound": "(Hz: Word)",
    "TextColor": "(Color: Byte)",
    "TextBackground": "(Color: Byte)",
}


def stock_signature(name: str) -> str:
    """Parameter list for a stock routine, or "" when unknown."""
    return STOCK_SIGNATURES.get(name, "")
