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
