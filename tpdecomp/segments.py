"""Segment qualification for TP 7.0 EXEs: main, unit, stdlib, filler.

`relocation_segment_ranges` delimits the linked segments; this
classifies each one so later passes know what to decode: the main
program segment, user-unit segments, the standard-library segment,
and zero-dominant padding tails with no relocation sites (which
carry no code and are never emitted as units). Method per segment:
paragraph range and size, printable-ASCII share, far-call count
from a linear sweep, and verbatim code-window matches against the
bundled TURBO.TPLs with loader-relocated words wildcarded (a
verbatim match fails because linking rewrites segment words).
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .detect import detect
from .disasm import disassemble
from .mz import parse_mz
from .toolchain import repo_root
_TPL_VERSIONS = ("7.0", "7.01")
_TPL_NAMES = {"7.0": "tools/tp70/TURBO.TPL", "7.01": "tools/tp701/TURBO.TPL"}
_WINDOW = 128
_KEY_MIN = 24


@dataclass
class Segment:
    paragraph: int            # segment base, in paragraphs
    size: int                 # segment length, in bytes
    kind: str                 # "main", "unit", "stdlib", or "filler"
    ascii_share: int          # percent of bytes in 20h..7Eh
    far_calls: int            # far transfers in a linear sweep
    tpl_hit: Optional[str] = None   # TPL version with a verified code window


def bundled_tpls() -> Dict[str, bytes]:
    """Bundled TURBO.TPL images by version, skipping files not installed."""
    out = {}
    for version in _TPL_VERSIONS:
        path = repo_root() / _TPL_NAMES[version]
        if path.is_file():
            out[version] = path.read_bytes()
    return out


def _clean_runs(dirty: set, size: int):
    """Maximal [start, end) runs of `size` bytes avoiding `dirty` offsets."""
    runs, start = [], None
    for k in range(size + 1):
        if k not in dirty:
            if start is None:
                start = k
        elif start is not None:
            runs.append((start, k))
            start = None
    if start is not None:
        runs.append((start, size))
    return runs


def tpl_matches(seg: bytes, base: int, relocs: set, tpl: bytes,
                max_windows: int = 24) -> bool:
    """One verified code window of `seg` in `tpl`, else False.

    `base` is the segment's image offset and `relocs` holds image
    offsets of loader-relocated words, which are wildcarded on both
    sides. Only low-ASCII windows count, so per-program string
    tables cannot match; at most `max_windows` windows are tried.
    """
    tried = 0
    for off in range(0, len(seg) - _WINDOW, 512):
        if tried >= max_windows:
            break
        win = seg[off:off + _WINDOW]
        if sum(1 for b in win if 0x20 <= b < 0x7F) > _WINDOW // 2:
            continue
        tried += 1
        dirty = {r - (base + off) for r in relocs
                 if base + off <= r < base + off + _WINDOW}
        dirty.update({d + 1 for d in list(dirty)})
        keys = [(a, b) for a, b in _clean_runs(dirty, _WINDOW)
                if b - a >= _KEY_MIN]
        if not keys:
            continue
        a, b = max(keys, key=lambda t: t[1] - t[0])
        key = bytes(win[a:b])
        pos = tpl.find(key)
        while pos >= 0:
            cand = tpl[pos - a:pos - a + _WINDOW]
            if len(cand) == _WINDOW and all(
                    c == w for k, (c, w) in enumerate(zip(cand, win))
                    if k not in dirty):
                return True
            pos = tpl.find(key, pos + 1)
    return False


def qualify_segments(data: bytes) -> List[Segment]:
    """Classify every relocation-delimited segment of a TP 7.0 EXE.

    Precedence: the entry segment is main; a segment with no
    relocation sites and majority-zero bytes is filler; the
    segment holding the main program's System far-call target is
    stdlib; a segment with a verified TPL code window is stdlib
    too (covers unknown-build inputs whose System paragraph is
    not detected); the rest are user units. Unknown-build library
    code reads as unit, which decodes rather than skips: the safe
    direction until the build is identified.
    """
    from .reconstruct import analyse

    art = detect(data)
    if art.kind != "exe" or art.version != "7.0":
        raise ValueError("segment qualification needs a TP 7.0 EXE")
    mz = parse_mz(data)
    _, _, system_seg, _, _ = analyse(data)
    relocs = {seg * 16 + off for seg, off in mz.relocs}
    tpls = bundled_tpls()
    out = []
    for start, end in mz.relocation_segment_ranges():
        base, size = start * 16, (end - start) * 16
        seg = mz.image[base:base + size]
        inside = [r for r in relocs if base <= r < base + size]
        zeros = sum(1 for b in seg if b == 0)
        ascii_share = sum(1 for b in seg if 0x20 <= b < 0x7F)
        ascii_share = ascii_share * 100 // max(len(seg), 1)
        far_calls = sum(1 for i in disassemble(seg, 0, set())
                        if i.far_call is not None)
        hit = None
        kind = "unit"
        if start == mz.cs:
            kind = "main"
        elif not inside and zeros * 2 >= len(seg):
            kind = "filler"
        elif system_seg is not None and start <= system_seg < end:
            kind = "stdlib"
            hit = next((v for v, tpl in tpls.items()
                        if tpl_matches(seg, base, relocs, tpl)), None)
        else:
            hit = next((v for v, tpl in tpls.items()
                        if tpl_matches(seg, base, relocs, tpl)), None)
            if hit is not None:
                kind = "stdlib"
        out.append(Segment(start, size, kind, ascii_share, far_calls, hit))
    return out


# A unit's init body is its entry-point-0 procedure, which sits at
# the head of the unit's code segment; the startup prologue calls
# each unit's init in dependency order (System first). Runtime
# startup calls (StackCheck and System helpers) live far above
# this bound in BOMBKI, and a whole-image scan finds no other
# low-offset far call into any unit segment.
_INIT_OFFSET_MAX = 0x40


def unit_init_entries(data: bytes) -> Dict[int, int]:
    """Unit paragraph -> init offset, traced from the startup prologue.

    Each far call in the startup glue naming a low-offset entry of
    a linked segment is that unit's init call; units with no such
    call are init-less (no init section, nothing to trace). First
    call wins per segment: the init call precedes any other use.
    """
    from .reconstruct import analyse

    art = detect(data)
    if art.kind != "exe" or art.version != "7.0":
        raise ValueError("unit init tracing needs a TP 7.0 EXE")
    _, split, _, _, _ = analyse(data)
    inits: Dict[int, int] = {}
    for ins in split.prologue:
        if ins.far_call is None:
            continue
        seg, off = ins.far_call
        if off < _INIT_OFFSET_MAX:
            inits.setdefault(seg, off)
    return inits


@dataclass
class UnitAnalysis:
    paragraph: int                      # unit segment base, in paragraphs
    size: int                           # segment length, in bytes
    init: Optional[int]                 # traced init offset, if the unit has one
    spans: List[Tuple[int, int]]        # located framed procedures, segment-relative
    chunks: List[Tuple[int, int]]       # RET-aligned ranges over the non-span rest


def analyse_unit(data: bytes, paragraph: int) -> UnitAnalysis:
    """Entry handling for one unit segment: init, spans, chunk fallback.

    The spec for per-unit analysis entry (TODO item 1): the unit's
    init offset comes from `unit_init_entries` (init-less units get
    none and need no entry handling); framed procedures come from
    the same prologue-to-epilogue locator the main segment uses;
    every non-span gap is covered by RET-aligned chunk ranges via
    `_chunk_bounds`, so frameless code (unit 1C0Fh's tail) still
    gets entry ranges. Spans plus chunks tile the whole segment.
    """
    from .reconstruct import analyse, _chunk_bounds, _procedure_spans

    art = detect(data)
    if art.kind != "exe" or art.version != "7.0":
        raise ValueError("unit analysis needs a TP 7.0 EXE")
    mz = parse_mz(data)
    bounds = mz.relocation_segment_ranges()
    if paragraph not in [start for start, _ in bounds]:
        raise ValueError(f"paragraph {paragraph:#x} starts no segment")
    end = next(e for s, e in bounds if s == paragraph)
    base, size = paragraph * 16, (end - paragraph) * 16
    seg = mz.image[base:base + size]
    relocs = {r - base for r in
              {s * 16 + o for s, o in mz.relocs}
              if base <= r < base + size}
    spans = _procedure_spans(seg)
    chunks = []
    prev = 0
    for start, stop in spans + [(size, size)]:
        if start > prev:
            insns = disassemble(seg[prev:start], prev, relocs)
            chunks.extend((a, b) for a, b in
                          _chunk_bounds(seg, insns, prev, start))
        prev = max(prev, stop)
    inits = unit_init_entries(data)
    return UnitAnalysis(paragraph, size, inits.get(paragraph), spans, chunks)


def unit_name(paragraph: int) -> str:
    """Decoded unit name: TPD{paragraph:04X}, the bundle unit scheme."""
    return f"TPD{paragraph:04X}"


def proc_name(entry: int) -> str:
    """Anonymous procedure name by entry offset: P{entry:04X}.

    Span and chunk entries tile the segment without overlap, so
    entry offsets (and these names) are unique per unit. A unit's
    init body needs no name: it becomes the unit's init section.
    """
    return f"P{entry:04X}"


def proc_map(unit: UnitAnalysis) -> Dict[int, str]:
    """Entry offset -> procedure name for one unit's spans and chunks."""
    return {start: proc_name(start)
            for start, _ in unit.spans + unit.chunks}


@dataclass(frozen=True)
class UnitString:
    """One Pascal short-string record inside a unit segment.

    `kind` is the confidence comment the main segment's pre-entry
    tables carry (see reconstruct._string_kind), so a unit record and
    a pre-entry record read the same way: `code-referenced` when
    located unit code names the record address outright, `plain` when
    the payload looks like a short string, `possible` otherwise.
    """
    offset: int      # segment-relative offset of the length byte
    text: bytes      # payload, without the length byte
    kind: str        # confidence comment, e.g. "Pascal short string"
    run: int         # start offset of the record's run


def unit_strings(data: bytes, paragraph: int) -> List[UnitString]:
    """Short-string records of one unit segment, in offset order.

    The main segment's pre-entry detector with the same evidence
    rules applied to a unit:

    - located spans own their bytes (prologue-anchored, and their
      linear sweep consumes them whole, so no record hides inside
      them);
    - relocated words are code, not record bytes: the segment's own
      relocation sites plus their one-byte opcode are blocked. No
      BOMBKI or OTCHLAN record contains one (checked in the tests),
      which is what makes this evidence safe to use here;
    - records the located spans name through a direct operand are
      code-referenced.

    Residual (analysis-log, 2026-10-05): a frameless unit routine
    (BOMBKI unit 1C0Fh) has no prologue for the span locator, so its
    bytes read as `possible` records until the unit decoder locates
    that code by reachability. Standard-library and filler segments
    are the caller's to skip (unfiltered code reads as tables there).
    """
    from .reconstruct import (_direct_references, _pascal_string_runs,
                              _procedure_spans, _string_kind)

    art = detect(data)
    if art.kind != "exe" or art.version != "7.0":
        raise ValueError("unit strings need a TP 7.0 EXE")
    mz = parse_mz(data)
    bounds = mz.relocation_segment_ranges()
    if paragraph not in [start for start, _ in bounds]:
        raise ValueError(f"paragraph {paragraph:#x} starts no segment")
    end = next(e for s, e in bounds if s == paragraph)
    seg = mz.image[paragraph * 16:end * 16]
    spans = _procedure_spans(seg)
    relocs = {off for seg_no, off in mz.relocs
              if seg_no == paragraph and off + 2 <= len(seg)}
    blocked = {off for start, stop in spans for off in range(start, stop)}
    for off in relocs:
        blocked.update(range(max(0, off - 1), off + 2))
    span_insns = [ins for start, stop in spans
                  for ins in disassemble(seg[start:stop], start, relocs)]
    referenced = _direct_references(span_insns)
    out = []
    for run, records in _pascal_string_runs(seg, blocked):
        for offset, text in records:
            out.append(UnitString(offset, text,
                                  _string_kind(offset, text, referenced),
                                  run))
    return out


def far_proc_ref(target_para: int, target_off: int,
                 kinds: Dict[int, str],
                 maps: Dict[int, Dict[int, str]]) -> str:
    """Pascal reference text for a cross-unit far-call target.

    A known entry of a decoded unit becomes the qualified
    TPD{para}.P{off} call; anything else keeps the linkable
    TPDR{para} + {off}h form byte-identical to basm's (stdlib
    helpers and mid-range code never take Pascal names). Unit
    to main-segment calls are not observed and fall back to the
    linkable form like unknown targets.
    """
    if kinds.get(target_para) != "stdlib":
        name = maps.get(target_para, {}).get(target_off)
        if name is not None:
            return f"{unit_name(target_para)}.{name}"
    if target_off:
        return f"TPDR{target_para:04X} + {target_off:04X}h"
    return f"TPDR{target_para:04X}"
