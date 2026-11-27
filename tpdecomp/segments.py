"""Segment qualification for TP 7.0 EXEs: main, unit, system, filler.

`relocation_segment_ranges` delimits the linked segments; this
classifies each one so later passes know what to decode: the main
program segment, user-unit segments, the System unit segment,
and zero-dominant padding tails with no relocation sites (which
carry no code and are never emitted as units). Method per segment:
paragraph range and size, printable-ASCII share, far-call count
from a linear sweep, and verbatim code-window matches against the
bundled TURBO.TPLs with loader-relocated words wildcarded (a
verbatim match fails because linking rewrites segment words).
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

from ._accel import _enabled, _rust
from .detect import detect
from .disasm import Insn, _has_pfx, disassemble, str_const_assign, str_eq_cmp, write_stmt
from .helpers import shape_offsets
from .mz import parse_mz
from .toolchain import repo_root
from capstone.x86_const import (X86_INS_CALL, X86_INS_ENTER, X86_INS_HLT, X86_INS_IRET, X86_INS_JMP, X86_INS_LCALL, X86_INS_LJMP, X86_INS_RET, X86_INS_RETF)
_TPL_VERSIONS = ("7.0", "7.01")
_TPL_NAMES = {"7.0": "tools/tp70/TURBO.TPL", "7.01": "tools/tp701/TURBO.TPL"}
_WINDOW = 128
_KEY_MIN = 24


@dataclass
class Segment:
    paragraph: int            # segment base, in paragraphs
    size: int                 # segment length, in bytes
    kind: str                 # "main", "unit", "system", or "filler"
    ascii_share: int          # percent of bytes in 20h..7Eh
    far_calls: int            # far transfers in a linear sweep
    tpl_hit: Optional[str] = None   # TPL version with a verified code window


#: The kept dataclasses under fallback names (the classes keep
#: their names, so reprs never change); the public names below
#: bind the Rust twins when the extension has them, so both
#: paths build one uniform type.
_Segment_py = Segment


def _rust_cls(name):
    return getattr(_rust, name) if _rust is not None else None


Segment = _rust_cls("Segment") or _Segment_py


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
    """Routes to Rust unless disabled; see `_tpl_matches_py`."""
    if not _enabled():
        return _tpl_matches_py(seg, base, relocs, tpl, max_windows)
    return _rust.tpl_matches(seg, base, relocs, tpl, max_windows)


def _tpl_matches_py(seg: bytes, base: int, relocs: set, tpl: bytes,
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
    the System unit; a segment with a verified TPL code window is
    the System unit too (covers unknown-build inputs whose System
    paragraph is not detected - in practice only System code has
    ever matched); the rest are user units. Unknown-build library code reads as unit, which
    decodes rather than skips: the safe direction until the
    build is identified.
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
            kind = "system"
            hit = next((v for v, tpl in tpls.items()
                        if tpl_matches(seg, base, relocs, tpl)), None)
        else:
            hit = next((v for v, tpl in tpls.items()
                        if tpl_matches(seg, base, relocs, tpl)), None)
            if hit is not None:
                kind = "system"
        out.append(Segment(start, size, kind, ascii_share, far_calls, hit))
    return out


def unit_init_entries(data: bytes) -> Dict[int, int]:
    """Unit paragraph -> init offset, traced from the startup prologue.

    The startup glue is System-init first, then one far call per
    uses-unit with an initialization section, in uses order, all
    before the main frame (probes/py/gplusframe_probe.py, cases
    GU1/GU2/GU3/GUP). Each such pre-frame call is that unit's
    init call - System's own offset-0 trampoline included -
    whatever the offset: a unit's init routine is its last
    routine in its code segment, so its offset grows with the
    unit and no bound separates it from ordinary entries. Units
    with no pre-frame call are init-less (no init section,
    nothing to trace). First call wins per segment: the init
    call precedes any other use.
    """
    from .reconstruct import analyse

    art = detect(data)
    if art.kind != "exe" or art.version != "7.0":
        raise ValueError("unit init tracing needs a TP 7.0 EXE")
    _, split, _, _, _ = analyse(data)
    inits: Dict[int, int] = {}
    for ins in split.prologue:
        if ins.text == "push bp" or ins.id == X86_INS_ENTER:
            break
        if ins.far_call is None:
            continue
        seg, off = ins.far_call
        inits.setdefault(seg, off)
    return inits


def startup_init_order(prologue, system_seg: int) -> Optional[List[int]]:
    """Ordered unit segments from the startup init-call run, else None.

    The main prologue opens with the System init call, then one
    far call per uses-unit with an initialization section, in
    uses-init order (same evidence as unit_init_entries;
    probes/py/gplusframe_probe.py GU1/GU2/GU3/GUP pin the
    shape, init-less units getting no call) up to the main
    frame. Returns those unit segments in call order with
    the System call dropped and repeats keeping first
    occurrence. Declines (None) unless the run is followed
    by the frame (`push bp` with `mov bp, sp`, or `enter`),
    so body far calls can never read as init evidence, and
    unless every call is a relocated lcall.
    """
    n = len(prologue)
    if n < 1:
        return None
    first = prologue[0]
    if first.far_call is None or first.id != X86_INS_LCALL \
            or not first.reloc:
        return None
    order: List[int] = []
    pos = 1
    while pos < n:
        ins = prologue[pos]
        if ins.far_call is not None and ins.id == X86_INS_LCALL \
                and ins.reloc:
            if ins.far_call[0] != system_seg \
                    and ins.far_call[0] not in order:
                order.append(ins.far_call[0])
            pos += 1
            continue
        break
    if pos >= n:
        return None
    head = prologue[pos]
    if head.id == X86_INS_ENTER:
        return order
    if head.text != "push bp" or pos + 1 >= n \
            or prologue[pos + 1].text != "mov bp, sp":
        return None
    return order


@dataclass
class UnitAnalysis:
    paragraph: int                      # unit segment base, in paragraphs
    size: int                           # segment length, in bytes
    init: Optional[int]                 # traced init offset, if the unit has one
    spans: List[Tuple[int, int]]        # located framed procedures, segment-relative
    chunks: List[Tuple[int, int]]       # RET-aligned ranges over the non-span rest


_UnitAnalysis_py = UnitAnalysis
UnitAnalysis = _rust_cls("UnitAnalysis") or _UnitAnalysis_py


@lru_cache(maxsize=32)
def analyse_unit(data: bytes, paragraph: int) -> UnitAnalysis:
    """Cache the entry and chunk analysis for a linked unit."""
    if _enabled() and type(data) is bytes and type(paragraph) is int \
            and 0 <= paragraph <= 0xFFFF:
        return _rust.analyse_unit(data, paragraph)
    return _analyse_unit_py(data, paragraph)


def _analyse_unit_py(data: bytes, paragraph: int) -> UnitAnalysis:
    """Entry handling for one unit segment: init, spans, chunk fallback.

    Memoized: the analysis is deterministic per image bytes,
    and callers never mutate the returned spans/chunks lists.

    The spec for per-unit analysis entry (TODO item 2): the unit's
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
    # Located subset, as every main-segment consumer takes: a
    # prologue byte pattern inside an earlier span (an `enter`
    # opcode inside operand bytes, sweeping cleanly to the
    # shared epilogue) is code of that span, not a second
    # top-level procedure - kept raw it would invert the
    # tiling ranges downstream.
    spans: List[Tuple[int, int]] = []
    for start, stop in _procedure_spans(seg):
        if not spans or start >= spans[-1][1]:
            spans.append((start, stop))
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


@dataclass(frozen=True)
class UnitReachability:
    """Direct-control-flow evidence for code bytes in one linked unit.

    `code_offsets` contains bytes reached through a unique instruction
    decode. `ambiguous_offsets` are bytes decoded differently from
    overlapping roots and are deliberately excluded from that set.
    Bytes not reached are unknown, not proven data. `unresolved` records
    paths stopped at undecodable bytes, indirect jumps, or external far
    jumps. Indirect calls are also recorded without stopping fallthrough;
    an entry is (source offset, reason, target offset if known).
    """
    paragraph: int
    size: int
    roots: Tuple[int, ...]
    instructions: Tuple[Insn, ...]
    code_offsets: FrozenSet[int]
    ambiguous_offsets: FrozenSet[int]
    unknown_offsets: FrozenSet[int]
    unresolved: Tuple[Tuple[int, str, Optional[int]], ...]


_UnitReachability_py = UnitReachability
UnitReachability = _rust_cls("UnitReachability") or _UnitReachability_py


def unit_reachability(data: bytes, paragraph: int) -> UnitReachability:
    """Trace reachable instructions from the unit's known entry points."""
    if _enabled() and type(data) is bytes and type(paragraph) is int \
            and 0 <= paragraph <= 0xFFFF:
        return _rust.unit_reachability(data, paragraph)
    return _unit_reachability_py(data, paragraph)


def _unit_reachability_py(data: bytes, paragraph: int) -> UnitReachability:
    """Trace direct control flow from known entries without guessing data.

    Roots are prologue-located procedure starts, the traced unit init, and
    offsets named by relocated far calls into this segment. Near calls add
    their target and continue at the return address; conditional branches
    add both paths; direct jumps only add their target. Indirect jumps and
    undecodable bytes stop that path. Indirect calls preserve their return
    path but record the unknown callee. External far calls return to the
    fallthrough; external far jumps stop it.

    This is an evidence pass, not a full x86 emulator: unvisited bytes remain
    unknown and are never inferred to be string data by this function.
    """
    analysis = analyse_unit(data, paragraph)
    mz = parse_mz(data)
    base = paragraph * 16
    segment = mz.image[base:base + analysis.size]
    relocs: Set[int] = {offset for holder, offset in mz.relocs
                        if holder == paragraph}

    roots = {start for start, _ in analysis.spans}
    if analysis.init is not None:
        roots.add(analysis.init)
    invalid_roots = {target for target in roots
                     if not 0 <= target < analysis.size}
    roots.difference_update(invalid_roots)
    for holder, offset in mz.relocs:
        site = holder * 16 + offset
        if site < 3 or site + 2 > len(mz.image) \
                or mz.image[site - 3] != 0x9A \
                or mz.word(site) != paragraph:
            continue
        target = int.from_bytes(mz.image[site - 2:site], "little")
        if 0 <= target < analysis.size:
            roots.add(target)
        else:
            invalid_roots.add(target)

    pending = deque(sorted(roots))
    scheduled = set(roots)
    decoded: Dict[int, Insn] = {}
    owners = defaultdict(set)
    unresolved: Set[Tuple[int, str, Optional[int]]] = {
        (target, "entry outside unit", target) for target in invalid_roots
    }

    def schedule(source: int, target: int, reason: str) -> None:
        if 0 <= target < analysis.size:
            if target not in scheduled:
                scheduled.add(target)
                pending.append(target)
        else:
            unresolved.add((source, reason, target))

    while pending:
        cursor = pending.popleft()
        while 0 <= cursor < analysis.size and cursor not in decoded:
            # Fifteen bytes is the maximum x86 instruction length.
            insns = disassemble(segment[cursor:cursor + 15], cursor, relocs)
            if not insns or insns[0].addr != cursor or insns[0].id == 0:
                unresolved.add((cursor, "undecodable byte", None))
                break
            ins = insns[0]
            decoded[cursor] = ins
            for offset in range(ins.addr, ins.end):
                owners[offset].add(ins.addr)

            if ins.far_call is not None:
                target_segment, target_offset = ins.far_call
                is_far_jump = ins.raw[:1] == b"\xEA"
                if target_segment == paragraph:
                    schedule(ins.addr, target_offset, "far target outside unit")
                elif is_far_jump:
                    unresolved.add((ins.addr, "external far jump", None))
                if is_far_jump:
                    break
            elif ins.branch_target is not None:
                if (ins.id == X86_INS_JMP and not _has_pfx(ins.raw, b"\xf2")):
                    schedule(ins.addr, ins.branch_target, "jump target outside unit")
                    break
                if (ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")):
                    schedule(ins.addr, ins.branch_target, "call target outside unit")
                else:
                    schedule(ins.addr, ins.branch_target,
                             "branch target outside unit")
            elif ((ins.id == X86_INS_JMP and not _has_pfx(ins.raw, b"\xf2")) or ins.id == X86_INS_LJMP):
                unresolved.add((ins.addr, "indirect jump", None))
                break
            elif ((ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")) or ins.id == X86_INS_LCALL):
                unresolved.add((ins.addr, "indirect call", None))

            if ((ins.id == X86_INS_RET and not _has_pfx(ins.raw, b"\xf2\xf3"))
                        or (ins.id == X86_INS_RETF
                            and not _has_pfx(ins.raw, b"\xf2"))
                        or ins.id == X86_INS_IRET
                        or ins.id == X86_INS_HLT):
                break
            cursor = ins.end

    ambiguous = frozenset(offset for offset, starts in owners.items()
                          if len(starts) > 1)
    code_offsets = frozenset(offset for offset, starts in owners.items()
                             if len(starts) == 1)
    unknown_offsets = frozenset(set(range(analysis.size))
                                - code_offsets - ambiguous)
    return UnitReachability(
        paragraph, analysis.size, tuple(sorted(roots)),
        tuple(decoded[offset] for offset in sorted(decoded)), code_offsets,
        ambiguous, unknown_offsets,
        tuple(sorted(unresolved, key=lambda edge: (edge[0], edge[1],
                                                   -1 if edge[2] is None else edge[2]))))


@dataclass(frozen=True)
class UnitRoutine:
    """Direct-flow region reached from one candidate routine entry."""
    entry: int
    code_offsets: FrozenSet[int]
    calls: Tuple[Tuple[int, int], ...]  # (call site, near target)
    exits: Tuple[Tuple[int, str, Optional[int]], ...]
    unresolved: Tuple[Tuple[int, str, Optional[int]], ...]


_UnitRoutine_py = UnitRoutine
UnitRoutine = _rust_cls("UnitRoutine") or _UnitRoutine_py


@dataclass(frozen=True)
class UnitRoutineAnalysis:
    """Candidate routine regions; shared offsets can have multiple owners."""
    routines: Tuple[UnitRoutine, ...]
    shared_offsets: FrozenSet[int]
    unowned_code_offsets: FrozenSet[int]


_UnitRoutineAnalysis_py = UnitRoutineAnalysis
UnitRoutineAnalysis = (
    _rust_cls("UnitRoutineAnalysis") or _UnitRoutineAnalysis_py)


def unit_routines(reachability: UnitReachability) -> UnitRoutineAnalysis:
    """Partition reached code by known and direct near-call entry candidates.

    Near calls contribute an entry but only their return continuation is
    traversed in the caller. Conditional branches explore both paths. A
    direct jump to another known entry is recorded as a tail transfer;
    otherwise it remains in the current region. Multiple entries may own
    the same instructions when the original code shares a tail. This is
    routine-boundary evidence, not proof of Pascal procedure declarations.
    """
    instructions = {ins.addr: ins for ins in reachability.instructions}
    entries = set(reachability.roots)
    entries.update(ins.branch_target for ins in reachability.instructions
                   if (ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")) and ins.branch_target is not None
                   and 0 <= ins.branch_target < reachability.size)
    entries.update(ins.far_call[1] for ins in reachability.instructions
                   if ins.far_call is not None
                   and ins.far_call[0] == reachability.paragraph
                   and 0 <= ins.far_call[1] < reachability.size)

    routines = []
    owners = defaultdict(set)
    for entry in sorted(entries):
        pending = [entry]
        seen = set()
        calls = set()
        exits = set()
        unresolved = set()
        while pending:
            cursor = pending.pop()
            while 0 <= cursor < reachability.size and cursor not in seen:
                ins = instructions.get(cursor)
                if ins is None:
                    unresolved.add((cursor, "instruction not reached", None))
                    break
                seen.add(cursor)
                for offset in range(ins.addr, ins.end):
                    owners[offset].add(entry)

                if ins.far_call is not None:
                    target_segment, target_offset = ins.far_call
                    is_far_jump = ins.raw[:1] == b"\xEA"
                    if is_far_jump:
                        if target_segment != reachability.paragraph:
                            exits.add((ins.addr, "external far jump", None))
                        elif target_offset in entries and target_offset != entry:
                            exits.add((ins.addr, "tail jump", target_offset))
                        else:
                            pending.append(target_offset)
                        break
                    cursor = ins.end
                    continue

                if ins.branch_target is not None:
                    if (ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")):
                        calls.add((ins.addr, ins.branch_target))
                        cursor = ins.end
                        continue
                    if (ins.id == X86_INS_JMP and not _has_pfx(ins.raw, b"\xf2")):
                        target = ins.branch_target
                        if target in entries and target != entry:
                            exits.add((ins.addr, "tail jump", target))
                        elif 0 <= target < reachability.size:
                            pending.append(target)
                        else:
                            unresolved.add((ins.addr, "jump target outside unit",
                                            target))
                        break
                    if 0 <= ins.branch_target < reachability.size:
                        pending.append(ins.branch_target)
                    else:
                        unresolved.add((ins.addr, "branch target outside unit",
                                        ins.branch_target))
                elif ((ins.id == X86_INS_JMP and not _has_pfx(ins.raw, b"\xf2")) or ins.id == X86_INS_LJMP):
                    exits.add((ins.addr, "indirect jump", None))
                    unresolved.add((ins.addr, "indirect jump", None))
                    break
                elif ((ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")) or ins.id == X86_INS_LCALL):
                    unresolved.add((ins.addr, "indirect call", None))

                if ((ins.id == X86_INS_RET and not _has_pfx(ins.raw, b"\xf2\xf3"))
                        or (ins.id == X86_INS_RETF
                            and not _has_pfx(ins.raw, b"\xf2"))
                        or ins.id == X86_INS_IRET
                        or ins.id == X86_INS_HLT):
                    exits.add((ins.addr, ins.mnemonic, None))
                    break
                cursor = ins.end

        routines.append(UnitRoutine(
            entry, frozenset(offset for offset, starts in owners.items()
                             if entry in starts),
            tuple(sorted(calls)),
            tuple(sorted(exits, key=lambda edge: (edge[0], edge[1],
                                                   -1 if edge[2] is None else edge[2]))),
            tuple(sorted(unresolved, key=lambda edge: (edge[0], edge[1],
                                                       -1 if edge[2] is None else edge[2])))))

    shared = frozenset(offset for offset, starts in owners.items()
                       if len(starts) > 1)
    owned = frozenset(owners)
    return UnitRoutineAnalysis(
        tuple(routines), shared,
        reachability.code_offsets - owned)


@dataclass(frozen=True)
class UnitRegion:
    """One ordered interval of a linked-unit segment layout."""
    start: int
    end: int
    kind: str  # "code", "unknown", or "ambiguous"
    entries: Tuple[int, ...]      # routine entries owning bytes here
    shared: bool                  # any byte owned by multiple entries
    relocs: Tuple[int, ...]       # relocation word offsets in the interval
    candidates: Tuple[int, ...]   # string-candidate offsets intersecting it


_UnitRegion_py = UnitRegion
UnitRegion = _rust_cls("UnitRegion") or _UnitRegion_py


@dataclass(frozen=True)
class UnitLayout:
    """Complete ordered region tiling of one linked-unit segment."""
    paragraph: int
    size: int
    regions: Tuple[UnitRegion, ...]


_UnitLayout_py = UnitLayout
UnitLayout = _rust_cls("UnitLayout") or _UnitLayout_py


def unit_layout(data: bytes, paragraph: int,
                reachability: Optional[UnitReachability] = None,
                routines: Optional[UnitRoutineAnalysis] = None,
                candidates: Optional[List[UnitString]] = None
               ) -> UnitLayout:
    """Routes to Rust unless disabled; see `_unit_layout_py`."""
    if reachability is None:
        reachability = unit_reachability(data, paragraph)
    if routines is None:
        routines = unit_routines(reachability)
    if candidates is None:
        candidates = unit_strings(data, paragraph, reachability)
    if not _enabled():
        return _unit_layout_py(data, paragraph, reachability, routines,
                               candidates)
    return _rust.unit_layout(data, paragraph, reachability, routines,
                             candidates)


def _unit_layout_py(data: bytes, paragraph: int,
                    reachability: Optional[UnitReachability] = None,
                    routines: Optional[UnitRoutineAnalysis] = None,
                    candidates: Optional[List[UnitString]] = None
                   ) -> UnitLayout:
    """Tile a unit segment into ordered code/unknown regions.

    Code bytes are the reachability-owned set, unknown the unvisited
    remainder (ambiguous decodes get their own kind when present).
    Entries name the routines owning bytes in each code region; shared
    flags multi-owned bytes. Relocation sites and intersecting string
    candidates are listed per region so a future emitter can preserve
    fixups and never emit code-overlapping candidates as data. This is
    layout evidence, not a source emitter: unknown stays numeric.
    """
    if reachability is None:
        reachability = unit_reachability(data, paragraph)
    if reachability.paragraph != paragraph:
        raise ValueError("unit reachability does not match the requested segment")
    if routines is None:
        routines = unit_routines(reachability)
    if candidates is None:
        candidates = unit_strings(data, paragraph, reachability)
    mz = parse_mz(data)
    relocs = sorted(offset for holder, offset in mz.relocs
                    if holder == paragraph and 0 <= offset < reachability.size)
    owners: Dict[int, List[int]] = {}
    for routine in routines.routines:
        for offset in routine.code_offsets:
            owners.setdefault(offset, []).append(routine.entry)
    regions = []
    cursor = 0
    while cursor < reachability.size:
        if cursor in reachability.ambiguous_offsets:
            kind = "ambiguous"
        elif cursor in reachability.code_offsets:
            kind = "code"
        else:
            kind = "unknown"
        stop = cursor + 1
        while stop < reachability.size:
            if stop in reachability.ambiguous_offsets:
                next_kind = "ambiguous"
            elif stop in reachability.code_offsets:
                next_kind = "code"
            else:
                next_kind = "unknown"
            if next_kind != kind:
                break
            stop += 1
        entries = sorted({entry for offset in range(cursor, stop)
                          for entry in owners.get(offset, ())})
        shared = any(offset in routines.shared_offsets
                     for offset in range(cursor, stop))
        region_relocs = tuple(offset for offset in relocs
                              if cursor <= offset < stop)
        region_cands = tuple(record.offset for record in candidates
                             if record.offset < stop
                             and record.offset + len(record.text) + 1 > cursor)
        regions.append(UnitRegion(cursor, stop, kind, tuple(entries), shared,
                                  region_relocs, region_cands))
        cursor = stop
    return UnitLayout(paragraph, reachability.size, tuple(regions))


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
    code_overlap: bool = False      # uniquely reachable code owns candidate bytes
    ambiguous_overlap: bool = False # overlapping instruction decodes own bytes


_UnitString_py = UnitString
UnitString = _rust_cls("UnitString") or _UnitString_py


def unit_strings(data: bytes, paragraph: int,
                 reachability: Optional[UnitReachability] = None
                ) -> List[UnitString]:
    """Find short-string records and annotate instruction overlaps."""
    if _enabled() and type(data) is bytes and type(paragraph) is int \
            and 0 <= paragraph <= 0xFFFF \
            and (reachability is None or isinstance(reachability, _rust.UnitReachability)):
        return _rust.unit_strings(data, paragraph, reachability)
    return _unit_strings_py(data, paragraph, reachability)


def _unit_strings_py(data: bytes, paragraph: int,
                     reachability: Optional[UnitReachability] = None
                    ) -> List[UnitString]:
    """Short-string records of one unit segment, in offset order.

    The main segment's pre-entry detector with the same evidence
    rules applied to a unit:

    - located spans own their bytes (prologue-anchored, and their
      linear sweep consumes them whole, so no record hides inside
      them);
    - relocated words are code, not record bytes: the segment's own
      relocation sites plus their one-byte opcode are blocked. No
      analyzed record contains one (checked in the tests),
      which is what makes this evidence safe to use here;
    - records the located spans name through a direct operand are
      code-referenced.
    - short records below the table thresholds join when a
      `push cs` far-pointer use anchors their start (see
      `_code_string_uses`): the use proves a code address
      holds a literal, while the tiling and hoisting gates
      downstream still reject anything they cannot place.
    Admission is two-tiered: tier 1 holds all-printable
    chains (the table size rules do not apply to them),
    tier 2 the remaining NUL-free chains, which join via
    the table size backstop, anchored (whatever the
    payload holds), or when they exactly tile a leftover
    gap sub-range with every start referenced and
    unblocked.

    Pass `unit_reachability` as `reachability` to mark candidate records
    that overlap uniquely reached code or conflicting instruction decodes.
    Candidates without those flags are still not proven data if their bytes
    were never reached.

    Residual (analysis-log, 2026-10-06): a frameless unit routine
    (e.g. in a Crt segment) has no prologue for the span locator,
    so some
    code bytes read as `possible` record candidates. Reachability from
    known entries identifies a subset; unvisited bytes remain unknown,
    not proven string data.
    Standard-library and filler segments are the caller's to skip
    (unfiltered code reads as tables there).
    """
    from .reconstruct import (_code_string_uses, _direct_references,
                              _pascal_string_runs,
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
    if reachability is not None \
            and (reachability.paragraph != paragraph
                 or reachability.size != len(seg)):
        raise ValueError("unit reachability does not match the requested segment")
    spans = _procedure_spans(seg)
    relocs = {off for seg_no, off in mz.relocs
              if seg_no == paragraph and off + 2 <= len(seg)}
    blocked = {off for start, stop in spans for off in range(start, stop)}
    for off in relocs:
        blocked.update(range(max(0, off - 1), off + 2))
    span_insns = [ins for start, stop in spans
                  for ins in disassemble(seg[start:stop], start, relocs)]
    # Far calls name entries in other segments (System helpers or unit
    # entries), not string literals in this segment: their offset operands
    # can numerically coincide with a unit offset (0369h naming
    # both a System helper and a unit offset in one binary) and must
    # not count as a
    # direct string reference.
    referenced = _direct_references(
        [ins for ins in span_insns if ins.far_call is None])
    # Short records the table rules miss (`01 '+'`, `03 'tst'`):
    # only `push cs` far-pointer uses anchor them, never bare
    # immediates (decimal `mov di, 0` would flood) or data
    # pointers (`push ds` names variables, not records).
    uses = _code_string_uses(span_insns)
    out = []

    def make(offset: int, text: bytes, run: int) -> UnitString:
        record_offsets = range(offset, offset + len(text) + 1)
        code_overlap = reachability is not None and any(
            byte in reachability.code_offsets for byte in record_offsets)
        ambiguous_overlap = reachability is not None and any(
            byte in reachability.ambiguous_offsets for byte in record_offsets)
        return UnitString(offset, text,
                          _string_kind(offset, text, referenced),
                          run, code_overlap, ambiguous_overlap)

    for run, records in _pascal_string_runs(seg, blocked, referenced,
                                            anchored_starts=uses):
        for offset, text in records:
            out.append(make(offset, text, run))
    # Tier-2 tiling pass: a NUL-free length-valid chain that
    # exactly fills a leftover gap sub-range joins whatever
    # its payload holds when every start is referenced and
    # unblocked. Gap boundaries plus exact fit plus
    # references are stronger evidence than the table size
    # thresholds (bare immediates stay out of the unbounded
    # anchored rescue above - a bare `mov di, 0` cannot
    # flood a bounded exact fit the way it floods open
    # space). Gaps follow analyse_unit spans, the same set
    # the tiling gate checks.
    taken = sorted((record.offset, record.offset + len(record.text) + 1)
                   for record in out)
    previous = 0
    for start, stop in analyse_unit(data, paragraph).spans:
        lo, hi = previous, start
        previous = stop
        cursor = lo
        for taken_lo, taken_hi in taken:
            if taken_hi <= cursor or taken_lo >= hi:
                continue
            if taken_lo > cursor:
                out.extend(_tile_tier2(seg, cursor, taken_lo, blocked,
                                       referenced, make))
            cursor = max(cursor, taken_hi)
        if cursor < hi:
            out.extend(_tile_tier2(seg, cursor, hi, blocked,
                                   referenced, make))
    out.sort(key=lambda record: record.offset)
    return out


def _tile_tier2(seg: bytes, lo: int, hi: int, blocked: Set[int],
                referenced: Set[int], make) -> List[UnitString]:
    """Tier-2 records exactly filling [lo, hi), else empty.

    Every link must be length-valid (empty E2-style records
    included), NUL-free, unblocked, and referenced; the
    cursor must land exactly on hi.
    """
    found = []
    cursor = lo
    while cursor < hi:
        length = seg[cursor]
        end = cursor + length + 1
        if end > hi or cursor in blocked:
            return []
        text = bytes(seg[cursor + 1:end])
        if 0 in text or cursor not in referenced:
            return []
        if any(off in blocked for off in range(cursor + 1, end)):
            return []
        found.append(make(cursor, text, lo))
        cursor = end
    return found if cursor == hi and found else []


@dataclass(frozen=True)
class UnitSpanCoverage:
    """Literal-run evidence for one unit procedure span.

    `records` are the string-record offsets preceding the span in
    order; `first_uses` pairs each with the family of its first
    recognized use ("write", "strassign", "eq") in first-use order.
    `uncovered` holds run records no recognized shape names;
    `foreign` holds run records also named outside this span (fatal
    to per-procedure literal hoisting, which emits one copy per
    procedure). This is layout evidence for the unit emitter, not
    a conversion: unrenderable uses (computed longs live only in
    body and pre-entry code, never in unit spans) are a separate
    inventory.
    """
    span: Tuple[int, int]
    records: Tuple[int, ...]
    first_uses: Tuple[Tuple[int, str], ...]
    uncovered: Tuple[int, ...]
    foreign: Tuple[int, ...]


_UnitSpanCoverage_py = UnitSpanCoverage
UnitSpanCoverage = _rust_cls("UnitSpanCoverage") or _UnitSpanCoverage_py


def unit_run_coverage(data: bytes, paragraph: int) -> Tuple[UnitSpanCoverage, ...]:
    """First-use literal coverage per procedure span of one unit.

    Sweeps each located span with the literal-carrying recognizers
    (compositional Write plus string assignment and string compare)
    and matches the first-use order against the records preceding
    the span. Helpers come from the linked System segment by
    fingerprint, so per-link offsets do not matter. Spans whose
    records all match in order with no foreign uses are emittable
    as [run, proc] repetitions; anything else keeps the OMF
    representation.
    """
    from .reconstruct import analyse
    analysis = analyse_unit(data, paragraph)
    mz = parse_mz(data)
    base = paragraph * 16
    segment = bytes(mz.image[base:base + analysis.size])
    relocs = {offset for holder, offset in mz.relocs if holder == paragraph}
    _, _, system_seg, _, _ = analyse(data)
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16]) \
        if system_seg is not None and system_seg in bounds else {}
    records = unit_strings(data, paragraph)
    users: Dict[int, List[int]] = {}
    span_sites: Dict[int, List[Tuple[int, str]]] = {}
    for index, (start, end) in enumerate(analysis.spans):
        body = disassemble(segment[start:end], start,
                           {offset for offset in relocs
                            if start <= offset < end})
        order: List[Tuple[int, str]] = []
        seen: Set[int] = set()
        for pos in range(len(body)):
            hit = write_stmt(body, pos, helpers)
            if hit is not None:
                for group in hit[1]:
                    if group[0] == "str" and group[1] == "cs" \
                            and group[2] not in seen:
                        seen.add(group[2])
                        order.append((group[2], "write"))
                        users.setdefault(group[2], []).append(index)
                continue
            for recognizer, family, slot in (
                    (str_const_assign, "strassign", 1),
                    (str_eq_cmp, "str_eq", 1)):
                try:
                    found = recognizer(body, pos, helpers)
                except Exception:
                    found = None
                if found is not None and found[slot] not in seen:
                    seen.add(found[slot])
                    order.append((found[slot], family))
                    users.setdefault(found[slot], []).append(index)
                    break
        span_sites[index] = order
    out = []
    previous = 0
    for index, (start, end) in enumerate(analysis.spans):
        run = tuple(record.offset for record in records
                    if previous <= record.offset < start)
        first = tuple(span_sites[index])
        uncovered = tuple(offset for offset in run
                          if offset not in {offset for offset, _ in first})
        foreign = tuple(offset for offset in run
                        if any(user != index
                               for user in users.get(offset, [])))
        out.append(UnitSpanCoverage((start, end), run, first,
                                    uncovered, foreign))
        previous = end
    return tuple(out)


def far_proc_ref(target_para: int, target_off: int,
                 kinds: Dict[int, str],
                 maps: Dict[int, Dict[int, str]]) -> str:
    """Pascal reference text for a cross-unit far-call target.

    A known entry of a decoded unit becomes the qualified
    TPD{para}.P{off} call; anything else keeps the linkable
    TPDR{para} + {off}h form byte-identical to basm's (System
    helpers and mid-range code never take Pascal names). Unit
    to main-segment calls are not observed and fall back to the
    linkable form like unknown targets.
    """
    if kinds.get(target_para) != "system":
        name = maps.get(target_para, {}).get(target_off)
        if name is not None:
            return f"{unit_name(target_para)}.{name}"
    if target_off:
        return f"TPDR{target_para:04X} + {target_off:04X}h"
    return f"TPDR{target_para:04X}"
