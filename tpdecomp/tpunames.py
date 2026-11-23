"""Name bundle symbols from original TPUs next to the input EXE.

For each TPU in the executable's directory, masked code bytes identify the
linked unit segment: EXE relocation words and TPU fixup spans mask on their
own side (linked segment words and block-relative offsets both move, so each
side masks what the link changes). A matched unit takes the TPU's unit name
and its procedures take entry names at their offsets. Global variables
take TPU names too: owner-filtered var fixups cluster by data block at
unanimous addresses, the clusters fit the TPU's cumulative block layout,
and each variable of a fitted block renames the declaration at its own
address; variables without emitted declarations split their filler spans
into true-typed pieces (type tags size variables per probe T1). Interface
var sections split per TPU var block (probe VSEC), interface procedures
order (and promote) per TPU entry order, and both uses clauses spell per
TPU unit objects (case, placement, file-offset order, unused kept);
layout, code, and visibility never change, so bytes cannot move.
Matching is best-effort: unparseable TPUs,
weak matches, and colliding names are skipped with a progress note, never
fatal. Unmatched blocks are routine (TPUs carry procedures the link drops
as unreferenced; probe D1).
"""

import os
import re
import struct
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple, Union

from ._accel import _enabled, _rust
from .tpu import Tpu, parse_tpu
from .tpulines import ProcLines, decode_tables, tables_by_name

MATCH_MIN_COVERAGE = 0.90
MATCH_MIN_SEGMENT = 0.50
MAX_ANCHOR_HITS = 20000

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,126}$")
_GENERATED = re.compile(r"(?:P[0-9A-F]{4}|TPD[0-9A-F]{4})\Z")
_RESERVED = frozenset((
    "and", "array", "begin", "case", "const", "constructor", "destructor",
    "div", "do", "downto", "else", "end", "file", "for", "function", "goto",
    "if", "implementation", "in", "inline", "interface", "label", "library",
    "mod", "nil", "not", "object", "of", "or", "packed", "procedure",
    "program", "record", "repeat", "set", "shl", "shr", "string", "then",
    "to", "type", "unit", "until", "uses", "var", "while", "with", "xor",
))


@dataclass
class TpuMatch:
    para: int
    tpu_file: str
    unit_name: str
    hits: Dict[int, int] = field(default_factory=dict)
    coverage: float = 0.0
    tpu: Optional[Tpu] = None


def _fixup_spans(tpu_block) -> List[Tuple[int, int]]:
    """Half-open masked spans of one TPU code block.

    Far-pointer refs mask 4 bytes (block-relative offset and segment both
    move); offset/segment refs mask their word, as do relative refs (TPC
    emits a zero rel16 placeholder; the linker fills the displacement).
    """
    spans = []
    for r in tpu_block.relocs:
        if r.ref == "pointer":
            spans.append((r.offset, r.offset + 4))
        elif r.ref in ("offset", "segment", "relative"):
            spans.append((r.offset, r.offset + 2))
    size = len(tpu_block.code)
    return [(max(0, a), min(size, b)) for a, b in spans if a < size]


def _masked(code: bytes, spans: List[Tuple[int, int]], i: int) -> bool:
    return any(a <= i < b for a, b in spans)


def _verify_at(code: bytes, masked: bytes, seg: bytes,
               eseg: Set[int], at: int) -> bool:
    for i in range(len(code)):
        if masked[i]:
            continue
        j = at + i
        if code[i] != seg[j] and j not in eseg and j - 1 not in eseg:
            return False
    return True


def _block_hits(code: bytes, spans: List[Tuple[int, int]], seg: bytes,
                eseg: Set[int]) -> List[int]:
    """Segment offsets where the block matches fully under both masks."""
    if not code or len(code) > len(seg):
        return []
    masked = bytearray(len(code))
    for a, b in spans:
        for i in range(a, min(b, len(code))):
            masked[i] = 1
    #  Several short anchors: any one of them usually avoids linked reloc
    #  words at the true position, and each occurrence still fully verifies.
    runs = []
    i = 0
    while i + 4 <= len(code) and len(runs) < 8:
        if not any(masked[i:i + 4]):
            runs.append((i, bytes(code[i:i + 4])))
            i += 4
        else:
            i += 1
    hits: Set[int] = set()
    for off, sig in runs:
        n = 0
        at = seg.find(sig)
        while at >= 0:
            if n >= MAX_ANCHOR_HITS:
                return []
            s = at - off
            if s >= 0 and _verify_at(code, masked, seg, eseg, s):
                hits.add(s)
            n += 1
            at = seg.find(sig, at + 1)
    if not runs and len(code) <= 1024:
        for s in range(len(seg) - len(code) + 1):
            if _verify_at(code, masked, seg, eseg, s):
                hits.add(s)
                if len(hits) > 1:
                    break
    return sorted(hits)


def _match_one(tpu: Tpu, seg: bytes,
               eseg: Set[int]) -> Tuple[Dict[int, int], float]:
    """Block hits in seg order plus matched-code coverage."""
    hits: Dict[int, int] = {}
    for b in tpu.blocks:
        found = _block_hits(b.code, _fixup_spans(b), seg, eseg)
        if len(found) == 1:
            hits[b.index] = found[0]
    ordered = sorted(hits)
    for prev, cur in zip(ordered, ordered[1:]):
        if hits[cur] < hits[prev] + len(tpu.blocks[prev].code):
            return {}, 0.0
    total = sum(len(b.code) for b in tpu.blocks)
    if not total:
        return {}, 0.0
    matched = sum(len(tpu.blocks[i].code) for i in hits)
    return hits, matched / total


def match_tpu_units(image: bytes, reloc_linear: Set[int],
                    unit_segs: Dict[int, Tuple[int, int]],
                    tpu_dir) -> Dict[int, TpuMatch]:
    """Match TPUs in tpu_dir to unit segments by masked code bytes.

    unit_segs maps unit paragraphs to image-linear (start, end) bounds.
    Each TPU takes its best segment, each segment its best TPU; weak or
    ambiguous matches are dropped.
    """
    try:
        files = sorted(p for p in Path(os.fspath(tpu_dir)).iterdir()
                       if p.suffix.lower() == ".tpu" and p.is_file())
    except OSError:
        return {}
    tpus = []
    for path in files:
        try:
            tpus.append((path.name, parse_tpu(path.read_bytes())))
        except (ValueError, struct.error, IndexError):
            continue
    candidates = []
    for fname, tpu in tpus:
        if not tpu.code or not tpu.name:
            continue
        for para, (start, end) in unit_segs.items():
            seg = bytes(image[start:end])
            eseg = {l - start for l in reloc_linear if start <= l < end}
            hits, coverage = _match_one(tpu, seg, eseg)
            matched = sum(len(tpu.blocks[i].code) for i in hits)
            if coverage >= MATCH_MIN_COVERAGE and hits \
                    and matched / max(1, len(seg)) >= MATCH_MIN_SEGMENT:
                candidates.append((coverage, fname, tpu, para, hits))
    matches: Dict[int, TpuMatch] = {}
    used_tpus: Set[str] = set()
    for coverage, fname, tpu, para, hits in sorted(
            candidates, key=lambda c: -c[0]):
        if para in matches or fname in used_tpus:
            continue
        matches[para] = TpuMatch(para, fname, tpu.name, dict(hits),
                                 coverage, tpu)
        used_tpus.add(fname)
    return matches


def tpu_line_tables(tpu_dir, image: bytes, reloc_linear: Set[int],
                    unit_segs: Dict[int, Tuple[int, int]],
                    unit_entries: Dict[int, Dict[int, str]]
                    ) -> Dict[int, Dict[str, ProcLines]]:
    """Per-paragraph {emitted proc name: $D+ record} from neighbour TPUs.

    Each unit paragraph matched to a TPU with decodable line tables
    contributes one record per TPU entry, keyed by the name unit
    emission will use for its span (the entries map, else PXXXX).
    Undecodable tables and unmapped entries decline silently; relay
    downstream is best-effort per body, so a miss never regresses.
    """
    matches = match_tpu_units(image, reloc_linear, unit_segs, tpu_dir)
    if not matches:
        return {}
    try:
        tpu_path = Path(os.fspath(tpu_dir))
    except (TypeError, ValueError):
        return {}
    out: Dict[int, Dict[str, ProcLines]] = {}
    for para, match in matches.items():
        if match.tpu is None:
            continue
        try:
            raw = (tpu_path / match.tpu_file).read_bytes()
        except OSError:
            continue
        try:
            _, recs = decode_tables(match.tpu, raw)
            by_name = tables_by_name(raw, recs)
        except ValueError:
            continue
        if not by_name:
            continue
        emitted = unit_entries.get(para, {})
        tab = {}
        dropped = set()
        for off, pname in tpu_proc_names(match.tpu, match.hits).items():
            rec = by_name.get(pname)
            if rec is None:
                continue
            key = emitted.get(off, "P%04X" % off)
            if key in dropped:
                continue
            if key in tab:
                del tab[key]
                dropped.add(key)
            else:
                tab[key] = rec
        if tab:
            out[para] = tab
    return out


def tpu_proc_names(tpu: Tpu, hits: Dict[int, int]) -> Dict[int, str]:
    """Unit-relative code offsets of TPU entries in matched blocks."""
    by_entry = tpu.proc_by_entry()
    starts: Dict[int, int] = {}
    pos = 0
    for b in tpu.blocks:
        starts[b.index] = pos
        pos += len(b.code)
    names: Dict[int, str] = {}
    for k, e in enumerate(tpu.entries):
        if e.block is None or e.block not in hits or k not in by_entry:
            continue
        off = hits[e.block] + e.offset
        name = by_entry[k].name
        if off in names and names[off] != name:
            del names[off]
        else:
            names[off] = name
    return names


def _usable(name: str) -> bool:
    return bool(_IDENT.match(name)) and name.lower() not in _RESERVED


_DS_ADDR = re.compile(r"ds:([0-9A-F]+)h", re.IGNORECASE)
_PROC_SIMPLE = re.compile(r"^procedure ([A-Za-z_][A-Za-z0-9_]*);$")
_UNIT_ID_70 = 0x53


def _interface_decl_blocks(text: str, tpu, fitted: Dict[int, int]
                         ) -> Optional[Tuple[int, int, List[int],
                                             List[int]]]:
    """(var line, first proc line, decl lines, TPU block) per decl.

    None unless the interface holds a var area whose every declaration
    maps to exactly one TPU variable at the same address and size; a
    name-identical candidate breaks address ties (a link-dropped
    section shares its cumulative slot with the follower packed
    over it). Declaration order decides nothing here; callers check
    block order themselves.
    """
    lines = text.splitlines()
    try:
        iface = next(i for i, l in enumerate(lines) if l == "interface")
    except StopIteration:
        return None
    try:
        impl = next(i for i, l in enumerate(lines) if l == "implementation")
    except StopIteration:
        return None
    var_at = next((i for i in range(iface + 1, impl) if lines[i] == "var"),
                  None)
    if var_at is None:
        return None
    first_proc = next((i for i in range(var_at + 1, impl)
                       if lines[i].startswith("procedure ")), impl)
    decl_idx = []
    for i in range(var_at + 1, first_proc):
        line = lines[i]
        if re.match(r"^  [A-Za-z_][A-Za-z0-9_]*: .+?;",
                    line.rstrip()):
            decl_idx.append(i)
    if not decl_idx:
        return None
    for i in range(decl_idx[0], first_proc):
        if i in decl_idx:
            continue
        if lines[i].strip() == "":
            continue
        return None
    by_addr = {}
    for var in tpu.vars:
        if var.block in fitted:
            by_addr.setdefault(fitted[var.block] + var.offset,
                               []).append(var)
    blocks = []
    for i in decl_idx:
        line = lines[i]
        m = re.match(r"^  ([A-Za-z_][A-Za-z0-9_]*): (.+?);",
                     line.rstrip())
        addr_m = _DS_ADDR.search(line)
        if not m or not addr_m:
            return None
        addr = int(addr_m.group(1), 16)
        size = _decl_size(m.group(2))
        if size is None:
            return None
        cands = [v for v in by_addr.get(addr, []) if v.size == size]
        if len(cands) != 1:
            named = [v for v in cands if v.name == m.group(1)]
            if len(named) != 1:
                return None
            cands = named
        blocks.append(cands[0].block)
    return var_at, first_proc, decl_idx, blocks


def _regroup_interface_vars(text: str, tpu, fitted: Dict[int, int]
                            ) -> Optional[str]:
    """Split the interface var section per TPU var block, else None.

    Each TPU var block becomes one `var` section (probe VSEC: one
    `var` keyword per block); declaration order, types, and DS
    comments stay byte-identical, so the link cannot move. Skips
    (None) unless every interface var declaration maps to exactly
    one TPU variable at the same address and size, blocks appear
    in TPU order, and each block's declarations are contiguous.
    """
    got = _interface_decl_blocks(text, tpu, fitted)
    if got is None:
        return None
    lines = text.splitlines()
    var_at, first_proc, decl_idx, blocks = got
    seen: List[int] = []
    for b in blocks:
        if not seen or seen[-1] != b:
            seen.append(b)
    if seen != sorted(seen) or len(set(seen)) != len(seen):
        return None
    if any(b not in fitted for b in seen):
        return None
    head = lines[var_at + 1:decl_idx[0]]
    out = lines[:var_at]
    pos = 0
    for n, blk in enumerate(seen):
        out.append("var")
        if n == 0:
            out.extend(head)
        while pos < len(decl_idx) and blocks[pos] == blk:
            out.append(lines[decl_idx[pos]])
            pos += 1
    out.extend(lines[first_proc:])
    return "\n".join(out) + ("\n" if text.endswith("\n") else "")


_BANNER_PRIORITY = (
    "{ original paragraph ",
    "{ TPU symbols from ",
    "{ tpdecomp: reconstructed from ",
)
_BANNER_PREFIXES = _BANNER_PRIORITY


def _decl_block_of(line, by_addr):
    """TPU var block for one interface declaration line, else None.

    Same addr+size mapping (plus name tiebreak) as
    _interface_decl_blocks, but per line so unmapped filler
    stays verbatim instead of declining the whole section.
    """
    m = re.match(r"^  ([A-Za-z_][A-Za-z0-9_]*): (.+?);",
                 line.rstrip())
    addr_m = _DS_ADDR.search(line)
    if not m or not addr_m:
        return None
    addr = int(addr_m.group(1), 16)
    size = _decl_size(m.group(2))
    if size is None:
        return None
    cands = [v for v in by_addr.get(addr, []) if v.size == size]
    if len(cands) != 1:
        named = [v for v in cands if v.name == m.group(1)]
        if len(named) != 1:
            return None
        cands = named
    return cands[0].block


def _split_leading_banners(lines):
    """(banner lines, rest): leading provenance notes by prefix."""
    top = 0
    while top < len(lines) and lines[top].startswith(_BANNER_PREFIXES):
        top += 1
    return list(lines[:top]), lines[top:]


def _trail_banners(unit_line, banners):
    """Banner notes trailed onto the unit line, lowest priority dropped."""
    order = sorted(banners,
                   key=lambda b: _BANNER_PRIORITY.index(
                       next(p for p in _BANNER_PRIORITY
                            if b.startswith(p))))
    line = unit_line
    for note in order:
        if len(line) + 1 + len(note) > 127:
            continue
        line += " " + note
    return line


def _fit_interface_budget(text, tpu, fitted, first_c):
    """Interface relaid to its recorded line budget, else None.

    Budget mode (sibling $D+ tables govern): banner lines trail
    onto the unit line (ledger pairing notes cost no lines),
    synthetic comment lines drop, interface var declarations
    join per TPU block exactly like the original breaks, and
    blanks pad the interface so the first procedure header
    lands on first_c. Anything unparsable (or still over
    budget after all cuts) keeps the input by returning None:
    best effort, never worse.
    """
    banners, lines = _split_leading_banners(text.splitlines())
    try:
        iface = next(i for i, l in enumerate(lines)
                     if l == "interface")
    except StopIteration:
        return None
    try:
        impl = next(i for i, l in enumerate(lines)
                    if l == "implementation")
    except StopIteration:
        return None
    if impl <= iface:
        return None
    head = [l for l in lines[:iface + 1] if l.strip() != ""]
    if not head or not head[0].startswith("unit "):
        return None
    head[0] = _trail_banners(head[0], banners)
    first_proc = next((i for i in range(impl, len(lines))
                       if (lines[i].startswith("procedure ")
                           or lines[i].startswith("function "))
                       and not lines[i].rstrip().endswith(
                           "forward;")), None)
    if first_proc is None:
        return None
    preamble = first_proc - impl
    budget = first_c - 1 - preamble
    # Interface body: fixed lines verbatim in place, comments and
    # blanks dropped, var declarations collected for regrouping
    # at the first `var` line.
    before: List[str] = []
    after: List[str] = []
    decls = []
    seen_var = False
    i = iface + 1
    while i < impl:
        line = lines[i]
        stripped = line.strip()
        if stripped == "":
            i += 1
            continue
        if stripped.startswith("{") and not stripped.startswith("{$"):
            j = i
            while j < impl and "}" not in lines[j]:
                j += 1
            if j >= impl:
                return None
            i = j + 1
            continue
        if re.match(r"^var\b", line):
            seen_var = True
            i += 1
            continue
        if re.match(r"^  [A-Za-z_][A-Za-z0-9_]*: .+?;",
                    line.rstrip()):
            if not seen_var:
                return None
            decls.append(line)
            i += 1
            continue
        (before if not seen_var else after).append(line)
        i += 1
    if not seen_var:
        rebuilt: List[str] = []
    else:
        by_addr = {}
        if fitted is not None:
            for var in tpu.vars:
                if var.block in fitted:
                    by_addr.setdefault(
                        fitted[var.block] + var.offset, []).append(var)
        groups = []
        cur: List[Tuple[str, str]] = []
        cur_key = None
        for line in decls:
            m = re.match(r"^  ([A-Za-z_][A-Za-z0-9_]*): (.+?);",
                         line.rstrip())
            key = (_decl_block_of(line, by_addr) if by_addr else None,
                   m.group(2))
            if cur and key != cur_key:
                groups.append((cur_key, list(cur)))
                cur.clear()
            cur_key = key
            cur.append((m.group(1), line))
        if cur:
            groups.append((cur_key, list(cur)))
        rebuilt = []
        prev_blk = None
        first = True
        for (blk, typ), items in groups:
            if blk is None:
                for _, orig in items:
                    if first:
                        orig = "var " + orig.lstrip()
                        first = False
                    rebuilt.append(orig)
                continue
            joined = "var " if first or blk != prev_blk else "  "
            joined += ", ".join(name for name, _ in items) + \
                ": " + typ + ";"
            first = False
            prev_blk = blk
            rebuilt.append(joined)
    for line in rebuilt:
        if len(line) > 127:
            return None
    interface = head + before + rebuilt + after
    # Pad exact with blanks ahead of `implementation`.
    if len(interface) > budget:
        return None
    interface += [""] * (budget - len(interface))
    return "\n".join(interface + lines[impl:]) + \
        ("\n" if text.endswith("\n") else "")


def _pad_to_total(text: str, total: int) -> str:
    """Blanks ahead of the final end up to total lines (like tpu._pad)."""
    lines = text.splitlines()
    if len(lines) < total and lines and lines[-1] == "end.":
        need = total - len(lines)
        lines = lines[:-1] + [""] * need + lines[-1:]
    return "\n".join(lines) + ("\n" if text.endswith("\n") else "")


def _fit_unit_budget(text, tpu, raw, fitted):
    """Interface relaid plus file padded to recorded totals, else None.

    First procedure header lands on its recorded C line and the
    file pads to the recorded source total; anything undecodable
    keeps the input by returning None.
    """
    try:
        _, recs = decode_tables(tpu, raw)
    except ValueError:
        return None
    starts = [r.c for r in recs if r.c > 1]
    if not starts:
        return None
    trailing, _ = _split_leading_banners(text.splitlines())
    out = _fit_interface_budget(text, tpu, fitted, min(starts))
    if out is None:
        return None
    if tpu.source_lines is not None:
        out = _pad_to_total(out, tpu.source_lines)
    return out


def _reorder_interface_procs(text: str, tpu) -> Optional[str]:
    """Order interface procedures per TPU entry order, else None.

    Implementation order (code layout) never moves; only the
    interface declarations change to the TPU's (reordered, and
    promoted from implementation-only when the unit defines
    exactly the TPU's interface set), so the link cannot move.
    Skips unless the interface holds a subset of the TPU's
    interface procedures as simple `procedure NAME;` lines.
    """
    lines = text.splitlines()
    try:
        iface = next(i for i, l in enumerate(lines) if l == "interface")
        impl = next(i for i, l in enumerate(lines) if l == "implementation")
    except StopIteration:
        return None
    proc_idx = [i for i in range(iface + 1, impl)
                if lines[i].startswith("procedure ")]
    if not proc_idx:
        return None
    for i in proc_idx:
        if not _PROC_SIMPLE.match(lines[i]):
            return None
    have = [_PROC_SIMPLE.match(lines[i]).group(1) for i in proc_idx]  # type: ignore[union-attr]
    want = [p.name for p in sorted(tpu.procs, key=lambda p: p.entry)
            if p.in_interface]
    have_low, want_low = {h.lower() for h in have}, {w.lower() for w in want}
    if have_low == want_low:
        by_lower = {h.lower(): lines[i] for h, i in zip(have, proc_idx)}
        ordered = [by_lower[w.lower()] for w in want]
        out = lines[:proc_idx[0]] + ordered + lines[proc_idx[-1] + 1:]
        return "\n".join(out) + ("\n" if text.endswith("\n") else "")
    if not have_low < want_low:
        return None
    impl_procs = set()
    for i in range(impl + 1, len(lines)):
        m = re.match(r"^procedure ([A-Za-z_][A-Za-z0-9_]*);"
                     r"( far;)?$", lines[i])
        if m:
            impl_procs.add(m.group(1).lower())
    if impl_procs != want_low:
        return None
    ordered = [f"procedure {w};" for w in want]
    out = lines[:proc_idx[0]] + ordered + lines[proc_idx[-1] + 1:]
    missing = want_low - have_low
    for i in range(impl + 1, len(out)):
        m = re.match(r"^(procedure [A-Za-z_][A-Za-z0-9_]*); far;$",
                     out[i])
        if m and m.group(1).split()[1].lower() in missing:
            out[i] = m.group(1) + ";"
    return "\n".join(out) + ("\n" if text.endswith("\n") else "")


def _fix_interface_uses(text: str, tpu, tpu_bytes: bytes) -> Optional[str]:
    """Spell interface and implementation uses per TPU symbols, else None.

    The TPU's unit objects name each uses clause as written: case
    as spelled, placement by interface flag, order by file offset
    (probe: uses UUB,UUC puts UUB first at 261 then UUC at 277;
    reversed uses reverses the offsets; unused units keep objects
    in uses order while unit_list omits them). Rewrites both
    clauses to the TPU's lists (including unused) when the bundle's
    combined uses are a subset of the TPU's; the link cannot move
    (same or unused-only added units, acyclic). Skips otherwise.
    """
    from .tpu import _hash_objects
    if tpu.version != "7.0":
        return None
    iface = {off for off, *_ in _hash_objects(tpu_bytes, tpu.hdr["hashtable"])}
    objs = _hash_objects(tpu_bytes,
                         tpu.hdr["full_hash"] or tpu.hdr["hashtable"])
    unit_objs = sorted(((off, name) for off, typ, name, _ in objs
                        if typ == _UNIT_ID_70
                        and name.lower() not in (tpu.name.lower(), "system")),
                       key=lambda p: p[0])
    want_iface = [nm for off, nm in unit_objs if off in iface]
    want_impl = [nm for off, nm in unit_objs if off not in iface]
    lines = text.splitlines()
    try:
        iface_at = next(i for i, l in enumerate(lines) if l == "interface")
        impl_at = next(i for i, l in enumerate(lines)
                       if l == "implementation")
    except StopIteration:
        return None
    uses_pat = re.compile(r"^uses ([A-Za-z_][A-Za-z0-9_]*(, [A-Za-z_]"
                          r"[A-Za-z0-9_]*)*);$")
    have_iface = [i for i in range(iface_at + 1, impl_at)
                  if uses_pat.match(lines[i])]
    have_impl = [i for i in range(impl_at + 1, len(lines))
                 if uses_pat.match(lines[i])]
    if len(have_iface) > 1 or len(have_impl) > 1:
        return None
    have: List[str] = []
    for i in have_iface + have_impl:
        have += [p.strip() for p in lines[i][5:-1].split(",")]
    want_all = [w.lower() for w in want_iface + want_impl]
    if any(h.lower() not in want_all for h in have):
        return None
    if len(have) == len(want_all) and have_iface and not have_impl:
        cur = [p.strip() for p in lines[have_iface[0]][5:-1].split(",")]
        if cur == want_iface and not want_impl:
            return None
    out = lines[:]
    if have_iface:
        if want_iface:
            out[have_iface[0]] = f"uses {', '.join(want_iface)};"
        else:
            del out[have_iface[0]]
            impl_at -= 1
            have_impl = [i - 1 for i in have_impl]
    elif want_iface:
        out.insert(iface_at + 1, f"uses {', '.join(want_iface)};")
        impl_at += 1
        have_impl = [i + 1 for i in have_impl]
    if have_impl:
        if want_impl:
            out[have_impl[0]] = f"uses {', '.join(want_impl)};"
        else:
            del out[have_impl[0]]
    elif want_impl:
        # Implementation uses go right after `implementation`.
        out.insert(impl_at + 1, f"uses {', '.join(want_impl)};")
    if out == lines:
        return None
    text2 = "\n".join(out) + ("\n" if text.endswith("\n") else "")
    return text2


_TYPE_SIZES = {"integer": 2, "word": 2, "shortint": 1, "byte": 1,
               "boolean": 1, "char": 1, "longint": 4, "string": 256,
               "pointer": 4, "real": 6, "text": 256, "file": 128}
_ARRAY_DECL = re.compile(r"array\[0\.\.(\d+)\] of Byte$", re.IGNORECASE)
_STRINGN_DECL = re.compile(r"string\[(\d+)\]$", re.IGNORECASE)
_DATA_NAME = re.compile(r"[GBF][0-9A-F]+$")
_DS_COMMENT = re.compile(r"\{ ds:([0-9A-F]+)h \}", re.IGNORECASE)


def _decl_size(type_text: str) -> Optional[int]:
    text = type_text.strip().lower()
    if text in _TYPE_SIZES:
        return _TYPE_SIZES[text]
    m = _ARRAY_DECL.match(type_text.strip())
    if m:
        return int(m.group(1)) + 1
    m = _STRINGN_DECL.match(type_text.strip())
    if m:
        return int(m.group(1)) + 1
    return None


@dataclass
class DataDecl:
    name: str
    addr: int
    size: Optional[int]
    lineno: int
    section: str
    line: str
    type_text: str = ""


#: The kept dataclass under its fallback name (the class keeps
#: its `DataDecl` name, so reprs never change).
_DataDecl_py = DataDecl

#: Uniform decl type: the Rust twin when the extension has it
#: (both paths construct the same class, so decls always
#: compare), else the kept dataclass.
DataDecl = _rust.DataDecl \
    if _rust is not None and hasattr(_rust, "DataDecl") \
    else _DataDecl_py


def _data_decls(text: str) -> List[DataDecl]:
    """Routes to Rust unless disabled; see `_data_decls_py`."""
    if not _enabled():
        return _data_decls_py(text)
    return list(_rust.data_decls(text, _TYPE_SIZES))


def _data_decls_py(text: str) -> List[DataDecl]:
    """Synthetic data declarations with layout spans, in file order."""
    decls = []
    section: Optional[str] = None
    invar = False
    for number, line in enumerate(text.splitlines(), 1):
        if re.match(r"^(interface|implementation)\b", line):
            section = "interface" if line.startswith("interface") \
                else "implementation"
            invar = False
        elif re.match(r"^var\b", line):
            invar = True
        elif re.match(r"^(procedure|function|begin|const|type|end\.)", line):
            invar = False
        elif invar and section is not None:
            m = re.match(r"^  ([A-Za-z_][A-Za-z0-9_]*): (.+);",
                         line.rstrip())
            if not m:
                continue
            name, type_text = m.group(1), m.group(2)
            addr = int(name[1:], 16) if _DATA_NAME.match(name) else -1
            if addr >= 0:
                c = _DS_COMMENT.search(line)
                if c is not None and int(c.group(1), 16) != addr:
                    addr = -1
            decls.append(DataDecl(
                name, addr, _decl_size(type_text), number, section, line,
                type_text))
    return decls


def _var_fixup_addrs(tpu: Tpu, hits: Dict[int, int], seg: bytes,
                     want_unit: Optional[int]) -> Dict[int, int]:
    """Data-block ids to unanimous absolute addresses.

    Each owner-filtered var fixup votes linked-minus-offset; a block with
    any dissenting vote drops out. want_unit selects the referenced unit
    (None takes the TPU's own).
    """
    if want_unit is None:
        want_unit = tpu.self_unit_num
    votes: Dict[int, Counter] = {}
    for b in tpu.blocks:
        if b.index not in hits:
            continue
        base = hits[b.index]
        for r in b.relocs:
            if r.target != "var" or r.unit_num != want_unit \
                    or r.ref not in ("offset", "pointer"):
                continue
            if base + r.offset + 2 > len(seg):
                continue
            linked = int.from_bytes(
                seg[base + r.offset:base + r.offset + 2], "little")
            votes.setdefault(r.rblock, Counter())[linked - r.roffset] += 1
    out = {}
    for block, counter in votes.items():
        ((addr, _),) = counter.most_common(1)
        if len(counter) == 1:
            out[block] = addr
    return out


def _fit_var_base(tpu: Tpu, addrs: Dict[int, int]):
    """Unit data base fitting the clusters to the cumulative block layout.

    addrs maps block-array byte offsets to unanimous addresses; a cluster
    counts only at its own block's slot. Returns (base, {block: address})
    for every unanimous cluster, or None when fewer than two clusters fit
    or the best base is not unique. Clusters are link truth: unreferenced
    blocks carry none (the link drops whole unreferenced sections:
    probe D4; D2 keeps only unused vars within referenced sections),
    and followers keep their cluster addresses. Dropped sections still
    declare in the source (see _plan_dropped_sections).
    """
    if not tpu.var_blocks:
        return None
    cum, pos = [], 0
    for v in tpu.var_blocks:
        cum.append(pos)
        pos += v.size
    n = len(cum)
    votes = set()
    for rblock, addr in addrs.items():
        if rblock % 8:
            continue
        idx = rblock // 8
        if idx < n:
            votes.add((idx, addr))
    scored = []
    for base in {addr - cum[idx] for idx, addr in votes}:
        fits = sum(1 for idx, addr in votes if addr - base == cum[idx])
        if fits >= 2:
            scored.append((fits, base))
    scored.sort(reverse=True)
    if not scored or (len(scored) > 1 and scored[0][0] == scored[1][0]):
        return None
    base = scored[0][1]
    return base, {idx: addr for idx, addr in votes}


def _decls_by_addr(decls: List[DataDecl]) -> Dict[int, DataDecl]:
    """First sized declaration per address."""
    by_addr = {}
    for d in decls:
        if d.addr >= 0 and d.size:
            by_addr.setdefault(d.addr, d)
    return by_addr


def _sized_decl(name: str, addr: int, size: int, gap: bool) -> str:
    """One data declaration line: scalars for 1-2 bytes, byte array else."""
    if size == 1:
        type_text = "Byte"
    elif size == 2:
        type_text = "Word"
    else:
        type_text = f"array[0..{size - 1}] of Byte"
    if gap:
        return (f"  {name}: {type_text}; "
                f"{{ unreferenced gap at ds:{addr:04X}h }}")
    return f"  {name}: {type_text}; {{ ds:{addr:04X}h }}"


def _plan_var_renames(tpu, fitted: Dict[int, int], decls: List[DataDecl],
                      data_declared: Dict[str, int]) -> List[Tuple[str, str]]:
    """Renames for fitted vars: (old cell name, TPU var name).

    Each variable of a fitted block renames the declaration at its own
    address; the declaration size must match the variable size, so layout
    never changes.
    """
    plans = []
    by_addr = _decls_by_addr(decls)
    for var in tpu.vars:
        if var.block not in fitted:
            continue
        addr = fitted[var.block] + var.offset
        name = var.name
        if not _usable(name) or _DATA_NAME.match(name):
            continue
        d = by_addr.get(addr)
        if d is None or d.size != var.size \
                or data_declared.get(d.name, 0) != 1:
            continue
        if d.type_text.strip().lower() in ("text", "file") \
                and (var.kind or "").lower() != d.type_text.strip().lower():
            continue
        plans.append((d.name, name))
    return plans


def _var_decl(name: str, addr: int, size: int, kind: str,
              note: str = "") -> str:
    """True-typed declaration for a gap variable.

    String kinds size their maximum from the allocation (probes T1 and
    U1T: odd allocations are exact, even ones pad except maximal 256).
    Unknown kinds fall back to byte arrays; layout never changes.
    `note` rides inside the ds comment (link-dropped markers).
    """
    if kind == "string" and size >= 2:
        if size == 256:
            type_text = "string"
        else:
            maxlen = size - 1 if size % 2 else size - 2
            type_text = f"string[{maxlen}]" if maxlen >= 1 else \
                f"array[0..{size - 1}] of Byte"
    elif kind in ("ShortInt", "Byte", "Char", "Boolean", "Word",
                  "Integer", "LongInt", "Real", "Pointer", "file", "Text"):
        type_text = kind
    elif size == 1:
        type_text = "Byte"
    elif size == 2:
        type_text = "Word"
    else:
        type_text = f"array[0..{size - 1}] of Byte"
    return f"  {name}: {type_text}; {{ ds:{addr:04X}h{note} }}"


def _anchor_string_tags(tpu, fitted: Dict[int, int],
                        decls: List[DataDecl]) -> Set[int]:
    """Per-TPU slot tags whose declaration reads string.

    Same tag in one TPU means same type (probes T1 and U1T: slots run
    per TPU, distinct per string maximum); a size-matched string
    declaration anchors its whole tag group for gap emission.
    """
    by_addr = _decls_by_addr(decls)
    anchored = set()
    for var in tpu.vars:
        if var.block not in fitted or var.kind:
            continue
        d = by_addr.get(fitted[var.block] + var.offset)
        if d is not None and d.size == var.size:
            text = d.type_text.strip().lower()
            if text == "string" or _STRING_DECL.match(text):
                anchored.add(var.tag)
    return anchored


def _plan_gap_splits(tpu, fitted: Dict[int, int], decls: List[DataDecl],
                     data_declared: Dict[str, int], present: Set[str],
                     unrefed: Callable[[str], bool],
                     anchored: Set[int]):
    """Filler-span splits for vars without emitted declarations.

    Returns [(start, end, lines, names)]: 1-based line spans to replace
    plus the TPU names placed. A variable fully inside one unreferenced
    F/B filler splits it into named pieces with filler residuals; the
    pieces tile the span exactly, so layout never changes. No swaps:
    split spans draw no references.
    """
    by_addr = _decls_by_addr(decls)
    spots = {}
    for d in decls:
        if d.addr >= 0 and d.size and d.name[:1] in "FB" \
                and data_declared.get(d.name, 0) == 1 and unrefed(d.name):
            spots[d.lineno] = (d, [])
    for var in tpu.vars:
        if var.block not in fitted:
            continue
        addr = fitted[var.block] + var.offset
        name = var.name
        if not _usable(name) or _DATA_NAME.match(name) \
                or name.lower() in present:
            continue
        d = by_addr.get(addr)
        if d is not None and d.size == var.size:
            continue
        for lineno, (f, bucket) in spots.items():
            if f.addr <= addr and addr + var.size <= f.addr + f.size:
                bucket.append((var, addr))
                break
    plans = []
    for lineno, (f, bucket) in sorted(spots.items()):
        if not bucket:
            continue
        lines, ok, cursor = [], True, f.addr
        for var, addr in sorted(bucket, key=lambda kv: kv[1]):
            if addr < cursor:
                ok = False
                break
            if addr > cursor:
                tag = f.name if cursor == f.addr else f"F{cursor:04X}"
                lines.append(_sized_decl(tag, cursor, addr - cursor, True))
            kind = var.kind or ("string" if var.tag in anchored else "")
            lines.append(_var_decl(var.name, addr, var.size, kind))
            cursor = addr + var.size
        if not ok:
            continue
        if cursor < f.addr + f.size:
            lines.append(_sized_decl(f"F{cursor:04X}", cursor,
                                     f.addr + f.size - cursor, True))
        plans.append((f.lineno, f.lineno, lines,
                      [var.name for var, _ in bucket]))
    return plans


@dataclass
class _DroppedSection:
    block: int
    cum: int
    names: List[str]
    lines: List[str]


def _plan_dropped_sections(tpu, base: int, fitted: Dict[int, int],
                           anchored: Set[int]) -> List[_DroppedSection]:
    """Emission plans for provably link-dropped var blocks.

    A TPU var block without a cluster links zero bytes when a kept
    follower proves the drop: its cumulative slot sits inside a
    fitted block's span (probe D4 drops whole unreferenced
    sections; a kept section would sit at cum itself). The source
    still declares it - the rebuild drops it again - so each
    dropped block emits its variables with synthetic cumulative
    ds comments (never real addresses). Blocks whose slot is
    merely uncovered stay out: a kept-but-unattributed section
    needs ownership, not emission. Interface blocks only.
    """
    spans = [(addr, addr + tpu.var_blocks[idx].size)
             for idx, addr in fitted.items()
             if idx < len(tpu.var_blocks)]
    cum, pos = [], 0
    for v in tpu.var_blocks:
        cum.append(pos)
        pos += v.size
    plans = []
    for idx, vb in enumerate(tpu.var_blocks):
        if idx in fitted or not vb.in_interface:
            continue
        slot = base + cum[idx]
        if not any(lo <= slot < hi for lo, hi in spans):
            continue
        names, lines = [], []
        for var in tpu.vars:
            if var.block != idx or not _usable(var.name) \
                    or _DATA_NAME.match(var.name):
                continue
            kind = var.kind or ("string" if var.tag in anchored else "")
            names.append(var.name)
            lines.append(_var_decl(var.name, slot + var.offset,
                                   var.size, kind, ", link-dropped"))
        if lines:
            plans.append(_DroppedSection(idx, slot, names, lines))
    return plans


def _insert_dropped_lines(text: str, tpu, fitted: Dict[int, int],
                          plans: List[_DroppedSection]) -> Optional[str]:
    """Splice dropped-section lines into the interface var area.

    Lines land in TPU block order among the declarations, so the
    regroup sections them per block. None unless the var area
    validates exactly like a regroup input (declaration insertion
    must never rescue or ruin a regroup) with blocks ascending.
    """
    if not plans:
        return text
    got = _interface_decl_blocks(text, tpu, fitted)
    if got is None:
        return None
    lines = text.splitlines()
    _, first_proc, decl_idx, blocks = got
    seen: List[int] = []
    for b in blocks:
        if not seen or seen[-1] != b:
            seen.append(b)
    if seen != sorted(seen) or len(set(seen)) != len(seen):
        return None
    splices = []
    for plan in plans:
        pos = next((i for i, b in zip(decl_idx, blocks)
                    if b > plan.block), first_proc)
        splices.append((max(pos, decl_idx[0]), plan.block, plan.lines))
    out = list(lines)
    for pos, _, plan_lines in sorted(splices, reverse=True):
        out[pos:pos] = plan_lines
    ending = "\n" if text.endswith("\n") else ""
    return "\n".join(out) + ending


def _code_mask(text: str) -> bytearray:
    """1 for Pascal code chars, 0 inside strings and comments."""
    mask = bytearray(b"\x01") * len(text)
    n = len(text)

    def blank(i: int, j: int) -> None:
        for k in range(i, min(j, n)):
            if text[k] != "\n":
                mask[k] = 0

    i = 0
    while i < n:
        c = text[i]
        if c == "'":
            j = i + 1
            while j < n:
                if text[j] == "'":
                    if j + 1 < n and text[j + 1] == "'":
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            blank(i, j)
            i = j
        elif c == "{":
            j = text.find("}", i + 1)
            blank(i, n if j < 0 else j + 1)
            i = n if j < 0 else j + 1
        elif c == "(" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*)", i + 2)
            blank(i, n if j < 0 else j + 2)
            i = n if j < 0 else j + 2
        elif c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i + 2)
            blank(i, n if j < 0 else j)
            i = n if j < 0 else j
        elif c == "^" and i + 1 < n and text[i + 1].isalpha():
            blank(i, i + 2)
            i += 2
        else:
            i += 1
    return mask


def _code_only(text: str) -> str:
    mask = _code_mask(text)
    return "".join(ch if m else " " for ch, m in zip(text, mask))


def _wrap_long_lines(text: str, limit: int = 127) -> str:
    """Fold lengthened code lines; TPC rejects lines past the limit."""
    out = []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\n")
        while len(body) > limit:
            mask = _code_mask(body)
            indent = len(body) - len(body.lstrip(" "))
            cut = -1
            for i in range(min(len(body) - 2, limit), indent, -1):
                if body[i] == " " and mask[i] and mask[i - 1] \
                        and mask[i + 1]:
                    cut = i
                    break
            if cut < 0:
                raise ValueError(f"unwrappable line: {body[:60]!r}")
            out.append(body[:cut] + "\n")
            body = " " * (indent + 2) + body[cut + 1:]
        ending = "\n" if line.endswith("\n") else ""
        out.append(body + ending if body else ending)
    return "".join(out)


def _swap_code(text: str, swaps: List[Tuple[str, str]]) -> str:
    """Routes to Rust unless disabled; see `_swap_code_py`."""
    if not _enabled():
        return _swap_code_py(text, swaps)
    return _rust.swap_code(text, swaps)


def _swap_code_py(text: str, swaps: List[Tuple[str, str]]) -> str:
    """Apply word swaps to code, leaving strings/comments byte-identical."""
    if not swaps:
        return text
    mask = _code_mask(text)
    out = []
    i, n = 0, len(text)
    while i < n:
        j = i
        while j < n and mask[j] == mask[i]:
            j += 1
        run = text[i:j]
        if mask[i]:
            for old, new in swaps:
                run = re.sub(r"\b" + re.escape(old) + r"\b", new, run)
        out.append(run)
        i = j
    return "".join(out)


def _insert_tpu_notes(texts: Dict[str, str], matches: Dict[int, TpuMatch],
                      code_units: Dict[int, Tuple[str, str]],
                      renamed: Dict[str, str]) -> None:
    """Provenance notes atop every unit file matched to a provided TPU.

    Renamed files also note their original paragraph, restoring ledger
    pairing (a stock-named unit keeps no paragraph in its name).
    """
    for para, match in matches.items():
        owner = code_units[para][0] + ".PAS"
        if owner not in texts:
            continue
        note = f"{{ TPU symbols from {match.tpu_file} }}\n"
        if renamed.get(owner, owner) != owner:
            note += f"{{ original paragraph {para:04X}h }}\n"
        texts[owner] = note + texts[owner]


def apply_tpu_names(files: Dict[str, Union[str, bytes]],
                    code_units: Dict[int, Tuple[str, str]],
                    image: bytes, reloc_linear: Set[int],
                    segment_bounds: Dict[int, Tuple[int, int]],
                    tpu_dir,
                    progress: Optional[Callable[[str], None]] = None,
                    _swaps_out: Optional[List[Tuple[str, str]]] = None,
                    _pre_renamed: Optional[Dict[str, str]] = None,
                    ) -> Tuple[Dict[str, Union[str, bytes]], Dict[str, str]]:
    """Rename matched units, procedures, and globals from neighbouring TPUs.

    Returns the renamed bundle plus the old->new filename map (for census
    keys). Unit files take TPU names (keys, headers, uses entries);
    declared P-names at mapped entry offsets take TPU procedure names
    wherever they occur; fitted TPU vars rename their declarations, and
    vars without declarations split their filler spans. Anything
    ambiguous is skipped, never guessed.
    """
    if tpu_dir is None:
        return files, {}
    unit_segs = {para: segment_bounds[para] for para in code_units
                 if para in segment_bounds}
    matches = match_tpu_units(image, reloc_linear, unit_segs, tpu_dir)
    if not matches:
        return files, {}
    texts = {fn: text for fn, text in files.items() if isinstance(text, str)}
    code = {fn: _code_only(text) for fn, text in texts.items()}
    declared: Dict[str, Set[str]] = {}
    for fn, text in code.items():
        for m in re.finditer(r"(?m)^procedure\s+(P[0-9A-F]{4})\b", text):
            declared.setdefault(m.group(1), set()).add(fn)
    present = {name.lower() for text in code.values()
               for name in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text)}
    if _pre_renamed:
        # Second-pass presence: finals pre-applied for relay
        # metering read as absent (the first pass saw only
        # their placeholders), so collision guards replay
        # identically.
        present -= {new.lower() for new in _pre_renamed.values()}
    renamed: Dict[str, str] = {}
    swaps: List[Tuple[str, str]] = []
    claimed: Set[str] = set()
    unit_olds = {code_units[para][0].upper() for para in matches}
    for para, match in matches.items():
        old_unit = code_units[para][0]
        tpu = match.tpu
        if tpu is None:
            continue
        new_unit = tpu.name
        old_file, new_file = old_unit + ".PAS", new_unit + ".PAS"
        if _usable(new_unit) and old_file in texts \
                and new_file not in files:
            renamed[old_file] = new_file
            swaps.append((old_unit, new_unit))
        for off, pname in tpu_proc_names(tpu, match.hits).items():
            old = f"P{off:04X}"
            if old not in declared or len(declared[old]) != 1:
                continue
            if not _usable(pname) or pname.lower() in present:
                continue
            if _GENERATED.match(pname) or pname.upper() in unit_olds:
                continue
            swaps.append((old, pname))
            present.add(pname.lower())
    _insert_tpu_notes(texts, matches, code_units, renamed)
    segs = {para: bytes(image[s:e])
            for para, (s, e) in unit_segs.items() if para in matches}
    data_declared: Dict[str, int] = {}
    file_decls: Dict[str, List[DataDecl]] = {}
    for fn, text in texts.items():
        decls = _data_decls(text)
        file_decls[fn] = decls
        for d in decls:
            data_declared[d.name] = data_declared.get(d.name, 0) + 1
    var_counts: Dict[int, int] = {}
    fitteds: Dict[int, Dict[int, int]] = {}
    for para, match in matches.items():
        tpu = match.tpu
        if tpu is None or not tpu.var_blocks:
            continue
        clusters = _var_fixup_addrs(tpu, match.hits, segs[para], None)
        for other, omatch in matches.items():
            if other == para or omatch.tpu is None:
                continue
            offs = [off for off, nm in omatch.tpu.units.items()
                    if nm.lower() == tpu.name.lower()]
            for off in offs:
                for blk, addr in _var_fixup_addrs(
                        omatch.tpu, omatch.hits, segs[other], off).items():
                    if blk in clusters and clusters[blk] != addr:
                        del clusters[blk]
                    else:
                        clusters[blk] = addr
        fitted = _fit_var_base(tpu, clusters)
        if fitted is None and match.coverage == 1.0 and 0 in clusters:
            # A lone block-0 cluster under a perfect block match:
            # block 0 opens the unit's data (cumulative offset 0),
            # so its cluster is the base with no contiguity
            # assumption (later blocks may be link-dropped, which
            # is also what defeats the agreeing-pairs fit).
            n = len(tpu.var_blocks)
            fitted = (clusters[0],
                      {rb // 8: addr for rb, addr in clusters.items()
                       if not rb % 8 and rb // 8 < n})
        if fitted is None:
            continue
        fitteds[para] = fitted[1]
        owner = code_units[para][0] + ".PAS"
        if owner not in texts:
            continue
        plans = _plan_var_renames(tpu, fitted[1], file_decls[owner],
                                  data_declared)
        kept = []
        for old, vname in plans:
            if vname.lower() in present or old in claimed:
                continue
            present.add(vname.lower())
            claimed.add(old)
            kept.append((old, vname))
        if kept:
            var_counts[para] = len(kept)
            swaps.extend(kept)
        def unrefed(name: str) -> bool:
            # The declaration itself contributes the single allowed hit.
            pat = r"\b" + re.escape(name) + r"\b"
            found = sum(len(re.findall(pat, text))
                        for text in code.values())
            if _pre_renamed and name in _pre_renamed:
                # Second pass: uses already carry the final, so
                # both spellings count toward the one variable.
                final = r"\b" + re.escape(_pre_renamed[name]) + r"\b"
                found += sum(len(re.findall(final, text))
                             for text in code.values())
            return found <= 1
        anchored = _anchor_string_tags(tpu, fitted[1], file_decls[owner])
        gaps = _plan_gap_splits(tpu, fitted[1], file_decls[owner],
                                data_declared, present, unrefed, anchored)
        kept_gaps = []
        for start, end, lines, gnames in gaps:
            if any(n.lower() in present for n in gnames):
                continue
            for n in gnames:
                present.add(n.lower())
            kept_gaps.append((start, end, lines))
            var_counts[para] = var_counts.get(para, 0) + len(gnames)
        if kept_gaps:
            orig_lines = texts[owner].splitlines()
            out_lines: List[str] = []
            cursor = 1
            for start, end, lines in sorted(kept_gaps):
                out_lines.extend(orig_lines[cursor - 1:start - 1])
                out_lines.extend(lines)
                cursor = end + 1
            out_lines.extend(orig_lines[cursor - 1:])
            ending = "\n" if texts[owner].endswith("\n") else ""
            texts[owner] = "\n".join(out_lines) + ending
        drops = _plan_dropped_sections(tpu, fitted[0], fitted[1], anchored)
        if drops:
            new_text = _insert_dropped_lines(texts[owner], tpu, fitted[1],
                                             drops)
            if new_text is not None:
                texts[owner] = new_text
                for drop in drops:
                    fitted[1][drop.block] = drop.cum
                    present.update(n.lower() for n in drop.names)
    if _swaps_out is not None:
        _swaps_out.extend(swaps)
    if progress is not None:
        for para, match in sorted(matches.items()):
            progress(f"tpu: {match.tpu_file} -> "
                     f"{code_units[para][0]} ({len(match.hits)} blocks, "
                     f"{match.coverage:.1%}, "
                     f"{var_counts.get(para, 0)} vars)")
    out: Dict[str, Union[str, bytes]] = {}
    for fn, content in files.items():
        if not isinstance(content, str):
            out[fn] = content
            continue
        content = texts[fn]
        out[renamed.get(fn, fn)] = _wrap_long_lines(
            _swap_code(content, swaps))
    for para, match in matches.items():
        tpu = match.tpu
        if tpu is None:
            continue
        old_file = code_units[para][0] + ".PAS"
        final = renamed.get(old_file, old_file)
        text = out.get(final)
        if not isinstance(text, str):
            continue
        if para in fitteds:
            regrouped = _regroup_interface_vars(text, tpu, fitteds[para])
            if regrouped is not None:
                text = regrouped
        reordered = _reorder_interface_procs(text, tpu)
        if reordered is not None:
            text = reordered
        try:
            raw = (Path(os.fspath(tpu_dir)) / match.tpu_file).read_bytes()
        except OSError:
            raw = b""
        if raw:
            fixed = _fix_interface_uses(text, tpu, raw)
            if fixed is not None:
                text = fixed
            if _pre_renamed is not None:
                budgeted = _fit_unit_budget(
                    text, tpu, raw, fitteds.get(para))
                if budgeted is not None:
                    text = budgeted
        out[final] = text
    return out, renamed
