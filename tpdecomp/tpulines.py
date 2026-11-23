"""TPU $D+ line tables: decoder and source-break recovery.

A line table holds the source line total plus one record per
procedure in implementation order::

  [A:u16][00 00][C:u16][entry_off:u16][begin:u16][nlines:u16]
  [pro:u8][entries...][02]

A is the proc's symbol-table entry offset, C its implementation
`procedure` line, entry_off its block-relative code offset,
begin/nlines its body span, pro its prologue code size. entries
covers [begin+1..end;-1] with one varint per line (values below
128 take one byte, larger ones two with the high bit set on the
first); each value counts the code bytes of statements starting
on that line, so continuations and codeless lines read 00. A
single-line body (nlines=1) stores the bare 13-byte header with
no entries and no 02 terminator; nlines>=2 always terminates.
Probes LINEINFO/LINEINFO2 in probes/py fix the layout; the _ref
originals verify all 47 game records byte-exact.
"""
from dataclasses import dataclass
from typing import List, Optional, Tuple

from ._accel import _enabled, _rust


@dataclass(frozen=True)
class ProcLines:
    """One decoded line-table record plus its per-line entries."""

    a: int
    c: int
    eoff: int
    begin: int
    nlines: int
    prologue: int
    entries: Tuple[int, ...]


def _varints(raw: bytes) -> Tuple[int, ...]:
    """Hi-bit varints: a first byte at/above 0x80 takes a low byte."""
    out: List[int] = []
    i = 0
    while i < len(raw):
        first = raw[i]
        if first >= 0x80:
            i += 1
            if i >= len(raw):
                raise ValueError("truncated two-byte entry")
            out.append((first & 0x7F) * 256 + raw[i])
        else:
            out.append(first)
        i += 1
    return tuple(out)


def decode_section(sec: bytes, nprocs: int, has_init: bool):
    """Routes to Rust unless disabled; see `_decode_section_py`."""
    if _enabled():
        return _rust.decode_section(sec, nprocs, has_init)
    return _decode_section_py(sec, nprocs, has_init)


def _decode_section_py(sec: bytes, nprocs: int, has_init: bool
                   ) -> Tuple[int, List[ProcLines]]:
    """(source line total, records) from a raw line-table section.

    Raises ValueError when the bytes do not parse as plain
    records (framed procedures carry an undecoded locals tail
    after their sizes, so they decline here).
    """
    if len(sec) < 6:
        raise ValueError("line section too short for the count record")
    total = int.from_bytes(sec[4:6], "little")
    recs: List[ProcLines] = []
    pos = 6
    for _ in range(nprocs + has_init):
        if pos + 13 > len(sec) or sec[pos + 2:pos + 4] != b"\x00\x00":
            raise ValueError(f"line record header broken at {pos}")
        nlines = int.from_bytes(sec[pos + 10:pos + 12], "little")
        if nlines == 1:
            entries = ()
            end = pos + 12
        else:
            end = sec.find(b"\x02", pos + 13)
            if end < 0:
                raise ValueError(f"line record unterminated at {pos}")
            entries = _varints(sec[pos + 13:end])
            if len(entries) != nlines - 2:
                raise ValueError(
                    f"line record at {pos} covers {len(entries)} lines, "
                    f"not nlines-2={nlines - 2}")
        recs.append(ProcLines(
            a=int.from_bytes(sec[pos:pos + 2], "little"),
            c=int.from_bytes(sec[pos + 4:pos + 6], "little"),
            eoff=int.from_bytes(sec[pos + 6:pos + 8], "little"),
            begin=int.from_bytes(sec[pos + 8:pos + 10], "little"),
            nlines=nlines,
            prologue=sec[pos + 12],
            entries=entries))
        pos = end + 1
    if pos != len(sec):
        raise ValueError(f"line section has {len(sec) - pos} trailing bytes")
    return total, recs


def decode_tables(t, raw: bytes) -> Tuple[int, List[ProcLines]]:
    """(source line total, records) from a parsed TPU. See decode_section."""
    h = t.hdr
    if "line_count" not in h or "sym_size" not in h:
        return 0, []
    sec = raw[h["line_count"]:h["sym_size"]]
    has_init = bool(t.entries) and t.entries[0].block is not None
    return decode_section(sec, len(t.procs), has_init)


def decode_line_table(raw: bytes) -> Tuple[int, List[ProcLines]]:
    """(source line total, records) from TPU bytes. See decode_section."""
    from .tpu import parse_tpu
    t = parse_tpu(raw)
    return decode_tables(t, raw)


def table_by_impl_line(recs: List[ProcLines]) -> dict:
    """Records keyed by implementation line, in file order."""
    return {r.c: r for r in sorted(recs, key=lambda r: r.c)}


def tables_by_name(raw: bytes, recs: List[ProcLines]) -> dict:
    """Records keyed by procedure name, read at A+3 in the TPU.

    A points at the proc's symbol-table entry, whose name
    follows three prefix bytes; short or overrunning reads
    drop the record (the caller keeps its own layout there).
    Init records (C=1, A=0) never name a procedure.
    """
    out = {}
    for r in recs:
        if r.c == 1:
            continue
        pos = r.a + 3
        if pos >= len(raw):
            continue
        size = raw[pos]
        name = raw[pos + 1:pos + 1 + size]
        if len(name) != size:
            continue
        try:
            out[name.decode("ascii")] = r
        except UnicodeDecodeError:
            continue
    return out


# Emitted lines that carry no code bytes on their own.
_STRUCTURAL = frozenset({"begin", "end;", "end", "else", "repeat"})

# TPC's hard source line length (probe LL).
_MAX_COL = 127

# Widest statement run packed onto one line.
_MAX_PACK = 6


def _split_items(lines):
    """Body lines grouped into placeable items.

    Returns [(kind, texts, size, parts)] with kind `struct`
    (codeless), `free` (a codeless statement), `stmt` (bytes on
    the first line), `fused` (a fused `and` header, parts kept)
    or `asm` (fixed verbatim lines); None when the stream holds
    a shape recovery cannot place (an unterminated or nested
    asm block, bytes on a structural line).
    """
    items = []
    i, n = 0, len(lines)
    open_stmt = None
    while i < n:
        line = lines[i]
        text = line.text
        low = text.strip().lower()
        if getattr(line, "is_comment", False):
            i += 1
            continue
        if getattr(line, "cont", False):
            if open_stmt is None:
                return None
            open_stmt[1].append(text.strip())
            i += 1
            continue
        if open_stmt is not None:
            items.append(open_stmt)
            open_stmt = None
        nbytes = getattr(line, "nbytes", 0) or 0
        if low == "asm" and nbytes == 0 and line.insn is None:
            block = [text]
            size = 0
            i += 1
            closed = False
            while i < n:
                inner = lines[i]
                frag = inner.text.strip().lower()
                if frag == "asm":
                    return None
                block.append(inner.text)
                size += getattr(inner, "nbytes", 0) or 0
                i += 1
                if frag in ("end;", "end"):
                    closed = True
                    break
            if not closed:
                return None
            items.append(("asm", block, size, ()))
            continue
        if getattr(line, "plabel", False) or low in _STRUCTURAL:
            if nbytes > 0:
                return None
            items.append(("struct", [text], 0, ()))
        elif nbytes > 0:
            parts = tuple(getattr(line, "and_parts", ()) or ())
            kind = "fused" if len(parts) >= 2 else "stmt"
            open_stmt = [kind, [text], nbytes, parts]
        else:
            items.append(("free", [text], 0, ()))
        i += 1
    if open_stmt is not None:
        items.append(open_stmt)
    return [(kind, texts, size, parts) for kind, texts, size, parts in items]


def _fold_tokens(text):
    """Statement text split into breakable tokens, literals atomic."""
    import re
    return re.findall(r"(?:'(?:[^']|'')*'|\S+)", text)


def _fold_statement(text, indent, spare):
    """Statement refolded to fit the column limit plus spare zeros.

    Minimal folds (one line while it fits); None when the text
    needs more lines than 1 + spare or a token alone overflows.
    """
    if len(text) <= _MAX_COL:
        return [text]
    if spare <= 0:
        return None
    toks = _fold_tokens(text)
    if any(len(t) > _MAX_COL - len(indent) - 2 for t in toks):
        return None
    out, cur = [], indent + toks[0]
    for tok in toks[1:]:
        if len(cur) + 1 + len(tok) <= _MAX_COL:
            cur += " " + tok
        else:
            out.append(cur)
            cur = indent + "  " + tok
    out.append(cur)
    if len(out) > 1 + spare:
        return None
    return out


def _block_delta(text):
    """(net opens, has-closer) over block words outside literals."""
    import re
    code = re.sub(r"'(?:[^']|'')*'", "", text).lower()
    words = re.findall(r"\b(begin|asm|repeat|end|until)\b", code)
    delta = sum(1 if w in ("begin", "asm", "repeat") else -1
                for w in words)
    return delta, ("end" in words or "until" in words)


def _find_outer_end(grouped, at):
    """Index holding the end; closing the block opened at `at`."""
    depth = 0
    for idx in range(at, len(grouped)):
        for text in grouped[idx][1]:
            delta, closes = _block_delta(text)
            depth += delta
            if closes and depth == 0:
                return idx
    return None


def _split_fused(grouped, i, outer_size):
    """One fused header rewritten into nested ifs, or None.

    The leftmost conjunct becomes the outer header (the table's
    entry sizes it); the rest re-fuse as the inner header, and
    the inner begin/end pair the fusion consumed is reinserted
    around the kept body. Anything but the exact fused shape
    declines.
    """
    kind, texts, size, parts = grouped[i]
    if kind != "fused" or len(parts) < 2 or len(texts) != 1:
        return None
    text = texts[0]
    indent = text[:len(text) - len(text.lstrip())]
    low = text.rstrip().lower()
    if low.endswith(" then begin"):
        has_begin = True
    elif low.endswith(" then"):
        has_begin = False
    else:
        return None
    if not has_begin:
        if i + 1 >= len(grouped):
            return None
        nkind, ntexts, _, _ = grouped[i + 1]
        if nkind != "struct" or len(ntexts) != 1 \
                or ntexts[0].strip().lower() != "begin":
            return None
    oe = _find_outer_end(grouped, i)
    if oe is None or oe <= i:
        return None
    outer = indent + "if (" + parts[0] + ") then"
    if has_begin:
        outer += " begin"
    inner_text = indent + "  " + "if (" + ") and (".join(parts[1:]) \
        + ") then"
    rest = tuple(parts[1:])
    inner = ("fused" if len(rest) > 1 else "stmt", [inner_text],
             size - outer_size, rest if len(rest) > 1 else ())
    begin = ("struct", [indent + "  " + "begin"], 0, ())
    end = ("struct", [indent + "  " + "end;"], 0, ())
    grouped[i] = ("stmt", [outer], outer_size, ())
    at = i + 1 if has_begin else i + 2
    grouped[at:at] = [inner, begin]
    grouped[oe + 2:oe + 2] = [end]
    return grouped


def _scan_packable(grouped, i, absorb):
    """Pack-run scan at i: (stmt (index, size)s, struct ids, else ids).

    A blocking scan stops at any struct; an absorbing scan
    passes begin/end pairs (unbraced at formation) but still
    stops at labels, loops and asm.
    """
    sizes, structs, elses = [], [], []
    k = i
    while k < len(grouped) and len(sizes) < _MAX_PACK:
        kind, texts, size, _ = grouped[k]
        if kind in ("stmt", "fused", "free"):
            if texts and texts[0].strip().lower().startswith("end else"):
                elses.append(k)
            sizes.append((k, size))
        elif absorb and kind == "struct" and len(texts) == 1 \
                and texts[0].strip().lower() in ("begin", "end;"):
            structs.append(k)
        else:
            break
        k += 1
    return sizes, structs, elses


def _strip_open(text):
    """Text minus a trailing merged begin, else unchanged."""
    import re
    m = re.match(r"^(.*\S)\s+begin\s*$", text, re.IGNORECASE)
    return m.group(1) if m else text


def _match_sum(sizes, want, tol):
    """Shortest leading run summing to want within tol, else None.

    Exact matches win over tolerant ones; runs past _MAX_PACK
    never pack (original packed lines stay short).
    """
    vals = [size for _, size in sizes]
    total = 0
    for k in range(1, min(len(vals), _MAX_PACK) + 1):
        total += vals[k - 1]
        if total > want + tol:
            break
        if total == want:
            return k
    total = 0
    best = None
    for k in range(1, min(len(vals), _MAX_PACK) + 1):
        total += vals[k - 1]
        if total > want + tol:
            break
        if abs(total - want) <= tol and (
                best is None or abs(total - want) < abs(best[1] - want)):
            best = (k, total)
    return best[0] if best is not None else None


def reflow_body(lines, table, tol=8):
    """Routes to Rust unless disabled; see `_reflow_body_py`."""
    if _enabled():
        return _rust.reflow_body(lines, table, tol)
    return _reflow_body_py(lines, table, tol)


def _reflow_body_py(lines, table, tol=8):
    """Body lines relaid onto the table's entries, or None.

    Statements keep their bytes on the table's nonzero lines
    (packing and folding only where entries demand it),
    structural lines take zeros, and every leftover zero goes
    blank. None declines the body (over budget, unplaceable
    bytes, overlong folds): the caller keeps its own layout.
    """
    grouped = _split_items(lines)
    if grouped is None:
        return None
    entries = list(table.entries)
    out = []
    prev_asm = False
    i, j = 0, 0
    n, m = len(grouped), len(entries)

    def blanks_to_nonzero():
        nonlocal j, prev_asm
        while j < m and entries[j] == 0:
            out.append("")
            prev_asm = False
            j += 1
        return j < m

    while i < n:
        kind, texts, size, parts = grouped[i]
        if kind == "asm":
            if not blanks_to_nonzero():
                return None
            need = len(texts)
            if j + need > m or abs(size - entries[j]) > tol:
                return None
            if any(entries[j + k] != 0 for k in range(1, need)):
                return None
            out.extend(texts)
            prev_asm = True
            j += need
            i += 1
        elif kind in ("stmt", "fused"):
            if not blanks_to_nonzero():
                return None
            if kind == "fused" and entries[j] < size - tol:
                # The table counts the headers separately:
                # split and place the outer below.
                grouped = _split_fused(grouped, i, entries[j])
                if grouped is None:
                    return None
                n = len(grouped)
                continue

            def attempt(absorb):
                sizes, structs, elses = _scan_packable(
                    grouped, i, absorb)
                take = _match_sum(sizes, entries[j], tol)
                if take is None:
                    return None
                taken = [k for k, _ in sizes[:take]]
                if take == 1:
                    full = " ".join([texts[0]] + texts[1:])
                    spare = 0
                    while j + 1 + spare < m \
                            and entries[j + 1 + spare] == 0:
                        spare += 1
                    indent = texts[0][:len(texts[0])
                                      - len(texts[0].lstrip())]
                    folded = _fold_statement(full, indent, spare)
                    if folded is None:
                        return None
                    return folded, i + 1, j + len(folded)
                if absorb:
                    # Unbrace: the pack spans whole begin/end
                    # pairs (merged begins count too), closed at
                    # or past the last taken statement, with no
                    # else dangling inside - anything else keeps
                    # its braces by declining.
                    first, last = taken[0], taken[-1]
                    if any(first <= e <= last for e in elses):
                        return None
                    depth = 0
                    end_at = None
                    q = first
                    while q < len(grouped):
                        qkind, qtexts, _, _ = grouped[q]
                        if qkind in ("stmt", "fused", "free"):
                            if q > last:
                                break
                            if _strip_open(qtexts[-1]) != qtexts[-1]:
                                depth += 1
                        elif len(qtexts) == 1 and qtexts[0].strip(
                        ).lower() in ("begin", "end;"):
                            if qtexts[0].strip().lower() == "begin":
                                depth += 1
                            else:
                                depth -= 1
                        else:
                            break
                        if depth < 0:
                            return None
                        if depth == 0 and q >= last:
                            end_at = q
                            break
                        q += 1
                    if end_at is None:
                        return None
                else:
                    end_at = taken[-1]
                frags = []
                for pos, q in enumerate(taken):
                    qtexts = grouped[q][1]
                    for fpos, frag in enumerate(qtexts):
                        if pos == 0 and fpos == 0:
                            piece = frag
                        else:
                            piece = frag.strip()
                        if absorb and fpos == len(qtexts) - 1:
                            piece = _strip_open(piece)
                        frags.append(piece)
                packed = " ".join(frags)
                if len(packed) > _MAX_COL:
                    packed = packed.lstrip()
                    if len(packed) > _MAX_COL:
                        return None
                return [packed], end_at + 1, j + 1

            hit = attempt(False)
            if hit is None:
                hit = attempt(True)
            if hit is None:
                return None
            fresh, i, j = hit
            out.extend(fresh)
            prev_asm = False
        else:
            if j < m and entries[j] == 0:
                out.append(texts[0])
                prev_asm = False
                j += 1
                i += 1
            elif out and not prev_asm:
                # Codeless lines merge onto the adjacent line:
                # token order never changes, so nesting and
                # bytes survive whatever the line holds.
                merged = out[-1] + " " + texts[0].strip()
                if len(merged) > _MAX_COL:
                    return None
                out[-1] = merged
                i += 1
            elif j < m and entries[j] != 0:
                k = i + 1
                while k < n and grouped[k][0] in ("struct", "free"):
                    k += 1
                sizes = []
                for q in range(k, min(n, k + _MAX_PACK)):
                    if grouped[q][0] not in ("stmt", "fused", "free"):
                        break
                    sizes.append((q, grouped[q][2]))
                take = _match_sum(sizes, entries[j], tol)
                if take is None:
                    return None
                chunks = [texts[0]]
                for _, rest, _, _ in grouped[i + 1:k]:
                    chunks.extend(t.strip() for t in rest)
                for q in range(k, k + take):
                    chunks.extend(t.strip() for t in grouped[q][1])
                packed = " ".join(chunks)
                if len(packed) > _MAX_COL:
                    return None
                out.append(packed)
                prev_asm = False
                j += 1
                i = k + take
            else:
                return None
    while j < m:
        if entries[j] != 0:
            return None
        out.append("")
        j += 1
    return out


def _proc_name_at_c(source_lines: List[str], c: int) -> Optional[str]:
    """Procedure name implemented at 1-based line c, if one is there."""
    import re
    if 1 <= c <= len(source_lines):
        m = re.match(r"\s*(?:procedure|function)\s+(\w+)",
                     source_lines[c - 1], re.IGNORECASE)
        if m:
            return m.group(1)
    return None
