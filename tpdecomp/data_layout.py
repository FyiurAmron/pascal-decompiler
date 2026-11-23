"""Storage-only type choices for unreferenced reconstructed gaps."""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Dict, FrozenSet, Optional, Sequence, Set, Tuple

from ._accel import _enabled, _rust


_GAP_SCALARS = {
    1: "ShortInt",
    2: "Integer",
    4: "LongInt",
    6: "Real",
    8: "Double",
    10: "Extended",
}
_TYPED_SCALARS = {
    "word": "Word",
    "integer": "Integer",
    "longint": "LongInt",
}

#: Spelling for a one-byte unreferenced filler. ShortInt is the
#: default reading of an unconstrained byte-sized cell; `byte`
#: keeps the historical raw-storage spelling.
_UNUSED_BYTE_TYPE = "ShortInt"


def set_unused_byte_type(kind: str) -> None:
    _set_unused_byte_type_py(kind)
    if _rust is not None:
        _rust.set_unused_byte_type(kind)


def _set_unused_byte_type_py(kind: str) -> None:
    """Choose the one-byte filler spelling.

    `shortint` selects ShortInt, `byte` selects Byte; the
    comparison stays lowercase.
    """
    value = kind.strip().lower()
    if value not in ("shortint", "byte"):
        raise ValueError(
            "unused byte type must be 'shortint' (ShortInt) "
            "or 'byte' (Byte)")
    global _UNUSED_BYTE_TYPE
    _UNUSED_BYTE_TYPE = "ShortInt" if value == "shortint" else "Byte"
    _GAP_SCALARS[1] = _UNUSED_BYTE_TYPE


def gap_filler_types(items):
    if _enabled():
        return _rust.gap_filler_types(items)
    return _gap_filler_types_py(items)


def _gap_filler_types_py(
        items: Sequence[Tuple[str, int, int]]) -> Dict[int, str]:
    """Choose the mode scalar type for each size present in ``items``."""
    counts = defaultdict(Counter)
    for kind, _, size in items:
        if kind in _TYPED_SCALARS:
            counts[size][_TYPED_SCALARS[kind]] += 1
    out = {}
    for size, by_type in counts.items():
        count = by_type.most_common(1)[0][1]
        tied = {name for name, amount in by_type.items() if amount == count}
        default = _GAP_SCALARS.get(size)
        out[size] = (default if default in tied else sorted(tied)[0])
    return out


def gap_filler_type(size, items=()):
    if _enabled():
        return _rust.gap_filler_type(size, items)
    return _gap_filler_type_py(size, items)


def _gap_filler_type_py(size: int,
                    items: Sequence[Tuple[str, int, int]] = ()
                    ) -> Optional[str]:
    """Choose the most common known scalar type of ``size`` bytes.

    Prefer the mode among already-inferred scalar declarations in ``items``;
    ties and unseen sizes use a conventional TP 7.0 scalar where one has an
    exact size. A one-byte gap uses the configured unused-byte spelling
    (`unused_byte_type`, ShortInt by default). This is only a spelling for
    unreferenced storage, not a recovered Pascal declaration. Unknown sizes
    stay byte arrays so their layout is explicit and exact.
    """
    if size == 1:
        return _UNUSED_BYTE_TYPE
    return gap_filler_types(items).get(size, _GAP_SCALARS.get(size))


def item_alignment(kind: str, size: int) -> Optional[int]:
    """TPC 7.x global alignment for one declared item, or None.

    Probes mapalloc/oddarray/bytepack and pad_probe show that
    byte scalars and one-byte arrays pack (alignment 1), while
    word/Integer/LongInt/Pointer/String/Text/Word-pad fields and
    arrays of two or more bytes start on an even offset
    (alignment 2; LongInt is even, not four-aligned).
    """
    if kind in ("byte", "shortint"):
        return 1
    if kind in ("bytes", "shbytes"):
        return 1 if size == 1 else 2
    if kind in ("word", "integer", "longint", "string", "text",
                "pointer", "pad"):
        return 2
    return None


def padding_filler_offsets(items, skip=frozenset()):
    if _enabled():
        return _rust.padding_filler_offsets(items, skip)
    return _padding_filler_offsets_py(items, skip)


def _padding_filler_offsets_py(
        items: Sequence[Tuple[str, int, int]],
        skip: FrozenSet[int] = frozenset()) -> Set[int]:
    """Offsets of filler items that are exactly TPC alignment padding.

    TPC pads the start of every even-aligned declaration and emits
    that padding itself. A filler is only padding when the previous
    and next items are emitted (not in `skip`), the items tile, the
    next item's alignment would consume exactly the filler's bytes,
    and the next offset matches. Dropping such a filler from a fully
    Pascal source keeps every later offset because the compiler
    regenerates the same pad. One-byte fillers before even-aligned
    declarations are the observed case; the function handles any
    alignment the table above can produce.
    """
    out: Set[int] = set()
    for i in range(1, len(items) - 1):
        kind, off, size = items[i]
        if kind != "filler" or off in skip:
            continue
        pkind, poff, psize = items[i - 1]
        nkind, noff, nsize = items[i + 1]
        if pkind == "filler" or nkind == "filler":
            continue
        if poff in skip or noff in skip:
            continue
        if poff + psize != off or off + size != noff:
            continue
        align = item_alignment(nkind, nsize)
        if align is not None and (-off) % align == size:
            out.add(off)
    return out
