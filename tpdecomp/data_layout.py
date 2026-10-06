"""Storage-only type choices for unreferenced reconstructed gaps."""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Dict, Optional, Sequence, Tuple


_GAP_SCALARS = {
    1: "Byte",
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


def gap_filler_types(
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


def gap_filler_type(size: int,
                    items: Sequence[Tuple[str, int, int]] = ()
                    ) -> Optional[str]:
    """Choose the most common known scalar type of ``size`` bytes.

    Prefer the mode among already-inferred scalar declarations in ``items``;
    ties and unseen sizes use a conventional TP 7.0 scalar where one has an
    exact size. This is only a spelling for unreferenced storage, not a
    recovered Pascal declaration. Unknown sizes stay byte arrays so their
    layout is explicit and exact.
    """
    return gap_filler_types(items).get(size, _GAP_SCALARS.get(size))
