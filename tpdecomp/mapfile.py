"""Read the public code symbols from a Turbo Pascal /GD linker MAP file."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple, Union

from ._accel import _enabled, _rust


_SEGMENT = re.compile(
    r"^\s*([0-9A-F]+)H\s+([0-9A-F]+)H\s+([0-9A-F]+)H\s+(\S+)\s+(CODE|DATA|STACK|HEAP)\s*$",
    re.IGNORECASE,
)
_PUBLIC = re.compile(r"^\s*([0-9A-F]{4}):([0-9A-F]{4})\s+(\S+)\s*$", re.IGNORECASE)


@dataclass(frozen=True)
class LinkMap:
    segments: Dict[int, str]
    publics: Dict[Tuple[int, int], str]
    #: Lowercased names of zero-length CODE segments to their
    #: paragraphs. TPC lists data-only units this way at the
    #: next unit's address; they own no layout, so they ride
    #: beside segments (which keeps one owner per paragraph).
    empty: Dict[str, int] = field(default_factory=dict)

    def resolve(self, segment: int, offset: int) -> Optional[Tuple[str, str]]:
        """Return (unit/segment name, public symbol) for a mapped code address."""
        unit = self.segments.get(segment)
        symbol = self.publics.get((segment, offset))
        if not unit or not symbol:
            return None
        matches = {(seg, name.lower()) for (seg, _), name in self.publics.items()
                   if seg in self.segments and name.lower() == symbol.lower()}
        return (unit, symbol) if len(matches) == 1 else None


def parse_map(data: Union[bytes, str]) -> LinkMap:
    """Parse code segment names and public symbols from a Turbo Pascal MAP.

    Routes to Rust unless disabled; the original below is the
    `TPDECOMP_RUST=0` fallback and the perf reference.
    """
    if _enabled():
        return _rust.parse_map(data)
    return _parse_map_py(data)


def _parse_map_py(data: Union[bytes, str]) -> LinkMap:
    text = data.decode("latin1") if isinstance(data, bytes) else data
    segments: Dict[int, str] = {}
    publics: Dict[Tuple[int, int], str] = {}
    empty: Dict[str, int] = {}
    in_publics = False
    for line in text.splitlines():
        if "Publics by Value" in line:
            in_publics = True
            continue
        if in_publics and (line.lstrip().startswith("Line numbers")
                           or line.lstrip().startswith("Program entry point")):
            in_publics = False
        if in_publics:
            match = _PUBLIC.match(line)
            if match:
                segment, offset = int(match[1], 16), int(match[2], 16)
                publics[(segment, offset)] = match[3]
            continue
        match = _SEGMENT.match(line)
        if match and match[5].upper() == "CODE":
            start = int(match[1], 16)
            if start % 16 == 0:
                if int(match[3], 16) == 0:
                    empty[match[4].lower()] = start // 16
                else:
                    segments[start // 16] = match[4]
    return LinkMap(segments, publics, empty)
