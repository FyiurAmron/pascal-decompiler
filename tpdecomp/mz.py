"""Minimal MZ (DOS EXE) reader: header, load image, relocations, main code segment."""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import List, Set, Tuple

from ._accel import _enabled, _rust


@dataclass
class MZ:
    image: bytes
    relocs: List[Tuple[int, int]]   # (segment, offset) of each relocated word, unrelocated image
    cs: int
    ip: int
    ss: int
    sp: int

    def reloc_linear(self) -> Set[int]:
        return {s * 16 + o for s, o in self.relocs}

    def word(self, linear: int) -> int:
        return struct.unpack_from("<H", self.image, linear)[0]

    def reloc_targets(self) -> Set[int]:
        """Segment values (paragraphs) stored in relocated words."""
        return {self.word(l) for l in self.reloc_linear() if l + 2 <= len(self.image)}

    def relocation_segment_ranges(self) -> List[Tuple[int, int]]:
        """Return paragraph ranges delimited by relocated segment values.

        This is a layout heuristic, not a full linker map: Turbo Pascal EXEs
        place the main code segment first and subsequent linked code/data
        segments at the segment values referenced by relocations.
        """
        image_paras = (len(self.image) + 15) // 16
        starts = {self.cs}
        starts.update(target for target in self.reloc_targets()
                      if self.cs < target < image_paras)
        ordered = sorted(starts)
        return [(start, end) for start, end in zip(ordered, ordered[1:] + [image_paras])]


def parse_mz(data: bytes) -> MZ:
    """Parse an MZ executable header.

    Routes to Rust unless disabled; the original below is the
    `TPDECOMP_RUST=0` fallback and the perf reference. The old
    `lru_cache` is gone: parsing runs once per image per run,
    so the cache never hit outside repeated test calls.
    """
    if _enabled():
        return _rust.parse_mz(data)
    return _parse_mz_py(data)


def _parse_mz_py(data: bytes) -> MZ:
    if data[:2] not in (b"MZ", b"ZM"):
        raise ValueError("not an MZ executable")
    (_, last, pages, nrel, hdr, _mn, _mx, ss, sp, _ck, ip, cs, roff, _ov) = struct.unpack_from("<14H", data)
    end = (pages - 1) * 512 + (last or 512)
    image = data[hdr * 16:end]
    # The file stores each relocation as (offset, segment).
    relocs = []
    for i in range(nrel):
        off, seg = struct.unpack_from("<HH", data, roff + 4 * i)
        relocs.append((seg, off))
    return MZ(image, relocs, cs, ip, ss, sp)


def main_segment(mz):
    """Routes to Rust unless disabled; see `_main_segment_py`."""
    if _enabled():
        return _rust.main_segment(mz)
    return _main_segment_py(mz)


def _main_segment_py(mz: MZ) -> Tuple[int, int]:
    """(start, end) linear range of the program's own code segment.

    TP lays out the main program's code segment first, then unit code segments
    (System last), then data. Each is reached through a relocated segment word,
    so the next larger relocated segment value bounds the main segment.
    """
    later = sorted(t for t in mz.reloc_targets() if t > mz.cs)
    end_para = later[0] if later else (len(mz.image) + 15) // 16
    return mz.cs * 16, end_para * 16
