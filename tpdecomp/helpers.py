"""Internal runtime-helper shapes for TP 7.0 (entry-shape catalog).

System offsets carry no symbol entries and move with the program
(TPC links only the System blocks a program references), so these
routines are identified by 16 body bytes instead: helper bodies
are byte-identical across programs of one build (verified for 5
of the original 7 against tests/fixtures/tp70/*.EXE; the string
pair has no fixture coverage, and the 3 Write arms verify against
stock 7.01 output). Names are working labels with observed
behavior, not toolchain symbols; probes promote each to the
Pascal construct it serves. `pops` is the callee-popped RET
count, `framed` whether the body opens with push bp / mov bp,sp.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional


@dataclass
class HelperShape:
    name: str
    pops: int
    framed: bool
    note: str


_SHAPES: List[tuple] = [
    # (fingerprint, name, pops, framed, note)
    ("fc8bdc8cda36c5770836c47f04ac268a", "str_eq", 8, False,
     "string equality: two far pointers, flags result, bare jne follows"),
    ("fc8bdc8cda36c5770a36c47f06368b4f", "str_insert", 10, False,
     "bounded string copy core: S := const (probes ASGSTR/MIXU) and the"
     " Insert(src, dst, index) core (probe CC1)"),
    ("33d28bdc1e36c47f0836c57704fc33c0", "file_assign", 8, False,
     "Assign(f, name): file-record setup (probes CC2A/B/C)"),
    ("bab2d7eb03bab3d7558becc47e06268b", "file_open", 4, True,
     "Rewrite entry; Reset enters 5 bytes earlier, Append 5 later"),
    ("bab1d7eb08bab2d7eb03bab3d7558bec", "file_open", 4, True,
     "Reset entry of the shared open body"),
    ("558becc45e08268a0732e4c45e0c8b56", "text_write_str", 6, True,
     "Write(f, s) string arm (probe CC3)"),
    ("558becc45e06b80200be50008cdae858", "text_writeln", 4, True,
     "WriteLn terminator (probe CC3)"),
    ("833e3c00007501cba13c00e970fe8bf4", "io_check", 0, False,
     "InOutRes check after I/O (all file probes)"),
    ("558bec83ec208b46088b560a8d7e0016", "text_write_long", 6, True,
     "Write(f, long) arm: dx:ax value plus a width word (probe W5)"),
    ("558becc45e0a8b56064a7e03e86dfe83", "text_write_char", 4, True,
     "Write(f, char) arm: ax value plus a width word (probe W5)"),
    ("558becc45e0626837f1a00740a833e3c", "text_write_close", 4, True,
     "Write(f, ...) closer: pops the file pointer (probe W5)"),
]

# (16-byte core at entry + 3, name, pops, framed, note) for helpers
# whose entry instruction carries a link-dependent word: Random's
# seed-fetch near call sits at entry, so only the 16 bytes after it
# are stable across links (probe build/tmp/random_probe.py: same
# relative displacement in both links, but only the core is pinned).
_SHAPES_INNER = [
    ("8bdc8bca36f767048bc18bca36f76704", "random_limit", 2, False,
     "Random(limit): 32-bit seed multiply, word result, one word arg"),
]


def helper_shape(code: bytes, offset: int) -> Optional[HelperShape]:
    """Shape at `offset` of a System code image, or None.

    The 16 fingerprint bytes may run past a tiny body into
    whatever follows; identity only needs them stable, which
    the fixture cross-check covers.
    """
    window = code[offset:offset + 16].hex()
    for fingerprint, name, pops, framed, note in _SHAPES:
        if window == fingerprint:
            return HelperShape(name, pops, framed, note)
    # Inner-core helpers: entry must be a near call (the unstable
    # word), followed by the stable core. The guard keeps a mid-body
    # occurrence of the core from claiming an entry.
    if code[offset:offset + 1] == b"\xe8":
        core = code[offset + 3:offset + 19].hex()
        for fingerprint, name, pops, framed, note in _SHAPES_INNER:
            if core == fingerprint:
                return HelperShape(name, pops, framed, note)
    return None


def shape_offsets(code: bytes) -> Dict[int, HelperShape]:
    """All catalogued entry offsets found in a System code image."""
    found = {}
    for at in range(len(code) - 16):
        shape = helper_shape(code, at)
        if shape is not None:
            found.setdefault(at, shape)
    return found
