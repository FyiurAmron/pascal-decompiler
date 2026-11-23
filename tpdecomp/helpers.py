"""Internal runtime-helper shapes for TP 7.0 (entry-shape catalog).

Nearly every fingerprinted core serves a compiler intrinsic (the
complete list sits in the disasm module docstring): TPC compiles
Write/WriteLn, Read/ReadLn, string operations, Random and
Randomize, Move and FillChar, and
Assign/Reset/Rewrite/Close/Seek/BlockRead/BlockWrite inline as
argument setup plus these System helper calls, so the
fingerprints are what names the internal cores - System publishes
no signature records. The LongInt multiply/divide cores are
operator support, not intrinsic statements.

System offsets carry no symbol entries and move with the program
(TPC links only the System blocks a program references), so these
routines are identified by 16 body bytes instead: helper bodies
are byte-identical across programs of one build (verified for 5
of the original 7 against tests/fixtures/tp70/*.EXE; the string
pair has no fixture coverage, and the 3 Write arms verify against
stock 7.01 output; the Read pair and the Read-integer arm verify
against stock 7.01 maximal and RDINT links
(probes/py/rdint_probe.py) with per-link words masked, and the
Close and LongInt cores verify byte-identically against the
maximal link). Names are working labels with observed
behavior, not toolchain symbols; probes promote each to the
Pascal construct it serves. `pops` is the callee-popped RET
count, `framed` whether the body opens with push bp / mov bp,sp.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Dict, List, Optional

from ._accel import _enabled, _rust


@dataclass
class HelperShape:
    name: str
    pops: int
    framed: bool
    note: str


_SHAPES: List[tuple] = [
    ("558bec8b4606e8c0005d7203ca0200b8", "getmem", 2, True,
     "GetMem allocator core: one word size argument, far pointer"
     " returned in dx:ax, retf 2 (probe probes/py/alloc_probe.py:"
     " same bytes in both TPL builds and a linked RTL variant)."),
    ("558bec8b4606c44e088cc3e871015d72", "freemem", 6, True,
     "FreeMem core: size word plus far pointer, retf 6 (probe"
     " probes/py/alloc_probe.py: same bytes in both TPL builds and"
     " a linked RTL variant)."),
    # (fingerprint, name, pops, framed, note)
    ("fc8bdc8cda36c5770836c47f04ac268a", "str_eq", 8, False,
     "string equality: two far pointers, flags result, bare jne follows"),
    ("fc8bdc8cda36c5770a36c47f06368b4f", "str_insert", 10, False,
     "bounded string copy core: S := const and S := var (probes"
     " ASGSTR/MIXU); Insert/Delete use the separate cores below"),
    ("558bec81ec0002837e06017d05c74606", "str_insert_stmt", 12, True,
     "Insert(Source, Dest, Index): far source, far destination,"
     " destination maxlen, index (probe insertdelete_probe.py)"),
    ("558bec81ec0002837e06007e5c837e08", "str_delete", 8, True,
     "Delete(Dest, Index, Count): far destination, index, count"
     " (probe insertdelete_probe.py)"),
    ("bab2d7eb03bab3d7558becc47e06268b", "file_open_rewrite", 4, True,
     "Rewrite entry: probe FILEIO assigns then rewrites (0369h, "
     "5 above Reset); Reset enters 5 bytes earlier, Append "
     "5 later"),
    ("bab1d7eb08bab2d7eb03bab3d7558bec", "file_open_reset", 4, True,
     "Reset entry of the shared open body: probe FILEIO assigns "
     "then resets (0364h)"),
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
    ("b001558becc47e0626817d02b1d77418", "file_close", 4, True,
     "Close(f): validates the text magic, DOS-closes, marks closed"
     " (probe RD701)"),
    ("803e4c0002721b66c1e010660facd010", "long_mul", 0, False,
     "LongInt multiply core: dx:ax times cx:bx (probe RD701;"
     " Test8086 check plus 386 path shown, 286 loop follows;"
     " operator-special by proof (probe SIGMUL in"
     " probes/py/sigmul_probe.py: a user (LongInt, LongInt)"
     " function takes stack args while the core takes"
     " registers, so the lmul shape keys on the operator"
     " convention, not the signature)"),
    ("803e4c0002722766c1e010660facd010", "long_div", 0, False,
     "LongInt divide core: dx:ax by cx:bx (probe RD701)"),
    ("fc8bdc8cda36c47f0836c57704acaa8a", "str_copy", 4, False,
     "Short-string assign worker: dest := src full copy"
     " (probes SASTR/SYSS on stock 7.01, same bytes in"
     " a linked RTL variant). Frameless stack-arg convention:"
     " dest and src ride [bx+8]/[bx+4] but only `retf 4`"
     " pops - the dest stays for chained appends, and the"
     " chain balances through its final core or the frame"
     " teardown, so pops counts the nominal 4 only"),
    ("fc8bdc8cda36c47f0836c57704268a0d", "str_append", 4, False,
     "Short-string append worker: dest += src with 255-cap"
     " (probes SASTR/SYSS on stock 7.01, same bytes in"
     " a linked RTL variant). Same frameless chaining"
     " convention as str_copy: dest rides beneath the"
     " caller's own args until the chain's final core."),
    ("fc8bdc8cda36c47f0c36c577088a0432", "str_copy_fn", 8, False,
     "Copy(s, index, count) string-function core: result"
     " through a hidden pointer pushed first (probe SYSS2"
     " on stock 7.01, same bytes in a linked RTL variant), src"
     " plus index/count after it; `retf 8` pops the user"
     " args while the frame teardown reclaims the result"
     " (the FS2 rule in recover_params). Index clamps"
     " below to 1, count below to 0, overruns to empty."),
    ("fc8bdc36c47f06b001aa368a4704aaca", "str_of_char", 2, False,
     "Char-to-string core: S := c stores [1][byte] through a"
     " hidden dest pointer (probe CHSTR on stock 7.01, same"
     " bytes in both analyzed builds)."
     " Frameless stack-arg convention like str_copy: `retf 2`"
     " pops the byte while the dest persists for chains, so"
     " pops counts the nominal 2 only"),
    ("558bec83ec208b460e8b56108d7e0016", "str_of_long", 12, True,
     "LongInt-to-string core: Str(v, s) takes dx:ax value, a"
     " width word (0 default), dest pointer and maxlen"
     " (probes S1/S2 in probes/py/str124e_probe.py: same"
     " bytes in one analyzed build; the other links no Str)."
     " Framed convention: `retf 0xc` pops value, width,"
     " dest and maxlen alike."),
    ("558becc47e0a268a0d32ed47e3092680", "val_core", 8, True,
     "Val(s, v, code) core: takes the source string and the"
     " code pointer, parses the number into dx:ax and stores"
     " the 1-based error position through the code pointer"
     " (probe probes/py/val_probe.py: identical bytes in both"
     " TPL builds and the game link; the compiler stores the"
     " returned value itself right after the call)."),
    ("b8003cba0100558becc47e0826817d02", "file_open_rewrite_untyped",
     6, True,
     "Rewrite(f[, size]) untyped/typed-file entry: DOS-create"
     " plus the shared open tail (probe U2 in"
     " probes/py/ufio_probe.py: same bytes in 7.0 and 7.01"
     " links); the callee pops file plus record size"),
    ("b33fb96400eb05b340b96500558becc4", "file_block_read",
     14, False,
     "BlockRead(f, buf, count[, got]) entry: DOS-read times"
     " the record size (probe U1/U2 in"
     " probes/py/ufio_probe.py: same bytes in 7.0 and 7.01"
     " links); the callee pops file, buffer, count and the"
     " result pointer (nil for the 3-form)"),
    ("8bdc36c47f08368b4f06368a4704fcf3", "fill_char", 8, False,
     "FillChar(dst, count, value) entry: rep stosb (probe"
     " F1..F5 in probes/py/movefill_probe.py: same bytes"
     " in 7.0 and 7.01 links); the callee pops destination,"
     " count and value"),
]

# (16-byte core at entry + 3, name, pops, framed, note) for helpers
# whose entry instruction carries a link-dependent word: Random's
# seed-fetch near call sits at entry, so only the 16 bytes after it
# are stable across links (probe probes/py/random_probe.py: same
# relative displacement in both links, but only the core is pinned).
_SHAPES_INNER = [
    ("8bdc8bca36f767048bc18bca36f76704", "random_limit", 2, False,
     "Random(limit): 32-bit seed multiply, word result, one word arg"),
    # Parameterless Random: seed-fetch near call at entry, then
    # the Real-normalizing core (game OTCHLAN 10E6h, probe
    # PUSHOP T7 in probes/py/pushop_probe.py: identical core in
    # the game link and the 7.0/7.01 probe links, entry
    # displacement aside). Result in dx:bx:ax, no args.
    ("93b88000b92000f6c680750ad1e3d1d2", "real_random", 0, False,
     "Random: Real result in dx:bx:ax, no arguments"),
]

# (16-byte entry window, 16-byte mask, name, pops, framed, note) for
# helpers with link-dependent words inside the entry window itself:
# mask bytes are "00" (never compared), the rest "ff". The Read
# pair carries a per-link conversion-subroutine pointer in
# `mov ax, imm16` plus near-call displacements (probes RD/RD1 in
# probes/py/read_probe.py: same skeleton, different words).
_SHAPES_MASKED = [
    # Linked bytes at 0116h: 33 C9 33 DB BA DD 1C 8E DA FB A3 B8 00 8B C1
    # 0B C3; the stock 7.01 link has 0C 1E in place of DD 1C (probe
    # halt_probe.py H1..H4: Halt/Halt(0) zero ax, Halt(N) loads N).
    ("33c933dbba00008edafba3b8008bc10b",
     "ffffffffff0000ffffffffffffffffff", "halt", 0, False,
     "Halt: exit code in ax, stores it and runs finalization"
     " (never returns; the embedded segment word moves with the"
     " link)"),
    # Linked bytes at 06C6h: 55 8B EC C4 5E 0C B8 E9 06 8B 4E 06 8B 7E 08 8B;
    # the probe link has 58 06 in place of E9 06.
    ("558becc45e0cb8e9068b4e068b7e088b",
     "ffffffffffffff0000ffffffffffffff", "text_read_str", 6, True,
     "Read(f, s) string arm: file pointer, string pointer, maxlen"),
    # Linked bytes at 059Dh: 55 8B EC C4 5E 06 B8 BB 05 33 D2 E8 EE FE 75 0A.
    ("558becc45e06b8bb0533d2e8eefe750a",
     "ffffffffffffff0000ffffff0000ffff", "text_readln", 4, True,
     "ReadLn terminator: file pointer only, skips to end of line"),
    # Linked bytes at 072Dh: 55 8B EC 83 EC 20 C4 5E 06 B8 64 07 B9 20 00 8D;
    # the minimal link has 6C 06 in place of 64 07 (probe RDINT in
    # probes/py/rdint_probe.py: same arm, same 23-byte call shape,
    # per-link System-data pointer).
    ("558bec83ec20c45e06b86407b920008d",
     "ffffffffffffffffffff0000ffffffff", "text_read_int", 0, True,
     "Read(f, x: Integer) arm: file pointer only, word result in ax"
     " (probe RD701; byte stores take al the same way)"),
    # Linked bytes at 0898h: 55 8B EC 83 3E C2 00 00 75 38 C4 5E 06
    # 26 81 7F; the probe link has 3C 00 in place of C2 00 (probe RC2
    # in probes/py/readchar_probe.py: the same InOutRes data-word
    # move as io_check).
    ("558bec833e3c00007538c45e0626817f",
     "ffffffff0000ffffffffffffffffffff", "text_read_char", 0, True,
     "Read(f, c: Char) arm: file pointer only, char result in al;"
     " the file rides on to the readln core (probe RC2)"),
    # Linked bytes at 0C79h: B4 2C CD 21 89 0E 3E 00 89 16 40 00 CB;
    # the minimal link agrees through the retf, then diverges into
    # whatever follows (probe RANDRKEY in probes/py/randrkey_probe.py:
    # `Randomize;` is one bare far call). Only the 13 body bytes
    # are pinned; RandSeed lives at fixed data offsets either way.
    ("b42ccd21890e3e0089164000cb000000",
     "ffffffffffff0000ffff0000ff000000", "randomize", 0, False,
     "Randomize core: seeds RandSeed from the DOS clock, no args"
     " (the two data words move with the link)"),
    # A third RTL build variant carries identical skeletons with
    # relocated data words (see docs/analysis-log.md 2026-10-13:
    # its StrEqual offset moves against stock like the rest). No
    # stock probe can emit these bytes; homology plus
    # WriteLn-triple call-site context (always `WriteStr;
    # WriteLn-term; check`, probes WL1/CC3 for the stock
    # spelling) plus the trial-link gate carry them. Linked
    # bytes: BE D6 00 where stock has BE 50 00 (the terminator's
    # data word).
    ("558becc45e06b80200bed6008cdae858",
     "ffffffffffffffffffff0000ffffffff", "text_writeln", 4, True,
     "WriteLn terminator, linked-RTL spelling: file pointer"
     " only; the data word moves per link"),
    # Linked bytes: C2 00 where stock has 3C 00 (InOutRes sits
    # at a different data offset in that variant's layout) and
    # a relocated error-path displacement. The two bytes past
    # the jump are don't-care like ioresult's tail: they spell
    # whatever routine the link places next (TPU block order
    # differs from every linked layout).
    ("833ec200007501cba1c200e90dfc8bf4",
     "ffff0000ffffffff0000ff0000ff0000", "io_check", 0, False,
     "InOutRes check after I/O, linked-RTL spelling"),
    # The 7-byte read-and-clear core names itself; the tail is
    # don't-care so the entry never couples to whatever routine
    # the link places next (probe
    # probes/py/ioresult_probe.py: the same skeleton in 7.0
    # and 7.01 links with only the InOutRes data word moving).
    ("33c087060000cb000000000000000000",
     "ffffffff0000ff000000000000000000", "ioresult", 0, False,
     "IOResult read-and-clear core: returns InOutRes, resets it"),
    # Only the relative-call displacement moves per link (probe
    # CLS1/CLS2 in probes/py/close_probe.py: the same skeleton
    # in 7.0 and 7.01 links).
    ("8bdc36c47f04e800007517268b1d83fb",
     "ffffffffffffff0000ffffffffffffff", "file_close_untyped", 4, True,
     "Close(f) untyped/typed-file core: checks the open magic,"
     " DOS-closes, marks closed (probe CLS1/CLS2 in"
     " probes/py/close_probe.py: the same skeleton in 7.0 and"
     " 7.01 links)"),
    # Linked bytes: C2 where stock has 3C (same InOutRes
    # move); the closer's worker call sits past the window
    # either way.
    ("558becc45e0626837f1a00740a833ec2",
     "ffffffffffffffffffffffffffffff00", "text_write_close", 4, True,
     "Write(f, ...) closer, linked-RTL spelling: pops the"
     " file pointer"),
    # The Eof arm's callback word (block19+26h) and the low
    # call-displacement byte move with the block's link offset,
    # so only the fixed skeleton is pinned (probe
    # probes/py/eof_probe.py: same arm at block19+0Fh in 7.0
    # and 7.01 links and in the full stock layout).
    ("b90100558becc45e06b8460a33d2e8bc",
     "ffffffffffffffffffff0000ffffff00", "eof", 4, True,
     "Eof(f) scan: file pointer in, 1Ah/terminator probe, retf 4"
     " (probe probes/py/eof_probe.py: the Eof arm at block19+0Fh;"
     " Eoln/SeekEoln stay separate dispatch entries)."),
    # Block 44 (UpCase): the whole body fits the window and holds
    # no relocated word (probe probes/py/upcase_probe.py: the same
    # bytes in a 7.01 link and the game's System).
    ("8bdc368a47043c6172063c7a77022c20",
     "ffffffffffffffffffffffffffffffff", "upcase", 2, False,
     "UpCase(c): the char pushed as a word, result in al, retf 2"),
    # Block 34's Real wrappers call block 33 with a relocated
    # near displacement; the fixed skeleton around each call is
    # enough to name the entry (probe probes/py/real_probe.py).
    # Multiply and the add/sub wrappers share one core call
    # each; the skeletons below span the wrapper entry through
    # the join, so the offsets TPC emits inline (add 0x1083,
    # sub 0x107D, mul 0x108F) each name their own helper
    # (probe RNDAR Q04).
    ("e800007229cb", "ff0000ffffff", "real_mul", 0, False,
     "Real multiply core call: operands in cx:si:di and dx:bx:ax,"
     " result in dx:bx:ax (the compiler calls this offset directly)"),
    ("e800007235cb8bc88bf38bfa",
     "ff0000ffffffffffffffffff", "real_add", 0, False,
     "Real add wrapper entry: core call plus the argument"
     " shuffle `mov cx, ax ; mov si, bx ; mov di, dx`"),
    ("e80000723bcbe8", "ff0000ffffffff", "real_sub", 0, False,
     "Real subtract wrapper entry: core call plus the next"
     " wrapper's core call (probe RNDAR Q04)"),
    ("0ac9742ae80000721fcb",
     "ffffffffff0000ffffff", "real_div", 0, False,
     "Real divide wrapper: checks the divisor, operands in"
     " cx:si:di and dx:bx:ax"),
    ("e80000cbb500", "ff0000ffffff", "int_to_real", 0, False,
     "Integer-to-Real wrapper: signed 32-bit value in dx:ax,"
     " result in dx:bx:ax"),
    ("b500e800007209cb", "ffffff0000ffffff", "real_trunc", 0, False,
     "Real-to-Integer Trunc wrapper: result low word in ax"),
    # Reset(f[, size]) untyped/typed-file entry: FileMode
    # open plus the shared open tail (probe U1 in
    # probes/py/ufio_probe.py: same bytes in 7.0 and 7.01
    # links with only the FileMode data word moving). The
    # callee pops file plus record size.
    ("a0b403b43d33d2eb06b8003cba010055",
     "ff0000ffffffffffffffffffffffffff", "file_open_reset_untyped",
     6, True,
     "Reset(f[, size]) untyped/typed-file entry"),
    # Only the check-call displacement moves per link (probe
    # U1 in probes/py/ufio_probe.py: the same skeleton in 7.0
    # and 7.01 links).
    ("b340b96500558becc47e10e8a6ff753f",
     "ffffffffffffffffffffffff0000ffff", "file_block_write",
     14, False,
     "BlockWrite(f, buf, count[, wrote]) entry: DOS-write"
     " times the record size; the callee pops file, buffer,"
     " count and the result pointer (nil for the 3-form)"),
    # Only the check-call displacement moves per link (probe
    # U1 in probes/py/ufio_probe.py: the same skeleton in 7.0
    # and 7.01 links).
    ("558becc47e0ae84aff75218b460826f7",
     "ffffffffffffff0000ffffffffffffff", "file_seek", 8, True,
     "Seek(f, pos): record-scaled DOS seek; the callee pops"
     " file plus the long position"),
    # Only the check-call displacement moves per link (probe
    # U4 in probes/py/ufio_probe.py: the same skeleton in 7.0
    # and 7.01 links).
    ("8bdc36c47f04e83800750e33c9268b1d",
     "ffffffffffffff0000ffffffffffffff", "file_truncate", 4, False,
     "Truncate(f): zero-length DOS write at the position"),
]

# (entry bytes as hex, name, pops, framed, note) for helpers whose
# 16-byte entry prefix also opens a non-stock worker: the longer
# window runs past the divergence, staying clear of relocated
# words. Assign's text core stores the $D7B0 closed magic, then
# the buffer size, zero words, and the buffer pointer (`mov ax,
# es` last); the untyped/typed worker shares the first 21
# bytes, then zero-fills and skips the buffer setup (the next
# stock words are the relocated open-function pointers).
_SHAPES_LONG = [
    ("33d28bdc1e36c47f0836c57704fc33c0ab"
     "b8b0d7abb88000ab33c0ababab8d4574ab"
     "8cc0ab", "file_assign", 8, False,
     "Assign(f, name): file-record setup (probes CC2A/B/C)"),
    ("33d28bdc1e36c47f0836c57704fc33c0ab"
     "b8b0d7ab33c0b9", "file_assign_untyped", 8, False,
     "Assign(f, name) untyped/typed-file core: zeroes the"
     " 128-byte record, stores the closed magic, copies the"
     " name (probe U1/U2 in probes/py/ufio_probe.py: same"
     " bytes in 7.0 and 7.01 links)"),
    ("8bdc8cda36c5770a36c47f06368b4f04"
     "fc3bf7730703f103f94e4ffdf3a4fc8edaca0a00", "move", 10, False,
     "Move(src, dst, count): overlap-checked rep movsb"
     " (probe M1..M4 in probes/py/movefill_probe.py: same"
     " bytes in 7.0 and 7.01 links); the 16-byte prefix"
     " also opens an unchecked move worker and a lodsb"
     " worker, so the window runs through the retf"),
]


#: Fingerprints of the untyped/typed-file core family (the
#: text-file cores keep the unqualified names). Callers that
#: branch on file-kind membership test this set, never the
#: "file" substring: stock text names share the prefix.
UNTYPED_FILE_HELPERS = frozenset({
    "file_assign_untyped", "file_open_reset_untyped",
    "file_open_rewrite_untyped", "file_close_untyped",
    "file_block_read", "file_block_write", "file_seek",
    "file_truncate",
})


_SHAPES_BY_FINGERPRINT = {
    fingerprint: HelperShape(name, pops, framed, note)
    for fingerprint, name, pops, framed, note in _SHAPES}
_SHAPES_MASKED_PREPARED = tuple(
    (bytes(b & m for b, m in zip(bytes.fromhex(fingerprint),
                                  bytes.fromhex(mask))),
     bytes.fromhex(mask),
     HelperShape(name, pops, framed, note))
    for fingerprint, mask, name, pops, framed, note in _SHAPES_MASKED)
_SHAPES_LONG_PREPARED = tuple(
    (bytes.fromhex(fingerprint),
     HelperShape(name, pops, framed, note))
    for fingerprint, name, pops, framed, note in _SHAPES_LONG)


def helper_shape(code: bytes, offset: int):
    """Routes to Rust unless disabled; see `_helper_shape_py`."""
    if _enabled():
        return _rust.helper_shape(code, offset)
    return _helper_shape_py(code, offset)


@lru_cache(maxsize=8192)
def _helper_shape_py(code: bytes, offset: int) -> Optional[HelperShape]:
    """Shape at `offset` of a System code image, or None.

    The 16 fingerprint bytes may run past a tiny body into
    whatever follows; identity only needs them stable, which
    the fixture cross-check covers. Longer shapes match
    first, so a non-stock worker sharing a 16-byte prefix
    never claims its stock name.
    """
    for wanted, long_shape in _SHAPES_LONG_PREPARED:
        if code[offset:offset + len(wanted)] == wanted:
            return long_shape
    shape = _SHAPES_BY_FINGERPRINT.get(code[offset:offset + 16].hex())
    if shape is not None:
        return shape
    # Inner-core helpers: entry must be a near call (the unstable
    # word), followed by the stable core. The guard keeps a mid-body
    # occurrence of the core from claiming an entry.
    if code[offset:offset + 1] == b"\xe8":
        core = code[offset + 3:offset + 19].hex()
        for fingerprint, name, pops, framed, note in _SHAPES_INNER:
            if core == fingerprint:
                return HelperShape(name, pops, framed, note)
    window_bytes = code[offset:offset + 16]
    for wanted, mask_bytes, shape in _SHAPES_MASKED_PREPARED:
        if bytes(b & m for b, m in zip(window_bytes, mask_bytes))                 == wanted:
            return shape
    return None


def shape_offsets(code: bytes) -> Dict[int, HelperShape]:
    """All catalogued entry offsets found in a System code image.

    Routes to Rust unless disabled; the original below is the
    `TPDECOMP_RUST=0` fallback and the perf reference.
    """
    if _enabled():
        return dict(_shape_offsets_rust_cached(code))
    return _shape_offsets_py(code)


def _shape_offsets_py(code: bytes) -> Dict[int, HelperShape]:
    return dict(_shape_offsets_cached(code))


@lru_cache(maxsize=8)
def _shape_offsets_cached(code: bytes) -> Tuple[Tuple[int, HelperShape], ...]:
    found = {}
    for at in range(len(code) - 16):
        shape = _helper_shape_py(code, at)
        if shape is not None:
            found.setdefault(at, shape)
    return tuple(found.items())


@lru_cache(maxsize=8)
def _shape_offsets_rust_cached(code: bytes):
    return tuple(_rust.shape_offsets(code).items())
