"""Standalone-TPU driver for the linked-unit row engine.

A TPU carries ground truth the EXE path must infer (exact var sizes,
entry extents, symbolic imports). This module links a TPU in-memory -
real TPU bytes plus stock System/Crt code when the toolchains are
installed - and runs reconstruct_linked_unit over the forged image, so
TPU-only input lifts through the same rows as EXE-linked units.

Relocation rules (measured on unit TPUs against their linked images):
every rblock is a record-array byte offset (index times 8). A code
target names an entry of the target unit (near calls: this unit's);
a var target names (var block, offset) in the target unit, resolved
through that unit's own TPU - System var block 0 holds Input at +0
and Output at +256 in every 7.x TPU. On-disk immediates of self
fixups already read unit-relative; only import fixups patch.

Without toolchains the stock segments forge empty: interface-level
calls without signatures and helper-shaped calls stay asm, everything
else still lifts. The driver never raises for content reasons: any
unresolvable fixup keeps its on-disk bytes (rows decline to asm) and
any engine failure returns None so the caller keeps its asm path.
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .detect import EXE_SIGNATURES
from .stockunits import _iter_tpus, _toolchain_roots
from .tpu import ENTRY_SIZE, TAG_KINDS, Tpu, parse_tpu

# Forged DS arena for sibling var blocks (standard files land
# here too): one exact-sized base per referenced block, packed
# upward from 0xF000; the allocator declines the forge past
# 0xFFFF. The engine spells known cells through the var_names
# post-pass, renders standard files implicit through
# STANDARD_FILES, and never emits storage for forged addresses.
_FAKE_STD_BASE = 0xF000

# Item kinds for TPU predefined-type tags (see TAG_KINDS): exact where
# the row engine has the kind, layout-exact Byte where it names bytes
# the way the EXE path infers them (Char/Boolean have no item kind).
_TAG_ITEMS: Dict[int, str] = {
    0x02: "shortint",
    0x16: "byte",
    0x72: "byte",
    0xCE: "byte",
    0x2A: "integer",
    0x3E: "word",
    0x52: "longint",
    0xAE: "pointer",
    0x8A: "file",
    0x96: "text",
}


@dataclass
class ForgedLink:
    """An in-memory link of one TPU plus its stock imports."""

    image: bytes
    unit_para: int
    sys_para: int
    unit_entries: Dict[int, str]
    pseudo_entries: Dict[int, Dict[int, str]]
    seg_names: Dict[int, str]
    global_items: List[Tuple[str, int, int]]
    skip_vars: Set[int]
    standards: Set[int]
    data_syms: Dict[int, int]
    var_names: Dict[int, str]
    string_caps: Dict[int, int]
    leaders: Dict[int, str] = field(default_factory=dict)
    cross_ifaces: dict = field(default_factory=dict)
    all_fakes: Set[int] = field(default_factory=set)
    census: List[tuple] = field(default_factory=list)
    declined_calls: Dict[int, int] = field(default_factory=dict)


def _stock_tpu(name: str) -> Optional[Tpu]:
    """The named stock unit from the installed toolchains, if any."""
    for root, _ in _toolchain_roots():
        for filename in ("TURBO.TPL", "TPP.TPL", "TPW.TPL", "MATH.TPU"):
            path = root / filename
            if not path.is_file():
                continue
            try:
                data = path.read_bytes()
            except OSError:
                continue
            for _, unit in _iter_tpus(data):
                if unit.name.lower() == name.lower():
                    return unit
    return None


def _concat_code(t: Tpu) -> Tuple[bytes, Dict[int, int]]:
    """(code bytes, entry index -> offset) with blocks back to back."""
    code = bytearray()
    base: Dict[int, int] = {}
    for b in t.blocks:
        base[b.index] = len(code)
        code += b.code
    offs = {}
    for e in t.entries:
        if e.block is not None and e.block in base \
                and e.offset <= len(t.blocks[e.block].code):
            offs[e.index] = base[e.block] + e.offset
    return bytes(code), offs


def _var_bases(t: Tpu) -> List[int]:
    """Cumulative data offset of each var block of one TPU."""
    bases, pos = [], 0
    for vb in t.var_blocks:
        bases.append(pos)
        pos += vb.size
    return bases


def _up16(n: int) -> int:
    return (n + 15) & ~15


def _item_kind(tag: int, size: int) -> Optional[str]:
    """Row-engine item kind for a TPU var, else None (gap-filled)."""
    kind = _TAG_ITEMS.get(tag)
    if kind is not None:
        return kind
    if tag == 0xFA or size > 256 or size <= 2:
        # Real, arrays, records, enums, sets: no item kind
        # spells them (type records are future work); the gap
        # filler keeps the layout while rows decline to asm.
        return None
    return "string"


def forge_link(t: Tpu,
               siblings: Optional[Dict[str, Tpu]] = None) -> Optional[ForgedLink]:
    """Link one parsed 7.0 TPU in memory, or None when not drivable.

    Sibling units resolve through siblings (name to parsed TPU);
    a referenced sibling without one only declines the rows
    touching it, never the whole forge.
    """
    if t.version != "7.0":
        return None
    es = ENTRY_SIZE[t.version]
    self_num = t.self_unit_num
    if self_num is None:
        return None
    # Own code and entries first: every far proc needs a valid one.
    unit_code, own_offs = _concat_code(t)
    if not unit_code:
        return None
    entries: Dict[int, str] = {}
    for p in t.procs:
        if p.entry not in own_offs:
            return None
        entries[own_offs[p.entry]] = p.name
    if not entries and 0 not in own_offs:
        # No procs and no init entry: nothing to drive.
        return None
    # Stock imports with reloc references get a segment each: real
    # bytes when the toolchains are installed, one empty paragraph
    # otherwise (rows decline to asm on whatever needs them).
    sibs = {k.lower(): v for k, v in (siblings or {}).items()}
    want_segs: Dict[str, str] = {}
    for b in t.blocks:
        for r in b.relocs:
            if (r.rtype >> 4) & 3 != 3 or (r.rtype >> 6) != 0:
                continue
            unit = t.units.get(r.unit_num)
            if unit is None or unit.lower() == t.name.lower():
                continue
            if unit.lower() == "system":
                continue
            want_segs.setdefault(unit.lower(), unit)
    # Missing siblings never decline the forge: their references
    # patch onto anonymous forged blocks (no items, no names) and
    # only the rows touching them decline to asm. Sibling-free
    # code lifts the same with or without the sibling TPUs.
    stock: Dict[str, Tuple[bytes, Dict[int, int]]] = {}
    stock_tpus: Dict[str, Optional[Tpu]] = {}
    custom: Set[str] = set()
    for key, unit in sorted(want_segs.items()):
        found = _stock_tpu(unit)
        stock_tpus[key] = found
        if found is not None:
            stock[key] = _concat_code(found)
        else:
            custom.add(key)
            stock[key] = (b"", {})
    sys_tpu = _stock_tpu("System")
    if sys_tpu is None:
        sys_code: bytes = b""
        sys_offs: Dict[int, int] = {}
    else:
        sys_code, sys_offs = _concat_code(sys_tpu)
    # Layout: main stub, unit, System, stock imports, data. Every
    # code base lands as a relocated-word value (the stub calls
    # System and the unit; the unit's far calls target the rest),
    # so relocation_segment_ranges delimits each segment; data
    # carries a dummy self-reloc for the same reason.
    main_para = 0
    unit_para = 3 if 0 in own_offs else 2
    sys_para = unit_para + _up16(len(unit_code)) // 16
    seg_paras: Dict[str, int] = {}
    cursor = sys_para + max(_up16(len(sys_code)) // 16, 1)
    for key in sorted(stock):
        seg_paras[key] = cursor
        cursor += max(_up16(len(stock[key][0])) // 16, 1)
    data_para = cursor
    var_size = sum(vb.size for vb in t.var_blocks)
    sig_text = next((sig for sig, ver in EXE_SIGNATURES
                     if ver == "7.0"), b"")
    data_len = _up16(var_size + 2 + len(sig_text))
    stack_paras = 0x100
    image = bytearray()
    image += bytes(unit_para * 16)
    unit_base = unit_para * 16
    image += bytes(unit_code)
    image += bytes(-len(image) % 16)

    def pad16(buf: bytearray) -> None:
        if len(buf) % 16:
            buf += bytes(16 - len(buf) % 16)

    assert len(image) == sys_para * 16
    image += bytes(sys_code) if sys_code else bytes(16)
    pad16(image)
    seg_bases: Dict[str, int] = {}
    for key in sorted(stock):
        code = stock[key][0]
        assert len(image) == seg_paras[key] * 16
        seg_bases[key] = len(image)
        image += bytes(code) if code else bytes(16)
        pad16(image)
    assert len(image) == data_para * 16
    data_off = len(image)
    image += bytes(var_size)
    image += struct.pack("<H", data_para)
    image += bytes(sig_text)
    image += bytes(data_len - var_size - 2 - len(sig_text))
    # Patch the unit segment: far calls to (forged seg, forged off)
    # with MZ relocs; literals and self vars to forged addresses
    # without (plain immediates, exactly like a linked image).
    code = bytearray(unit_code)
    relocs: List[Tuple[int, int]] = []
    bases = _var_bases(t)
    # Forged bases, one per referenced sibling var block: exact
    # sizes from sibling ground truth keep every forged address
    # 16-bit (a fixed per-triple stride overflows past 64 of
    # them); blocks without a sibling size to their max
    # referenced offset and stay anonymous (no items, no names:
    # rows decline whatever touches them while sibling-free code
    # still lifts).
    need: Dict[Tuple[str, int], int] = {}
    ref_roffs: Dict[Tuple[str, int], Set[int]] = {}
    for b in t.blocks:
        for r in b.relocs:
            ref, target = (r.rtype >> 4) & 3, r.rtype >> 6
            if ref != 1 or target not in (2, 3):
                continue
            unit = t.units.get(r.unit_num)
            if unit is None or unit.lower() == t.name.lower():
                continue
            if r.rblock % es:
                continue
            bkey = (unit.lower(), r.rblock // es)
            if bkey not in need or r.roffset > need[bkey]:
                need[bkey] = r.roffset
            ref_roffs.setdefault(bkey, set()).add(r.roffset)
    fakes: Dict[Tuple[str, int], int] = {}
    fcursor = _FAKE_STD_BASE
    for bkey in sorted(need):
        unit, idx = bkey
        size = None
        src = sibs.get(unit)
        if src is not None and idx < len(src.var_blocks):
            size = src.var_blocks[idx].size
        elif unit == "system" and sys_tpu is not None \
                and idx < len(sys_tpu.var_blocks):
            size = sys_tpu.var_blocks[idx].size
        size = max(size or 0, need[bkey] + 1)
        if fcursor + size > 0x10000:
            return None
        fakes[bkey] = fcursor
        fcursor += size

    def seg_of(unit: str) -> Optional[int]:
        if unit.lower() == t.name.lower():
            return unit_para
        if unit.lower() == "system":
            return sys_para
        return seg_paras.get(unit.lower())

    def entry_off(unit: str, entry: int) -> Optional[int]:
        if unit.lower() == t.name.lower():
            return own_offs.get(entry)
        if unit.lower() == "system":
            if entry in sys_offs:
                return sys_offs[entry]
            return entry if not sys_code else None
        key = unit.lower()
        if key not in stock:
            return None
        _, offs = stock[key]
        if entry in offs:
            return offs[entry]
        return entry if not stock[key][0] else None

    packed = _concat_bases(t)
    data_syms: Dict[int, int] = {}
    declined: Dict[int, int] = {}
    _patch_fixups(t, t.name, code, packed, unit_para, seg_of,
                  entry_off, relocs, es, bases, fakes, data_syms,
                  declined=declined)
    image[unit_base:unit_base + len(code)] = bytes(code)
    # Embedded stock code keeps its own TPU-relative data
    # addresses (helper fingerprints spell them: io_check reads
    # InOutRes at System block + 0x3C); only its far calls
    # re-target the forged segments.
    if sys_tpu is not None and sys_code:
        sys_packed = _concat_bases(sys_tpu)
        sys_seg = bytearray(sys_code)
        _patch_fixups(sys_tpu, "System", sys_seg, sys_packed,
                      sys_para, seg_of, entry_off, relocs, es,
                      _var_bases(sys_tpu), None)
        image[sys_para * 16:sys_para * 16 + len(sys_seg)] = bytes(sys_seg)
    for key in sorted(stock):
        found = stock_tpus[key]
        if found is None:
            continue
        code_bytes, _ = stock[key]
        if not code_bytes:
            continue
        para = seg_paras[key]
        stock_packed = _concat_bases(found)
        seg = bytearray(code_bytes)
        _patch_fixups(found, want_segs[key], seg, stock_packed,
                      para, seg_of, entry_off, relocs, es,
                      _var_bases(found), None)
        image[para * 16:para * 16 + len(seg)] = bytes(seg)
    # Main stub in minimal shape: System init call first (the
    # engine reads system_seg off it), frame, stack check, one
    # call into the unit (delimits its segment), Halt epilogue.
    # Init-only units call the init entry; analyse traces the
    # unit init from the stub's first per-segment call.
    first = min(entries) if entries else own_offs[0]
    sys_e2 = entry_off("System", 2)
    if sys_e2 is None:
        return None
    sys_e0 = entry_off("System", 0)
    sys_e1 = entry_off("System", 1)
    if sys_e0 is None:
        sys_e0 = sys_e2
    if sys_e1 is None:
        sys_e1 = sys_e2
    stub = bytearray()
    stub += b"\x9a" + struct.pack("<HH", sys_e0 & 0xFFFF, sys_para)
    relocs.append((main_para, 3))
    if 0 in own_offs:
        # Init-ful units call the init entry pre-frame, exactly
        # like real startup glue: analyse traces the unit init
        # from the stub's first per-segment pre-frame call.
        stub += b"\x9a" + struct.pack("<HH", own_offs[0] & 0xFFFF,
                                      unit_para)
        relocs.append((main_para, len(stub) + 3 - 5))
    stub += b"\x55\x8b\xec\x33\xc0"
    stub += b"\x9a" + struct.pack("<HH", sys_e2 & 0xFFFF, sys_para)
    relocs.append((main_para, len(stub) + 3 - 5))
    if entries:
        stub += b"\x9a" + struct.pack("<HH", first, unit_para)
        relocs.append((main_para, len(stub) + 3 - 5))
    stub += b"\x8b\xe5\x5d\x33\xc0"
    stub += b"\x9a" + struct.pack("<HH", sys_e1 & 0xFFFF, sys_para)
    relocs.append((main_para, len(stub) + 3 - 5))
    assert len(stub) in (30, 35)
    image[0:len(stub)] = bytes(stub)
    # Dummy self-reloc delimiting the data segment (its word was
    # laid out above); DS-absolute code relocs never target it.
    relocs.append((data_para, var_size))
    # MZ wrapper: plain header, reloc table, contiguous image.
    nrel = len(relocs)
    hdr_size = (0x20 + 4 * nrel + 15) // 16
    total = hdr_size * 16 + len(image)
    pages = (total + 511) // 512
    last = total % 512
    ss = data_para + data_len // 16 + stack_paras
    out = bytearray()
    out += struct.pack("<14H", 0x5A4D, last, pages, nrel, hdr_size,
                       0, 0xFFFF, ss, 0x4000, 0, 0, main_para,
                       0x20, 0)
    for seg, off in relocs:
        out += struct.pack("<HH", off, seg)
    out += bytes(hdr_size * 16 - len(out))
    out += bytes(image)
    # Ground-truth var model: TPU cells keep exact offsets and
    # kinds; sibling cells join skipped with qualified names.
    items: List[Tuple[str, int, int]] = []
    names: Dict[int, str] = {}
    caps: Dict[int, int] = {}
    for v in t.vars:
        if v.block >= len(bases):
            continue
        off = bases[v.block] + v.offset
        kind = _TAG_ITEMS.get(v.tag)
        if kind is None:
            if v.tag == 0xFA or v.size > 256 or v.size <= 2:
                # Real, arrays, records, enums, sets: no item
                # kind spells them (type records are future
                # work); the gap filler keeps the layout while
                # rows decline their accesses to asm.
                continue
            kind = "string"
            caps[off] = v.size - 1
        items.append((kind, off, v.size))
        names[off] = v.name
    skip: Set[int] = set()
    standards: Set[int] = set()
    for (unit, idx), base in sorted(fakes.items()):
        roffs = ref_roffs.get((unit, idx), set())
        if unit == "system":
            if idx != 0:
                continue
            # Implicit standard files, exactly like the EXE path:
            # named Text cells the skip drops from declarations
            # while STANDARD_FILES renders them implicit. Only
            # referenced halves join. A declined row still names
            # one in BASM (Input/Output need no declaration),
            # so the post-pass spells them, never the G-name.
            for doff, fname in ((0, "Input"), (256, "Output")):
                if doff not in roffs:
                    continue
                items.append(("text", base + doff, 256))
                skip.add(base + doff)
                standards.add(base + doff)
                names[base + doff] = fname
            continue
        sib = sibs.get(unit)
        if sib is None or idx >= len(sib.var_blocks):
            # No sibling (or no such block): the references stay
            # anonymous and their rows decline to asm.
            continue
        size = sib.var_blocks[idx].size
        done: Set[int] = set()
        for v in sib.vars:
            if v.block != idx or v.offset in done:
                continue
            if not v.size or v.offset + v.size > size:
                continue
            if not any(v.offset <= roff < v.offset + v.size
                       for roff in roffs):
                continue
            kind = _TAG_ITEMS.get(v.tag)
            if kind is None:
                if v.tag == 0xFA or v.size > 256 or v.size <= 2:
                    # Real, arrays, records, enums, sets: no item
                    # kind spells them (type records are future
                    # work); the gap filler keeps the layout while
                    # rows decline their accesses to asm.
                    continue
                kind = "string"
                caps[base + v.offset] = v.size - 1
            items.append((kind, base + v.offset, v.size))
            skip.add(base + v.offset)
            names[base + v.offset] = f"{sib.name}.{v.name}"
            done.add(v.offset)
    items.sort(key=lambda item: item[1])
    pseudo: Dict[int, Dict[int, str]] = {}
    if sys_tpu is not None and sys_code:
        # Forged packing matches the TPU code section order, so
        # public code offsets map onto forged offsets directly.
        pseudo[sys_para] = {
            off: name for off, name in sys_tpu.public_offsets.items()
            if off < len(sys_code)}
    else:
        pseudo[sys_para] = {}
    seg_names = {unit_para: t.name, sys_para: "System"}
    for key, para in seg_paras.items():
        seg_names[para] = want_segs[key]
        found = stock_tpus[key]
        if key in custom:
            # Identity offsets double as entry indices; a missing
            # sibling leaves no names (its calls decline).
            sib = sibs.get(key)
            pseudo[para] = {p.entry: p.name for p in sib.procs} \
                if sib is not None else {}
        elif found is None:
            pseudo[para] = {}
        else:
            _, offs = stock[key]
            pseudo[para] = {offs[p.entry]: p.name for p in found.procs
                            if p.entry in offs}
    return ForgedLink(bytes(out), unit_para, sys_para, entries, pseudo,
                      seg_names, items, skip, standards, data_syms,
                      names, caps, declined_calls=declined)


def _concat_bases(t: Tpu) -> Dict[int, int]:
    """Packed forged offset of each code block, in block order."""
    bases, pos = {}, 0
    for b in t.blocks:
        bases[b.index] = pos
        pos += len(b.code)
    return bases


def _entry_offsets(t: Tpu, packed: Dict[int, int]) -> Dict[int, int]:
    """Entry index -> packed offset, skipping blockless entries."""
    offs = {}
    for e in t.entries:
        if e.block is not None and e.block in packed \
                and e.offset <= len(t.blocks[e.block].code):
            offs[e.index] = packed[e.block] + e.offset
    return offs


def _patch_fixups(owner: Tpu, owner_name: str, code: bytearray,
                  packed: Dict[int, int], seg_para: int, seg_of,
                  entry_off, relocs: list, es: int,
                  bases: Sequence[int],
                  fakes: Optional[Dict[Tuple[str, int], int]],
                  collect: Optional[Dict[int, int]] = None,
                  declined: Optional[Dict[int, int]] = None
                  ) -> None:
    """Apply one TPU's relocations over packed forged code, in place.

    Far calls re-target forged segments with MZ relocs; literals
    and self data become forged addresses without (plain
    immediates, exactly like a linked image). Import data lands
    on preallocated per-block forged bases on the unit path
    (fakes given) and keeps on-disk bytes on the stock path
    (shapes only spell self data). Anything unresolvable keeps
    on-disk bytes; rows decline. A near reloc whose target
    overflows the int16 range keeps its on-disk zero
    displacement too, but records call address to target in
    `declined` when given, so rows can still name the callee.
    """
    own_offs = _entry_offsets(owner, packed)
    for b in owner.blocks:
        base = packed[b.index]
        for r in b.relocs:
            ref, target = (r.rtype >> 4) & 3, r.rtype >> 6
            site = base + r.offset
            if ref == 3 and target == 0:
                unit = owner.units.get(r.unit_num)
                if unit is None or r.rblock % es:
                    continue
                seg = seg_of(unit)
                off = entry_off(unit, r.rblock // es)
                if seg is None or off is None:
                    continue
                if site + 4 > len(code):
                    continue
                struct.pack_into("<HH", code, site,
                                 (off + r.roffset) & 0xFFFF, seg)
                relocs.append((seg_para, site + 2))
            elif ref == 1 and target == 1:
                if r.rblock % es:
                    continue
                idx = r.rblock // es
                if idx not in packed \
                        or r.roffset >= len(owner.blocks[idx].code):
                    continue
                if site + 2 > len(code):
                    continue
                struct.pack_into("<H", code, site,
                                 (packed[idx] + r.roffset) & 0xFFFF)
            elif ref == 1 and target in (2, 3):
                # Data word: (unit, var block * 8, offset). The
                # ds_const flavor spells the same array (System
                # addresses InOutRes through it); fingerprints
                # read the patched words, masked per link.
                unit = owner.units.get(r.unit_num)
                if unit is None or r.rblock % es:
                    continue
                if site + 2 > len(code):
                    continue
                idx = r.rblock // es
                if unit.lower() == owner_name.lower():
                    if idx >= len(bases):
                        continue
                    size = owner.var_blocks[idx].size
                    if r.roffset >= size:
                        continue
                    struct.pack_into("<H", code, site,
                                     bases[idx] + r.roffset)
                    if collect is not None:
                        collect[site] = bases[idx] + r.roffset
                elif fakes is not None:
                    fake_base = fakes.get((unit.lower(), idx))
                    if fake_base is None:
                        continue
                    addr = fake_base + r.roffset
                    if addr > 0xFFFF:
                        continue
                    struct.pack_into("<H", code, site, addr)
                    if collect is not None:
                        collect[site] = addr
            elif ref == 0 and target == 0:
                unit = owner.units.get(r.unit_num)
                if unit is None or unit.lower() != owner_name.lower():
                    continue
                if r.rblock % es:
                    continue
                off = own_offs.get(r.rblock // es)
                if off is None or site + 2 > len(code):
                    continue
                # The displacement sits at the fixup itself
                # (opcode one byte before); the next IP ends it.
                disp = off + r.roffset - site - 2
                if -32768 <= disp <= 32767:
                    struct.pack_into("<h", code, site, disp)
                elif declined is not None:
                    declined[site - 1] = \
                        (off + r.roffset) & 0xFFFF


def engine_implementation(t: Tpu, siblings: Optional[Dict[str, Tpu]] = None,
                          line_tables=None
                          ) -> Optional[Tuple[List[str], List[str]]]:
    """(header directives, implementation lines) via the row engine.

    Forges the in-memory link (sibling TPUs enrich it; missing
    ones only decline the rows touching them), runs
    reconstruct_linked_unit with ground-truth entries and items,
    and returns the header-level
    directives ({$I-}, {$G+}) plus the implementation section
    (bodies plus init and final end, TPU names restored). None
    (or any exception) means the caller keeps its asm path.
    `line_tables` maps procedure names to their $D+ records;
    bodies relay onto them best-effort (see tpulines).
    """
    from .extract_signatures_from_tpus import signatures_for_segment
    from .reconstruct import set_standard_files
    from .unit_reconstruct import reconstruct_linked_unit
    try:
        forged = forge_link(t, siblings)
    except Exception:
        return None
    if forged is None:
        return None
    deps = [name for _, name in sorted(t.units.items())
            if name.lower() not in (t.name.lower(), "system")]
    code_units = {forged.unit_para: (t.name, f"TPDR{forged.unit_para:04X}"),
                  forged.sys_para: ("System", f"TPDR{forged.sys_para:04X}")}
    unit_entries = {forged.unit_para: dict(forged.unit_entries)}
    sigs: Dict[int, dict] = {}
    for para, entries in forged.pseudo_entries.items():
        code_units[para] = (forged.seg_names[para], f"TPDR{para:04X}")
        unit_entries[para] = dict(entries)
        if entries:
            got = signatures_for_segment(forged.seg_names[para], entries)
            if got:
                sigs[para] = got
    set_standard_files(sorted(forged.standards))
    var_size = max((off + size for _, off, size in forged.global_items
                    if off not in forged.skip_vars),
                   default=0)
    # Sibling vars render bare (their interface declares them and
    # the uses clause sees them, exactly like the author's source);
    # only a real collision (main scope or two siblings exporting
    # one name) keeps the qualifier. Standard files qualify on a
    # main-scope collision the same way. Computed ahead so the
    # assembly renames rows before relaying them onto line tables
    # (relayed widths must meter the final spellings, not the
    # placeholders).
    main_scope = {v.name.lower() for v in t.vars}
    main_scope.update(p.name.lower() for p in t.procs)
    sib_of_name: Dict[str, Set[str]] = {}
    split_name: Dict[int, Tuple[str, str]] = {}
    for off, name in forged.var_names.items():
        if "." in name:
            sib, base = name.split(".", 1)
            split_name[off] = (sib, base)
            sib_of_name.setdefault(base.lower(), set()).add(sib.lower())
    final_names: Dict[int, str] = {}
    for off, name in forged.var_names.items():
        if off in split_name:
            sib, base = split_name[off]
            if base.lower() in main_scope \
                    or len(sib_of_name[base.lower()]) > 1:
                final_names[off] = name
            else:
                final_names[off] = base
        elif name.lower() in ("input", "output") \
                and name.lower() in main_scope:
            final_names[off] = f"System.{name}"
        else:
            final_names[off] = name
    rename_map = {f"G{off:04X}": name for off, name in final_names.items()}
    rename_map.update({f"B{off:04X}": name
                       for off, name in final_names.items()})
    census: List[tuple] = []
    try:
        emission = reconstruct_linked_unit(
            forged.image, forged.unit_para, t.name, deps, code_units,
            unit_entries, forged.global_items, sigs=sigs,
            skip_vars=frozenset(forged.skip_vars),
            string_caps=dict(forged.string_caps),
            span_census=census, fields_range=(0, var_size),
            data_syms=dict(forged.data_syms),
            declined_calls=dict(forged.declined_calls),
            line_tables=line_tables, rename_map=rename_map)
    except Exception:
        return None
    forged.census.extend(census)
    if emission is None or emission.byte_unsafe:
        return None
    lines = emission.source.splitlines()
    try:
        idx = lines.index("implementation")
    except ValueError:
        return None
    directives = [line for line in lines[:idx]
                  if line.startswith("{$")]
    impl = lines[idx + 1:]
    if impl and impl[0].startswith("uses "):
        impl = impl[1:]
    # Sibling vars render bare (their interface declares them and
    # the uses clause sees them, exactly like the author's source);
    # only a real collision (main scope or two siblings exporting
    # one name) keeps the qualifier. Standard files qualify on a
    # main-scope collision the same way.
    main_scope = {v.name.lower() for v in t.vars}
    main_scope.update(p.name.lower() for p in t.procs)
    sib_of_name: Dict[str, Set[str]] = {}
    split_name: Dict[int, Tuple[str, str]] = {}
    for off, name in forged.var_names.items():
        if "." in name:
            sib, base = name.split(".", 1)
            split_name[off] = (sib, base)
            sib_of_name.setdefault(base.lower(), set()).add(sib.lower())
    final_names: Dict[int, str] = {}
    for off, name in forged.var_names.items():
        if off in split_name:
            sib, base = split_name[off]
            if base.lower() in main_scope \
                    or len(sib_of_name[base.lower()]) > 1:
                final_names[off] = name
            else:
                final_names[off] = base
        elif name.lower() in ("input", "output") \
                and name.lower() in main_scope:
            final_names[off] = f"System.{name}"
        else:
            final_names[off] = name
    out = []
    for line in impl:
        for placeholder, name in rename_map.items():
            line = line.replace(placeholder, name)
        out.append(line)
    if any(len(line) > 127 for line in out):
        # A rename overflowed TPC's line limit and no safe
        # re-fold exists here: the unit keeps its asm path.
        return None
    if any(form in line
           for line in out for off in forged.standards
           for form in (f"{off:04X}", f"{off:04x}h", f"0x{off:04x}")):
        # A forged address leaked into the text (BASM residue
        # naming a fake): the unit is not honestly lifted.
        return None
    return directives, out
