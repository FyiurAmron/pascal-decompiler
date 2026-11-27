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
from ._accel import _enabled, _rust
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


def _finish_forged_exe_py(image, relocs, paragraphs, sizes, unit_entries,
                          system_entries):
    unit_para, sys_para, data_para = paragraphs
    var_size, data_len = sizes
    unit_init, unit_proc = unit_entries
    sys_init, sys_check, sys_halt = system_entries
    image = bytearray(image)
    relocs = list(relocs)
    stub = bytearray()

    def call(para, offset):
        relocs.append((0, len(stub) + 3))
        stub.extend(b"\x9a" + struct.pack("<HH", offset, para))

    call(sys_para, sys_init & 0xFFFF)
    if unit_init is not None:
        call(unit_para, unit_init & 0xFFFF)
    stub.extend(b"\x55\x8b\xec\x33\xc0")
    call(sys_para, sys_check & 0xFFFF)
    if unit_proc is not None:
        call(unit_para, unit_proc)
    stub.extend(b"\x8b\xe5\x5d\x33\xc0")
    call(sys_para, sys_halt & 0xFFFF)
    assert len(stub) in (30, 35)
    image[:len(stub)] = stub
    relocs.append((data_para, var_size))
    nrel = len(relocs)
    hdr_size = (0x20 + 4 * nrel + 15) // 16
    total = hdr_size * 16 + len(image)
    pages = (total + 511) // 512
    last = total % 512
    ss = data_para + data_len // 16 + 0x100
    out = bytearray(struct.pack("<14H", 0x5A4D, last, pages, nrel, hdr_size,
                                0, 0xFFFF, ss, 0x4000, 0, 0, 0, 0x20, 0))
    for segment, offset in relocs:
        out.extend(struct.pack("<HH", offset, segment))
    out.extend(bytes(hdr_size * 16 - len(out)))
    out.extend(image)
    return bytes(out)


def _prepare_forged_image_py(has_init, unit, system, imports, var_size, signature):
    unit_para = 3 if has_init else 2
    image = bytearray(unit_para * 16)
    image.extend(unit)
    image.extend(bytes(-len(image) % 16))
    sys_para = len(image) // 16
    image.extend(system or bytes(16))
    image.extend(bytes(-len(image) % 16))
    seg_paras = {}
    for key in sorted(imports):
        seg_paras[key] = len(image) // 16
        image.extend(imports[key] or bytes(16))
        image.extend(bytes(-len(image) % 16))
    data_para = len(image) // 16
    data_len = _up16(var_size + 2 + len(signature))
    image.extend(bytes(var_size))
    image.extend(struct.pack("<H", data_para))
    image.extend(signature)
    image.extend(bytes(data_len - var_size - 2 - len(signature)))
    return image, unit_para, sys_para, seg_paras, data_para, data_len


def _forged_var_model_py(t, bases, sibs, fakes, ref_roffs):
    items: List[Tuple[str, int, int]] = []
    names: Dict[int, str] = {}
    caps: Dict[int, int] = {}
    for v in t.vars:
        if v.block >= len(bases):
            continue
        off = bases[v.block] + v.offset
        kind = _item_kind(v.tag, v.size)
        if kind is None:
            continue
        if v.tag not in _TAG_ITEMS:
            caps[off] = v.size - 1
        items.append((kind, off, v.size))
        names[off] = v.name
    skip: Set[int] = set()
    standards: Set[int] = set()
    for (unit, idx), base in sorted(fakes.items()):
        roffs = ref_roffs.get((unit, idx), set())
        if unit == "system":
            if idx == 0:
                for doff, fname in ((0, "Input"), (256, "Output")):
                    if doff in roffs:
                        items.append(("text", base + doff, 256))
                        skip.add(base + doff)
                        standards.add(base + doff)
                        names[base + doff] = fname
            continue
        sib = sibs.get(unit)
        if sib is None or idx >= len(sib.var_blocks):
            continue
        size = sib.var_blocks[idx].size
        done: Set[int] = set()
        for v in sib.vars:
            if v.block != idx or v.offset in done:
                continue
            if not v.size or v.offset + v.size > size:
                continue
            if not any(v.offset <= roff < v.offset + v.size for roff in roffs):
                continue
            kind = _item_kind(v.tag, v.size)
            if kind is None:
                continue
            if v.tag not in _TAG_ITEMS:
                caps[base + v.offset] = v.size - 1
            items.append((kind, base + v.offset, v.size))
            skip.add(base + v.offset)
            names[base + v.offset] = f"{sib.name}.{v.name}"
            done.add(v.offset)
    items.sort(key=lambda item: item[1])
    return items, names, caps, skip, standards


def _forged_code_imports_py(t):
    imports = {}
    for block in t.blocks:
        for reloc in block.relocs:
            if (reloc.rtype >> 4) & 3 != 3 or reloc.rtype >> 6 != 0:
                continue
            unit = t.units.get(reloc.unit_num)
            if unit is not None and unit.lower() not in (t.name.lower(), "system"):
                imports.setdefault(unit.lower(), unit)
    return imports


def _forged_imported_vars_py(t, sizes, system_sizes, start):
    es = ENTRY_SIZE[t.version]
    offsets = {}
    for block in t.blocks:
        for reloc in block.relocs:
            ref, target = (reloc.rtype >> 4) & 3, reloc.rtype >> 6
            if ref != 1 or target not in (2, 3) or reloc.rblock % es:
                continue
            unit = t.units.get(reloc.unit_num)
            if unit is not None and unit.lower() != t.name.lower():
                key = unit.lower(), reloc.rblock // es
                offsets.setdefault(key, set()).add(reloc.roffset)
    bases = {}
    cursor = start
    for (name, index), referenced in sorted(offsets.items()):
        blocks = sizes.get(name, ())
        size = 0
        if index < len(blocks):
            size = blocks[index]
        elif name == "system" and index < len(system_sizes):
            size = system_sizes[index]
        size = max(size, max(referenced) + 1)
        if cursor + size > 0x10000:
            return None
        bases[name, index] = cursor
        cursor += size
    return bases, offsets


def forge_link(t: Tpu,
               siblings: Optional[Dict[str, Tpu]] = None) -> Optional[ForgedLink]:
    """Link one parsed 7.0 TPU in memory, or None when not drivable.

    Sibling units resolve through siblings (name to parsed TPU);
    a referenced sibling without one only declines the rows
    touching it, never the whole forge.
    """
    if (_enabled() and hasattr(_rust, "forge_link") and isinstance(t, _rust.Tpu)
            and (siblings is None or (
                type(siblings) is dict
                and all(type(name) is str and isinstance(sib, _rust.Tpu)
                        for name, sib in siblings.items())))):
        return _rust.forge_link(t, siblings)
    return _forge_link_py(t, siblings)


def _forge_link_py(t, siblings):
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
    native_unit = _enabled() and isinstance(t, _rust.Tpu)
    if native_unit and hasattr(_rust, "forged_code_imports"):
        want_segs = _rust.forged_code_imports(t)
    else:
        want_segs = _forged_code_imports_py(t)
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
    var_size = sum(vb.size for vb in t.var_blocks)
    sig_text = next((sig for sig, ver in EXE_SIGNATURES
                     if ver == "7.0"), b"")
    args = (0 in own_offs, unit_code, sys_code,
            {key: code for key, (code, _) in stock.items()}, var_size, sig_text)
    if _enabled() and hasattr(_rust, "prepare_forged_image"):
        layout = _rust.prepare_forged_image(*args)
    else:
        layout = _prepare_forged_image_py(*args)
    image, unit_para, sys_para, seg_paras, data_para, data_len = layout
    unit_base = unit_para * 16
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
    sizes = {name: [block.size for block in tpu.var_blocks]
             for name, tpu in sibs.items() if tpu is not None}
    system_sizes = ([block.size for block in sys_tpu.var_blocks]
                    if sys_tpu is not None else [])
    args = (t, sizes, system_sizes, _FAKE_STD_BASE)
    if native_unit and hasattr(_rust, "forged_imported_vars"):
        imports = _rust.forged_imported_vars(*args)
    else:
        imports = _forged_imported_vars_py(*args)
    if imports is None:
        return None
    fakes, ref_roffs = imports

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

    targets = {"system": (sys_para, sys_offs, not sys_code),
               t.name.lower(): (unit_para, own_offs, False)}
    targets.update({key: (seg_paras[key], offs, not code)
                    for key, (code, offs) in stock.items()})

    def patch(owner, name, code, packed, para, bases, imports,
              symbols=None, declined=None):
        if (_enabled() and hasattr(_rust, "patch_forged_fixups")
                and isinstance(owner, _rust.Tpu)):
            patched, new_relocs, data_names, calls = _rust.patch_forged_fixups(
                owner, name, bytes(code), packed, para, bases, targets, imports)
            code[:] = patched
            relocs.extend(new_relocs)
            if symbols is not None:
                symbols.update(data_names)
            if declined is not None:
                declined.update(calls)
        else:
            _patch_fixups(owner, name, code, packed, para, seg_of, entry_off,
                          relocs, es, bases, imports, symbols, declined)

    packed = _concat_bases(t)
    data_syms: Dict[int, int] = {}
    declined: Dict[int, int] = {}
    patch(t, t.name, code, packed, unit_para, bases, fakes, data_syms, declined)
    image[unit_base:unit_base + len(code)] = bytes(code)
    # Embedded stock code keeps its own TPU-relative data
    # addresses (helper fingerprints spell them: io_check reads
    # InOutRes at System block + 0x3C); only its far calls
    # re-target the forged segments.
    if sys_tpu is not None and sys_code:
        sys_packed = _concat_bases(sys_tpu)
        sys_seg = bytearray(sys_code)
        patch(sys_tpu, "System", sys_seg, sys_packed, sys_para,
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
        patch(found, want_segs[key], seg, stock_packed, para,
              _var_bases(found), None)
        image[para * 16:para * 16 + len(seg)] = bytes(seg)
    # Main stub in minimal shape: System init call first (the
    # engine reads system_seg off it), frame, stack check, one
    # call into the unit (delimits its segment), Halt epilogue.
    # Init-only units call the init entry; analyse traces the
    # unit init from the stub's first per-segment call.
    first = min(entries) if entries else None
    sys_e2 = entry_off("System", 2)
    if sys_e2 is None:
        return None
    sys_e0 = entry_off("System", 0)
    sys_e1 = entry_off("System", 1)
    if sys_e0 is None:
        sys_e0 = sys_e2
    if sys_e1 is None:
        sys_e1 = sys_e2
    args = (bytes(image), relocs, (unit_para, sys_para, data_para),
            (var_size, data_len), (own_offs.get(0), first), (sys_e0, sys_e2, sys_e1))
    if _enabled() and hasattr(_rust, "finish_forged_exe"):
        out = _rust.finish_forged_exe(*args)
    else:
        out = _finish_forged_exe_py(*args)
    # Ground-truth var model: TPU cells keep exact offsets and
    # kinds; sibling cells join skipped with qualified names.
    args = (t, bases, sibs, fakes, ref_roffs)
    if (_enabled() and hasattr(_rust, "forged_var_model") and isinstance(t, _rust.Tpu)
            and all(isinstance(sib, _rust.Tpu) for sib in sibs.values())):
        model = _rust.forged_var_model(*args, _TAG_ITEMS)
    else:
        model = _forged_var_model_py(*args)
    items, names, caps, skip, standards = model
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
    if (_enabled() and hasattr(_rust, "engine_implementation")
            and isinstance(t, _rust.Tpu)):
        return _rust.engine_implementation(t, siblings, line_tables)
    return _engine_implementation_py(t, siblings, line_tables)


def _engine_implementation_py(t, siblings, line_tables):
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
