"""TPU parser (Turbo Pascal 7.0 'TPUQ' and 5.5 'TPU6') and unit reconstruction.

Layout follows D. Murdoch's / M. Dadok's INTRFC sources (HEAD.PAS, BLOCKS.PAS, RELOC.PAS,
NAMETYPE.PAS), cross-checked against units compiled with the real compilers:

  file:  [symbol section, sym_size bytes, rounded up to 16]  (starts at file offset 0)
         [code section  = all code blocks back to back,       rounded up to 16]
         [const section = all const blocks back to back,      rounded up to 16]
         [code relocation records, 8 bytes each, in block order]
  symbol section (offsets in the header are file offsets):
         header | hash tables + object records | entry points | code blocks | const blocks |
         var blocks | dll list | unit list | source names | line info
  entry point  7.0: w1:u16 flags:u8 b1:u8 code_block:u16 offset:u16   (8 bytes)
               5.5: code_block:u16 offset:u16                         (4 bytes)
               entry 0 is the unit initialisation; code_block is a byte offset into the block array
  code block   w1 size relocbytes owner (u16 each)
  reloc        unit_num:u8 rtype:u8 rblock:u16 roffset:u16 offset:u16
               rtype: bits 4-5 ref kind (0 relative, 1 offset, 2 segment, 3 pointer), bits 6-7 target
               (0 code, 1 CS const, 2 var, 3 DS const); unit_num = byte offset into the unit list;
               for code targets rblock = byte offset into the *target unit's* entry array
  object       next_obj:u16 type:u8 name:pstring, then type-specific info.
               proc (7.0: 0x52, 5.5: 0x53): code_type:u8 [obj_type:u8, 7.0 only] entry_ofs:u16 ...
"""
from __future__ import annotations

import datetime
import os
import re
import struct
import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

from ._accel import _enabled, _rust
from .detect import detect
from .disasm import (Insn, _has_pfx, basm, disassemble, is_286_only_encoding,
                     is_branch_bytes)
from .reconstruct import PROFILES, render_inline
from capstone.x86_const import (X86_INS_CALL, X86_INS_ENTER, X86_INS_JMP, X86_INS_LCALL, X86_INS_MOV, X86_INS_PUSH, X86_INS_RET, X86_INS_RETF)

# ---- per-version header layouts (u16 fields, offsets from file start) -------------------
FIELDS = {
    "7.0": ["i4", "i6", "this_unit", "hashtable", "entry_pts", "code_blocks", "const_blocks",
            "var_blocks", "dll_list", "unit_list", "src_name", "line_count", "line_lengths",
            "sym_size", "browser_size", "code_size", "const_size", "reloc_size",
            "const_reloc_size", "var_size", "full_hash"],
    "5.5": ["i4", "i6", "this_unit", "hashtable", "entry_pts", "code_blocks", "const_blocks",
            "var_blocks", "unit_list", "src_name", "line_lengths", "sym_size", "code_size",
            "const_size", "reloc_size", "vmt_size", "var_size", "full_hash"],
}
ENTRY_SIZE = {"7.0": 8, "5.5": 4}
PROC_ID = {"7.0": 0x52, "5.5": 0x53}
VAR_ID = {"7.0": 0x51, "5.5": 0x52}

# code_type flag bits (NAMETYPE.PAS)
FAR_ENTRY, ASSEMBLER_70 = 0x01, 0x80


def _r16(d: bytes, o: int) -> int:
    return struct.unpack_from("<H", d, o)[0]


def _up16(n: int) -> int:
    return (n + 15) & ~15


@dataclass
class Reloc:
    unit_num: int
    rtype: int
    rblock: int
    roffset: int
    offset: int                      # offset inside the owning code block

    @property
    def ref(self) -> str:
        return ("relative", "offset", "segment", "pointer")[(self.rtype >> 4) & 3]

    @property
    def target(self) -> str:
        return ("code", "cs_const", "var", "ds_const")[self.rtype >> 6]


#: The kept dataclass under its fallback name (the class keeps
#: its `Reloc` name, so reprs never change).
_Reloc_py = Reloc

#: Uniform symbol type: the Rust twin when the extension
#: has it (both paths construct the same class, so symbols
#: always compare), else the kept dataclass.
Reloc = _rust.Reloc \
    if _rust is not None and hasattr(_rust, "Reloc") \
    else _Reloc_py


@dataclass
class Block:
    index: int
    size: int
    code: bytes
    relocs: List[Reloc]
    owner: int = 0


#: The kept dataclass under its fallback name (the class keeps
#: its `Block` name, so reprs never change).
_Block_py = Block

#: Uniform symbol type: the Rust twin when the extension
#: has it (both paths construct the same class, so symbols
#: always compare), else the kept dataclass.
Block = _rust.Block \
    if _rust is not None and hasattr(_rust, "Block") \
    else _Block_py


@dataclass
class Entry:
    index: int
    block: Optional[int]             # block index or None (e.g. no initialisation code)
    offset: int


#: The kept dataclass under its fallback name (the class keeps
#: its `Entry` name, so reprs never change).
_Entry_py = Entry

#: Uniform symbol type: the Rust twin when the extension
#: has it (both paths construct the same class, so symbols
#: always compare), else the kept dataclass.
Entry = _rust.Entry \
    if _rust is not None and hasattr(_rust, "Entry") \
    else _Entry_py


@dataclass
class ProcSym:
    name: str
    entry: int                       # entry index
    code_type: int
    num_args: int
    in_interface: bool
    sig: Optional["ProcSig"] = None  # recovered signature, else bare decl
    rec_off: int = 0                 # symbol-record file offset (decl order)

    @property
    def assembler(self) -> bool:     # 7.0 only flag; in 5.5 bit 7 is unused
        return bool(self.code_type & ASSEMBLER_70)

    @property
    def external(self) -> bool:      # 7.0 bit 3 (probe P-EXT); body links from $L
        return bool(self.code_type & 0x08)


#: The kept dataclass under its fallback name (the class keeps
#: its `ProcSym` name, so reprs never change).
_ProcSym_py = ProcSym

#: Uniform symbol type: the Rust twin when the extension
#: has it (both paths construct the same class, so symbols
#: always compare), else the kept dataclass.
ProcSym = _rust.ProcSym \
    if _rust is not None and hasattr(_rust, "ProcSym") \
    else _ProcSym_py


@dataclass
class ProcParam:
    tag: int                         # raw tag (u16; slots are self-ptrs)
    kind: str                        # TPC type name (slots spell the type)
    passing: str                     # "value" | "var" | "const"


#: The kept dataclass under its fallback name (the class keeps
#: its `ProcParam` name, so reprs never change).
_ProcParam_py = ProcParam

#: Uniform symbol type: the Rust twin when the extension
#: has it (both paths construct the same class, so symbols
#: always compare), else the kept dataclass.
ProcParam = _rust.ProcParam \
    if _rust is not None and hasattr(_rust, "ProcParam") \
    else _ProcParam_py


@dataclass
class ProcSig:
    result_tag: int                  # 0 = procedure (u16; slots are self-ptrs)
    result_kind: str                 # "" for procedures
    params: List[ProcParam]


#: The kept dataclass under its fallback name (the class keeps
#: its `ProcSig` name, so reprs never change).
_ProcSig_py = ProcSig

#: Uniform symbol type: the Rust twin when the extension
#: has it (both paths construct the same class, so symbols
#: always compare), else the kept dataclass.
ProcSig = _rust.ProcSig \
    if _rust is not None and hasattr(_rust, "ProcSig") \
    else _ProcSig_py


@dataclass
class FieldSym:
    name: str
    offset: int
    spell: str                       # "Word" | "array[1..21] of Byte" | type
    size: int = 0


#: The kept dataclass under its fallback name (the class keeps
#: its `FieldSym` name, so reprs never change).
_FieldSym_py = FieldSym

#: Uniform symbol type: the Rust twin when the extension
#: has it (both paths construct the same class, so symbols
#: always compare), else the kept dataclass.
FieldSym = _rust.FieldSym \
    if _rust is not None and hasattr(_rust, "FieldSym") \
    else _FieldSym_py


@dataclass
class TypeSym:
    name: str
    kind: str                        # "string" | "array" | "record" | "pointer"
    size: int
    maxlen: int = 0                  # strings
    low: int = 0                     # arrays
    high: int = 0
    elem: str = ""                   # array element spelling
    fields: List[FieldSym] = field(default_factory=list)
    fixed: List[FieldSym] = field(default_factory=list)  # variant fixed part
    arms: List[List[FieldSym]] = field(default_factory=list)  # [] iff flat
    target: str = ""                 # pointer target spelling
    sig: Optional[ProcSig] = None    # procedural result/params
    rec_off: int = 0                 # symbol-record file offset (decl order)
    self_ptr: int = 0                # slot value naming this type


#: The kept dataclass under its fallback name (the class keeps
#: its `TypeSym` name, so reprs never change).
_TypeSym_py = TypeSym

#: Uniform symbol type: the Rust twin when the extension
#: has it (both paths construct the same class, so symbols
#: always compare), else the kept dataclass.
TypeSym = _rust.TypeSym \
    if _rust is not None and hasattr(_rust, "TypeSym") \
    else _TypeSym_py


@dataclass
class ConstSym:
    name: str
    value: int                       # signed 32-bit const value
    in_interface: bool
    rec_off: int = 0                 # symbol-record file offset (decl order)


#: The kept dataclass under its fallback name (the class keeps
#: its `ConstSym` name, so reprs never change).
_ConstSym_py = ConstSym

#: Uniform symbol type: the Rust twin when the extension
#: has it (both paths construct the same class, so symbols
#: always compare), else the kept dataclass.
ConstSym = _rust.ConstSym \
    if _rust is not None and hasattr(_rust, "ConstSym") \
    else _ConstSym_py


@dataclass
class ConstVarSym:
    """Typed const: 0x51 record plus value read from its block."""
    name: str
    block: int                       # const-block index
    offset: int
    size: int
    kind: str                        # TPC type name (slots spell the type)
    value: int                       # sized read, scalars only
    in_interface: bool
    rec_off: int = 0                 # symbol-record file offset (decl order)
    inferred: bool = False           # no record ($D- stripped the symbol)


#: The kept dataclass under its fallback name (the class keeps
#: its `ConstVarSym` name, so reprs never change).
_ConstVarSym_py = ConstVarSym

#: Uniform symbol type: the Rust twin when the extension
#: has it (both paths construct the same class, so symbols
#: always compare), else the kept dataclass.
ConstVarSym = _rust.ConstVarSym \
    if _rust is not None and hasattr(_rust, "ConstVarSym") \
    else _ConstVarSym_py


@dataclass
class DataBlock:
    name: str
    size: int
    data: bytes              # initialised bytes (typed constants); empty for variables
    in_interface: bool


#: The kept dataclass under its fallback name (the class keeps
#: its `DataBlock` name, so reprs never change).
_DataBlock_py = DataBlock

#: Uniform symbol type: the Rust twin when the extension
#: has it (both paths construct the same class, so symbols
#: always compare), else the kept dataclass.
DataBlock = _rust.DataBlock \
    if _rust is not None and hasattr(_rust, "DataBlock") \
    else _DataBlock_py


#: Global variable type tags (probe T1): predefined types tag identically
#: in every TPU as (TPC name, bytes); any other tag is a per-TPU slot for
#: an instantiated type (string[N], array, record, ...), sized by allocation.
TAG_KINDS: Dict[int, Tuple[str, int]] = {
    0x02: ("ShortInt", 1),
    0x16: ("Byte", 1),
    0x72: ("Boolean", 1),
    0xCE: ("Char", 1),
    0x2A: ("Integer", 2),
    0x3E: ("Word", 2),
    0x52: ("LongInt", 4),
    0xAE: ("Pointer", 4),
    0xFA: ("Real", 6),
    0x8A: ("file", 128),
    0x96: ("Text", 256),
}


@dataclass
class VarSym:
    name: str
    block: int                       # var block-array index
    offset: int                      # byte offset inside the block
    size: int                        # bytes, tag-fixed else tiled
    in_interface: bool
    kind: str                        # TPC type name, "" for TPU-local slots
    tag: int                         # raw type tag byte


#: The kept dataclass under its fallback name (the class keeps
#: its `VarSym` name, so reprs never change).
_VarSym_py = VarSym

#: Uniform symbol type: the Rust twin when the extension
#: has it (both paths construct the same class, so symbols
#: always compare), else the kept dataclass.
VarSym = _rust.VarSym \
    if _rust is not None and hasattr(_rust, "VarSym") \
    else _VarSym_py


@dataclass
class Tpu:
    version: str
    hdr: Dict[str, int]
    blocks: List[Block]
    entries: List[Entry]
    procs: List[ProcSym]
    units: Dict[int, str]            # unit-list byte offset -> unit name
    consts: bytes
    reloc_count: int
    code_offset: int
    const_blocks: List[DataBlock] = field(default_factory=list)
    var_blocks: List[DataBlock] = field(default_factory=list)
    vars: List[VarSym] = field(default_factory=list)
    const_syms: List[ConstSym] = field(default_factory=list)
    tconsts: List[ConstVarSym] = field(default_factory=list)
    types: List[TypeSym] = field(default_factory=list)
    public_offsets: Dict[int, str] = field(default_factory=dict)
    source_lines: Optional[int] = None
    debug_info: bool = True
    build_time: Optional[datetime.datetime] = None
    overlay: bool = False            # header word 0x2e bit1 ($O+ unit)

    @property
    def code(self) -> bytes:
        return b"".join(b.code for b in self.blocks)

    @property
    def var_size(self) -> int:
        return self.hdr.get("var_size", 0)

    def proc_by_entry(self) -> Dict[int, ProcSym]:
        return {p.entry: p for p in self.procs}

    def block_of(self, p: ProcSym) -> Optional[Block]:
        e = self.entries[p.entry]
        return None if e.block is None else self.blocks[e.block]

    def init_block(self) -> Optional[Block]:
        return None if not self.entries or self.entries[0].block is None else self.blocks[self.entries[0].block]

    @property
    def self_unit_num(self) -> Optional[int]:
        for off, name in self.units.items():
            if name.lower() == self.name.lower():
                return off
        return None

    name: str = ""


#: The kept dataclass under its fallback name (the class keeps
#: its `Tpu` name, so reprs never change).
_Tpu_py = Tpu

#: Uniform symbol type: the Rust twin when the extension
#: has it (both paths construct the same class, so symbols
#: always compare), else the kept dataclass.
Tpu = _rust.Tpu \
    if _rust is not None and hasattr(_rust, "Tpu") \
    else _Tpu_py


def _hash_objects(d: bytes, table_ofs: int) -> List[Tuple[int, int, str, int]]:
    if _enabled():
        return _rust.hash_objects(d, table_ofs)
    return _hash_objects_py(d, table_ofs)


def _hash_objects_py(d: bytes, table_ofs: int) -> List[Tuple[int, int, str, int]]:
    """All (offset, type, name, info_offset) reachable from one hash table."""
    if not table_ofs:
        return []
    n = _r16(d, table_ofs) // 2 + 1
    out, seen = [], set()
    for i in range(n):
        t = _r16(d, table_ofs + 2 + 2 * i)
        while t and t not in seen and t + 4 <= len(d):
            seen.add(t)
            ln = d[t + 3]
            out.append((t, d[t + 2], d[t + 4:t + 4 + ln].decode("latin1"), t + 4 + ln))
            t = _r16(d, t)
    return out


def parse_tpu(data: bytes) -> Tpu:
    if _enabled():
        return _rust.parse_tpu(data)
    return parse_tpu_py(data)


def parse_tpu_py(data: bytes) -> Tpu:
    art = detect(data)
    if art.kind != "tpu":
        raise ValueError("not a TPU file")
    if art.version not in FIELDS:
        raise ValueError(f"unsupported TPU ({art.detail})")
    v = art.version
    hdr = {n: _r16(data, 4 + 2 * i) for i, n in enumerate(FIELDS[v])}
    es = ENTRY_SIZE[v]

    blocks_raw = []
    for o in range(hdr["code_blocks"], hdr["const_blocks"], 8):
        blocks_raw.append((_r16(data, o + 2), _r16(data, o + 4), _r16(data, o + 6)))
    code_start = _up16(hdr["sym_size"])
    const_start = code_start + _up16(hdr["code_size"])
    reloc_start = const_start + _up16(hdr["const_size"])
    if reloc_start > len(data) + 16 or sum(b[0] for b in blocks_raw) != hdr["code_size"]:
        raise ValueError("TPU layout mismatch (code block sizes disagree with header)")

    blocks, pos, rpos = [], code_start, reloc_start
    for i, (size, relocbytes, owner) in enumerate(blocks_raw):
        relocs = [Reloc(*struct.unpack_from("<BBHHH", data, rpos + 8 * k)) for k in range(relocbytes // 8)]
        rpos += relocbytes
        blocks.append(Block(i, size, data[pos:pos + size], relocs, owner))
        pos += size

    entries = []
    for k, o in enumerate(range(hdr["entry_pts"], hdr["code_blocks"], es)):
        cb, off = struct.unpack_from("<HH", data, o + (4 if v == "7.0" else 0))
        entries.append(Entry(k, None if cb == 0xFFFF else cb // 8, off))

    units, o = {}, hdr["unit_list"]
    while o < hdr["src_name"]:
        hlen = 4 if v == "7.0" else 2
        ln = data[o + hlen]
        units[o - hdr["unit_list"]] = data[o + hlen + 1:o + hlen + 1 + ln].decode("latin1")
        o += hlen + 1 + ln

    iface = {off for off, *_ in _hash_objects(data, hdr["hashtable"])}
    objs = _hash_objects(data, hdr["full_hash"] or hdr["hashtable"])
    procs = []
    const_syms: List[ConstSym] = []
    public_offsets: Dict[int, str] = {}
    unit_name = _own_name(data, hdr)
    debug = True
    if v == "7.0":
        # Header-derived, so signature parsing below can branch on
        # it: $D+ carries line tables past line_lengths, $D- ends
        # the symbol section there.
        debug = hdr["line_lengths"] != hdr["sym_size"]
    syslink = ownlink = None
    if v == "7.0":
        for off, typ, name, info in objs:
            if typ != 0x53:
                continue
            if name.lower() == "system":
                syslink = info
            elif unit_name and name.lower() == unit_name.lower():
                ownlink = info
    types, typemap = _parse_types_70(data, objs, syslink, ownlink) \
        if v == "7.0" else ([], {})
    for off, typ, name, info in objs:
        if v == "7.0" and unit_name.lower() == "system" and typ in (0x56, 0x57):
            code_offset = _r16(data, info + 2)
            if off in iface and code_offset:
                public_offsets[code_offset] = name
            continue
        if v == "7.0" and typ == 0x4F:
            sig = _parse_const(data, info, syslink)
            if sig is not None:
                const_syms.append(ConstSym(name, sig, off in iface, off))
            continue
        if typ != PROC_ID[v]:
            continue
        code_type = data[info]
        if v == "7.0":
            entry_ofs, nargs = _r16(data, info + 2), _r16(data, info + 22)
            sig = _parse_sig_70(data, info, nargs, debug, syslink,
                                ownlink, typemap)
        else:
            entry_ofs, nargs = _r16(data, info + 1), _r16(data, info + 19)
            sig = None
        procs.append(ProcSym(name, entry_ofs // es, code_type, nargs,
                             off in iface, sig, off))
    procs.sort(key=lambda p: p.entry)
    const_syms.sort(key=lambda c: c.rec_off)

    # Collect-then-construct: every piece builds in locals and the Tpu
    # goes up once at the end, so this fallback works with either the
    # kept dataclass or the Rust twin behind the module-global names.
    cstart = const_start
    consts = data[cstart:cstart + hdr["const_size"]]
    reloc_count = sum(len(b.relocs) for b in blocks)
    overlay = False
    if v == "7.0" and len(data) >= 0x30:
        # Flag word past the parsed header (probe tpuoflag):
        # bit1 marks $O+ units (DOS), bit0 8087 code (MATH).
        overlay = bool(_r16(data, 0x2E) & 2)

    def owner_name(o: int, fallback: str) -> str:
        if 0 < o < len(data) - 4 and data[o + 3] and o + 4 + data[o + 3] <= len(data):
            return data[o + 4:o + 4 + data[o + 3]].decode("latin1")
        return fallback

    end_var = hdr.get("dll_list") or hdr["unit_list"]
    pos = 0
    const_blocks = []
    for k, o in enumerate(range(hdr["const_blocks"], hdr["var_blocks"], 8)):
        size, owner = _r16(data, o + 2), _r16(data, o + 6)
        const_blocks.append(DataBlock(owner_name(owner, f"Const{k}"), size,
                                      consts[pos:pos + size], owner in iface))
        pos += size
    var_blocks = []
    for k, o in enumerate(range(hdr["var_blocks"], end_var, 8)):
        size, owner = _r16(data, o + 2), _r16(data, o + 6)
        var_blocks.append(DataBlock(owner_name(owner, f"Var{k}"), size, b"", owner in iface))
    # Global variables / typed constants: var_info = flags:u8 offset:u16 in_unit:u16 ... where
    # in_unit is the byte offset of the owning record in the var/const block array. One block
    # record holds every variable of one declaration, each symbol carrying its own offset.
    syms = []
    csyms = []
    tsizes = {ty.name: ty.size for ty in types}
    for off, typ, name, info in objs:
        if typ != VAR_ID[v] or data[info] & ~1:
            continue
        idx = _r16(data, info + 3) // 8
        blocks_ = const_blocks if data[info] & 1 else var_blocks
        if idx < len(blocks_):
            blocks_[idx].name, blocks_[idx].in_interface = name, off in iface
        if v != "7.0" or info + 11 > len(data):
            if not data[info] & 1 and idx < len(var_blocks):
                syms.append((idx, _r16(data, info + 1), name,
                             off in iface, None, None))
            continue
        tag16, scope16 = _r16(data, info + 7), _r16(data, info + 9)
        pre = _elem_spell(tag16, scope16, syslink, ownlink, typemap,
                              tsizes) if syslink is not None else None
        if data[info] & 1:
            if idx < len(const_blocks):
                csyms.append((idx, _r16(data, info + 1), name,
                              off in iface, off, pre))
        elif idx < len(var_blocks):
            syms.append((idx, _r16(data, info + 1), name, off in iface,
                         tag16 & 0xFF, pre))
    per: Dict[int, list] = {}
    for idx, at, name, iface_, tag, pre in syms:
        per.setdefault(idx, []).append((at, name, iface_, tag, pre))
    vars_ = []
    for idx, members in per.items():
        members.sort()
        size = var_blocks[idx].size
        if not members or members[0][0] != 0:
            continue
        spans = []
        ok = True
        for (at, name, iface_, tag, pre), nxt in zip(
                members, [m[0] for m in members[1:]] + [size]):
            fixed = pre if pre is not None else (
                TAG_KINDS.get(tag) if tag is not None else None)
            vsz = fixed[1] if fixed is not None else nxt - at
            if vsz <= 0 or at + vsz > nxt:
                ok = False
                break
            kind = fixed[0] if fixed is not None else ""
            spans.append((at, vsz, name, kind, tag if tag is not None else 0,
                          iface_))
        if not ok:
            continue
        for at, vsz, name, kind, tag, iface_ in spans:
            vars_.append(VarSym(name, idx, at, vsz, iface_, kind, tag))
    vars_.sort(key=lambda s: (s.block, s.offset))
    tpu_name = _own_name(data, hdr)
    tconsts: List[ConstVarSym] = []
    if v == "7.0":
        # A kept-dataclass facade carries the const readers' inputs;
        # the shipped Tpu goes up once below from finished locals.
        facade = _Tpu_py(v, hdr, blocks, entries, procs, units, consts,
                         reloc_count, code_start, const_blocks,
                         var_blocks, vars_, const_syms, [], types,
                         public_offsets, None, debug, None, overlay,
                         tpu_name)
        tconsts.extend(_parse_const_vars(facade, csyms))
        facade.tconsts = tconsts
        tconsts.extend(
            _infer_consts(facade, {idx for idx, *_ in csyms}))
        tconsts.sort(key=lambda c: (c.rec_off, c.block, c.offset))
        kept: List[ConstVarSym] = []
        by_blk: Dict[int, List[ConstVarSym]] = {}
        for c in tconsts:
            by_blk.setdefault(c.block, []).append(c)
        for idx in sorted(by_blk):
            members = sorted(by_blk[idx], key=lambda c: c.offset)
            prev = 0
            tiles = True
            for c in members:
                if c.offset != prev:
                    tiles = False
                    break
                prev = c.offset + c.size
            if tiles and members and \
                    members[-1].offset + members[-1].size \
                    <= const_blocks[idx].size:
                kept.extend(members)
        tconsts = sorted(kept,
                         key=lambda c: (c.rec_off, c.block, c.offset))
    source_lines = None
    build_time = None
    if v == "7.0":
        # Debug info shows as a non-empty line_lengths section
        # ($D+ builds; $D- leaves it empty). The $D- single-file
        # line_count record is 6 bytes with the source line
        # count at +4 (probe PRINTER-PROBE-OK NOSTACK: the end.
        # line reproduces it); anything else stays unparsed.
        lc, ll = hdr["line_count"], hdr["line_lengths"]
        if ll - lc == 6:
            count = _r16(data, lc + 4)
            source_lines = count if 1 <= count <= 30000 else None
        build_time = _file_record_time(data, hdr, tpu_name)
    return Tpu(v, hdr, blocks, entries, procs, units, consts,
               reloc_count, code_start, const_blocks, var_blocks,
               vars_, const_syms, tconsts, types, public_offsets,
               source_lines, debug, build_time, overlay, tpu_name)


def _is_ident(bs: bytes) -> bool:
    if not 1 <= len(bs) <= 32:
        return False
    if not (bs[0] == 95 or 65 <= bs[0] <= 90 or 97 <= bs[0] <= 122):
        return False
    return all(c == 95 or 48 <= c <= 57 or 65 <= c <= 90 or 97 <= c <= 122
               for c in bs)


def read_debug_param_names(data: bytes) -> Optional[Dict[str, List[str]]]:
    if _enabled():
        return _rust.read_debug_param_names(data)
    return read_debug_param_names_py(data)


def read_debug_param_names_py(data: bytes) -> Optional[Dict[str, List[str]]]:
    """TRUE param names from $D+ debug records, else None.

    $D+ stores unchained 0x51 records (next/type/len/name;
    probes/py/dbgparam_probe.py: exact, zero false positives) in the full
    region past the interface range, in file order; assign sequentially to
    interface procs by nargs. $D- (shared table) has none.
    """
    t = parse_tpu(data)
    fh, ht = t.hdr["full_hash"], t.hdr["hashtable"]
    if not fh or fh == ht:
        return None
    e = t.hdr["entry_pts"]
    found: List[str] = []
    i = fh
    while i + 4 <= e:
        ln = data[i + 3]
        if data[i + 2] == 0x51 and 1 <= ln <= 32 and i + 4 + ln <= e:
            nm = data[i + 4:i + 4 + ln]
            if _is_ident(nm):
                found.append(nm.decode("latin1"))
                i += 4 + ln
                continue
        i += 1
    procs = [p for p in t.procs if p.in_interface and p.sig is not None
             and p.sig.params]
    if sum(len(p.sig.params) for p in procs) > len(found):  # type: ignore[union-attr]
        return None
    out: Dict[str, List[str]] = {}
    k = 0
    for p in procs:
        n = len(p.sig.params)  # type: ignore[union-attr]
        out[p.name] = found[k:k + n]
        k += n
    return out


class ChecksumDeclined(Exception):
    """predict_interface_ck cannot prove this TPU (caller: Oracle fallback)."""


def _rol16(h: int) -> int:
    return ((h << 1) | (h >> 15)) & 0xFFFF


def _hash_stream(bs: bytes) -> int:
    """rol16 checksum walk over LE words (trailing odd byte dropped)."""
    if len(bs) % 2 == 1:
        bs = bs[:-1]
    h = 0
    for i in range(0, len(bs), 2):
        h = (_rol16(h) + (bs[i] | (bs[i + 1] << 8))) & 0xFFFF
    return h


#: Anonymous ^T descriptor head: 12 bytes, target (self-ptr,
#: scope) at +8/+10. Named P = ^T decls carry the target at
#: +12/+14 instead (plain shape, no signature); file of ^T
#: inlines the descriptor after its kind word (signature present).
_ANON_SIG = bytes((8, 13, 4, 0, 0, 0, 0, 0))


def _caret_target(tlink: int, tscope: int, syslink: Optional[int],
                  ownlink: Optional[int],
                  selfmap: Dict[int, str]) -> Optional[str]:
    """Target type name for a ^T descriptor link, else None."""
    if syslink is not None and tscope == syslink \
            and tlink & 0xFF00 in (0x0000, 0x0100):
        return _tag_kind(tlink & 0xFF)
    if ownlink is not None and tscope == ownlink:
        return selfmap.get(tlink)
    return None


def caret_sites(data: bytes) -> List[Tuple[int, str]]:
    if _enabled():
        return _rust.caret_sites(data)
    return caret_sites_py(data)


def caret_sites_py(data: bytes) -> List[Tuple[int, str]]:
    """(record off, target name) per ^T spelling in source order (7.0).

    Every ^T spelling (record field, array elem, var, typed const,
    named P = ^T, file of ^T) contributes (target-namelen+3) to each
    later proc follower. ^T in params/results/proctype params and ^T
    to anonymous targets are illegal syntax (no rule needed);
    procedural-type params contribute 0 (OVERLAY proof); impl-section
    types sit outside the hashed range. Raises ChecksumDeclined when
    any descriptor is unresolvable or an anon signature sits outside
    a 0x50/0x51 record (unhandled shape).
    """
    t = parse_tpu(data)
    if t.version != "7.0":
        raise ChecksumDeclined("TP 5.5 checksum not modeled")
    fh, ht = t.hdr["full_hash"], t.hdr["hashtable"]
    s = ht
    e = fh if (fh and fh != ht) else t.hdr["entry_pts"]
    objs = _hash_objects(data, fh or ht)
    syslink = ownlink = None
    for _, typ, name, info in objs:
        if typ != 0x53:
            continue
        if name.lower() == "system":
            syslink = info
        elif t.name and name.lower() == t.name.lower():
            ownlink = info
    selfmap = {_r16(data, info): name for _, typ, name, info in objs
               if typ == 0x50}
    recs = sorted((off, typ, info) for off, typ, _, info in objs
                  if typ in (0x50, 0x51))
    offs = sorted(off for off, _, _, _ in objs)
    sites: List[Tuple[int, str]] = []
    sigged: List[int] = []

    def resolve(tlink: int, tscope: int) -> str:
        target = _caret_target(tlink, tscope, syslink, ownlink, selfmap)
        if target is None:
            raise ChecksumDeclined(
                "unresolvable ^T target %04x/%04x" % (tlink, tscope))
        return target

    for off, typ, info in recs:
        end = next((o for o in offs if o > off), e)
        span = data[off:min(end, e)]
        hits = []
        k = span.find(_ANON_SIG)
        while k >= 0:
            hits.append(off + k)
            k = span.find(_ANON_SIG, k + 1)
        sigged.extend(hits)
        for h in hits:
            sites.append((off, resolve(_r16(data, h + 8),
                                       _r16(data, h + 10))))
        if typ == 0x50 and _r16(data, info + 4) == 0x0D08 and not hits:
            if _r16(data, info + 6) != 4:
                raise ChecksumDeclined("non-4 pointer record at %d" % off)
            sites.append((off, resolve(_r16(data, info + 12),
                                       _r16(data, info + 14))))
    bare = [i for i in range(s, e) if data[i:i + 8] == _ANON_SIG
            and i not in sigged]
    if bare:
        raise ChecksumDeclined("unclaimed anon signature at %s" % bare)
    sites.sort(key=lambda st: st[0])
    return sites


def predict_interface_ck(data: bytes, sums: Dict[str, int]) -> int:
    if _enabled():
        return _rust.predict_interface_ck(data, sums)
    return predict_interface_ck_py(data, sums)


def predict_interface_ck_py(data: bytes, sums: Dict[str, int]) -> int:
    """Absolute $D- interface checksum from TPU bytes + param-name sums.

    sums maps proc name (any case) to its param-name length sum; ^T
    parts are read from the TPU itself. The follower of proc j is the
    run over source-preceding decls (params add namelen+3 each, ^Ts
    add targetlen+3 each); the message is the interface range with
    the own ck word zeroed, proc obj bytes zeroed and external bits
    cleared. Raises ChecksumDeclined on $D+, 5.5, missing sums and
    unhandled shapes (caller falls back to the Oracle).
    """
    try:
        art = detect(data)
    except ValueError as err:
        raise ChecksumDeclined("not a TPU file") from err
    if art.kind != "tpu" or art.version != "7.0":
        raise ChecksumDeclined("not a TP 7.0 TPU")
    hdr = {n: _r16(data, 4 + 2 * i)
           for i, n in enumerate(FIELDS["7.0"])}
    if hdr["full_hash"] and hdr["full_hash"] != hdr["hashtable"]:
        raise ChecksumDeclined("$D+ followers are debug offsets")
    t = parse_tpu(data)
    s = t.hdr["hashtable"]
    e = t.hdr["entry_pts"]
    objs = _hash_objects(data, t.hdr["full_hash"] or t.hdr["hashtable"])
    ckoff = None
    for _, typ, nm, info in objs:
        if typ == 0x53 and t.name and nm.lower() == t.name.lower():
            ckoff = info + 2
    if ckoff is None:
        raise ChecksumDeclined("no own unit record")
    procs = sorted((off, nm, info) for off, typ, nm, info in objs
                   if typ == 0x52)
    low = {k.lower(): v for k, v in sums.items()}
    counts = []
    for _, nm, info in procs:
        nargs = _r16(data, info + 22)
        if nargs and nm.lower() not in low:
            raise ChecksumDeclined("no lengths for %s" % nm)
        counts.append(nargs)
    sites = caret_sites(data)
    msg = bytearray(data[s:e])
    msg[ckoff - s] = 0
    msg[ckoff + 1 - s] = 0
    run = 0
    for j, (off, nm, info) in enumerate(procs):
        if j:
            psum = low.get(procs[j - 1][1].lower(), 0)
            run += psum + 3 * counts[j - 1]
        fv = run + sum(len(tgt) + 3 for soff, tgt in sites if soff < off)
        msg[info - s] = data[info] & ~0x08
        msg[info + 1 - s] = 0
        msg[info + 6 - s] = fv & 0xFF
        msg[info + 7 - s] = (fv >> 8) & 0xFF
    return _hash_stream(bytes(msg))


class CkScorer:
    """Batched closed-form checksum scorer (one parse, many vectors).

    data holds baseline $D- 7.0 TPU bytes (any lengths; interface
    bytes are length-free); names carries tunable proc names
    (lowercase) aligned with scored vectors. score(vecs) returns one
    ck per full vector, through numpy when present (thousands per
    batch) else the scalar predictor. Raises ChecksumDeclined
    exactly like predict_interface_ck.
    """

    def __init__(self, data: bytes, names: List[str]):
        art = detect(data)
        if art.kind != "tpu" or art.version != "7.0":
            raise ChecksumDeclined("not a TP 7.0 TPU")
        hdr = {n: _r16(data, 4 + 2 * i)
               for i, n in enumerate(FIELDS["7.0"])}
        if hdr["full_hash"] and hdr["full_hash"] != hdr["hashtable"]:
            raise ChecksumDeclined("$D+ followers are debug offsets")
        self._data = data
        self._names = list(names)
        self.evals = 0
        t = parse_tpu(data)
        s = t.hdr["hashtable"]
        e = t.hdr["entry_pts"]
        objs = _hash_objects(data, t.hdr["full_hash"] or t.hdr["hashtable"])
        ckoff = None
        for _, typ, nm, info in objs:
            if typ == 0x53 and t.name and nm.lower() == t.name.lower():
                ckoff = info + 2
        if ckoff is None:
            raise ChecksumDeclined("no own unit record")
        procs = sorted((off, nm, info) for off, typ, nm, info in objs
                       if typ == 0x52)
        self._counts = []
        for _, nm, info in procs:
            nargs = _r16(data, info + 22)
            if nargs and nm.lower() not in names:
                raise ChecksumDeclined("no lengths for %s" % nm)
            self._counts.append(nargs)
        self._var_of = [names.index(nm.lower()) if nm.lower() in names
                        else None for _, nm, _ in procs]
        sites = caret_sites(data)
        self._caret = [sum(len(tgt) + 3 for soff, tgt in sites if soff < off)
                       for off, _, _ in procs]
        msg = bytearray(data[s:e])
        msg[ckoff - s] = 0
        msg[ckoff + 1 - s] = 0
        self._slots = []
        for _, _, info in procs:
            msg[info - s] = data[info] & ~0x08
            msg[info + 1 - s] = 0
            msg[info + 6 - s] = 0
            msg[info + 7 - s] = 0
            p = info + 6 - s
            if p % 2 == 0:
                self._slots.append((p // 2, -1))
            else:
                self._slots.append(((p - 1) // 2, (p + 1) // 2))
        if len(msg) % 2 == 1:
            msg = msg[:-1]
        self._words = [msg[i] | (msg[i + 1] << 8)
                       for i in range(0, len(msg), 2)]

    def score(self, vecs: List[List[int]]) -> List[int]:
        """One interface checksum per full length vector."""
        if not vecs:
            return []
        self.evals += len(vecs)
        try:
            import numpy as _np
        except ImportError:
            return [predict_interface_ck(
                self._data, dict(zip(self._names, v))) for v in vecs]
        nprocs = len(self._counts)
        mat = _np.array(vecs, dtype=_np.uint16)
        delta = _np.zeros((len(vecs), nprocs), dtype=_np.uint16)
        for i, v in enumerate(self._var_of):
            if v is not None:
                delta[:, i] = mat[:, v] + 3 * self._counts[i]
            else:
                delta[:, i] = 3 * self._counts[i]
        runs = _np.zeros((len(vecs), nprocs), dtype=_np.uint16)
        if nprocs > 1:
            runs[:, 1:] = _np.cumsum(delta[:, :-1], axis=1)
        foll = runs + _np.array(self._caret, dtype=_np.uint16)
        words = _np.tile(_np.array(self._words, dtype=_np.uint16),
                         (len(vecs), 1))
        for j, (ka, kb) in enumerate(self._slots):
            if kb < 0:
                words[:, ka] = foll[:, j]
            else:
                words[:, ka] |= ((foll[:, j] & 0xFF) << 8)
                words[:, kb] |= ((foll[:, j] >> 8) & 0xFF)
        h = _np.zeros(len(vecs), dtype=_np.uint16)
        for k in range(words.shape[1]):
            h = (((h << 1) | (h >> 15)) + words[:, k])
        return [int(x) for x in h]


#: Parameter passing bytes (probe SARGS: value/var/const).
_PASSING = {0x02: "value", 0x06: "var", 0x42: "const"}

#: Sig-only predefined tags (probe tputype): untyped var params
#: spell bare (`var F`), open string spells `string`.
SIG_KINDS: Dict[int, str] = {0x82: "", 0xBA: "string"}


def _tag_kind(tag: int) -> Optional[str]:
    """TPC type name for a predefined tag, else None (per-TPU slot)."""
    fixed = TAG_KINDS.get(tag)
    return fixed[0] if fixed is not None else None


def _parse_sig_70(data: bytes, info: int, nargs: int,
                  debug: bool, syslink: Optional[int] = None,
                  ownlink: Optional[int] = None,
                  typemap: Optional[Dict[int, str]] = None
                  ) -> Optional[ProcSig]:
    if _enabled():
        return _rust.parse_sig_70(data, info, nargs, debug, syslink,
                                  ownlink, typemap)
    return _parse_sig_70_py(data, info, nargs, debug, syslink, ownlink,
                            typemap)


def _parse_sig_70_py(data: bytes, info: int, nargs: int,
                     debug: bool, syslink: Optional[int] = None,
                     ownlink: Optional[int] = None,
                     typemap: Optional[Dict[int, str]] = None
                     ) -> Optional[ProcSig]:
    """Signature from a 7.0 proc record, else None (decline to bare).

    Layout: result u16 at +18 (0 = procedure), scope link at
    +20, nargs at +22, then 5 bytes per param (tag u16, scope
    u16, passing). The scope link names the owning unit's
    0x53 record (System for predefined tags, own unit for
    per-TPU slots, probe tputype); a slot value is the
    referenced 0x50 record's self-pointer. Without resolved
    links the legacy fc/fe want-byte applies; anything else
    (unknown tags, passing, scopes, short records) declines.
    """
    if nargs < 0 or info + 24 + 5 * nargs > len(data):
        return None
    roff, foff = 18, 20
    if syslink is None or ownlink is None:
        want = 0xFE if debug else 0xFC
        result = _r16(data, info + roff)
        flags = data[info + foff:info + foff + 2]
        if result == 0:
            if flags != b"\x00\x00":
                return None
            result_tag, result_kind = 0, ""
        else:
            if bytes(flags) != bytes((want, 0x00)):
                return None
            kind = _tag_kind(result & 0xFF)
            if kind is None or result > 0x1FF:
                return None
            result_tag, result_kind = result & 0xFF, kind
        params = []
        for k in range(nargs):
            base = info + 24 + 5 * k
            tag, high = data[base], data[base + 1]
            kind = _tag_kind(tag)
            passing = _PASSING.get(data[base + 4])
            if kind is None or passing is None \
                    or data[base + 2:base + 4] != bytes((want, 0x00)) \
                    or high not in (0x00, 0x01):
                return None
            params.append(ProcParam(tag, kind, passing))
        return ProcSig(result_tag, result_kind, params)

    def kind_of(tagval: int, scope: int) -> Optional[str]:
        if scope == syslink:
            if tagval & 0xFF00 not in (0x0000, 0x0100):
                return None
            got = _tag_kind(tagval & 0xFF)
            if got is not None:
                return got
            return SIG_KINDS.get(tagval & 0xFF)
        if scope == ownlink and typemap is not None:
            return typemap.get(tagval)
        return None

    result = _r16(data, info + roff)
    rscope = _r16(data, info + foff)
    if result == 0:
        if rscope != 0:
            return None
        result_tag, result_kind = 0, ""
    else:
        kind = kind_of(result, rscope)
        if kind is None:
            return None
        result_tag, result_kind = result, kind
    params = []
    for k in range(nargs):
        base = info + 24 + 5 * k
        tagval = _r16(data, base)
        scope = _r16(data, base + 2)
        passing = _PASSING.get(data[base + 4])
        kind = kind_of(tagval, scope)
        if kind is None or passing is None:
            return None
        params.append(ProcParam(tagval, kind, passing))
    return ProcSig(result_tag, result_kind, params)


def _parse_const(data: bytes, info: int,
                 syslink: Optional[int] = None) -> Optional[int]:
    if _enabled():
        return _rust.parse_const(data, info, syslink)
    return _parse_const_py(data, info, syslink)


def _parse_const_py(data: bytes, info: int,
                    syslink: Optional[int] = None) -> Optional[int]:
    """Untyped integer const value, else None (only the proven shape).

    Integer consts read `52 01` plus the System scope link
    plus a u32 value (aliases pre-folded: C40 reads 1); the
    rebuild spells them back as literals (verified by diff).
    Without a resolved link the $D- stock `fc` applies.
    """
    if info + 8 > len(data):
        return None
    if data[info:info + 2] != b"\x52\x01":
        return None
    want = syslink if syslink is not None else 0xFC
    if _r16(data, info + 2) != want:
        return None
    return struct.unpack("<i", data[info + 4:info + 8])[0]


def _elem_spell(tagval: int, scope: int, syslink: int,
                ownlink: Optional[int], typemap: Dict[int, str],
                sizes: Dict[str, int]) -> Optional[Tuple[str, int]]:
    """(spelling, bytes) for a type ref, else None.

    System-scoped tags spell predefined kinds, own-scoped
    slots spell earlier-named types; anything else (garbage
    scopes, forward refs) declines.
    """
    if scope == syslink and tagval & 0xFF00 in (0x0000, 0x0100):
        fixed = TAG_KINDS.get(tagval & 0xFF)
        if fixed is not None:
            return fixed
        return None
    if ownlink is not None and scope == ownlink \
            and typemap is not None and tagval in typemap \
            and typemap[tagval] in sizes:
        return typemap[tagval], sizes[typemap[tagval]]
    return None


def _parse_array_desc(data: bytes, base: int, syslink: int,
                      ownlink: Optional[int],
                      typemap: Dict[int, str], sizes: Dict[str, int],
                      bound: Optional[int] = None
                      ) -> Optional[Tuple[int, int, str, int]]:
    """(low, high, elem-spell, bytes) of an array descriptor, else None.

    Bounds read low at +12, high at +16 (probe tputype);
    only predefined or earlier-named element types decode.
    """
    if base + 40 > (bound if bound is not None else len(data)):
        return None
    if _r16(data, base) == 0:
        return None
    low, high = _r16(data, base + 12), _r16(data, base + 16)
    size = _r16(data, base + 26)
    elem = _elem_spell(_r16(data, base + 32), _r16(data, base + 34),
                       syslink, ownlink, typemap, sizes)
    if elem is None or high < low:
        return None
    if size != (high - low + 1) * elem[1]:
        return None
    return low, high, elem[0], size


def _parse_types_70(data: bytes,
                    objs: List[Tuple[int, int, str, int]],
                    syslink: Optional[int], ownlink: Optional[int]
                    ) -> Tuple[List[TypeSym], Dict[int, str]]:
    if _enabled():
        return _rust.parse_types_70(data, objs, syslink, ownlink)
    return _parse_types_70_py(data, objs, syslink, ownlink)


def _parse_types_70_py(data: bytes,
                       objs: List[Tuple[int, int, str, int]],
                       syslink: Optional[int], ownlink: Optional[int]
                       ) -> Tuple[List[TypeSym], Dict[int, str]]:
    """Interface types plus the slot self-pointer map (7.0).

    String, array, and record 0x50 records decode by the
    probe-tputype layout (self-pointer, scope link, kind
    word, bounds at +12/+16, record fields at +28 as
    `51 len name 08 ...` chains ending at the next symbol);
    every size cross-checks, and anything else (unknown
    kinds, procedural types, unverified sizes) skips the
    type, leaving its slots bare downstream.
    """
    types: List[TypeSym] = []
    typemap: Dict[int, str] = {}
    sizes: Dict[str, int] = {}
    if syslink is None or ownlink is None:
        return types, typemap
    fifties = sorted((off, name, info) for off, typ, name, info in objs
                     if typ == 0x50)
    offs = sorted({off for off, _, _, _ in objs})
    for off, name, info in fifties:
        if info + 40 > len(data):
            continue
        bound = next((o for o in offs if o > info), len(data))
        self = _r16(data, info)
        scope = _r16(data, info + 2)
        kindw = _r16(data, info + 4)
        if scope != ownlink or self in typemap:
            continue
        if kindw == 0x020C:
            maxlen, size = _r16(data, info + 16), _r16(data, info + 26)
            elem = _elem_spell(_r16(data, info + 32),
                               _r16(data, info + 34), syslink,
                               ownlink, typemap, sizes)
            if size != maxlen + 1 or self != info + 24 \
                    or _r16(data, self) != 0x09 or elem is None:
                continue
            types.append(TypeSym(name, "string", size, maxlen=maxlen,
                                 rec_off=off, self_ptr=self))
            typemap[self], sizes[name] = name, size
        elif kindw == 0x000C:
            if self != info + 24 or _r16(data, self) != 0x01:
                continue
            desc = _parse_array_desc(data, info, syslink, ownlink, typemap,
                                     sizes, bound)
            if desc is None:
                continue
            low, high, elem, size = desc
            types.append(TypeSym(name, "array", size, low=low,
                                 high=high, elem=elem, rec_off=off,
                                 self_ptr=self))
            typemap[self], sizes[name] = name, size
        elif kindw == 0x0D08:
            size = _r16(data, info + 6)
            target = _elem_spell(_r16(data, info + 12),
                                 _r16(data, info + 14), syslink,
                                 ownlink, typemap, sizes)
            if size != 4 or target is None:
                continue
            types.append(TypeSym(name, "pointer", size,
                                 target=target[0], rec_off=off,
                                 self_ptr=self))
            typemap[self], sizes[name] = name, size
        elif kindw == 0x0D06:
            size = _r16(data, info + 6)
            nargs = _r16(data, info + 16)
            if size != 4 or _r16(data, info + 8) != off \
                    or info + 18 + 5 * nargs > bound:
                continue
            rtag, rscope = _r16(data, info + 12), _r16(data, info + 14)
            if (rtag, rscope) == (0, 0):
                result_tag, result_kind = 0, ""
            else:
                resolved = _elem_spell(rtag, rscope, syslink,
                                       ownlink, typemap, sizes)
                if resolved is None:
                    continue
                result_tag, result_kind = rtag, resolved[0]
            params = []
            okp = True
            for k in range(nargs):
                base = info + 18 + 5 * k
                ptag, pscope = _r16(data, base), _r16(data, base + 2)
                passing = _PASSING.get(data[base + 4])
                presolved = _elem_spell(ptag, pscope, syslink,
                                        ownlink, typemap, sizes)
                if presolved is None or passing is None:
                    okp = False
                    break
                params.append(ProcParam(ptag, presolved[0], passing))
            if not okp:
                continue
            types.append(TypeSym(name, "proc", size, rec_off=off,
                                 self_ptr=self,
                                 sig=ProcSig(result_tag, result_kind,
                                             params)))
            typemap[self], sizes[name] = name, size
        elif kindw == 0x0002:
            size = _r16(data, info + 6)
            if self != info + 4:
                continue
            fields: List[FieldSym] = []
            pos, ok = info + 28, True
            while pos < bound and data[pos] == 0x51:
                ln = data[pos + 1]
                if pos + 2 + ln + 11 > bound \
                        or data[pos + 2 + ln] != 0x08:
                    break
                fname = data[pos + 2:pos + 2 + ln].decode("latin1")
                foff = _r16(data, pos + 3 + ln)
                back = _r16(data, pos + 5 + ln)
                fself = _r16(data, pos + 7 + ln)
                ftag = _r16(data, pos + 9 + ln)
                fscope = _r16(data, pos + 11 + ln)
                if back != self:
                    ok = False
                    break
                spell: Optional[str] = None
                fsize = 0
                if fscope == syslink \
                        and ftag & 0xFF00 in (0x0000, 0x0100):
                    fixed = TAG_KINDS.get(ftag & 0xFF)
                    if fixed is not None:
                        spell, fsize = fixed
                elif fscope == ownlink and ftag in typemap \
                        and typemap[ftag] in sizes:
                    spell = typemap[ftag]
                    fsize = sizes[spell]
                elif fscope == ownlink:
                    base = pos + 9 + ln
                    if _r16(data, base) != ftag \
                            or _r16(data, base + 2) != ownlink:
                        ok = False
                        break
                    sub = _r16(data, base + 4)
                    if sub == 0x020C:
                        maxlen = _r16(data, base + 16)
                        if _r16(data, base + 26) != maxlen + 1:
                            ok = False
                            break
                        spell, fsize = f"string[{maxlen}]", maxlen + 1
                    elif sub == 0x000C:
                        desc = _parse_array_desc(
                            data, base, syslink, ownlink, typemap,
                            sizes, bound)
                        if desc is None:
                            ok = False
                            break
                        spell = f"array[{desc[0]}..{desc[1]}] " \
                            f"of {desc[2]}"
                        fsize = desc[3]
                    elif sub == 0x0D08:
                        if base + 16 > bound \
                                or _r16(data, base + 6) != 4:
                            ok = False
                            break
                        target = _elem_spell(_r16(data, base + 12),
                                             _r16(data, base + 14),
                                             syslink, ownlink, typemap,
                                             sizes)
                        if target is None:
                            ok = False
                            break
                        spell, fsize = f"^{target[0]}", 4
                    else:
                        ok = False
                        break
                if spell is None:
                    ok = False
                    break
                fields.append(FieldSym(fname, foff, spell, fsize))
                if fself == 0:
                    break
                nxt = fself + 2
                if nxt <= pos:
                    ok = False
                    break
                pos = nxt
            if not ok or not fields:
                continue
            runs: List[List[FieldSym]] = [[fields[0]]]
            for f in fields[1:]:
                if f.offset > runs[-1][-1].offset:
                    runs[-1].append(f)
                else:
                    runs.append([f])
            fixed: List[FieldSym] = []
            arms: List[List[FieldSym]] = []
            if len(runs) == 1:
                ends = [f.offset for f in fields[1:]] + [size]
                spans_ok = fields[0].offset == 0
                for f, end in zip(fields, ends):
                    if end - f.offset < f.size:
                        spans_ok = False
                if not spans_ok:
                    continue
            else:
                base = runs[1][0].offset
                if any(r[0].offset != base for r in runs[1:]):
                    continue
                fixed = [f for f in runs[0] if f.offset < base]
                arm0 = [f for f in runs[0] if f.offset >= base]
                arms = ([arm0] if arm0 else []) + runs[1:]

                def _tiles(group: List[FieldSym], start: int) -> bool:
                    if not group or group[0].offset != start:
                        return False
                    ends = [f.offset for f in group[1:]]
                    prev = start
                    for f, end in zip(group, ends + [10 ** 9]):
                        if f.offset < prev or end - f.offset < f.size:
                            return False
                        prev = end
                    return True

                if fixed and not _tiles(fixed, 0):
                    continue
                if fixed and fixed[-1].offset + fixed[-1].size > base:
                    continue
                if any(not _tiles(a, base) for a in arms):
                    continue
                maxend = 0
                for f in fields:
                    maxend = max(maxend, f.offset + f.size)
                if size < maxend:
                    continue
            types.append(TypeSym(name, "record", size, fields=fields,
                                 fixed=fixed, arms=arms, rec_off=off,
                                 self_ptr=self))
            typemap[self], sizes[name] = name, size
    return types, typemap


def _parse_const_vars(t: Tpu, csyms: list) -> List[ConstVarSym]:
    if _enabled():
        return _rust.parse_const_vars(t, csyms)
    return _parse_const_vars_py(t, csyms)


def _parse_const_vars_py(t: Tpu, csyms: list) -> List[ConstVarSym]:
    """Typed consts with spellable scalar kinds, else skipped.

    Each 0x51 const record names its block/offset; the value
    reads sized from the block data (signed for ShortInt /
    Integer / LongInt). Slot-typed, float, and nonzero
    pointer consts decline (their blocks keep the byte-array
    spelling); a block decodes only when every member does.
    """
    by_block: Dict[int, list] = {}
    for idx, at, name, iface_, off, pre in csyms:
        by_block.setdefault(idx, []).append((at, name, iface_, off,
                                             pre))
    out: List[ConstVarSym] = []
    for idx, members in sorted(by_block.items()):
        if idx >= len(t.const_blocks):
            continue
        blob = t.const_blocks[idx].data
        cur: List[ConstVarSym] = []
        ok = True
        for at, name, iface_, off, pre in sorted(members):
            if pre is None:
                ok = False
                break
            kind, size = pre
            if kind not in ("Byte", "ShortInt", "Word", "Integer",
                            "LongInt", "Char", "Boolean", "Pointer") \
                    or at + size > len(blob):
                ok = False
                break
            signed = kind in ("ShortInt", "Integer", "LongInt")
            value = int.from_bytes(blob[at:at + size], "little",
                                   signed=signed)
            if kind == "Boolean" and value not in (0, 1):
                ok = False
                break
            if kind == "Pointer" and value != 0:
                ok = False
                break
            cur.append(ConstVarSym(name, idx, at, size, kind, value,
                                   iface_, off))
        if ok and cur:
            out.extend(cur)
    return out


# NOTE: _infer_consts stays Python for now: the twin loses 2.75x to the
# per-reloc getattr tax (bench tpu-infer, info only). It routes when
# parse_tpu goes native and calls the infer logic internally (commit 2).
def _infer_consts(t: Tpu, csym_blocks: set) -> List[ConstVarSym]:
    """Consts for recordless const blocks from ds_const fixups.

    A $D- impl const block carries bytes but no 0x51 records
    (probe tpustrip: $D- strips implementation symbols), so
    member starts come from fixup (roffset - on-disk) pairs
    plus block bounds; kinds follow spans (1/2/4-byte words
    else byte arrays) with values from the block data. Names
    are invented (implementation names never steer the
    checksum). Blocks with records keep them (parsed or
    array fallback); memberless interface blocks decline
    (their names would leak into the symbol table).
    """
    if t.version != "7.0":
        return []
    taken = {p.name.lower() for p in t.procs} \
        | {v.name.lower() for v in t.vars} \
        | {c.name.lower() for c in t.const_syms} \
        | {c.name.lower() for c in t.tconsts} \
        | {ty.name.lower() for ty in t.types}
    out: List[ConstVarSym] = []
    for idx, cb in enumerate(t.const_blocks):
        if idx in csym_blocks or cb.in_interface:
            continue
        starts = {0}
        ok = True
        for b in t.blocks:
            for r in b.relocs:
                if r.unit_num != t.self_unit_num \
                        or r.target != "ds_const" \
                        or r.rblock // 8 != idx:
                    continue
                if r.offset + 2 > len(b.code):
                    ok = False
                    break
                disk = int.from_bytes(
                    b.code[r.offset:r.offset + 2], "little")
                if disk > r.roffset or r.roffset >= cb.size:
                    ok = False
                    break
                starts.add(r.roffset - disk)
            if not ok:
                break
        if not ok:
            continue
        pts = sorted(starts) + [cb.size]
        cur: List[ConstVarSym] = []
        for k, (s, e) in enumerate(zip(pts, pts[1:])):
            n = e - s
            if n <= 0:
                ok = False
                break
            base = f"C{idx}_{k}"
            name, j = base, 2
            while name.lower() in taken:
                name, j = f"{base}_{j}", j + 1
            taken.add(name.lower())
            if n == 1:
                kind = "Byte"
            elif n == 2:
                kind = "Word"
            elif n == 4:
                kind = "LongInt"
            else:
                kind = f"array[1..{n}] of Byte"
            value = int.from_bytes(cb.data[s:e], "little") \
                if n in (1, 2, 4) else 0
            cur.append(ConstVarSym(name, idx, s, n, kind, value,
                                   cb.in_interface,
                                   10 ** 9 + len(out) + len(cur),
                                   True))
        if ok:
            out.extend(cur)
    return out


# NOTE: repoint_init stays Python: parse dominates both paths and the
# twin measures noisy parity (bench tpu-repoint, info only).
def repoint_init(data: bytes, proc_name: str) -> Optional[bytes]:
    """TPU bytes with entry 0 naming `proc_name`'s block, or None.

    Entry 0 is the unit initialisation: an init-less TPU
    carries code_block 0xFFFF there, a genuine section the
    (block-array byte offset, offset) pair of its block -
    the record's first four bytes are zero either way
    (probes/py/mintinit_probe.py). Copying a recovered
    init body's own entry pair into entry 0 makes TPC emit
    the startup far call and keeps the block through the
    smart link, so a verbatim unit regenerates its startup
    call without a source-level section shifting its
    segment (the +16 hop `_startup_init_call` documents).
    """
    try:
        tpu = parse_tpu(data)
    except ValueError:
        return None
    if tpu.version != "7.0" or not tpu.entries:
        return None
    if tpu.entries[0].block is not None:
        return None
    proc = next((p for p in tpu.procs
                 if p.name.lower() == proc_name.lower()), None)
    if proc is None or tpu.entries[proc.entry].block is None:
        return None
    ep = tpu.hdr["entry_pts"]
    src = ep + ENTRY_SIZE[tpu.version] * proc.entry
    out = bytearray(data)
    out[ep + 4:ep + 8] = out[src + 4:src + 8]
    return bytes(out)


@dataclass(frozen=True)
class SystemSymbols:
    """Offset -> routine name for a TP 7.0 System unit, plus the
    providing file and its SHA-256. The TP 7 library builds form
    a small closed set, so provenance tells which build named an
    input's System calls (inputs from another build may use the
    same offsets for other routines)."""
    offsets: Dict[int, str]
    source: str = ""
    sha256: str = ""

    def __bool__(self) -> bool:
        return bool(self.offsets)


def _system_tpu_candidate(version: str = "7.0") -> Optional[Tuple[Path, Tpu]]:
    """First bundled System unit of that build that parses, with its path."""
    dirs = {"7.0": ("TP70_DIR", "tp70"), "7.01": ("TP701_DIR", "tp701")}
    if version not in dirs:
        return None
    env, sub = dirs[version]
    project_tools = Path(__file__).resolve().parent.parent / "tools" / sub
    roots = ([Path(os.environ[env])] if os.environ.get(env) else []) + [project_tools]
    for root in roots:
        for directory in (root / "units", root / "UNITS", root.parent / "UNITS"):
            try:
                path = next((candidate for candidate in directory.iterdir()
                             if candidate.name.lower() == "system.tpu"), None)
            except OSError:
                continue
            if path is None:
                continue
            try:
                unit = parse_tpu(path.read_bytes())
            except (OSError, ValueError, struct.error):
                continue
            if unit.version == "7.0" and unit.name.lower() == "system":
                return path, unit
        for path in (root / "TURBO.TPL", root.parent / "TURBO.TPL"):
            try:
                unit = parse_tpu(path.read_bytes())
            except (OSError, ValueError, struct.error):
                continue
            if unit.version == "7.0" and unit.name.lower() == "system":
                return path, unit
    return None


def _system_data_names(data: bytes) -> Dict[Tuple[int, int], str]:
    if _enabled():
        return _rust.system_data_names(data)
    return _system_data_names_py(data)


def _system_data_names_py(data: bytes) -> Dict[Tuple[int, int], str]:
    """(block, offset) -> name for System 0x51 data records.

    Block byte 0 is the var area (Input at +0, Output at
    +256), block 1 the const area (Seg0040 at +0x42); TPU
    relocs address them as var (rblock/8) and ds_const
    targets. First name wins on collisions.
    """
    try:
        t = parse_tpu(data)
    except (ValueError, struct.error):
        return {}
    if t.version != "7.0":
        return {}
    out: Dict[Tuple[int, int], str] = {}
    for _, typ, name, info in _hash_objects(
            data, t.hdr["full_hash"] or t.hdr["hashtable"]):
        if typ != 0x51 or info + 3 > len(data) or not name:
            continue
        key = (data[info], _r16(data, info + 1))
        out.setdefault(key, name)
    return out


@dataclass
class SystemRefs:
    """Resolvable System names for $L/call rendering (toolchain-gated)."""

    data_names: Dict[Tuple[int, int], str]  # (block, offset) -> var/const
    entries: Dict[int, str]                # System entry index -> proc
    iocheck: Optional[int]                 # $I+ check-call entry, if known
    version: str = "7.0"                   # providing toolchain build


def system_refs_for(version: str) -> Optional[SystemRefs]:
    """SystemRefs for that toolchain build, else None (decline cleanly).

    Pure committed data (sysentries, probe-verified against
    the installed toolchains): entry indexes from call-shape
    probes (System records carry no entry link), data names
    from the pinned System layouts. TPU formats cannot tell
    7.0 from 7.01 builds, and both layouts are identical,
    so callers pass "7.0" unless they know better.
    """
    from .sysentries import SYSTEM_DATA, SYSTEM_ENTRIES, SYSTEM_IOCHECK
    if version not in SYSTEM_ENTRIES or version not in SYSTEM_DATA:
        return None
    by_entry = {entry: name
                for name, entry in SYSTEM_ENTRIES[version].items()}
    return SystemRefs(dict(SYSTEM_DATA[version]), by_entry,
                      SYSTEM_IOCHECK.get(version), version)


def system_public_offsets() -> Dict[int, str]:
    """Public System routine offsets from the bundled TP 7.0 symbols."""
    found = _system_tpu_candidate()
    return found[1].public_offsets if found else {}


def load_system_symbols() -> SystemSymbols:
    """System routine names with source provenance (empty when the
    bundled symbols are unavailable; callers keep numeric targets)."""
    found = _system_tpu_candidate()
    if not found:
        return SystemSymbols({})
    path, unit = found
    return SystemSymbols(unit.public_offsets, str(path),
                         hashlib.sha256(path.read_bytes()).hexdigest())


def _stored_uses(data: bytes, t: Tpu) -> List[str]:
    """Uses entries in stored order and case (7.0 0x53 refs).

    The 0x53 objects name this unit plus every uses entry in
    source order with the author's case; own name and the
    implicit System drop out (System can never be explicit -
    TPC rejects it as a duplicate identifier).
    """
    objs = _hash_objects(data, t.hdr["full_hash"] or t.hdr["hashtable"])
    refs = sorted((off, name) for off, typ, name, _ in objs
                  if typ == 0x53)
    own = (t.name or "").lower()
    out = []
    for _, name in refs:
        if name.lower() in (own, "system") or not name:
            continue
        if name.lower() not in [u.lower() for u in out]:
            out.append(name)
    return out


def _own_name(data, hdr) -> str:
    """The unit's own name object sits at header.this_unit."""
    o = hdr["this_unit"]
    if o + 4 < len(data):
        ln = data[o + 3]
        return data[o + 4:o + 4 + ln].decode("latin1")
    return ""


# ---------------------------------------------------------------------------- rendering
def _ident(name: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9_]", "_", os.path.splitext(os.path.basename(name))[0]) or "Unit1"
    if stem[0].isdigit():
        stem = "U" + stem
    # Same 8.3 cap as reconstruct._pascal_ident: the name
    # doubles as the DOS file stem when compiled.
    stem = stem[:8]
    return stem[:1].upper() + stem[1:].lower()


def _is_ret(i: Insn) -> bool:
    return ((i.id == X86_INS_RET and not _has_pfx(i.raw, b"\xf2\xf3"))
            or (i.id == X86_INS_RETF and not _has_pfx(i.raw, b"\xf2")))


def _stack_check_len(ins: List[Insn], k: int) -> int:
    if k + 1 < len(ins) and ins[k + 1].id == X86_INS_LCALL and ins[k + 1].reloc \
            and (ins[k].text == "xor ax, ax" or (ins[k].id == X86_INS_MOV and ins[k].op_str.startswith("ax, "))):
        return 2
    return 0


# NOTE: strip_frame stays Python for now: the twin loses ~2x to the
# per-touch getattr tax on a sub-microsecond body (bench tpu-strip,
# info only). It routes when body_items ports and calls it internally.
def strip_frame(ins: List[Insn], check_ok=None) -> Tuple[List[Insn], bool, bool]:
    """(visible, had_frame, had_stack_check) with the TPC frame removed.

    Frame spellings per directive set (probes/py/gplusframe_probe.py):
    `push bp/mov bp,sp[/check]` ... `[mov sp,bp] pop bp/ret*` under
    {$G-}; `leave/ret*` tails under {$G+}, whose {$S-} sized frames
    also open with `enter N,0` instead of the push pair (and never
    carry a check call). A check-shaped open strips only when
    check_ok (given) accepts the call insn: shape alone also
    matches System calls with a mov-ax prologue (OVERLAY
    entry 8 calls entry 2, not the stack check).
    """
    n = len(ins)
    if n >= 3 and ins[0].id == X86_INS_ENTER \
            and _is_ret(ins[-1]) and ins[-2].text == "leave":
        return ins[1:n - 2], True, False
    if n >= 4 and ins[0].text == "push bp" and ins[1].text == "mov bp, sp" \
            and _is_ret(ins[-1]) and ins[-2].text in ("pop bp", "leave"):
        chk = _stack_check_len(ins, 2)
        if chk and check_ok is not None and not check_ok(ins[3]):
            chk = 0
        pro = 2 + chk
        epi = 2 + (1 if ins[-2].text == "pop bp" and n - 3 >= pro
                   and ins[-3].text == "mov sp, bp" else 0)
        if pro + epi <= n:
            return ins[pro:n - epi], True, pro > 2
    return ins, False, False


def _block_insns(t: Tpu, b: Block) -> List[Insn]:
    marks = set()
    for r in b.relocs:
        marks |= {r.offset, r.offset + 1} if r.ref in ("relative", "offset") else \
                 {r.offset, r.offset + 1, r.offset + 2, r.offset + 3}
    return disassemble(b.code, 0, marks)


def _block_shows_gplus(t: Tpu, b: Block) -> bool:
    ins = _block_insns(t, b)
    return bool(ins) and (ins[0].id == X86_INS_ENTER
                          or (len(ins) >= 2
                              and ins[-2].text == "leave"
                              and _is_ret(ins[-1])))


def _reloc_at(b: Block) -> Dict[int, Reloc]:
    return {r.offset: r for r in b.relocs}


@dataclass
class Item:
    """One rendered element of a routine body."""
    kind: str                # "insn" | "call" | "ncall" (call near ptr) |
                             # "jmp" (jmp near ptr) | "reljmp" (jmp $+N) |
                             # "relcall" (call $+N) | "far"
    insn: Optional[Insn] = None
    target: str = ""
    text: str = ""




_KIND_WORDS = {"ShortInt": 1, "Byte": 1, "Char": 1, "Boolean": 1,
               "Word": 1, "Integer": 1, "LongInt": 2, "Pointer": 2}


def _callee_arity(t: Tpu, entry: int, names: Dict[int, str],
                  sysrefs: SystemRefs, unit_is_system: bool,
                  ) -> Optional[List[Tuple[str, int]]]:
    """[(passing, words)] per arg, else None (decline cleanly).

    Own procs use recovered signatures (bare decls decline
    unless arg-less); stand-ins take none; System procs use
    the committed probe shapes.
    """
    if unit_is_system:
        from .sysentries import SYSTEM_ARITY
        shape = SYSTEM_ARITY.get(sysrefs.version, {}).get(entry)
        if shape is None:
            return None
        out = []
        for passing, kind in shape:
            if passing == "var":
                out.append(("var", 2))
            elif passing == "value" and _KIND_WORDS.get(kind, 9) <= 1:
                out.append(("value", 1))
            else:
                return None
        return out
    by_entry = t.proc_by_entry()
    if entry in by_entry:
        proc = by_entry[entry]
        if proc.sig is None:
            return [] if proc.num_args == 0 else None
        out = []
        for param in proc.sig.params:
            words = _KIND_WORDS.get(param.kind, 9)
            if param.passing == "var":
                out.append(("var", 2))
            elif param.passing == "value" and words <= 1:
                out.append(("value", 1))
            else:
                return None
        return out
    if entry in names:
        return []
    return None


def _pascal_sequence(t: Tpu, code: bytes, relocs: List[Reloc],
                   names: Dict[int, str], sysrefs: SystemRefs,
                   is_init: bool) -> Optional[Tuple[List[str], bool]]:
    """Straight-line Pascal call sequence, else None (decline cleanly).

    Framed bodies that are exactly call sequences lift
    statement per call: at most one arg (a var address
    triple, a const push, or the Break `mov ax, imm`
    form), `push cs` drops as the near-to-far protocol
    (probe X1: Pascal statements regenerate it), near
    calls resolve to own entries and far calls to mapped
    System entries (near-to-System or far-to-own decline,
    unprobed). Branches, arithmetic, multi-arg calls,
    unresolvable targets, or an unverified stack check
    decline; the caller keeps its asm path. Returns the
    statements plus whether a verified stack check opened
    the body.
    """
    from .sysentries import SYSTEM_STACKCHECK
    insns = _block_insns(t, Block(-1, len(code), code, list(relocs)))
    if len(insns) < 3 or insns[0].text != "push bp" \
            or insns[1].text != "mov bp, sp" \
            or insns[-2].text != "pop bp":
        return None
    if is_init:
        if insns[-1].text != "retf":
            return None
    elif insns[-1].text != "ret":
        return None
    at = {r.offset: r for r in relocs}
    es = ENTRY_SIZE["7.0"]
    sys_unit = next((o for o, n in t.units.items()
                     if n.lower() == "system"), None)
    stackcheck = SYSTEM_STACKCHECK.get(sysrefs.version)
    middle = list(insns[2:-2])
    had_check = False
    if len(middle) >= 2 and middle[1].id == X86_INS_LCALL \
            and (middle[0].text == "xor ax, ax"
                 or (middle[0].id == X86_INS_MOV
                     and middle[0].op_str.startswith("ax, ")
                     and at.get(middle[0].addr + 1) is None)):
        reloc = at.get(middle[1].addr + 1)
        if reloc is not None and reloc.ref == "pointer" \
                and reloc.target == "code" and reloc.roffset == 0 \
                and sys_unit is not None \
                and reloc.unit_num == sys_unit \
                and reloc.rblock // es == stackcheck:
            had_check = True
            middle = middle[2:]

    def var_name(reloc: Reloc) -> Optional[str]:
        if reloc.unit_num == t.self_unit_num and reloc.rblock == 0:
            hit = _var_name_at(t, 0, reloc.roffset)
            if hit is not None and hit[1] == 0:
                return hit[0]
            return None
        if sys_unit is not None and reloc.unit_num == sys_unit \
                and reloc.target == "var" and reloc.rblock == 0:
            return sysrefs.data_names.get((0, reloc.roffset))
        if sys_unit is not None and reloc.unit_num == sys_unit \
                and reloc.target == "ds_const":
            return sysrefs.data_names.get((1, reloc.roffset))
        return None

    def call_target(insn: Insn) -> Optional[Tuple[str, str, int, bool]]:
        """(name, model, entry, is_system) for a call, else None."""
        reloc = at.get(insn.addr + 1)
        if reloc is None or reloc.target != "code" \
                or reloc.roffset != 0:
            return None
        entry = reloc.rblock // es
        if reloc.unit_num == t.self_unit_num:
            if reloc.ref == "relative" and entry in names:
                return names[entry], "near", entry, False
            return None
        if sys_unit is None or reloc.unit_num != sys_unit:
            return None
        if reloc.ref == "pointer" and entry in sysrefs.entries:
            return sysrefs.entries[entry], "far", entry, True
        return None

    def imm_value(op_str: str) -> Optional[int]:
        text = op_str.strip()
        try:
            if text.lower().endswith("h"):
                return int(text[:-1], 16)
            return int(text, 0)
        except ValueError:
            return None

    def reg_of(text: str, which: int) -> Optional[str]:
        parts = [part.strip().lower() for part in text.split(",")]
        if len(parts) != 2 or parts[which] in ("bp", "sp"):
            return None
        if parts[which] not in ("ax", "bx", "cx", "dx", "si", "di"):
            return None
        return parts[which]

    out: List[str] = []
    pending: List[Insn] = []
    idx = 0
    while idx < len(middle):
        insn = middle[idx]
        if insn.branch_target is not None \
                and not ((insn.id == X86_INS_CALL and not _has_pfx(insn.raw, b"\xf2")) or insn.id == X86_INS_LCALL):
            return None
        if not ((insn.id == X86_INS_CALL and not _has_pfx(insn.raw, b"\xf2")) or insn.id == X86_INS_LCALL):
            pending.append(insn)
            idx += 1
            continue
        resolved = call_target(insn)
        if resolved is None:
            return None
        target, model, entry, is_system = resolved
        if (insn.id == X86_INS_CALL and not _has_pfx(insn.raw, b"\xf2")) and model != "near":
            return None
        if insn.id == X86_INS_LCALL and model != "far":
            return None
        strokes = list(pending)
        if strokes and strokes[-1].text == "push cs":
            if (insn.id != X86_INS_CALL or _has_pfx(insn.raw, b"\xf2")):
                return None
            strokes.pop()
        arity = _callee_arity(t, entry, names, sysrefs, is_system)
        if arity is None or len(arity) > 1:
            return None
        args: List[str] = []
        if not arity:
            if strokes:
                return None
        else:
            passing, words = arity[0]
            if (passing, words) not in (("var", 2), ("value", 1)):
                return None
            if passing == "var":
                if len(strokes) != 3 or strokes[0].id != X86_INS_MOV \
                        or strokes[1].id != X86_INS_PUSH \
                        or strokes[2].id != X86_INS_PUSH:
                    return None
                reg = reg_of(strokes[0].op_str, 0)
                seg = strokes[1].op_str.strip().lower()
                if reg is None or seg not in ("ds", "es", "ss") \
                        or strokes[2].op_str.strip().lower() != reg:
                    return None
                reloc = at.get(strokes[0].addr + 1)
                name = var_name(reloc) if reloc is not None else None
                if name is None:
                    return None
                args.append(name)
            elif len(strokes) == 1 and strokes[0].id == X86_INS_PUSH \
                    and at.get(strokes[0].addr + 1) is None:
                value = imm_value(strokes[0].op_str)
                if value is None:
                    return None
                args.append(_const_text(t, entry, is_system, value, sysrefs))
                if args[-1] is None:
                    return None
            elif len(strokes) == 2 and strokes[0].id == X86_INS_MOV \
                    and strokes[1].id == X86_INS_PUSH \
                    and at.get(strokes[0].addr + 1) is None:
                reg = reg_of(strokes[0].op_str, 0)
                value = imm_value(strokes[0].op_str.split(",", 1)[1])
                if reg is None or value is None \
                        or strokes[1].op_str.strip().lower() != reg:
                    return None
                args.append(_const_text(t, entry, is_system, value, sysrefs))
                if args[-1] is None:
                    return None
            elif len(strokes) == 1 and strokes[0].id == X86_INS_MOV \
                    and strokes[0].op_str.lower().startswith("ax, ") \
                    and at.get(strokes[0].addr + 1) is None:
                value = imm_value(strokes[0].op_str.split(",", 1)[1])
                if value is None:
                    return None
                args.append(_const_text(t, entry, is_system, value, sysrefs))
                if args[-1] is None:
                    return None
            else:
                return None
        out.append(f"{target}({', '.join(args)});"
                   if args else f"{target};")
        pending = []
        idx += 1
    if pending:
        return None
    return out, had_check


def _const_text(t: Tpu, entry: int, is_system: bool,
                value: int, sysrefs: SystemRefs) -> Optional[str]:
    """Pascal literal fitting the callee's value param, else None."""
    if is_system:
        from .sysentries import SYSTEM_ARITY
        shape = SYSTEM_ARITY.get(sysrefs.version, {}).get(entry, [])
        if len(shape) != 1 or shape[0][0] != "value":
            return None
        kind = shape[0][1]
    else:
        proc = t.proc_by_entry().get(entry)
        if proc is None or proc.sig is None or len(proc.sig.params) != 1:
            return None
        param = proc.sig.params[0]
        if param.passing != "value":
            return None
        kind = param.kind
    if kind == "Boolean":
        if value == 0:
            return "False"
        if value == 1:
            return "True"
        return None
    if kind == "Char":
        if 0 <= value <= 255:
            return f"#{value}"
        return None
    ranges = {"Byte": (0, 255), "ShortInt": (-128, 127),
              "Word": (0, 65535), "Integer": (-32768, 32767)}
    if kind in ranges and ranges[kind][0] <= value <= ranges[kind][1]:
        return str(value)
    return None


@dataclass
class _SliceCtx:
    """Entry context for resolving a bounded slice's transfers."""
    entry: int                       # current entry index
    base: int                        # block-absolute slice start
    end: int                         # block-absolute block end
    starts: List[Tuple[int, int]]     # block-absolute (offset, entry), sorted
    names: Dict[int, str]            # entry -> proc/stand-in name
    far: Dict[int, bool]             # entry -> callee model (True far)
    sysrefs: Optional[SystemRefs] = None


def _ctx_owner(ctx: _SliceCtx, absolute: int) -> Optional[Tuple[int, int]]:
    """(start, entry) owning a block-absolute offset, else None."""
    if absolute < 0 or absolute >= ctx.end:
        return None
    owner = None
    for start, entry in ctx.starts:
        if start > absolute:
            break
        owner = (start, entry)
    return owner


def _signed_target(raw: int, base: int) -> Optional[int]:
    """Slice-relative target of a raw branch word, else None.

    Forward words are literal (the owner map bounds them to
    the block); backward words wrap unsigned (16-bit IP) and
    unwrap when landing before the slice start; anything
    else is unmappable noise.
    """
    if raw >= 32768:
        wrapped = raw - 65536
        return wrapped if -base <= wrapped < 0 else None
    return raw if raw >= -base else None


def _pop_push_cs(items: List[Item], addr: int) -> None:
    if items and items[-1].kind == "insn" \
            and items[-1].insn.text == "push cs" \
            and items[-1].insn.end == addr:
        items.pop()


def body_items(t: Tpu, b: Block, frame: bool = True,
               ctx: Optional[_SliceCtx] = None
               ) -> Tuple[List[Item], bool, bool]:
    """Visible instructions of a block as Items, resolving relocations where possible.

    Without a context only same-unit near calls by entry
    resolve (whole-block listing); with one every transfer
    classifies: reloc-backed calls name own entries,
    stand-ins, or mapped System routines (`call near ptr`
    keeps the E8 shape against far callees (probe EQ6B)),
    reloc-backed near jumps name entries (`jmp near ptr`,
    probe EQ4B), and fixup-free cross-entry transfers spell
    `$+N` (a named operand would emit a fixup the original
    lacks). Backward words wrap unsigned (16-bit IP) and
    unwrap. Anything unresolvable stays a raw insn.
    """
    insns = _block_insns(t, b)
    at = _reloc_at(b)
    es = ENTRY_SIZE[t.version]
    sys_unit = next((o for o, n in t.units.items()
                     if n.lower() == "system"), None)

    def _check_ok(i: Insn) -> bool:
        from .sysentries import SYSTEM_STACKCHECK
        r = at.get(i.addr + 1)
        return r is not None and r.ref == "pointer" \
            and r.target == "code" and r.roffset == 0 \
            and sys_unit is not None and r.unit_num == sys_unit \
            and r.rblock // es == SYSTEM_STACKCHECK.get(t.version)

    vis, had_frame, had_check = strip_frame(
        insns, check_ok=_check_ok if t.version == "7.0" else None) \
        if frame else (insns, False, False)
    # 7.0 defaults far (near-ptr keeps E8 bytes against any
    # model); 5.5 keeps the legacy plain call (statements).
    far_dflt = t.version == "7.0"
    if ctx is None:
        names = {p.entry * es: p.name for p in t.procs}
    items: List[Item] = []
    for i in vis:
        r = at.get(i.addr + 1)
        if ctx is None:
            if (i.id == X86_INS_CALL and not _has_pfx(i.raw, b"\xf2")) and r and r.ref == "relative" \
                    and r.target == "code" \
                    and r.unit_num == t.self_unit_num \
                    and r.rblock in names:
                _pop_push_cs(items, i.addr)
                items.append(Item("call", i, names[r.rblock]))
            elif i.id == X86_INS_LCALL and r and r.ref == "pointer" \
                    and r.target == "code":
                unit = t.units.get(r.unit_num, f"unit@{r.unit_num:02X}")
                items.append(Item("far", i, f"{unit}.entry@{r.rblock:04X}h"))
            else:
                items.append(Item("insn", i))
            continue
        name: Optional[str] = None
        entry = -1
        if r is not None and r.target == "code" and r.roffset == 0:
            entry = r.rblock // es
            if r.unit_num == t.self_unit_num:
                name = ctx.names.get(entry)
            elif sys_unit is not None and r.unit_num == sys_unit \
                    and ctx.sysrefs is not None:
                name = ctx.sysrefs.entries.get(entry)
        if (i.id == X86_INS_CALL and not _has_pfx(i.raw, b"\xf2")) and r is not None and name is not None \
                and r.ref == "relative":
            _pop_push_cs(items, i.addr)
            if r.unit_num == t.self_unit_num \
                    and not ctx.far.get(entry, far_dflt):
                items.append(Item("call", i, name))
            else:
                items.append(Item("ncall", i, name))
        elif (i.id == X86_INS_CALL and not _has_pfx(i.raw, b"\xf2")) and r is None \
                and i.branch_target is not None:
            target = _signed_target(i.branch_target, ctx.base)
            owner = None if target is None else _ctx_owner(
                ctx, target + ctx.base)
            if owner is not None and owner[1] == ctx.entry:
                items.append(Item("insn", i))
            elif owner is not None:
                delta = target - i.addr
                items.append(Item("relcall", i, "",
                                 f"$+{delta}" if delta >= 0
                                 else f"$-{-delta}"))
            else:
                items.append(Item("insn", i))
        elif i.id == X86_INS_LCALL and r is not None \
                and name is not None and r.ref == "pointer":
            items.append(Item("call", i, name))
        elif (i.id == X86_INS_JMP and not _has_pfx(i.raw, b"\xf2")) and r is not None \
                and name is not None and r.ref == "relative":
            items.append(Item("jmp", i, name))
        elif (i.id == X86_INS_JMP and not _has_pfx(i.raw, b"\xf2")) and r is None \
                and i.branch_target is not None:
            target = _signed_target(i.branch_target, ctx.base)
            owner = None if target is None else _ctx_owner(
                ctx, target + ctx.base)
            if owner is not None and owner[1] == ctx.entry:
                items.append(Item("insn", i))
            elif owner is not None:
                delta = target - i.addr
                items.append(Item("reljmp", i, "",
                                 f"$+{delta}" if delta >= 0
                                 else f"$-{-delta}"))
            else:
                items.append(Item("insn", i))
        elif i.id == X86_INS_LCALL and r and r.ref == "pointer" \
                and r.target == "code":
            unit = t.units.get(r.unit_num, f"unit@{r.unit_num:02X}")
            items.append(Item("far", i, f"{unit}.entry@{r.rblock:04X}h"))
        else:
            items.append(Item("insn", i))
    if not frame and items and items[-1].kind == "insn" and items[-1].insn.text in ("retf", "ret"):
        items.pop()                                   # `assembler` routines get their return added back
    return items, had_frame, had_check


def _render_items(t: Tpu, items: List[Item], dialect: str, indent: str,
                  allow_286: bool = True) -> List[str]:
    if dialect == "asm":
        addrs = {it.insn.addr for it in items if it.insn}
        labels = {it.insn.branch_target: f"@L{it.insn.branch_target:04X}" for it in items
                  if it.insn and it.kind == "insn" and it.insn.branch_target in addrs}
        if not items:
            return []
        out = [f"{indent}asm"]
        for it in items:
            # Label defs precede every item kind: a branch onto a
            # call/jmp item (tail-shared exit jumps) otherwise
            # references a label that is never emitted.
            if it.insn is not None and it.insn.addr in labels:
                out.append(f"{indent} {labels[it.insn.addr]}:")
            if it.kind == "call":
                out.append(f"{indent}  call {it.target}")
                continue
            if it.kind == "ncall":
                out.append(f"{indent}  call near ptr {it.target}")
                continue
            if it.kind == "jmp":
                out.append(f"{indent}  jmp near ptr {it.target}")
                continue
            if it.kind == "reljmp":
                out.append(f"{indent}  jmp {it.text}")
                continue
            if it.kind == "relcall":
                out.append(f"{indent}  call {it.text}")
                continue
            if it.kind == "far":
                out.append(f"{indent}  {{ call far {it.target}: not assemblable as-is }}")
                continue
            insn = it.insn
            unnameable = insn is not None and (
                (insn.branch_target is not None
                 and insn.branch_target not in labels)
                or (insn.branch_target is None
                    and is_branch_bytes(insn.raw)
                    and re.search(r"0x[0-9a-fA-F]+\s*$",
                                  insn.op_str) is not None))
            if unnameable:
                # Unspellable branch (unnameable target, or an
                # encoding TPC cannot take as text like a prefixed
                # jcc): TPC rejects jumping to a numeric address,
                # so keep the exact bytes as db (tail-shared exits).
                raw = ", ".join("$%02X" % b for b in insn.raw)
                if insn.branch_target is not None:
                    why = f"{insn.mnemonic} " \
                        f"{insn.branch_target:04X}h: target outside " \
                        "reconstructed block"
                else:
                    why = f"{insn.mnemonic} {insn.op_str}: " \
                        "unspellable branch encoding"
                out.append(f"{indent}  db {raw} {{ {why} }}")
                continue
            if not allow_286 and insn is not None \
                    and is_286_only_encoding(insn.raw):
                raw = ", ".join("$%02X" % b for b in insn.raw)
                out.append(f"{indent}  db {raw} "
                           f"{{ {insn.mnemonic} {insn.op_str}: 286-only, "
                           "unit is not $G+ }")
                continue
            out.append(f"{indent}  " + basm(it.insn, labels, None))
        out.append(f"{indent}end;")
        return out
    # TP 5.5: no assembler. Plain byte runs go into inline(), near calls become statements.
    out: List[str] = []
    run: List[Insn] = []

    def flush():
        if run:
            out.extend(render_inline(run, indent))
            run.clear()

    for it in items:
        if it.kind == "call":
            flush()
            out.append(f"{indent}{it.target};")
        elif it.kind in ("ncall", "jmp", "reljmp", "relcall"):
            flush()
            out.append(f"{indent}{{ {it.kind} {it.target or it.text}: "
                       "not expressible in TP 5.5 source }")
        elif it.kind == "far":
            flush()
            out.append(f"{indent}{{ call far {it.target}: not expressible in TP 5.5 source }}")
        else:
            run.append(it.insn)
    flush()
    return out


def visible_texts(t: Tpu, b: Block) -> List[str]:
    return [it.insn.text if it.kind == "insn" else f"call {it.target}" for it in body_items(t, b)[0]]


def _texts(t: Tpu, b: Block, frame: bool) -> List[str]:
    return [it.insn.text if it.kind == "insn" else f"call {it.target}" for it in body_items(t, b, frame)[0]]


def unit_body_texts(data: bytes) -> Dict[str, List[str]]:
    """{routine name: user-visible instruction text} for the routines of the unit."""
    t = parse_tpu(data)
    return {p.name: _texts(t, t.block_of(p), not (t.version == "7.0" and p.assembler))
            for p in t.procs if t.block_of(p)}


def init_body_texts(data: bytes) -> Optional[List[str]]:
    t = parse_tpu(data)
    b = t.init_block()
    return None if b is None else visible_texts(t, b)


def _array_decl(v: DataBlock) -> str:
    return f"{v.name}: array[0..{v.size - 1}] of byte"


def _block_var_lines(idx: int, vb: DataBlock,
                     members: List[VarSym]) -> List[str]:
    """Declaration lines for one var block, layout-exact.

    Uniform members tiling the block from zero share one line;
    TPC pads the section to even itself (probe SECPAD: 13 bytes
    link 14 under default, $A+ and $A-), so an explicit pad cell
    emits only for slack past TPC's own padding - a block bigger
    than its even-padded members. Anything else (mixed kinds,
    gaps, overlaps, no members) stays the anonymous byte array,
    which is always layout-exact.
    """
    if members:
        uniform = len({(v.size, v.kind) for v in members}) == 1
        contiguous = all(v.offset == sum(w.size for w in members[:k])
                         for k, v in enumerate(members))
        total = sum(v.size for v in members)
        if uniform and contiguous and total <= vb.size:
            size, kind = members[0].size, members[0].kind
            names = ", ".join(v.name for v in members)
            lines = [f"  {names}: {_var_type_text(size, kind)};"]
            slack = vb.size - (total + total % 2)
            if slack == 1:
                lines.append(f"  _PAD{idx}: Byte;")
            elif slack > 1:
                lines.append(f"  _PAD{idx}: "
                             f"array[0..{slack - 1}] of Byte;")
            return lines
    return [f"  {_array_decl(vb)};"]


def _proc_ranges(t: Tpu) -> Dict[str, Tuple[int, int, int]]:
    """Name -> (block, start, end) code ranges, entries in offset order."""
    from collections import defaultdict
    byblock: Dict[int, list] = defaultdict(list)
    for p in t.procs:
        e = t.entries[p.entry]
        if e.block is not None:
            byblock[e.block].append((e.offset, p.name))
    ranges = {}
    for blk, lst in byblock.items():
        lst = sorted(lst)
        ends = [o for o, _ in lst[1:]] + [len(t.blocks[blk].code)]
        for (off, name), end in zip(lst, ends):
            ranges[name] = (blk, off, end)
    return ranges


def _needs_forward(t: Tpu, proc: ProcSym, c_of: Dict[str, int]) -> bool:
    """Whether proc needs an implementation forward declaration.

    True unless every same-unit caller is defined at or after
    proc's own implementation line (interface procs never reach
    here; the init section follows all bodies, so it needs no
    forwards either). Near calls resolve exactly; far calls
    match on offset alone, keeping the forward on any doubt -
    a missing forward breaks the compile, a spare one only
    costs a line.
    """
    from .disasm import disassemble
    ranges = _proc_ranges(t)
    if proc.name not in ranges or proc.name not in c_of:
        return True
    pblk, poff, _ = ranges[proc.name]
    pc = c_of[proc.name]
    for name, (blk, off, end) in ranges.items():
        if name not in c_of or c_of[name] >= pc or end <= off:
            continue
        try:
            insns = disassemble(bytes(t.blocks[blk].code[off:end]),
                                off, set())
        except Exception:
            return True
        for ins in insns:
            if (ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")) and ins.branch_target is not None:
                if blk == pblk and ins.branch_target == poff:
                    return True
            elif ins.id == X86_INS_LCALL and ins.far_call is not None:
                if ins.far_call[1] == poff:
                    return True
    return False


def _mixed_var_lines(members: List[VarSym]) -> Optional[List[str]]:
    """Typed `var` lines for all-kinded members, else None.

    Every member spells its recorded kind on its own line
    (gaps stay implicit - default alignment reproduces
    them, verified by diff). Members arrive offset-sorted;
    slot kinds decline to the caller, which keeps the
    anonymous array.
    """
    if not members:
        return None
    lines = []
    for v in members:
        if not v.kind:
            return None
        lines.append(f"  {v.name}: {v.kind};")
    return lines


def _var_block_decl(idx: int, vb, members, compact: bool) -> List[str]:
    """One var block's declaration lines, compacted on the table path.

    A single declaration line folds onto its `var` when it fits
    TPC's line limit, matching the original tight interfaces;
    anything else keeps the split shape.
    """
    blines = _block_var_lines(idx, vb, members)
    if compact and len(blines) == 1:
        one = "var " + blines[0].strip()
        if len(one) <= 127:
            return [one]
    return ["var"] + blines


def _entry_ranges(t: Tpu, block_idx: int) -> List[Tuple[int, int]]:
    """Sorted (start, entry) ranges tiling a code block."""
    return sorted((e.offset, e.index) for e in t.entries
                  if e.block == block_idx)


def _sliced_entry(t: Tpu, entry: int) -> Tuple[Optional[Block], int]:
    """One entry's bounded slice plus its literal-prefix length.

    The slice runs from the entry offset to the next entry
    start (or block end); entries tile their block, so a
    body never sees another's code. Relocs rebase to the
    slice; a reloc straddling the end declines the slice.
    The literal length is the prefix before a lone entry
    (string literals precede code); shared blocks report 0.
    """
    e = t.entries[entry]
    if e.block is None:
        return None, 0
    b = t.blocks[e.block]
    if e.offset > len(b.code):
        return None, len(b.code)
    starts = _entry_ranges(t, e.block)
    at = [s for s, _ in starts].index(e.offset)
    end = starts[at + 1][0] if at + 1 < len(starts) else len(b.code)
    relocs = []
    for r in b.relocs:
        width = 4 if r.ref == "pointer" else 2
        if r.offset < e.offset or r.offset + width > end:
            if e.offset <= r.offset < end:
                return None, 0
            continue
        relocs.append(Reloc(r.unit_num, r.rtype, r.rblock, r.roffset,
                            r.offset - e.offset))
    litlen = e.offset if len(starts) == 1 else 0
    return (Block(b.index, end - e.offset, b.code[e.offset:end],
                  relocs, b.owner), litlen)


def _sliced_block(t: Tpu, p: ProcSym) -> Tuple[Optional[Block], int]:
    """Bounded slice for a proc's entry (see _sliced_entry)."""
    return _sliced_entry(t, p.entry)


def _called_entries(t: Tpu, sb: Block, base: int,
                    block_idx: int) -> Set[int]:
    """Own entries a slice transfers to (reloc-backed or shared-block)."""
    out: Set[int] = set()
    es = ENTRY_SIZE[t.version]
    for r in sb.relocs:
        if r.target == "code" and r.roffset == 0 \
                and r.unit_num == t.self_unit_num \
                and r.ref in ("relative", "pointer"):
            out.add(r.rblock // es)
    at = _reloc_at(sb)
    starts = _entry_ranges(t, block_idx)
    end = len(t.blocks[block_idx].code)
    for i in _block_insns(t, sb):
        if not ((i.id == X86_INS_CALL and not _has_pfx(i.raw, b"\xf2")) or (i.id == X86_INS_JMP and not _has_pfx(i.raw, b"\xf2"))) \
                or at.get(i.addr + 1) is not None \
                or i.branch_target is None:
            continue
        target = _signed_target(i.branch_target, base)
        if target is None:
            continue
        absolute = target + base
        if absolute < 0 or absolute >= end:
            continue
        owner = None
        for start, entry in starts:
            if start > absolute:
                break
            owner = entry
        if owner is not None:
            out.add(owner)
    return out


def _partition(t: Tpu, uname: str, by_entry: Dict[int, ProcSym],
               standins: Dict[int, str]) -> Set[int]:
    """OBJ-linked entries by provenance (universal rule), else raise.

    External procs (bit 0x08, probe P-EXT) and impl-only
    entries in shared blocks link their bodies from $L;
    everything else decompiles to source. A non-external
    body sharing a block violates the 1-block-per-body rule
    (probes EQ2B/X1); init sharing a block is likewise
    impossible. Both decline the unit loudly.
    """
    if t.version != "7.0":
        return set()
    multi = {b.index for b in t.blocks
             if len({e.offset for e in t.entries
                     if e.block == b.index}) > 1}
    for e in t.entries:
        if e.block not in multi:
            continue
        proc = by_entry.get(e.index)
        if proc is not None and not proc.external:
            raise ValueError(
                f"unit {uname}: entry {e.index} ({proc.name}) "
                "is not external but shares a block")
    if t.entries and t.entries[0].block in multi:
        raise ValueError(f"unit {uname}: init shares a block")
    out = {p.entry for p in t.procs
           if p.external and t.block_of(p) is not None}
    return out | {e.index for e in t.entries
                  if e.index in standins and e.block in multi}


def _proc_is_function(t: Tpu, data: bytes, entry: int) -> bool:
    """Whether an entry's proc record carries a result (function).

    The result word sits beside the params, so bare-sig
    functions (FSearch, GetEnv) still read True while the
    signature itself declines.
    """
    if t.version != "7.0":
        return False
    proc = t.proc_by_entry().get(entry)
    if proc is None:
        return False
    if proc.sig is not None:
        return bool(proc.sig.result_tag)
    for _off, typ, _name, info in _hash_objects(
            data, t.hdr["full_hash"] or t.hdr["hashtable"]):
        if typ != PROC_ID[t.version]:
            continue
        entry_ofs = _r16(data, info + 2) if t.version == "7.0" \
            else _r16(data, info + 1)
        if entry_ofs // ENTRY_SIZE[t.version] == entry:
            return _r16(data, info + 18) != 0
    return False


def _looks_framed(code: bytes) -> bool:
    """Framed Pascal shape (push bp/mov bp,sp head, framed tail)."""
    return code[:3] == b"\x55\x89\xe5" and code[-2:] in (
        b"\x5d\xc3", b"\x5d\xcb", b"\xc9\xc3", b"\xc9\xcb")


def _slice_gplus(sb: Block, t: Tpu) -> bool:
    """286 frame inside one body (enter head, leave tail)."""
    ins = _block_insns(t, sb)
    if not ins:
        return False
    if ins[0].id == X86_INS_ENTER:
        return True
    return len(ins) >= 2 and ins[-2].text == "leave" \
        and _is_ret(ins[-1])


def _var_type_text(size: int, kind: str) -> str:
    """True-typed declaration for a TPU variable group.

    Predefined kinds spell as-is; 256-byte slots spell `string`
    (open string, 256 bytes like string[255]); anything else
    falls back to a byte array.
    """
    if kind in ("ShortInt", "Byte", "Char", "Boolean", "Word",
                "Integer", "LongInt", "Real", "Pointer", "file", "Text"):
        return kind
    if size == 256:
        return "string"
    return f"array[0..{size - 1}] of Byte"


def _param_groups(params: List[ProcParam],
                  names: Optional[List[str]] = None) -> List[str]:
    """`var P1: T` groups with conventional P1..Pn param names."""
    if names is not None:
        assert len(names) == len(params), (len(names), len(params))
    groups: List[str] = []
    run: List[str] = []
    key = None
    counter = 0

    def flush() -> None:
        if run:
            passing, kind = key
            head = "var " if passing == "var" else (
                "const " if passing == "const" else "")
            if kind:
                groups.append(f"{head}{', '.join(run)}: {kind}")
            else:
                groups.append(f"{head}{', '.join(run)}")

    for param in params:
        counter += 1
        now = (param.passing, param.kind)
        if now != key:
            flush()
            key, run = now, []
        run.append(names[counter - 1] if names is not None
                   else f"P{counter}")
    flush()
    return groups


def _signature_text(name: str, sig: ProcSig, is_function: bool,
                    names: Optional[List[str]] = None) -> str:
    """Interface declaration with conventional P1..Pn param names.

    Consecutive same-(passing, kind) params group (grouping is
    checksum-free (probe GR/SP)); names are placeholders ($D-
    keeps none - only their lengths steer the checksum, which
    the rebuild tunes through `names`).
    """
    groups = _param_groups(sig.params, names)
    head = "function" if is_function else "procedure"
    decl = f"{head} {name}"
    if groups:
        decl += f"({'; '.join(groups)})"
    if is_function:
        decl += f": {sig.result_kind}"
    return decl + ";"


def _grouped(spells: List[Tuple[str, str]]) -> List[str]:
    """`A, B: T` groups for consecutive same-spell fields."""
    out, run, key = [], [], None

    def flush() -> None:
        if run:
            out.append(f"{', '.join(run)}: {key}")

    for name, spell in spells:
        if spell != key:
            flush()
            key, run = spell, []
        run.append(name)
    flush()
    return out


def _const_value_text(t: Tpu, c: ConstVarSym) -> str:
    """Source spelling for a typed const's stored value."""
    if c.kind == "Char":
        return f"#{c.value}"
    if c.kind == "Boolean":
        return ("False", "True")[c.value]
    if c.kind == "Pointer":
        return "nil"
    if c.kind.startswith("array["):
        blob = t.const_blocks[c.block].data
        return "(%s)" % ",".join(
            str(b) for b in blob[c.offset:c.offset + c.size])
    return str(c.value)


def _type_decl_lines(ty: TypeSym) -> List[str]:
    """Source lines for one parsed type (records group fields)."""
    if ty.kind == "string":
        return [f"  {ty.name} = string[{ty.maxlen}];"]
    if ty.kind == "array":
        return [f"  {ty.name} = array[{ty.low}..{ty.high}] "
                f"of {ty.elem};"]
    if ty.kind == "pointer":
        return [f"  {ty.name} = ^{ty.target};"]
    if ty.kind == "proc":
        assert ty.sig is not None
        groups = _param_groups(ty.sig.params)
        head = "function" if ty.sig.result_kind else "procedure"
        decl = f"  {ty.name} = {head}"
        if groups:
            decl += f"({'; '.join(groups)})"
        if ty.sig.result_kind:
            decl += f": {ty.sig.result_kind}"
        return [decl + ";"]
    lines = [f"  {ty.name} = record"]
    if not ty.arms:
        for g in _grouped([(f.name, f.spell) for f in ty.fields]):
            lines.append(f"    {g};")
        lines.append("  end;")
        return lines
    for g in _grouped([(f.name, f.spell) for f in ty.fixed]):
        lines.append(f"    {g};")
    lines.append("    case Integer of")
    for i, arm in enumerate(ty.arms):
        inner = "; ".join(
            _grouped([(f.name, f.spell) for f in arm]))
        lines.append(f"      {i}: ({inner});")
    lines.append("  end;")
    return lines


def _file_records(data: bytes, hdr: Dict[str, int]) -> List[Tuple[int, str, Optional[datetime.datetime]]]:
    if _enabled():
        return _rust.file_records(data, hdr)
    return _file_records_py(data, hdr)


def _file_records_py(data: bytes, hdr: Dict[str, int]) -> List[Tuple[int, str, Optional[datetime.datetime]]]:
    """(kind, name, mtime) file records of the src_name section.

    Each record is a kind byte, two header bytes, the DOS
    time/date TPC read off the file (zero when unstamped),
    and a Pascal-string name. Kind 0x04 is the compiled
    source, 0x05 a $L object (probe PEXT); anything else
    ($I includes) parses structurally but carries no
    rebuild rule. Malformed sections decline to [].
    """
    base, end = hdr["src_name"], hdr["line_count"]
    raw = data[base:end]
    out: List[Tuple[int, str, Optional[datetime.datetime]]] = []
    pos = 0
    while pos < len(raw):
        if pos + 8 > len(raw):
            return []
        kind = raw[pos]
        time_w, date_w = struct.unpack("<HH", raw[pos + 3:pos + 7])
        ln = raw[pos + 7]
        if pos + 8 + ln > len(raw):
            return []
        try:
            name = raw[pos + 8:pos + 8 + ln].decode("ascii")
        except UnicodeDecodeError:
            return []
        moment: Optional[datetime.datetime] = None
        if time_w or date_w:
            sec, minute, hour = (time_w & 31) * 2, (time_w >> 5) & 63, \
                time_w >> 11
            day, mon, year = date_w & 31, (date_w >> 5) & 15, \
                (date_w >> 9) + 1980
            try:
                moment = datetime.datetime(year, mon, day, hour, minute, sec)
            except ValueError:
                return []
        out.append((kind, name, moment))
        pos += 8 + ln
    return out


def _file_record_time(data: bytes, hdr: Dict[str, int],
                      unit: Optional[str]) -> Optional[datetime.datetime]:
    if _enabled():
        return _rust.file_record_time(data, hdr, unit)
    return _file_record_time_py(data, hdr, unit)


def _file_record_time_py(data: bytes, hdr: Dict[str, int],
                         unit: Optional[str]) -> Optional[datetime.datetime]:
    """Recorded source mtime, else None.

    The src_name section carries one file record per input:
    the compiled source (kind 0x04, stamped) plus a record
    per $L object (kind 0x05, unstamped). TPC restamps the
    source record from the source mtime on every build
    (touch-proven), so reproducing the TPU byte-perfect
    means touching the source to this moment first.
    """
    if not unit:
        return None
    want = f"{unit.upper()}.PAS"
    for kind, name, moment in _file_records(data, hdr):
        if kind == 0x04 and name.upper() == want:
            return moment
    return None


def _sibling_tpus(path: str) -> Tuple[Dict[str, Tpu], List[Tuple[str, str]]]:
    """Parsed sibling TPUs next to path, plus skipped files.

    Every *.TPU in the input's directory is parsed (sorted,
    first unit name wins); the input itself and anything
    unparseable are skipped with a reason each. Callers warn;
    the engine tolerates whatever stays missing.
    """
    sibs: Dict[str, Tpu] = {}
    skipped: List[Tuple[str, str]] = []
    try:
        here = os.path.dirname(os.path.abspath(path))
        names = sorted(os.listdir(here))
    except OSError:
        return sibs, skipped
    own = os.path.abspath(path)
    for fn in names:
        if not fn.lower().endswith(".tpu"):
            continue
        full = os.path.join(here, fn)
        if os.path.abspath(full) == own:
            continue
        try:
            with open(full, "rb") as fh:
                sib = parse_tpu(fh.read())
        except Exception as err:
            skipped.append((fn, str(err)))
            continue
        key = (sib.name or "").lower()
        if not key or key in sibs:
            continue
        sibs[key] = sib
    return sibs, skipped


def verify_unit_rebuild(data: bytes, path: str, text: str,
                        progress: Optional[Callable[[str], None]] = None,
                        objects: Optional[Dict[str, bytes]] = None,
                        ) -> Tuple[Optional[bytes], Optional[str],
                                   Optional[str]]:
    """Fresh TPU bytes for decompiled text, else the reason it stayed unverified.

    Returns (fresh, version, note): fresh is the rebuilt TPU when
    TPC produced one (the caller compares it against the input),
    version the toolchain used, note why a None fresh came back.
    The declared unit compiles against its stock TPL plus the
    input directory's sibling TPUs, shipped precompiled so only
    the target's own text is judged; `objects` stages synthesized
    $L companions the same way; the source mtime pins the
    input's recorded build stamp, so an exact text match compares
    byte-equal. The unit's own detected build verifies first (see
    ledger.link_ledger_with_image); 5.5 never falls back across
    the format break.
    """
    if (_enabled() and hasattr(_rust, "verify_unit_rebuild")
            and type(path) is str and type(data) is bytes and type(text) is str):
        return _rust.verify_unit_rebuild(data, path, text, progress, objects)
    return _verify_unit_rebuild_py(data, path, text, progress, objects)


def _verify_unit_rebuild_py(data, path, text, progress=None, objects=None):
    from . import emu
    try:
        t = parse_tpu(data)
    except Exception as err:
        return None, None, f"input TPU does not parse ({err})"
    if t.version == "5.5":
        candidates = ["5.5"]
    else:
        candidates = list(dict.fromkeys([t.version, "7.01", "7.0"]))
    version = next((v for v in candidates
                    if emu.compiler_dir(v) is not None), None)
    if version is None or emu.dosbox_cmd() is None:
        return None, None, "no Turbo Pascal toolchain or DOSBox-X"
    name = t.name or os.path.splitext(os.path.basename(path))[0]
    if is_system_unit(name):
        build_name, build_src = SYSTEM_UNIT_ALIAS, alias_system_header(text)
    else:
        build_name, build_src = name, text
    units: Dict[str, bytes] = {}
    try:
        here = os.path.dirname(os.path.abspath(path))
        names = sorted(os.listdir(here))
    except OSError:
        names = []
    own = os.path.abspath(path)
    for fn in names:
        if not fn.lower().endswith(".tpu"):
            continue
        full = os.path.join(here, fn)
        if os.path.abspath(full) == own:
            continue
        try:
            with open(full, "rb") as fh:
                blob = fh.read()
            parse_tpu(blob)
        except Exception:
            continue
        units[os.path.splitext(fn)[0].upper() + ".TPU"] = blob
    mtimes = {build_name: t.build_time} \
        if t.build_time is not None else None
    if progress is not None:
        progress(f"verify: rebuilding {name} (TPC {version})")
    try:
        out = emu.compile_all(version, {build_name: build_src},
                                 extra_units=units, mtimes=mtimes,
                                 objects=objects)
    except FileNotFoundError:
        return None, None, "no Turbo Pascal toolchain or DOSBox-X"
    fresh = out.get(build_name + ".TPU")
    if fresh is None:
        return None, version, "rebuilt source does not compile"
    if is_system_unit(name):
        return None, version, ("System is a reserved unit name "
                               "(compile-checked as Systex, "
                               "no byte-compare)")
    return fresh, version, None




def _standin_name(entry: int, taken: Set[str]) -> str:
    base = f"P{entry}"
    name, k = base, 2
    while name.lower() in taken:
        name, k = f"{base}_{k}", k + 1
    taken.add(name.lower())
    return name


# NOTE: _standins stays Python: the twin loses to the getattr tax
# (bench tpu-standins, info only). It routes when its callers port.
def _standins(t: Tpu) -> Dict[int, str]:
    """P{entry} names for impl-only entries with code."""
    by_entry = t.proc_by_entry()
    taken = {p.name.lower() for p in t.procs} \
        | {v.name.lower() for v in t.vars} \
        | {c.name.lower() for c in t.const_syms}
    out: Dict[int, str] = {}
    for e in t.entries:
        if e.index == 0 or e.index in by_entry or e.block is None:
            continue
        out[e.index] = _standin_name(e.index, taken)
    return out


def _stub_dangling_standins(t: Tpu, out: List[str],
                            standins: Dict[int, str], at: int) -> None:
    """Insert asm bodies for referenced but undeclared standins.

    The renderer names standin call targets unconditionally, but
    nothing declares them when the $L path declines (System's
    proc-less blocks): the emission then dangles. Fires only where
    the output would otherwise not compile, so units whose
    references all resolve keep byte-identical text. Bodies carve
    the entry's byte range (to the next entry in its block, else
    block end) as db lines; fixups inside show raw. Near model:
    every observed standin target is a near call/jmp.
    """
    if not standins:
        return
    text = "\n".join(out)
    code = re.sub(r"\{.*?\}", "", text, flags=re.S)
    code = re.sub(r"\(\*.*?\*\)", "", code, flags=re.S)
    code = re.sub(r"'(?:''|[^'])*'", "", code)
    missing = [e for e, nm in sorted(standins.items())
               if re.search(r"\b%s\b" % re.escape(nm), code)
               and not re.search(r"(?im)^(procedure|function)\s+%s\b"
                                 % re.escape(nm), code)]
    if not missing:
        return
    by_block: Dict[int, list] = {}
    for e in t.entries:
        if e.block is not None:
            by_block.setdefault(e.block, []).append(e.offset)
    for offs in by_block.values():
        offs.sort()
    by_index = {e.index: e for e in t.entries}
    stub: List[str] = []
    for entry in missing:
        ent = by_index[entry]
        block = t.blocks[ent.block]
        offs = by_block[ent.block]
        start = ent.offset
        following = [o for o in offs if o > start]
        end = min(following) if following else len(block.code)
        raw = bytes(block.code[start:end])
        nfix = sum(1 for r in block.relocs
                   if start <= r.offset < end)
        stub.append(f"{{ standin entry {entry}: {len(raw)} bytes, "
                    f"{nfix} fixups shown raw }}")
        stub.append(f"procedure {standins[entry]}; assembler;")
        stub.append("asm")
        if raw:
            line = "  db"
            for b in raw:
                addition = (" " if line.endswith("db") else ", ") \
                    + "$%02X" % b
                if len(line) + len(addition) > 78:
                    stub.append(line)
                    line = "  db $%02X" % b
                else:
                    line += addition
            stub.append(line)
        else:
            stub.append("  ret  { empty entry range }")
        stub.append("end;")
    out[at:at] = stub


# NOTE: _var_name_at stays Python: sub-microsecond body, the twin
# loses to FFI (bench tpu-varat, info only).
def _var_name_at(t: Tpu, rblock: int, roffset: int) -> Optional[Tuple[str, int]]:
    """(name, delta) own var covering a var reloc, else None."""
    idx = rblock // 8
    for v in t.vars:
        if v.block == idx and v.offset <= roffset < v.offset + v.size:
            return v.name, roffset - v.offset
    return None


# NOTE: _const_name_at stays Python: sub-microsecond body, the twin
# loses to FFI (bench tpu-constat, info only).
def _const_name_at(consts: list, roffset: int) -> Optional[Tuple[str, int]]:
    """(name, delta) const covering a ds_const reloc, else None."""
    best = None
    for c in consts:
        if c.offset <= roffset < c.offset + c.size and (
                best is None or c.offset > best[1]):
            best = (c.name, c.offset)
    if best is None:
        return None
    return best[0], roffset - best[1]


# NOTE: _sys_data_at stays Python: marginal/noisy parity on a tiny
# body (bench tpu-sysat, info only). It routes when callers port.
def _sys_data_at(sysrefs: SystemRefs, space: int,
                 roffset: int) -> Optional[Tuple[str, int]]:
    """(name, delta) System datum covering a data reloc, else None.

    Mid-symbol deltas ride on-disk (segment words of far
    pointers: OvrDebugPtr+2); EXTDEF absorption adds them
    back (probes FXVARNZ/FXTCNZ).
    """
    best = None
    for (sp, off), name in sysrefs.data_names.items():
        if sp == space and off <= roffset and (
                best is None or off > best[1]):
            best = (name, off)
    if best is None:
        return None
    return best[0], roffset - best[1]


@dataclass
class _ObjSpec:
    """One synthesized $L object: block bytes plus fixup plan."""

    filename: str
    block: int
    main_public: Tuple[str, int]
    extra_publics: Dict[str, int]
    segment_relocations: Dict[int, Optional[str]]
    offset_relocations: Dict[int, Optional[str]]
    relative_relocations: Dict[int, Optional[str]]
    data_size: int
    data_offsets: List[int]
    data_segments: List[int]
    fixup_order: List[int]
    built: Optional[bytes] = None


def _plan_external_objects(t: Tpu, data: bytes, sysrefs: SystemRefs,
                           standins: Dict[int, str]
                           ) -> Optional[List[_ObjSpec]]:
    """Per-block $L synthesis specs, else None (decline cleanly).

    Every reloc in an external block maps by the probe rules
    (tpufixup): own vars and typed consts by name (mid-symbol
    deltas ride on-disk), own DATA segment-relative per OBJ
    (each DATA-carrying OBJ absorbs its var block in $L
    order, empty ones included), System data via the
    toolchain's System unit, self literals verbatim, calls
    by entry name; fixups emit in TPU-reloc order
    (order-preserving, probe-proven).
    """
    externals = [p for p in t.procs
                 if p.code_type & 0x08 and t.block_of(p) is not None]
    if not externals:
        return None
    obj_blocks = sorted({t.block_of(p).index for p in externals}
                        | {b.index for b in t.blocks
                           if len({e.offset for e in t.entries
                                   if e.block == b.index}) > 1})
    obj_names = [name for kind, name, _ in _file_records(data, t.hdr)
                 if kind == 0x05]
    if len(obj_names) != len(obj_blocks):
        return None
    by_entry = t.proc_by_entry()
    specs = []
    es = ENTRY_SIZE["7.0"]
    sys_unit = next((o for o, n in t.units.items()
                     if n.lower() == "system"), None)
    membered_var = {v.block for v in t.vars}
    data_blocks = [i for i, vb in enumerate(t.var_blocks)
                   if not vb.in_interface and i not in membered_var]

    def _carries(blk_index: int) -> bool:
        return any(r.unit_num == t.self_unit_num and r.target == "var"
                   and r.rblock // 8 in data_blocks
                   for r in t.blocks[blk_index].relocs)

    carrying = [b for b in obj_blocks if _carries(b)]
    if len(carrying) != len(data_blocks):
        return None
    own_data = dict(zip(carrying, sorted(data_blocks)))
    consts_by_block: Dict[int, list] = {}
    for c in t.tconsts:
        consts_by_block.setdefault(c.block, []).append(c)
    for filename, blk_index in zip(obj_names, obj_blocks):
        block = t.blocks[blk_index]
        seg: Dict[int, Optional[str]] = {}
        off: Dict[int, Optional[str]] = {}
        rel: Dict[int, Optional[str]] = {}
        d_off: List[int] = []
        d_seg: List[int] = []
        pubs: Dict[str, int] = {}
        for e in t.entries:
            if e.block != blk_index:
                continue
            if e.index in by_entry:
                pubs[by_entry[e.index].name] = e.offset
            elif e.index in standins:
                pubs[standins[e.index]] = e.offset
            else:
                return None
        for r in block.relocs:
            disk = int.from_bytes(block.code[r.offset:r.offset + 2], "little") \
                if 0 <= r.offset + 2 <= len(block.code) else None
            if disk is None:
                return None
            if r.ref == "offset" and r.target == "var":
                if r.unit_num == t.self_unit_num \
                        and r.rblock // 8 in membered_var:
                    hit = _var_name_at(t, r.rblock, r.roffset)
                    if hit is None or disk != hit[1]:
                        return None
                    off[r.offset] = hit[0]
                elif r.unit_num == t.self_unit_num \
                        and own_data.get(blk_index) is not None \
                        and r.rblock // 8 == own_data[blk_index] \
                        and r.roffset < t.var_blocks[
                            own_data[blk_index]].size \
                        and disk == r.roffset:
                    d_off.append(r.offset)
                elif sys_unit is not None and r.unit_num == sys_unit \
                        and r.rblock == 0:
                    hit = _sys_data_at(sysrefs, 0, r.roffset)
                    if hit is None or disk != hit[1]:
                        return None
                    off[r.offset] = hit[0]
                else:
                    return None
            elif r.ref == "segment" and r.target == "var":
                if r.unit_num == t.self_unit_num \
                        and own_data.get(blk_index) is not None \
                        and r.rblock // 8 == own_data[blk_index] \
                        and r.roffset == 0 and disk == 0:
                    d_seg.append(r.offset)
                elif r.unit_num == t.self_unit_num \
                        and r.rblock // 8 in membered_var:
                    hit = _var_name_at(t, r.rblock, r.roffset)
                    if hit is None or disk != hit[1]:
                        return None
                    seg[r.offset] = hit[0]
                else:
                    return None
            elif r.ref == "offset" and r.target == "cs_const":
                if r.rblock != blk_index * 8 or disk != r.roffset:
                    return None
                off[r.offset] = None
            elif r.ref == "offset" and r.target == "ds_const":
                if r.unit_num == t.self_unit_num:
                    hit = _const_name_at(
                        consts_by_block.get(r.rblock // 8, []),
                        r.roffset)
                    if hit is None or disk != hit[1]:
                        return None
                    off[r.offset] = hit[0]
                else:
                    if sys_unit is None or r.unit_num != sys_unit \
                            or r.rblock != 0:
                        return None
                    hit = _sys_data_at(sysrefs, 1, r.roffset)
                    if hit is None or disk != hit[1]:
                        return None
                    off[r.offset] = hit[0]
            elif r.ref == "segment" and r.target == "ds_const":
                if r.unit_num != t.self_unit_num:
                    return None
                hit = _const_name_at(
                    consts_by_block.get(r.rblock // 8, []), r.roffset)
                if hit is None or disk != hit[1]:
                    return None
                seg[r.offset] = hit[0]
            elif r.ref == "relative" and r.target == "code" \
                    and r.roffset == 0:
                entry = r.rblock // es
                if r.unit_num == t.self_unit_num:
                    if entry in by_entry:
                        rel[r.offset] = by_entry[entry].name
                    elif entry in standins:
                        rel[r.offset] = standins[entry]
                    else:
                        return None
                else:
                    return None
            else:
                return None
        own_idx = own_data.get(blk_index)
        specs.append(_ObjSpec(filename, blk_index, ("", 0), dict(pubs),
                              seg, off, rel,
                              t.var_blocks[own_idx].size
                              if own_idx is not None else 0,
                              d_off, d_seg,
                              [r.offset for r in block.relocs]))
    # The OBJ's own-segment public is the lowest-offset entry;
    # every public is declared, so none leaks as 0x8 (probe PEXT).
    # Building here (not later) keeps plan and bytes inseparable:
    # a builder rejection declines the plan, never ships half.
    from .omf import make_binary_object
    for spec in specs:
        if not spec.extra_publics:
            return None
        first, at = min(spec.extra_publics.items(), key=lambda kv: kv[1])
        spec.main_public = (first, at)
        del spec.extra_publics[first]
        block = t.blocks[spec.block]
        try:
            spec.built = make_binary_object(
                bytes(block.code), first, public_offset=at,
                segment_relocations=spec.segment_relocations or None,
                extra_publics=spec.extra_publics or None,
                offset_relocations=spec.offset_relocations or None,
                relative_relocations=spec.relative_relocations or None,
                data_size=spec.data_size,
                data_offsets=spec.data_offsets,
                data_segments=spec.data_segments,
                fixup_order=spec.fixup_order)
        except ValueError:
            return None
    return specs


def unit_objects(data: bytes) -> Dict[str, bytes]:
    """Synthesized $L objects for external bodies, else {}.

    Pure committed-data planning (no toolchain, no emulator):
    parses, plans, and builds every object the reconstructed
    source $Ls. Empty when the unit holds no external bodies
    or any spec declines.
    """
    if _enabled() and hasattr(_rust, "unit_objects") and type(data) is bytes:
        return _rust.unit_objects(data)
    return _unit_objects_py(data)


def _unit_objects_py(data):
    try:
        t = parse_tpu(data)
    except (ValueError, struct.error):
        return {}
    if t.version != "7.0":
        return {}
    sysrefs = system_refs_for("7.0")
    if sysrefs is None:
        return {}
    standins = _standins(t)
    specs = _plan_external_objects(t, data, sysrefs, standins)
    if specs is None:
        return {}
    out = {}
    for spec in specs:
        if spec.built is None:
            return {}
        out[spec.filename] = spec.built
    return out


# TPC cannot compile a unit named System (reserved: it demands a
# SYSTEM.TPS file that was never shipped), so System rebuilds run
# under this alias. Same length as "System", so column spans in
# line tables are unaffected.
SYSTEM_UNIT_ALIAS = "Systex"

SYSTEM_UNIT_NOTE = ("{ NOTE: exceptional case - TPC cannot compile a unit "
                    "named System }\n"
                    "{ (reserved name); rebuild checks run against unit "
                    "Systex instead. }")


def is_system_unit(name: Optional[str]) -> bool:
    return (name or "").lower() == "system"


def alias_system_header(src: str) -> str:
    """Respell the `unit System;` header to the compilable alias."""
    out, n = re.subn(r"(?im)^(\s*unit\s+)system(\s*;)",
                     r"\1" + SYSTEM_UNIT_ALIAS + r"\2", src, count=1)
    assert n == 1, "System emission lacks its unit header"
    return out


def _unit_far_entries(t: Tpu, standins: Dict[int, str]) -> Dict[int, bool]:
    # Callee models: proc records carry far in bit 0 (probe
    # EQ2B); stand-ins read their tails (CB/CA far, C3/C2
    # near) or inherit far from a push-cs caller.
    far: Dict[int, bool] = {p.entry: bool(p.code_type & FAR_ENTRY)
                            for p in t.procs}
    if t.version == "7.0":
        pushcs: Set[int] = set()
        for b in t.blocks:
            at = _reloc_at(b)
            prev = None
            for i in _block_insns(t, b):
                r = at.get(i.addr + 1)
                if (i.id == X86_INS_CALL and not _has_pfx(i.raw, b"\xf2")) and r is not None \
                        and r.target == "code" and r.roffset == 0 \
                        and r.ref == "relative" \
                        and r.unit_num == t.self_unit_num \
                        and prev is not None and prev.text == "push cs" \
                        and prev.end == i.addr:
                    pushcs.add(r.rblock // ENTRY_SIZE[t.version])
                prev = i
        for entry in standins:
            sb, _ = _sliced_entry(t, entry)
            code = sb.code if sb is not None else b""
            if code[-1:] == b"\xcb" \
                    or code[-3:-2] == b"\xca" and len(code) >= 3:
                far[entry] = True
            elif code[-1:] == b"\xc3" \
                    or code[-3:-2] == b"\xc2" and len(code) >= 3:
                far[entry] = False
            else:
                far[entry] = entry in pushcs
    return far


def reconstruct_unit(data: bytes, name: str,
                     siblings: Optional[Dict[str, Tpu]] = None,
                     param_names: Optional[Dict[str, List[str]]] = None
                     ) -> str:
    t = parse_tpu(data)
    prof = PROFILES[t.version]
    uname = t.name or _ident(name)
    # No provenance header: every leading line shifts the
    # absolute $D+ line numbers the table below must hit.
    out: List[str] = []
    sysrefs = system_refs_for("7.0") if t.version == "7.0" else None
    by_entry = t.proc_by_entry()
    standins = _standins(t)
    names = {p.entry: p.name for p in t.procs}
    names.update(standins)
    far = _unit_far_entries(t, standins)
    # Provenance partition (universal): external procs and
    # impl-only entries in shared blocks link from $L, so
    # their blocks synthesize back to objects; Pascal and
    # assembler bodies decompile below. A synthesis decline
    # parks the OBJ bodies as externals without $L (link
    # fails loud).
    specs = None
    obj_entries = _partition(t, uname, by_entry, standins)
    has_externals = t.version == "7.0" and any(
        p.external and t.block_of(p) is not None for p in t.procs)
    if t.version == "7.0" and sysrefs is not None and has_externals:
        specs = _plan_external_objects(t, data, sysrefs, standins)
    rendered = []
    saw_check = saw_frame = saw_gplus = False
    lifted_entries: Set[int] = set()
    # Bodies appear in code order (= source order); entry
    # numbers follow declaration order, not layout.
    bodies = [(t.entries[p.entry].block, t.entries[p.entry].offset,
               p.entry, p.name, True) for p in t.procs
              if t.block_of(p) is not None]
    bodies += [(t.entries[e].block, t.entries[e].offset, e,
                standins[e], False) for e in standins]
    bodies.sort()
    for blk, off, entry, bname, is_proc in bodies:
        if entry in obj_entries:
            continue
        sb, litlen = _sliced_entry(t, entry)
        if sb is None:
            continue
        starts = _entry_ranges(t, blk)
        ctx = _SliceCtx(entry, off, len(t.blocks[blk].code), starts,
                        names, far, sysrefs)
        lifted = None
        if t.version == "7.0" and sysrefs is not None \
                and not (is_proc and _proc_is_function(t, data, entry)):
            res = _pascal_sequence(t, sb.code, sb.relocs, names,
                                   sysrefs, False)
            if res is not None:
                lifted, had_check = res
                lifted_entries.add(entry)
                saw_frame = True
                saw_check |= had_check
                saw_gplus |= _slice_gplus(sb, t)
        if lifted is not None:
            rendered.append((entry, bname, is_proc, lifted, None,
                             True, litlen))
            continue
        if is_proc:
            frame = not (t.version == "7.0"
                         and by_entry[entry].assembler)
        else:
            frame = _looks_framed(sb.code)
        items, hf, hc = body_items(t, sb, frame, ctx)
        if not is_proc and frame and not hf:
            items, hf, hc = body_items(t, sb, False, ctx)
        saw_frame |= hf
        saw_check |= hc
        saw_gplus |= _slice_gplus(sb, t) if hf else False
        rendered.append((entry, bname, is_proc, None, items, hf,
                         litlen))
    init = t.init_block()
    # Units without 286-frame evidence render 286-only encodings
    # as db: under {$G-} they are definitionally misdecoded data.
    # The gate only skips the fallback, never changes text that
    # compiles today.
    gplus_blocks = [b for b in (t.block_of(p) for p in t.procs) if b]
    if init is not None:
        gplus_blocks.append(init)
    allow_286 = any(_block_shows_gplus(t, b) for b in gplus_blocks)
    init_items = None
    init_lifted: Optional[List[str]] = None
    init_litlen = 0
    if init is not None:
        sib, init_litlen = _sliced_entry(t, 0)
        if sib is None:
            e0 = t.entries[0]
            relocs = [Reloc(r.unit_num, r.rtype, r.rblock, r.roffset,
                            r.offset - e0.offset)
                      for r in init.relocs if r.offset >= e0.offset]
            sib = Block(init.index, len(init.code) - e0.offset,
                        init.code[e0.offset:], relocs, init.owner)
            init_litlen = e0.offset
        if t.version == "7.0" and sysrefs is not None:
            res = _pascal_sequence(t, sib.code, sib.relocs, names,
                                   sysrefs, True)
            if res is not None:
                init_lifted, had_check = res
                lifted_entries.add(0)
                saw_frame = True
                saw_check |= had_check
                saw_gplus |= _slice_gplus(sib, t)
        if init_lifted is None:
            e0 = t.entries[0]
            ctx0 = _SliceCtx(0, e0.offset, len(init.code),
                             _entry_ranges(t, e0.block), names, far,
                             sysrefs)
            init_items, hf, hc = body_items(t, sib, True, ctx0)
            saw_frame |= hf
            saw_check |= hc
            saw_gplus |= _slice_gplus(sib, t) if hf else False
    # $I- follows lifted bodies only (Pascal I/O codegen
    # observes it; BASM is explicit either way).
    syscalls = iocheck = False
    if sysrefs is not None and t.version == "7.0":
        sys_unit = next((o for o, n in t.units.items()
                         if n.lower() == "system"), None)
        es = ENTRY_SIZE["7.0"]
        for entry in lifted_entries:
            sb, _ = _sliced_entry(t, entry)
            if sb is None:
                continue
            for r in sb.relocs:
                if r.ref != "pointer" or r.target != "code" \
                        or sys_unit is None \
                        or r.unit_num != sys_unit:
                    continue
                syscalls = True
                if sysrefs.iocheck is not None \
                        and r.rblock // es == sysrefs.iocheck:
                    iocheck = True
    i_minus = syscalls and not iocheck
    from .tpulines import decode_tables, tables_by_name
    try:
        _total, _recs = decode_tables(t, data)
        tables = tables_by_name(data, _recs)
    except ValueError:
        tables = None
    engine_result = None
    if t.version == "7.0" and (init is None or not rendered) \
            and not has_externals:
        from .tpu_engine import engine_implementation
        try:
            engine_result = engine_implementation(t, siblings,
                                                  line_tables=tables)
        except Exception:
            engine_result = None
    def _pad(lines: List[str]) -> List[str]:
        if t.source_lines is not None and len(lines) < t.source_lines:
            # Recorded source line count: blanks ahead of the
            # final end. land it on its recorded line. Leading
            # blanks would shift every absolute $D+ line number
            # instead; longer output stays (shrinking needs the
            # original layout, not just its count).
            need = t.source_lines - len(lines)
            return lines[:-1] + [""] * need + lines[-1:]
        return lines
    if not t.debug_info:
        out.append("{$D-}")
    if t.overlay:
        out.append("{$O+}")
    needs_packed = False
    for ty in t.types:
        if ty.kind != "record":
            continue
        prev_end = 0
        for f in ty.fields:
            if f.size >= 2 and f.offset % 2 and prev_end == f.offset:
                needs_packed = True
            prev_end = f.offset + f.size
    if needs_packed:
        out.append("{$A-}")
    if engine_result is not None:
        # The engine carries its own header directives and
        # transitions; the asm-path facts below stay out so
        # directives never duplicate.
        out.extend(engine_result[0])
    # 286 codegen is a recovered fact of the unit's own frames
    # (`enter` heads / `leave` tails in frame positions, probes/
    # py/gplusframe_probe.py): without the directive TPC
    # regenerates {$G-} frames instead. Frame positions only -
    # a hand-written `leave` inside an asm body proves nothing,
    # so only Pascal-form (lifted or stripped-frame) slices count.
    if engine_result is None:
        if t.version == "7.0":
            if saw_gplus:
                out.append("{$G+}")
            if i_minus and saw_frame and not saw_check:
                out.append("{$I-,S-}")
            elif saw_frame and not saw_check:
                out.append("{$S-}")
            elif i_minus:
                out.append("{$I-}")
        else:
            framed = [b for b in (t.block_of(p) for p in t.procs)
                      if b]
            if init is not None:
                framed.append(init)
            if any(_block_shows_gplus(t, b) for b in framed):
                out.append("{$G+}")
            if saw_frame and not saw_check:
                out.append("{$S-}")
        if t.version == "5.5" and any(not hf for *_, hf, _ in rendered):
            out.append("{ WARNING: frameless routine in a TP 5.5 unit: no `assembler` keyword, output is approximate }")
    out += [f"unit {uname};", "interface"]
    if t.version == "7.0":
        used = _stored_uses(data, t)
    else:
        used = [nm for _, nm in sorted(t.units.items())
                if nm.lower() not in (uname.lower(), "system")]
    if used:
        out.append(f"uses {', '.join(used)};")
    iface_consts = [c for c in t.const_syms if c.in_interface]
    iface_typed = [c for c in t.tconsts if c.in_interface]
    if iface_consts or iface_typed:
        out.append("const")
        for c in sorted(iface_consts + iface_typed,
                        key=lambda x: x.rec_off):
            if isinstance(c, ConstSym):
                out.append(f"  {c.name} = {c.value};")
            else:
                out.append(f"  {c.name}: {c.kind} = "
                           f"{_const_value_text(t, c)};")
    if t.types:
        out.append("type")
        for ty in sorted(t.types, key=lambda x: x.rec_off):
            out.extend(_type_decl_lines(ty))
    by_block: Dict[int, List[VarSym]] = {}
    for v in t.vars:
        by_block.setdefault(v.block, []).append(v)
    compact = tables is not None
    for idx, vb in enumerate(t.var_blocks):
        if not vb.in_interface:
            continue
        members = sorted(by_block.get(idx, []), key=lambda v: v.offset)
        if has_externals:
            mixed = _mixed_var_lines(members)
            if mixed is not None:
                out.extend(["var"] + mixed)
                continue
        out.extend(_var_block_decl(idx, vb, members, compact))
    for p in t.procs:
        if not p.in_interface or t.block_of(p) is None:
            continue
        if p.sig is not None and (p.sig.params or p.sig.result_tag):
            spells = param_names.get(p.name) if param_names else None
            out.append(_signature_text(
                p.name, p.sig, bool(p.sig.result_tag), spells))
        else:
            out.append(f"procedure {p.name};")
    parsed_types = {ty.rec_off for ty in t.types}
    n_skipped = sum(1 for off, typ, _, _ in _hash_objects(
        data, t.hdr["full_hash"] or t.hdr["hashtable"])
        if typ not in (0x4F, 0x51, 0x52, 0x53)
        and not (typ == 0x50 and off in parsed_types))
    if n_skipped:
        out.append(f"{{ {n_skipped} symbol record(s) unrecovered }}")
    out.append("implementation")
    if has_externals:
        if specs is not None:
            for spec in specs:
                out.append(f"{{$L {spec.filename}}}")
        else:
            out.append("{ OBJ synthesis declined for external "
                       "bodies below; link fails without $L }")
        for entry in sorted(e for e in obj_entries
                            if e in standins):
            out.append(f"procedure {standins[entry]}; external;")
        for p in t.procs:
            if p.entry not in obj_entries:
                continue
            kind = "function" \
                if p.sig is not None and p.sig.result_tag \
                else "procedure"
            out.append(f"{kind} {p.name}; external;")
    for idx, vb in enumerate(t.var_blocks):
        if vb.in_interface or vb.size == 0:
            continue
        members = sorted(by_block.get(idx, []), key=lambda v: v.offset)
        if not members and has_externals and vb.size:
            out.append(f"{{ impl var block {idx} ({vb.size} bytes) "
                       "imported from $L DATA }")
            continue
        if has_externals:
            mixed = _mixed_var_lines(members)
            if mixed is not None:
                out.extend(["var"] + mixed)
                continue
        out.extend(_var_block_decl(idx, vb, members, compact))
    impl_consts = [c for c in t.const_syms if not c.in_interface]
    impl_typed = [c for c in t.tconsts if not c.in_interface]
    covered = {c.block for c in t.tconsts}
    arrays = [c for i, c in enumerate(t.const_blocks)
              if i not in covered]
    # A 0-byte block has no representable declaration (TPC rejects
    # `array[0..-1]`); note it as a floating comment instead of
    # emitting an uncompilable decl or an empty const section.
    empties = [c for c in arrays if not c.size]
    arrays = [c for c in arrays if c.size]
    if impl_consts or impl_typed or arrays:
        out.append("const")
        for c in sorted(impl_consts + impl_typed,
                        key=lambda x: x.rec_off):
            if isinstance(c, ConstSym):
                out.append(f"  {c.name} = {c.value};")
            else:
                out.append(f"  {c.name}: {c.kind} = "
                           f"{_const_value_text(t, c)};")
        out += [f"  {c.name}: array[0..{c.size - 1}] of byte = ({','.join(str(b) for b in c.data)});"
                for c in arrays]
    out += [f"{{ {c.name}: empty const block (0 bytes) }}"
            for c in empties]
    fwd = [p for p in t.procs
           if not p.in_interface and t.block_of(p)
           and p.entry not in obj_entries]
    if tables is not None:
        # On the table path every line counts: routines no
        # earlier body calls need no forward (the original
        # carries none either); anything doubtful keeps its.
        c_of = {name: rec.c for name, rec in tables.items()}
        fwd = [p for p in fwd if _needs_forward(t, p, c_of)]
    # Routines only visible in the implementation get a forward declaration so order never matters.
    for p in fwd:
        out.append(f"procedure {p.name}; forward;")
    stub_at = len(out)
    if engine_result is not None:
        # Init-less 7.0 units lift through the row engine over a
        # forged in-memory link; anything unresolved keeps asm.
        # Init-only units (no procs) take the same path: the
        # stub calls the init entry and rows lift the section.
        if tables:
            first_c = min(rec.c for rec in tables.values())
            prefix = next((k for k, ln in enumerate(engine_result[1])
                           if ln.startswith("procedure ")
                           and "forward" not in ln
                           or ln.startswith("function ")
                           and "forward" not in ln), None)
            if prefix is not None:
                short = first_c - (len(out) + prefix + 1)
                if short > 0 and "implementation" in out:
                    at = out.index("implementation")
                    out[at:at] = [""] * short
        out.extend(engine_result[1])
        return "\n".join(_pad(out)) + "\n"
    pos = {entry: k for k, (entry, *_rest) in enumerate(rendered)}
    called_after: Set[int] = set()
    for entry, _bname, _is_proc, _lifted, _items, _hf, _litlen in rendered:
        sb, _ = _sliced_entry(t, entry)
        if sb is None:
            continue
        for callee in _called_entries(t, sb, t.entries[entry].offset,
                                     t.entries[entry].block):
            if callee in pos and pos[callee] > pos[entry] \
                    and callee in standins:
                called_after.add(callee)
    for entry in sorted(called_after):
        out.append(f"procedure {standins[entry]}; forward;")
    for entry, bname, is_proc, lifted, items, hf, litlen in rendered:
        out.append("")
        proc = by_entry.get(entry)
        note = f"{{ entry {entry}" \
            + (f", {proc.num_args} argument(s) NOT recovered"
               if proc is not None and proc.num_args else "") \
            + (f", {litlen} literal byte(s) before code" if litlen
               else "") + " }"
        out.append(note)
        if litlen:
            out.append(f"{{ string literals ({litlen} bytes) need Pascal conversion; "
                      "verbatim bytes need a TPU-aware row (future work) }")
        model = ""
        if not is_proc or (proc is not None and not proc.in_interface):
            if far.get(entry, False):
                model = " far;"
        if is_proc and proc is not None and proc.sig is not None \
                and (proc.sig.params or proc.sig.result_tag):
            spells = param_names.get(bname) if param_names else None
            header = _signature_text(bname, proc.sig,
                                     bool(proc.sig.result_tag), spells)
        else:
            header = f"procedure {bname};"
        if lifted is not None:
            out.append(f"{header}{model}")
            out.append("begin")
            out += [f"  {line}" for line in lifted]
            out.append("end;")
        elif hf or t.version == "5.5":
            out.append(f"{header}{model}")
            out.append("begin")
            out += _render_items(t, items, prof.dialect, "  ",
                                 allow_286)
            out.append("end;")
        else:
            out.append(f"{header}{model} assembler;")
            out += _render_items(t, items, "asm", "", allow_286) \
                or ["asm", "end;"]
    out.append("")
    if init_lifted is not None:
        out.append("begin")
        out += [f"  {line}" for line in init_lifted]
    elif init_items:
        out.append("begin")
        if init_litlen:
            out.append(f"  {{ {init_litlen} literal byte(s) before init code }}")
        out += _render_items(t, init_items, prof.dialect, "  ",
                             allow_286)
    out.append("end.")
    _stub_dangling_standins(t, out, standins, stub_at)
    text = "\n".join(_pad(out)) + "\n"
    if is_system_unit(t.name):
        # Trailing note: a leading line would shift absolute $D+
        # line numbers (see the provenance-header comment above).
        text += SYSTEM_UNIT_NOTE + "\n"
    return text
