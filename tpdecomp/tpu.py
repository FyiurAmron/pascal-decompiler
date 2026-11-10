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

from .detect import detect
from .disasm import Insn, basm, disassemble
from .reconstruct import PROFILES, render_inline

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


@dataclass
class Block:
    index: int
    size: int
    code: bytes
    relocs: List[Reloc]
    owner: int = 0


@dataclass
class Entry:
    index: int
    block: Optional[int]             # block index or None (e.g. no initialisation code)
    offset: int


@dataclass
class ProcSym:
    name: str
    entry: int                       # entry index
    code_type: int
    num_args: int
    in_interface: bool

    @property
    def assembler(self) -> bool:     # 7.0 only flag; in 5.5 bit 7 is unused
        return bool(self.code_type & ASSEMBLER_70)


@dataclass
class DataBlock:
    name: str
    size: int
    data: bytes              # initialised bytes (typed constants); empty for variables
    in_interface: bool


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
    public_offsets: Dict[int, str] = field(default_factory=dict)
    source_lines: Optional[int] = None
    debug_info: bool = True
    build_time: Optional[datetime.datetime] = None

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


def _hash_objects(d: bytes, table_ofs: int) -> List[Tuple[int, int, str, int]]:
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
    public_offsets: Dict[int, str] = {}
    unit_name = _own_name(data, hdr)
    for off, typ, name, info in objs:
        if v == "7.0" and unit_name.lower() == "system" and typ in (0x56, 0x57):
            code_offset = _r16(data, info + 2)
            if off in iface and code_offset:
                public_offsets[code_offset] = name
            continue
        if typ != PROC_ID[v]:
            continue
        code_type = data[info]
        if v == "7.0":
            entry_ofs, nargs = _r16(data, info + 2), _r16(data, info + 22)
        else:
            entry_ofs, nargs = _r16(data, info + 1), _r16(data, info + 19)
        procs.append(ProcSym(name, entry_ofs // es, code_type, nargs, off in iface))
    procs.sort(key=lambda p: p.entry)

    cstart = const_start
    t = Tpu(v, hdr, blocks, entries, procs, units, data[cstart:cstart + hdr["const_size"]],
            sum(len(b.relocs) for b in blocks), code_start)
    t.public_offsets = public_offsets

    def owner_name(o: int, fallback: str) -> str:
        if 0 < o < len(data) - 4 and data[o + 3] and o + 4 + data[o + 3] <= len(data):
            return data[o + 4:o + 4 + data[o + 3]].decode("latin1")
        return fallback

    end_var = hdr.get("dll_list") or hdr["unit_list"]
    pos = 0
    for k, o in enumerate(range(hdr["const_blocks"], hdr["var_blocks"], 8)):
        size, owner = _r16(data, o + 2), _r16(data, o + 6)
        t.const_blocks.append(DataBlock(owner_name(owner, f"Const{k}"), size,
                                        t.consts[pos:pos + size], owner in iface))
        pos += size
    for k, o in enumerate(range(hdr["var_blocks"], end_var, 8)):
        size, owner = _r16(data, o + 2), _r16(data, o + 6)
        t.var_blocks.append(DataBlock(owner_name(owner, f"Var{k}"), size, b"", owner in iface))
    # Global variables / typed constants: var_info = flags:u8 offset:u16 in_unit:u16 ... where
    # in_unit is the byte offset of the owning record in the var/const block array. One block
    # record holds every variable of one declaration, each symbol carrying its own offset.
    syms = []
    for off, typ, name, info in objs:
        if typ != VAR_ID[v] or data[info] & ~1:
            continue
        idx = _r16(data, info + 3) // 8
        blocks_ = t.const_blocks if data[info] & 1 else t.var_blocks
        if idx < len(blocks_):
            blocks_[idx].name, blocks_[idx].in_interface = name, off in iface
        if not data[info] & 1 and idx < len(t.var_blocks):
            tag = data[info + 7] if v == "7.0" else None
            syms.append((idx, _r16(data, info + 1), name, off in iface, tag))
    per: Dict[int, list] = {}
    for idx, at, name, iface_, tag in syms:
        per.setdefault(idx, []).append((at, name, iface_, tag))
    for idx, members in per.items():
        members.sort()
        size = t.var_blocks[idx].size
        if not members or members[0][0] != 0:
            continue
        spans = []
        ok = True
        for (at, name, iface_, tag), nxt in zip(
                members, [m[0] for m in members[1:]] + [size]):
            fixed = TAG_KINDS.get(tag) if tag is not None else None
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
            t.vars.append(VarSym(name, idx, at, vsz, iface_, kind, tag))
    t.vars.sort(key=lambda s: (s.block, s.offset))
    t.name = _own_name(data, hdr)
    if v == "7.0":
        # Debug info shows as a non-empty line_lengths section
        # ($D+ builds; $D- leaves it empty). The $D- single-file
        # line_count record is 6 bytes with the source line
        # count at +4 (probe PRINTER-PROBE-OK NOSTACK: the end.
        # line reproduces it); anything else stays unparsed.
        lc, ll = hdr["line_count"], hdr["line_lengths"]
        t.debug_info = ll != hdr["sym_size"]
        if ll - lc == 6:
            count = _r16(data, lc + 4)
            t.source_lines = count if 1 <= count <= 30000 else None
        t.build_time = _file_record_time(data, hdr, t.name)
    return t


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


def _system_tpu_candidate() -> Optional[Tuple[Path, Tpu]]:
    """First bundled TP 7.0 System unit that parses, with its path."""
    project_tools = Path(__file__).resolve().parent.parent / "tools" / "tp70"
    roots = ([Path(os.environ["TP70_DIR"])] if os.environ.get("TP70_DIR") else []) + [project_tools]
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
    return i.mnemonic in ("ret", "retf", "lret")


def _stack_check_len(ins: List[Insn], k: int) -> int:
    if k + 1 < len(ins) and ins[k + 1].mnemonic == "lcall" and ins[k + 1].reloc \
            and (ins[k].text == "xor ax, ax" or (ins[k].mnemonic == "mov" and ins[k].op_str.startswith("ax, "))):
        return 2
    return 0


def strip_frame(ins: List[Insn]) -> Tuple[List[Insn], bool, bool]:
    """(visible, had_frame, had_stack_check) with the TPC frame removed.

    Frame spellings per directive set (probes/py/gplusframe_probe.py):
    `push bp/mov bp,sp[/check]` ... `[mov sp,bp] pop bp/ret*` under
    {$G-}; `leave/ret*` tails under {$G+}, whose {$S-} sized frames
    also open with `enter N,0` instead of the push pair (and never
    carry a check call).
    """
    n = len(ins)
    if n >= 3 and ins[0].mnemonic == "enter" \
            and _is_ret(ins[-1]) and ins[-2].text == "leave":
        return ins[1:n - 2], True, False
    if n >= 4 and ins[0].text == "push bp" and ins[1].text == "mov bp, sp" \
            and _is_ret(ins[-1]) and ins[-2].text in ("pop bp", "leave"):
        pro = 2 + _stack_check_len(ins, 2)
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


def _reloc_at(b: Block) -> Dict[int, Reloc]:
    return {r.offset: r for r in b.relocs}


@dataclass
class Item:
    """One rendered element of a routine body."""
    kind: str                # "insn" | "call" (near call to a routine of this unit) | "far" (runtime/other unit)
    insn: Optional[Insn] = None
    target: str = ""
    text: str = ""


def body_items(t: Tpu, b: Block, frame: bool = True) -> Tuple[List[Item], bool, bool]:
    """Visible instructions of a block as Items, resolving relocations where possible."""
    insns = _block_insns(t, b)
    vis, had_frame, had_check = strip_frame(insns) if frame else (insns, False, False)
    at = _reloc_at(b)
    names = {p.entry * ENTRY_SIZE[t.version]: p.name for p in t.procs}
    items: List[Item] = []
    for i in vis:
        r = at.get(i.addr + 1)
        if i.mnemonic == "call" and r and r.ref == "relative" and r.target == "code" \
                and r.unit_num == t.self_unit_num and r.rblock in names:
            # A near call to a routine of this unit. A far routine is reached as `push cs; call`;
            # both are a plain call of the routine's name at source level.
            if items and items[-1].kind == "insn" and items[-1].insn.text == "push cs" \
                    and items[-1].insn.end == i.addr:
                items.pop()
            items.append(Item("call", i, names[r.rblock]))
        elif i.mnemonic == "lcall" and r and r.ref == "pointer" and r.target == "code":
            unit = t.units.get(r.unit_num, f"unit@{r.unit_num:02X}")
            items.append(Item("far", i, f"{unit}.entry@{r.rblock:04X}h"))
        else:
            items.append(Item("insn", i))
    if not frame and items and items[-1].kind == "insn" and items[-1].insn.text in ("retf", "ret"):
        items.pop()                                   # `assembler` routines get their return added back
    return items, had_frame, had_check


def _render_items(t: Tpu, items: List[Item], dialect: str, indent: str) -> List[str]:
    if dialect == "asm":
        addrs = {it.insn.addr for it in items if it.insn}
        labels = {it.insn.branch_target: f"@L{it.insn.branch_target:04X}" for it in items
                  if it.insn and it.kind == "insn" and it.insn.branch_target in addrs}
        if not items:
            return []
        out = [f"{indent}asm"]
        for it in items:
            if it.kind == "call":
                out.append(f"{indent}  call {it.target}")
                continue
            if it.kind == "far":
                out.append(f"{indent}  {{ call far {it.target}: not assemblable as-is }}")
                continue
            if it.insn.addr in labels:
                out.append(f"{indent} {labels[it.insn.addr]}:")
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
            if ins.mnemonic == "call" and ins.branch_target is not None:
                if blk == pblk and ins.branch_target == poff:
                    return True
            elif ins.mnemonic == "lcall" and ins.far_call is not None:
                if ins.far_call[1] == poff:
                    return True
    return False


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


def _sliced_block(t: Tpu, p: ProcSym) -> Tuple[Optional[Block], int]:
    """Code-only slice of a proc's block plus its literal prefix length.

    Each code block holds one procedure's string literals first,
    then its code at the entry offset; disassembling from zero
    decodes literals as garbage. Returns (sliced block or None,
    literal length).
    """
    e = t.entries[p.entry]
    if e.block is None:
        return None, 0
    b = t.blocks[e.block]
    if e.offset > len(b.code):
        return None, len(b.code)
    relocs = [Reloc(r.unit_num, r.rtype, r.rblock, r.roffset,
                    r.offset - e.offset)
              for r in b.relocs if r.offset >= e.offset]
    return (Block(b.index, len(b.code) - e.offset,
                  b.code[e.offset:], relocs, b.owner), e.offset)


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


def _file_record_time(data: bytes, hdr: Dict[str, int],
                      unit: Optional[str]) -> Optional[datetime.datetime]:
    """Recorded source mtime, else None (single-file shape only).

    The src_name section carries the primary file record: three
    header bytes, the DOS time/date TPC read off the source file,
    and its Pascal-string name. TPC restamps it from the source
    mtime on every build (touch-proven), so reproducing the TPU
    byte-perfect means touching the source to this moment first.
    Multi-record sections ($I includes) stay unparsed.
    """
    if not unit:
        return None
    base, end = hdr["src_name"], hdr["line_count"]
    raw = data[base:end]
    want = f"{unit.upper()}.PAS"
    if len(raw) < 8 or raw[7] != len(raw) - 8:
        return None
    try:
        filename = raw[8:].decode("ascii")
    except UnicodeDecodeError:
        return None
    if filename.upper() != want or len(raw) != 8 + len(want):
        return None
    time_w, date_w = struct.unpack("<HH", raw[3:7])
    sec, minute, hour = (time_w & 31) * 2, (time_w >> 5) & 63, time_w >> 11
    day, mon, year = date_w & 31, (date_w >> 5) & 15, (date_w >> 9) + 1980
    try:
        return datetime.datetime(year, mon, day, hour, minute, sec)
    except ValueError:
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
                        ) -> Tuple[Optional[bytes], Optional[str],
                                   Optional[str]]:
    """Fresh TPU bytes for decompiled text, else the reason it stayed unverified.

    Returns (fresh, version, note): fresh is the rebuilt TPU when
    TPC produced one (the caller compares it against the input),
    version the toolchain used, note why a None fresh came back.
    The declared unit compiles against its stock TPL plus the
    input directory's sibling TPUs, shipped precompiled so only
    the target's own text is judged; the source mtime pins the
    input's recorded build stamp, so an exact text match compares
    byte-equal. The unit's own detected build verifies first (see
    ledger.link_ledger_with_image); 5.5 never falls back across
    the format break.
    """
    from . import dosbox
    try:
        t = parse_tpu(data)
    except Exception as err:
        return None, None, f"input TPU does not parse ({err})"
    if t.version == "5.5":
        candidates = ["5.5"]
    else:
        candidates = list(dict.fromkeys([t.version, "7.01", "7.0"]))
    version = next((v for v in candidates
                    if dosbox.compiler_dir(v) is not None), None)
    if version is None or dosbox.dosbox_cmd() is None:
        return None, None, "no Turbo Pascal toolchain or DOSBox-X"
    name = t.name or os.path.splitext(os.path.basename(path))[0]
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
    mtimes = {name: t.build_time} if t.build_time is not None else None
    if progress is not None:
        progress(f"verify: rebuilding {name} (TPC {version})")
    try:
        out = dosbox.compile_all(version, {name: text},
                                 extra_units=units, mtimes=mtimes)
    except FileNotFoundError:
        return None, None, "no Turbo Pascal toolchain or DOSBox-X"
    fresh = out.get(name + ".TPU")
    if fresh is None:
        return None, version, "rebuilt source does not compile"
    return fresh, version, None


def reconstruct_unit(data: bytes, name: str,
                     siblings: Optional[Dict[str, Tpu]] = None) -> str:
    t = parse_tpu(data)
    prof = PROFILES[t.version]
    uname = t.name or _ident(name)
    # No provenance header: every leading line shifts the
    # absolute $D+ line numbers the table below must hit.
    out: List[str] = []
    rendered = []
    saw_check = saw_frame = False
    # Bodies appear in code order (= source order); entry numbers follow declaration order.
    for p in sorted((p for p in t.procs if t.block_of(p)), key=lambda p: t.block_of(p).index):
        sb, litlen = _sliced_block(t, p)
        if sb is None:
            continue
        frame = not (t.version == "7.0" and p.assembler)
        items, hf, hc = body_items(t, sb, frame)
        saw_frame |= hf
        saw_check |= hc
        rendered.append((p, items, hf, litlen))
    init = t.init_block()
    init_items = None
    init_litlen = 0
    if init is not None:
        e0 = t.entries[0]
        if e0.block is not None and e0.offset <= len(init.code):
            relocs = [Reloc(r.unit_num, r.rtype, r.rblock, r.roffset,
                            r.offset - e0.offset)
                      for r in init.relocs if r.offset >= e0.offset]
            sib = Block(init.index, len(init.code) - e0.offset,
                        init.code[e0.offset:], relocs, init.owner)
            init_litlen = e0.offset
        else:
            sib = init
        init_items, hf, hc = body_items(t, sib, True)
        saw_frame |= hf
        saw_check |= hc
    from .tpulines import decode_tables, tables_by_name
    try:
        _total, _recs = decode_tables(t, data)
        tables = tables_by_name(data, _recs)
    except ValueError:
        tables = None
    engine_result = None
    if t.version == "7.0" and (init is None or not rendered):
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
    if engine_result is not None:
        # The engine carries its own header directives and
        # transitions; the asm-path facts below stay out so
        # directives never duplicate.
        out.extend(engine_result[0])
    # 286 codegen is a recovered fact of the unit's own frames
    # (`enter` heads / `leave` tails in frame positions, probes/
    # py/gplusframe_probe.py): without the directive TPC
    # regenerates {$G-} frames instead. Frame positions only -
    # a hand-written `leave` inside an asm body proves nothing.
    framed = [b for b in (t.block_of(p) for p in t.procs) if b]
    if init is not None:
        framed.append(init)

    def _g_plus_block(b) -> bool:
        ins = _block_insns(t, b)
        return bool(ins) and (ins[0].mnemonic == "enter"
                              or (len(ins) >= 2
                                  and ins[-2].text == "leave"
                                  and _is_ret(ins[-1])))

    if engine_result is None:
        if any(_g_plus_block(b) for b in framed):
            out.append("{$G+}")
        if saw_frame and not saw_check:
            out.append("{$S-}")
        if t.version == "5.5" and any(not hf for _, _, hf, _ in rendered):
            out.append("{ WARNING: frameless routine in a TP 5.5 unit: no `assembler` keyword, output is approximate }")
    out += [f"unit {uname};", "interface"]
    if t.version == "7.0":
        used = _stored_uses(data, t)
    else:
        used = [nm for _, nm in sorted(t.units.items())
                if nm.lower() not in (uname.lower(), "system")]
    if used:
        out.append(f"uses {', '.join(used)};")
    by_block: Dict[int, List[VarSym]] = {}
    for v in t.vars:
        by_block.setdefault(v.block, []).append(v)
    compact = tables is not None
    for idx, vb in enumerate(t.var_blocks):
        if not vb.in_interface:
            continue
        members = sorted(by_block.get(idx, []), key=lambda v: v.offset)
        out.extend(_var_block_decl(idx, vb, members, compact))
    out += [f"procedure {p.name};"
            for p in t.procs if p.in_interface and t.block_of(p)]
    out.append("implementation")
    for idx, vb in enumerate(t.var_blocks):
        if vb.in_interface:
            continue
        members = sorted(by_block.get(idx, []), key=lambda v: v.offset)
        out.extend(_var_block_decl(idx, vb, members, compact))
    if t.const_blocks:
        out.append("const")
        out += [f"  {c.name}: array[0..{c.size - 1}] of byte = ({','.join(str(b) for b in c.data)});"
                for c in t.const_blocks]
    fwd = [p for p in t.procs if not p.in_interface and t.block_of(p)]
    if tables is not None:
        # On the table path every line counts: routines no
        # earlier body calls need no forward (the original
        # carries none either); anything doubtful keeps its.
        c_of = {name: rec.c for name, rec in tables.items()}
        fwd = [p for p in fwd if _needs_forward(t, p, c_of)]
    # Routines only visible in the implementation get a forward declaration so order never matters.
    for p in fwd:
        out.append(f"procedure {p.name}; forward;")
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
    for p, items, hf, litlen in rendered:
        out.append("")
        note = f"{{ entry {p.entry}" + (f", {p.num_args} argument(s) NOT recovered" if p.num_args else "") \
            + (f", {litlen} literal byte(s) before code" if litlen else "") + " }"
        out.append(note)
        if litlen:
            out.append(f"{{ string literals ({litlen} bytes) need Pascal conversion; "
                      "verbatim bytes need a TPU-aware row (future work) }")
        if hf or t.version == "5.5":
            out.append(f"procedure {p.name};")
            out.append("begin")
            out += _render_items(t, items, prof.dialect, "  ")
            out.append("end;")
        else:
            out.append(f"procedure {p.name}; assembler;")
            out += _render_items(t, items, "asm", "") or ["asm", "end;"]
    out.append("")
    if init_items:
        out.append("begin")
        if init_litlen:
            out.append(f"  {{ {init_litlen} literal byte(s) before init code }}")
        out += _render_items(t, init_items, prof.dialect, "  ")
    out.append("end.")
    return "\n".join(_pad(out)) + "\n"
