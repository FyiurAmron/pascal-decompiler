"""16-bit x86 disassembly (Capstone) with relocation awareness and BASM-style output.

Compiler intrinsics get dedicated statement recognizers, the one
exception to shape-only call matching (project rule). The complete
list: Write/WriteLn (writeln_call, write_mixed_call), Read/ReadLn
(readln_call, read_int_call, read_char_call), string operations (str_const_assign,
str_eq_cmp), Random and Randomize (random_call, randomize_call),
and the file procedures
Assign/Reset/Rewrite/Close/Seek/BlockRead/BlockWrite (assign_call,
reset_rewrite_call, reset_rewrite_sized_call, close_call,
seek_const_call, block_transfer_call), plus the memory
intrinsics Move and FillChar (move_call, fillchar_call).
TPC compiles
each of these Pascal statements inline as
argument setup plus System helper calls, so the shape itself
identifies the statement while helpers.py fingerprints name the
internal cores (System publishes no signature records). Every other
call matches by shape alone - never by name - with names recovered
secondarily from addresses (trivial_call, boolean_call, near_call_pair).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Callable, Dict, List, Optional, Set, Tuple, Union, TYPE_CHECKING

from capstone import CS_ARCH_X86, CS_GRP_BRANCH_RELATIVE, CS_GRP_CALL, CS_GRP_JUMP, CS_MODE_16, Cs
from capstone.x86 import X86_OP_IMM

from ._accel import _enabled, _rust, try_disassemble
from .mnemonic_ids import MNEMONIC_TO_ID

from .helpers import HelperShape
from capstone.x86_const import (X86_INS_ADC, X86_INS_ADD, X86_INS_CALL, X86_INS_CDQ, X86_INS_CMP, X86_INS_CWDE, X86_INS_DEC, X86_INS_DIV, X86_INS_IDIV, X86_INS_INC, X86_INS_JA, X86_INS_JAE, X86_INS_JB, X86_INS_JBE, X86_INS_JE, X86_INS_JG, X86_INS_JGE, X86_INS_JL, X86_INS_JLE, X86_INS_JMP, X86_INS_JNE, X86_INS_LCALL, X86_INS_LDS, X86_INS_LEA, X86_INS_LES, X86_INS_MOV, X86_INS_MUL, X86_INS_NOP, X86_INS_OR, X86_INS_POP, X86_INS_PUSH, X86_INS_SBB, X86_INS_SHL, X86_INS_SHR, X86_INS_SUB, X86_INS_XOR)


@dataclass
class Insn:
    addr: int                 # offset within the code segment
    raw: bytes
    mnemonic: str
    op_str: str
    reloc: bool = False       # a relocated (segment) word lies inside this instruction
    branch_target: Optional[int] = None   # near jump/call/loop target, if any
    far_call: Optional[tuple] = None      # (segment, offset) for `call far seg:off`
    id: int = 0               # numeric capstone id (derived when omitted)

    def __post_init__(self):
        if not self.id and self.mnemonic:
            self.id = MNEMONIC_TO_ID.get(self.mnemonic, 0)

    @property
    def text(self) -> str:
        return f"{self.mnemonic} {self.op_str}".strip()

    @property
    def end(self) -> int:
        return self.addr + len(self.raw)


def disassemble(code: bytes, base: int, reloc_offsets: Set[int]) -> List[Insn]:
    """Linear sweep of `code`; `base` is the segment offset of code[0].

    `reloc_offsets` holds segment offsets of relocated words, used to flag
    instructions whose operands are fixed up by the DOS loader. Results
    are memoized; the Insn objects are shared (never mutated - see the
    audit: no caller assigns Insn attributes or mutates the lists), only
    the list container is fresh per call.
    """
    return list(_disassemble_cached(code, base, frozenset(reloc_offsets)))


_MD = Cs(CS_ARCH_X86, CS_MODE_16)
_MD.detail = True
_MD_FAST = Cs(CS_ARCH_X86, CS_MODE_16)
_MD_NORM = Cs(CS_ARCH_X86, CS_MODE_16)
_MD_NORM.skipdata = True
# One pass per buffer: invalid bytes come back as id-0 data
# records and decoding continues, exactly like the old
# per-position retry (one db byte, then retry at pos + 1).
_MD.skipdata = True

# Prefix bytes: LOCK/REPNE/REP + segment/operand-size/address-size
# overrides. A lock/rep/bnd twin renders (lock/rep/bnd spelling)
# iff one of F0/F2/F3 sits among the leading prefix bytes, in any
# order - hence the walk (a membership test would false-fire on
# F0 bytes inside modrm/displacement/immediates, e.g. ADD AL, F0h).
_PFX_BYTES = frozenset((0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26,
                        0x64, 0x65, 0x66, 0x67))


def _has_pfx(raw: bytes, want: bytes) -> bool:
    if _enabled():
        return _rust.has_pfx(raw, want)
    return _has_pfx_py(raw, want)


def _has_pfx_py(raw: bytes, want: bytes) -> bool:
    """True when a wanted prefix byte leads the instruction."""
    for byte in raw:
        if byte in want:
            return True
        if byte not in _PFX_BYTES:
            return False
    return False


# First bytes that can open a branch/call record: near
# call/jump, short jump, jcc, loop/jcxz, far call/jmp.
# Every other opcode skips the group/operand queries
# (each copies ctypes per instruction); only these can
# set far_call or branch_target below.
_BRANCH_FIRST = frozenset(
    [0xE8, 0xE9, 0xEB, 0xE0, 0xE1, 0xE2, 0xE3, 0x9A, 0xEA])

_BRANCH_PREFIXES = frozenset(
    [0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67])


def is_branch_bytes(raw: bytes) -> bool:
    if _enabled():
        return _rust.is_branch_bytes(raw)
    return is_branch_bytes_py(raw)


def is_branch_bytes_py(raw: bytes) -> bool:
    """True when raw bytes encode a branch, prefixes skipped."""
    i = 0
    while i < len(raw) and raw[i] in _BRANCH_PREFIXES:
        i += 1
    if i >= len(raw):
        return False
    op = raw[i]
    return op in _BRANCH_FIRST or 0x70 <= op <= 0x7F


_286_FIRST = frozenset(
    [0x0F, 0x60, 0x61, 0x62, 0x63, 0x68, 0x69, 0x6A, 0x6B,
     0x6C, 0x6D, 0x6E, 0x6F, 0xC8, 0xC9])


def is_286_only_encoding(raw: bytes) -> bool:
    if _enabled():
        return _rust.is_286_only_encoding(raw)
    return is_286_only_encoding_py(raw)


def is_286_only_encoding_py(raw: bytes) -> bool:
    """True when raw needs 286+ (unrepresentable under {$G-}).

    Every 286+ encoding starts with one of these bytes (past
    prefixes), except C0/C1 shifts, which are 8086 iff the
    count byte is 1. A 66/67 prefix is 386 by itself.
    """
    i = 0
    while i < len(raw) and raw[i] in _BRANCH_PREFIXES:
        if raw[i] in (0x66, 0x67):
            return True
        i += 1
    if i >= len(raw):
        return False
    op = raw[i]
    if op in (0xC0, 0xC1):
        return len(raw) - i < 3 or raw[-1] != 1
    return op in _286_FIRST


def _disassemble_py(code: bytes, base: int,
                    relocs: frozenset) -> Tuple[Insn, ...]:
    md = _MD_NORM
    out: List[Insn] = []
    for i in md.disasm(code, base):
        if i.id == 0:
            for k in range(i.size):
                byte = code[i.address - base + k]
                out.append(Insn(i.address + k, bytes((byte,)),
                                "db", f"{byte:02X}h"))
            continue
        raw = bytes(i.bytes)
        ins = Insn(i.address, raw, i.mnemonic, i.op_str, id=i.id)
        ins.reloc = any((i.address + k) in relocs for k in range(len(raw) - 1))
        # LOOP/JCXZ are relative branches that Capstone does not put in the JUMP group
        first = raw[0]
        is_branch = first in _BRANCH_FIRST or 0x70 <= first <= 0x7F
        if is_branch:
            # Canonical 16-bit branch encodings resolve from the
            # raw displacement (differentially equal to the
            # detail decode on both corpus binaries); any
            # other length falls back to the detail pass.
            if first in (0x9A, 0xEA) and len(raw) == 5:
                off, seg = int.from_bytes(raw[1:3], "little"), int.from_bytes(raw[3:5], "little")
                ins.far_call = (seg, off)
            elif first in (0xE8, 0xE9) and len(raw) == 3:
                disp = int.from_bytes(raw[1:3], "little", signed=True)
                ins.branch_target = (i.address + 3 + disp) & 0xFFFF
            elif (first == 0xEB or 0x70 <= first <= 0x7F
                    or 0xE0 <= first <= 0xE3) and len(raw) == 2:
                disp = int.from_bytes(raw[1:2], "little", signed=True)
                ins.branch_target = (i.address + 2 + disp) & 0xFFFF
            else:
                detail = next(_MD.disasm(raw, i.address, count=1), None)
                if detail is not None and (
                        detail.group(CS_GRP_JUMP)
                        or detail.group(CS_GRP_CALL)
                        or detail.group(CS_GRP_BRANCH_RELATIVE)):
                    if raw[0] in (0x9A, 0xEA):    # far call / far jmp
                        off, seg = int.from_bytes(raw[1:3], "little"), int.from_bytes(raw[3:5], "little")
                        ins.far_call = (seg, off)
                    elif detail.operands \
                            and detail.operands[0].type == X86_OP_IMM:
                        ins.branch_target = detail.operands[0].imm & 0xFFFF
        out.append(ins)
    return tuple(out)


@lru_cache(maxsize=512)
def _disassemble_cached(code: bytes, base: int,
                        relocs: frozenset) -> Tuple[Insn, ...]:
    routed, out = try_disassemble(code, base, relocs)
    if routed:
        return tuple(out)
    return _disassemble_py(code, base, relocs)


def sweep_until(code: bytes, base: int, is_match) -> Optional[int]:
    """Linear sweep that stops at the first undecodable byte or on a match.

    `base` is the address of code[0]. For each decoded instruction,
    `is_match(prev_text, ins)` is consulted (`prev_text` is the previous
    instruction's full text - mnemonic plus operands - and None for the first
    instruction); when it returns True, the sweep ends and the end address of
    the matching instruction is returned. Returns None if decoding fails (or
    the buffer runs out) before a match.
    """
    prev = None
    for ins in _MD_FAST.disasm(code, base):
        if is_match(prev, ins):
            return ins.address + len(ins.bytes)
        prev = f"{ins.mnemonic} {ins.op_str}".strip()
    return None


_HEX = re.compile(r"0x([0-9a-fA-F]+)")


def _pas_hex(m: "re.Match[str]") -> str:
    v = m.group(1).upper()
    return ("0" + v if v[0] in "ABCDEF" else v) + "h" if int(v, 16) > 9 else str(int(v, 16))


_STR_OPCODES = {
    "movsb": 0xA4, "movsw": 0xA5, "cmpsb": 0xA6, "cmpsw": 0xA7,
    "stosb": 0xAA, "stosw": 0xAB, "lodsb": 0xAC, "lodsw": 0xAD,
    "scasb": 0xAE, "scasw": 0xAF,
    "insb": 0x6C, "insw": 0x6D, "outsb": 0x6E, "outsw": 0x6F,
}
_SEG_PREFIX = {0x26: "es", 0x2E: "cs", 0x36: "ss", 0x3E: "ds"}
_NEEDS_G_PLUS = {0x60, 0x61, 0x62, 0x68, 0x69, 0x6A, 0x6B, 0xC0, 0xC1, 0xC8, 0xC9}
_NEEDS_G_IO = {0x6C, 0x6D, 0x6E, 0x6F}   # INS/OUTS are gated like 186 forms (probe: Error 159)
_386_ONLY = {0x63, 0x66, 0x67}
# Register moves and ALU ops with two modrm direction encodings;
# TPC always emits the direction-bit-clear form (probes DU/DU8 in
# probes/py/dualmov_probe.py), so a set bit with two registers
# (modrm mod == 3) only survives as data.
# Single-byte modrm opcodes whose disp16 TPC would shorten: every
# text spelling of a signed-byte displacement assembles to disp8
# (probes/py/dispform_probe.py, both toolchains), one byte less
# than the original. Only probed opcodes are listed; siblings
# join with probe lines when observed.
_DISP_MODRM = {0x00, 0x01, 0x02, 0x09, 0x11, 0x19, 0x21, 0x29,
               0x31, 0x38, 0x3A, 0x3B, 0x80, 0x81, 0x83, 0x84,
               0x86, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E,
               0x8F, 0xC4, 0xC5, 0xC6, 0xC7, 0xD0, 0xD1, 0xD3,
               0xF6, 0xF7, 0xFE, 0xFF}
_DUAL_DIRECTION = {0x88, 0x8A, 0x89, 0x8B, 0x00, 0x02, 0x01, 0x03,
                   0x08, 0x0A, 0x09, 0x0B, 0x10, 0x12, 0x11, 0x13,
                   0x18, 0x1A, 0x19, 0x1B, 0x20, 0x22, 0x21, 0x23,
                   0x28, 0x2A, 0x29, 0x2B, 0x30, 0x32, 0x31, 0x33,
                   0x38, 0x3A, 0x39, 0x3B}
_PTR_SIZES = {"byte", "word", "dword", "fword", "qword", "tbyte", "oword",
              "near", "far", "short"}


def _bare_string_mnemonic(mnemonic: str) -> Tuple[str, str]:
    """Split `rep movsb` into its repeat prefix and the bare mnemonic."""
    parts = mnemonic.split(" ", 1)
    if len(parts) == 2 and parts[0] in ("rep", "repe", "repne"):
        return parts[0], parts[1]
    return "", mnemonic


def string_op_text(ins: Insn) -> Optional[str]:
    """Bare `rep movsb` style rendering when raw is exactly [F2/F3] + opcode.

    Capstone writes the full `byte ptr es:[di], al` operands, which TPC's
    assembler rejects (Error 155); the bare mnemonic assembles to the same
    bytes. Returns None when the raw bytes carry anything beyond the
    prefix/opcode pair (extra segment prefixes cannot be re-assembled away).
    """
    prefix, m = _bare_string_mnemonic(ins.mnemonic)
    if m not in _STR_OPCODES:
        return None
    op = bytes([_STR_OPCODES[m]])
    if ins.raw not in (op, b"\xf2" + op, b"\xf3" + op):
        return None
    if (ins.raw[:1] in (b"\xf2", b"\xf3")) != bool(prefix):
        return None
    return (prefix + " " if prefix else "") + m


def _strip_bare_ptr(op_str: str) -> str:
    if _enabled():
        return _rust.strip_bare_ptr(op_str)
    return _strip_bare_ptr_py(op_str)


def _strip_bare_ptr_py(op_str: str) -> str:
    """Drop the unqualified `ptr` TPC rejects (`lds si, ptr [bp+4]`, Error 5)."""
    out, prev = [], ""
    for tok in op_str.split():
        if tok == "ptr":
            if prev in _PTR_SIZES:
                out.append(tok)
                prev = tok
            continue
        out.append(tok)
        prev = tok
    return " ".join(out)


def _pas_text(ins: Insn) -> str:
    """Instruction text in spellings TPC 7.0 accepts (Capstone quirks fixed)."""
    m, o = ins.mnemonic, ins.op_str
    if m == "cdq" and ins.raw == b"\x99":        # Capstone's 32-bit name for the
        return "cwd"                             # 16-bit single-byte opcode 99
    if m == "cwde" and ins.raw == b"\x98":
        return "cbw"
    if m == "xlatb" and ins.raw == b"\xd7":      # TPC's spelling for the
        return "xlat"                            # single-byte opcode D7
    if m == "int3" and ins.raw == b"\xCC":
        return "int 3"
    bare = string_op_text(ins)
    if bare is not None:
        return bare
    return f"{m} {_strip_bare_ptr(o)}".strip()


def _form_db_reason(ins: Insn) -> Optional[str]:
    """Why TPC cannot assemble this instruction as text, or None.

    Everything listed here was verified against TPC 7.0 (see docs/analysis-log.md):
    fs:/gs: overrides, x87, 186/286/386-only opcodes, and prefixes TPC's
    assembler would re-encode differently than the original bytes.
    """
    raw, op_str, m = ins.raw, ins.op_str, ins.mnemonic
    if not raw:
        return None
    # es/cs/ss/ds prefixes precede the opcode; opcode-based checks must skip them
    # (e.g. `3E 62 ...` is a ds:-prefixed bound, still an 80186-only opcode).
    op_idx = 0
    while op_idx < len(raw) - 1 and raw[op_idx] in _SEG_PREFIX:
        op_idx += 1
    b = raw[op_idx]
    first = raw[0]
    # TPC rejects these mnemonics with Error 5 (`int 1` compiles but does
    # not emit opcode F1), so the raw bytes are the only exact form
    if m in ("salc", "int1"):
        return "mnemonic rejected by TPC, emitted as data"
    # TPC takes the aam/aad immediate only up to 7Fh: 80h and above is
    # Error 155 (7Fh and below assemble byte-identically to the opcode)
    if m in ("aam", "aad"):
        try:
            imm = int(op_str, 16)
        except ValueError:
            imm = 0
        if imm > 0x7F:
            return "aam/aad operand over 7Fh, emitted as data"
    if "fs:" in op_str or "gs:" in op_str or first in (0x64, 0x65):
        return "fs:/gs: override, emitted as data"
    if b in _386_ONLY:
        return "80386 form, emitted as data"
    if 0xD8 <= b <= 0xDF:
        return "x87 form, emitted as data"
    if b == 0x0F:
        return "80286+ form, emitted as data"
    if b in _NEEDS_G_IO:
        return "needs G+ directive, emitted as data"
    if b in _NEEDS_G_PLUS:
        return "80186+ form, emitted as data"
    if b in _DUAL_DIRECTION and len(raw) > op_idx + 1 \
            and raw[op_idx + 1] & 0xC0 == 0xC0 and b & 0x02:
        # Register-register moves and ALU ops have two encodings
        # (modrm direction bit); TPC always emits the other one
        # (probes DU/DU8 in probes/py/dualmov_probe.py), so this
        # form survives only as data.
        return "non-canonical direction, emitted as data"
    if b == 0x81 and len(raw) >= op_idx + 4:
        # The word-immediate ALU form: TPC assembles any text
        # spelling of a value that fits a signed byte (decimal, hex,
        # a `const`) to the shorter 83 form (probes/py/
        # imm16form_probe.py), one byte less than the original.
        imm = int.from_bytes(raw[-2:], "little")
        if imm < 0x80 or imm >= 0xFF80:
            return "word immediate TPC would shorten, emitted as data"
    if b in _DISP_MODRM and len(raw) > op_idx + 3 \
            and raw[op_idx + 1] & 0xC0 == 0x80:
        # A disp16 the assembler would shorten: TPC emits disp8
        # for every signed-byte displacement spelling
        # (probes/py/dispform_probe.py), so the wide form only
        # survives as data.
        disp = int.from_bytes(raw[op_idx + 2:op_idx + 4], "little")
        if disp < 0x80 or disp >= 0xFF80:
            return "displacement TPC would shorten, emitted as data"
    if ins.branch_target is not None and first in _SEG_PREFIX:
        return "redundant segment prefix, emitted as data"   # prefix lost by label rewriting
    _, bare = _bare_string_mnemonic(m)
    if bare in _STR_OPCODES and string_op_text(ins) is None:
        return "redundant segment prefix, emitted as data"
    if first in _SEG_PREFIX:
        seg = _SEG_PREFIX[first]
        if f"{seg}:" not in op_str:
            return "redundant segment prefix, emitted as data"
        # TPC drops an explicit override that equals the operand's default
        # segment (probe: `mov ax, word ptr ss:[bp + 2]` loses the 36h byte),
        # so those raw bytes only survive as data.
        parts = op_str.split(f"{seg}:[", 1)
        if len(parts) == 2:
            addr = parts[1].split("]", 1)[0]
            if seg == ("ss" if "bp" in addr else "ds"):
                return "redundant segment prefix, emitted as data"
    return None


def word_const_assign(ins: Insn) -> Optional[Tuple[int, int]]:
    """(data offset, value) for `mov word ptr [imm16], imm16`, else None.

    Item 4 statement catalog: a plain Pascal `G := N` compiles to
    exactly this C7 06 form (probe probes/py/wordasg_probe.py: the
    Pascal and assembler spellings are byte-identical at the
    statement level, and the frame matches a framed span head).
    Raw bytes decide, not the rendered text. A relocated word
    (a loader-fixed segment value, not a plain assignment) never
    qualifies, so `ins.reloc` must be clear. The value is the raw
    unsigned word; whether it renders signed follows the target
    variable's type (Integer renders 0FFF6h as -10).
    """
    if ins.reloc or ins.id != X86_INS_MOV or ins.raw[:2] != b"\xC7\x06":
        return None
    if len(ins.raw) != 6:
        return None
    addr = int.from_bytes(ins.raw[2:4], "little")
    value = int.from_bytes(ins.raw[4:6], "little")
    return (addr, value)


def random_seed_store(insns: List[Insn], index: int,
                      helpers: Dict[int, HelperShape]
                      ) -> Optional[Tuple[int, str, int, int, int]]:
    """(offset, limit kind, limit, addend, byte length) for `RandSeed := Random(N)`.

    A Random result zero-extended and stored over the
    System.RandSeed view halves (game 0D57:48B9/4A93): the head
    with its inc/add addend, `xor dx, dx`, `mov [W], ax`,
    `mov [W+2], dx`. The halves' offsets name the view; the
    caller checks the array view and spells
    `LongInt(view) := Random(N)`. Only the Random helper
    matches. Any relocated setup declines.
    """
    total = len(insns)
    got = _random_head(insns, index, helpers)
    if got is None:
        return None
    kind, limit, doublings, computed, addend, callee, head_len = got
    if doublings or computed or callee != ("helper", "random_limit") \
            or kind not in ("imm", "mem", "varpush"):
        return None
    pos = index
    seen = 0
    while seen < head_len:
        seen += len(insns[pos].raw)
        pos += 1
    if seen != head_len or pos + 2 >= total:
        return None
    zero, lo, hi = insns[pos:pos + 3]
    if zero.reloc or zero.raw != b"\x31\xd2":
        return None
    if lo.reloc or lo.id != X86_INS_MOV or len(lo.raw) != 3 \
            or lo.raw[:1] != b"\xa3":
        return None
    off = int.from_bytes(lo.raw[1:3], "little")
    if hi.reloc or hi.id != X86_INS_MOV or len(hi.raw) != 4 \
            or hi.raw[:2] != b"\x89\x16":
        return None
    if int.from_bytes(hi.raw[2:4], "little") != off + 2:
        return None
    return off, kind, limit, addend, sum(
        len(ins.raw) for ins in insns[index:pos + 3])


def long_const_assign(group: Sequence[Insn], idx: int
                      ) -> Optional[Tuple[int, int, int]]:
    """(data offset, signed value, length) for a LongInt `L := N`.

    Item 4 statement catalog: TPC lowers a constant LongInt
    assignment to two adjacent `mov word ptr` stores to the
    pair halves, lo first (probe LCONST in
    probes/py/lconst_probe.py: 1000, -1 and 100000 all spell
    one mov-pair; raw bytes decide). Either half relocated
    (a loader-fixed value, not a plain assignment) declines.
    The value is the combined halves as signed 32-bit; the
    carver (not this grammar) decides whether the offsets
    are one LongInt - adjacent word inits match too.
    """
    if idx + 1 >= len(group):
        return None
    first = word_const_assign(group[idx])
    second = word_const_assign(group[idx + 1])
    if first is None or second is None:
        return None
    if second[0] != first[0] + 2:
        return None
    value = first[1] | (second[1] << 16)
    if value >= 0x80000000:
        value -= 0x100000000
    return (first[0], value,
            len(group[idx].raw) + len(group[idx + 1].raw))


def byte_const_assign(ins: Insn) -> Optional[Tuple[int, int]]:
    """(data offset, value) for `mov byte ptr [imm16], imm8`, else None.

    Item 4 statement catalog: `B[i] := N` compiles to exactly
    this C6 06 form (probe BYTEMATRIX in
    probes/py/bytematrix_probe.py). Raw bytes decide; a
    relocated word never qualifies. The value is the raw
    unsigned byte.
    """
    if ins.reloc or ins.id != X86_INS_MOV or ins.raw[:2] != b"\xC6\x06":
        return None
    if len(ins.raw) != 5:
        return None
    addr = int.from_bytes(ins.raw[2:4], "little")
    return (addr, ins.raw[4])


def frame_byte_const(ins: Insn) -> Optional[Tuple[int, int, int]]:
    """(frame depth, value, byte length) for `mov byte [bp-N], imm`.

    A source-local byte/Boolean initializer (the pre-entry
    bridge writes loop flags this way). The frame model names
    the depth; unclaimed depths stay BASM at the row.
    """
    if ins.reloc or ins.id != X86_INS_MOV or ins.raw[:1] != b"\xC6":
        return None
    modrm = ins.raw[1] if len(ins.raw) > 1 else 0
    if modrm & 0xC7 not in (0x46, 0x86) \
            or (modrm >> 3) & 7 != 0:
        return None
    if modrm & 0xC0 == 0x40:
        if len(ins.raw) != 4:
            return None
        disp = int.from_bytes(ins.raw[2:3], "little", signed=True)
        value = ins.raw[3]
    elif modrm & 0xC0 == 0x80:
        if len(ins.raw) != 5:
            return None
        disp = int.from_bytes(ins.raw[2:4], "little", signed=True)
        value = ins.raw[4]
    else:
        return None
    if disp >= 0:
        return None
    return (-disp, value, len(ins.raw))


def frame_word_const(ins: Insn) -> Optional[Tuple[int, int, int]]:
    if _enabled():
        return _rust.frame_word_const(ins)
    return frame_word_const_py(ins)


def frame_word_const_py(ins: Insn) -> Optional[Tuple[int, int, int]]:
    """(frame depth, value, byte length) for `mov word [bp-N], imm`.

    A source-local word/Integer initializer, twin of
    frame_byte_const (probe ARTOPL: locals take C7 /0 like
    globals, Integer negatives two's-complement). The frame
    model names the depth; unclaimed depths stay BASM at
    the row. Params take the same bytes but have zero
    corpus sites, so the row declines them for now.
    """
    if ins.reloc or ins.id != X86_INS_MOV or ins.raw[:1] != b"\xC7":
        return None
    modrm = ins.raw[1] if len(ins.raw) > 1 else 0
    if modrm & 0xC7 not in (0x46, 0x86) \
            or (modrm >> 3) & 7 != 0:
        return None
    if modrm & 0xC0 == 0x40:
        if len(ins.raw) != 5:
            return None
        disp = int.from_bytes(ins.raw[2:3], "little", signed=True)
        value = int.from_bytes(ins.raw[3:5], "little")
    elif modrm & 0xC0 == 0x80:
        if len(ins.raw) != 6:
            return None
        disp = int.from_bytes(ins.raw[2:4], "little", signed=True)
        value = int.from_bytes(ins.raw[4:6], "little")
    else:
        return None
    if disp >= 0:
        return None
    return (-disp, value, len(ins.raw))


def byte_self_arith(insns: List[Insn], index: int
                    ) -> Optional[Tuple[int, str, int, int]]:
    """(data offset, op, arg, byte length) for `B[i] := ShortInt(B[i]) op N`.

    Item 4 statement catalog: signed byte self-arithmetic
    compiles to load, cbw, word op, truncating store (probes
    SSSUB/SSADD/SSINC/SSDEC in probes/py/bytematrix_probe.py -
    plain Byte arithmetic instead zeroes ah with 30 E4). `inc`
    and `dec` spell +1 and -1. Both memory words must name the
    same offset with clear relocs.
    """
    if index + 4 > len(insns):
        return None
    load, ext, op, store = insns[index:index + 4]
    if load.reloc or load.id != X86_INS_MOV or load.raw[:1] != b"\xA0" \
            or len(load.raw) != 3:
        return None
    if ext.reloc or ext.raw != b"\x98":
        return None
    if op.reloc:
        return None
    if op.raw[:1] == b"\x2D" and len(op.raw) == 3:
        oper, arg = "-", int.from_bytes(op.raw[1:3], "little")
    elif op.raw[:1] == b"\x05" and len(op.raw) == 3:
        oper, arg = "+", int.from_bytes(op.raw[1:3], "little")
    elif op.raw == b"\x40":
        oper, arg = "+", 1
    elif op.raw == b"\x48":
        oper, arg = "-", 1
    else:
        return None
    if store.reloc or store.id != X86_INS_MOV or store.raw[:1] != b"\xA2" \
            or len(store.raw) != 3:
        return None
    addr = int.from_bytes(load.raw[1:3], "little")
    if int.from_bytes(store.raw[1:3], "little") != addr:
        return None
    return (addr, oper, arg,
            len(load.raw) + len(ext.raw) + len(op.raw) + len(store.raw))


def byte_add_word(insns: List[Insn], index: int
                  ) -> Optional[Tuple[int, int, int, int]]:
    """(store offset, addend offset, byte offset, byte length).

    Item 4 statement catalog: `D := S + ShortInt(B[i])`
    compiles to load, cbw, add, word store (probe BSADDW in
    probes/py/bytematrix_probe.py, ADDV for distinct
    destination and addend). Relocs never qualify.
    """
    if index + 4 > len(insns):
        return None
    load, ext, add, store = insns[index:index + 4]
    if load.reloc or load.id != X86_INS_MOV or load.raw[:1] != b"\xA0" \
            or len(load.raw) != 3:
        return None
    if ext.reloc or ext.raw != b"\x98":
        return None
    if add.reloc or add.id != X86_INS_ADD or add.raw[:2] != b"\x03\x06" \
            or len(add.raw) != 4:
        return None
    if store.reloc or store.id != X86_INS_MOV \
            or store.raw[:1] != b"\xA3" or len(store.raw) != 3:
        return None
    byte_addr = int.from_bytes(load.raw[1:3], "little")
    word_addr = int.from_bytes(add.raw[2:4], "little")
    store_addr = int.from_bytes(store.raw[1:3], "little")
    return (store_addr, word_addr, byte_addr,
            len(load.raw) + len(ext.raw) + len(add.raw) + len(store.raw))


def byte_arith_test(insns: List[Insn], index: int
                    ) -> Optional[Tuple[str, int, int, int, str, int, int]]:
    """(kind, byte offset, imm, word offset, jcc, target, length).

    Item 4 statement catalog: computed comparisons of a word
    variable against a signed-byte expression, the disjunct guards
    of the command dispatch chain (vision:
    docs/visions/vision_872e_dispatch.md; probes OR4-OR9 in
    probes/py/vn_orofands_probe.py):

        mov al, [B] ; cwde ; add ax, N ; cmp ax, [W] ; jcc
        mov al, [B] ; cwde ; mov dx, ax ; mov al, [B] ; cwde ;
        add ax, N ; add ax, dx ; cmp ax, [W] ; jcc

    kind is "add" (`B + N`) or "dbl" (`B + N + B`; the direction
    doubles through the dx save because `2 * B + N` compiles a
    six-byte-shorter shl run, probe OR5, while `B + N + B` and
    `(B + N) + B` both reproduce the save form, OR8/OR9). The
    comparison reads `(expr) rel W` through the jcc. Relocs never
    qualify.
    """
    if index + 4 > len(insns):
        return None
    first, second = insns[index:index + 2]
    if first.reloc or first.id != X86_INS_MOV or first.raw[:1] != b"\xA0" \
            or len(first.raw) != 3:
        return None
    if second.reloc or second.raw != b"\x98":
        return None
    byte_off = int.from_bytes(first.raw[1:3], "little")
    pos = index + 2
    kind = "add"
    if pos + 4 <= len(insns) and insns[pos].raw == b"\x8B\xD0" \
            and not insns[pos].reloc:
        # doubled term: mov dx, ax ; mov al, [B] ; cwde ; ...
        pos += 1
        if pos + 1 >= len(insns):
            return None
        load = insns[pos]
        ext = insns[pos + 1]
        if load.reloc or load.id != X86_INS_MOV \
                or load.raw[:1] != b"\xA0" or len(load.raw) != 3:
            return None
        if ext.reloc or ext.raw != b"\x98":
            return None
        if int.from_bytes(load.raw[1:3], "little") != byte_off:
            return None
        kind = "dbl"
        pos += 2
    add = insns[pos] if pos < len(insns) else None
    if add is None or add.reloc or add.id != X86_INS_ADD \
            or add.raw[:1] != b"\x05" or len(add.raw) != 3:
        return None
    imm = int.from_bytes(add.raw[1:3], "little")
    pos += 1
    if kind == "dbl":
        link = insns[pos] if pos < len(insns) else None
        if link is None or link.reloc or link.raw != b"\x03\xC2":
            return None
        pos += 1
    cmp_ins = insns[pos] if pos < len(insns) else None
    jcc = insns[pos + 1] if pos + 1 < len(insns) else None
    if cmp_ins is None or jcc is None:
        return None
    if cmp_ins.reloc or cmp_ins.id != X86_INS_CMP \
            or cmp_ins.raw[:2] != b"\x3B\x06" or len(cmp_ins.raw) != 4:
        return None
    if jcc.reloc or len(jcc.raw) != 2 or jcc.branch_target is None:
        return None
    word_off = int.from_bytes(cmp_ins.raw[2:4], "little")
    length = sum(len(x.raw) for x in insns[index:pos + 2])
    return (kind, byte_off, imm, word_off,
            jcc.mnemonic or "", jcc.branch_target, length)


def or_ands_chain(insns: List[Insn], index: int,
                  helpers: Optional[Dict[int, HelperShape]] = None
                  ) -> Optional[Tuple[List[List[Tuple]], int, int, int]]:
    """(disjuncts, body, end, byte length) for an or-of-ands if.

    Item 4 statement catalog (command dispatch vision:
    docs/visions/vision_872e_dispatch.md; probes OR1-OR4 in
    probes/py/vn_orofands_probe.py): a compound `if (a and b) or
    (c and d) ... then begin BODY end` compiles its guards as a run
    where, inside a disjunct, each guard's true edge moves to the next
    guard (or into the shared body for the disjunct's last guard) and
    every guard's false edge goes to the next disjunct (or to the
    body's end for the last disjunct). The last false edge may be a
    jmp placed between guards.

    Returns the disjuncts as lists of (kind, tuple, role, length)
    where kind is "num" (num_cond), "arith" (byte_arith_test) or,
    with `helpers`, "str" (str_eq_cmp) and
    role is "true" when the recorded jcc is the guard's true edge,
    plus the body start, the end address, and the chain's byte length
    (start to body, guard transfers included). None unless every
    disjunct keeps one false target, the true edges chain in address
    order, and the body and end sit after the last guard. A single
    disjunct qualifies only when a guard's false edge moved through a
    transfer: that mixed far/near `and` (the join past short range
    only from the first guard, probes MX1/MX2 in
    probes/py/vn_mxchain_probe.py) has no other faithful spelling,
    while an all-near `and` belongs to the plain if machinery.
    """
    if index < 0 or index >= len(insns):
        return None
    guards: List[Tuple[int, str, Tuple, str, int, int, int]] = []
    pos = index
    while pos < len(insns):
        got = num_cond(insns, pos)
        kind = "num"
        if got is None or got[0] not in ("mem", "reg") \
                or JCC_TAKEN.get(got[5]) is None \
                and JCC_SKIP.get(got[5]) is None:
            got = byte_arith_test(insns, pos)
            kind = "arith"
        if got is None and helpers is not None:
            # String guards (probes SOA1/SOA2 in
            # probes/py/strorand_probe.py): `(S = 'a')` threads like
            # a numeric guard, `jne` being its skip and `je` its
            # taken edge.
            try:
                got = str_eq_cmp(insns, pos, helpers)
            except Exception:
                got = None
            kind = "str"
        if got is None:
            break
        if kind == "num":
            jcc = got[5]
            target = got[6]
            length = got[7]
        elif kind == "str":
            jcc = "je" if got[4] == "<>" else "jne"
            target = got[2]
            length = got[3]
        else:
            jcc = got[4]
            target = got[5]
            length = got[6]
        if jcc in ("je-over",) or target is None:
            break
        nxt = pos
        total = 0
        while nxt < len(insns) and total < length:
            total += len(insns[nxt].raw)
            nxt += 1
        if total != length or nxt >= len(insns):
            return None
        ft = insns[nxt].addr
        ft_eff = ft
        if (insns[nxt].id == X86_INS_JMP and not _has_pfx(insns[nxt].raw, b"\xf2")) and not insns[nxt].reloc \
                and insns[nxt].branch_target is not None:
            ft_eff = insns[nxt].branch_target
        guards.append((insns[pos].addr, kind, got, jcc, target,
                       ft_eff, length, bool(ft_eff != ft)))
        pos = nxt
        if (insns[nxt].id == X86_INS_JMP and not _has_pfx(insns[nxt].raw, b"\xf2")):
            pos = nxt + 1
    if len(guards) < 1 or pos >= len(insns):
        return None
    body = insns[pos].addr
    entries: List[Tuple] = []
    for k, (addr, kind, got, jcc, target, ft_eff, length,
            moved) in enumerate(guards):
        nxt_addr = guards[k + 1][0] if k + 1 < len(guards) else None
        if target == body or (nxt_addr is not None and target == nxt_addr):
            true_exit, false_exit = target, ft_eff
        elif ft_eff == body or (nxt_addr is not None
                                and ft_eff == nxt_addr):
            true_exit, false_exit = ft_eff, target
        else:
            return None
        if true_exit == false_exit:
            return None
        role = "true" if target == true_exit else "false"
        entries.append((addr, kind, got, role, true_exit, false_exit,
                        length, moved))
    disjuncts: List[List[Tuple]] = []
    k = 0
    end = None
    while k < len(entries):
        first_false = entries[k][5]
        run: List[Tuple] = []
        while True:
            if k >= len(entries):
                return None
            addr, kind, got, role, true_exit, false_exit, length, _moved = \
                entries[k]
            if false_exit != first_false:
                return None
            run.append((kind, got, role, length))
            k += 1
            if true_exit == body:
                break
            if k >= len(entries) or entries[k][0] != true_exit:
                return None
        disjuncts.append(run)
        if k < len(entries) and entries[k][0] == first_false:
            continue
        end = first_false
        if k != len(entries):
            return None
    if end is None or end <= body:
        return None
    if len(disjuncts) < 2 and not any(g[7] for g in guards):
        return None
    return (disjuncts, body, end, body - guards[0][0])


def word_sub_byte_assign(insns: List[Insn], index: int
                         ) -> Optional[Tuple[int, int, bool, int, bool,
                                             int]]:
    """(word offset, byte offset, doubled, arg, imm first, length).

    Item 4 statement catalog: a word-destination subtraction of a
    widened ShortInt term, `G := G - C - B` (imm first), `G := G
    - B - C` or `G := G - 2 * B - C` (term first). Probes
    SB1/SB2/SB5/SB8 in probes/py/vn_subprobe.py bank the four
    spellings against the artifact's blocks (the level-up body's
    `mov dx, ax`/`sub ax, dx` pairs): the term is evaluated first
    into the dx save, the constant subtracts in source order, and
    `2 * B` doubles with `shl ax, 1`:

        mov al, [B] ; cbw ; [shl ax, 1] ; mov dx, ax ;
        mov ax, [G] ; sub ax, ... ; sub ax, ... ; mov [G], ax

    where the two accumulator subtractions are `sub ax, imm16`
    and `sub ax, dx` in either order. Relocs never qualify, and
    a high-bit immediate needs no spelling (no such site).
    """
    if index + 7 > len(insns):
        return None
    load, ext = insns[index:index + 2]
    if load.reloc or load.id != X86_INS_MOV or load.raw[:1] != b"\xA0" \
            or len(load.raw) != 3:
        return None
    if ext.reloc or ext.raw != b"\x98":
        return None
    byte_off = int.from_bytes(load.raw[1:3], "little")
    pos = index + 2
    doubled = False
    if not insns[pos].reloc and insns[pos].raw == b"\xD1\xE0":
        doubled = True
        pos += 1
    if pos + 5 > len(insns):
        return None
    save, wload = insns[pos:pos + 2]
    if save.reloc or save.raw != b"\x8B\xD0":
        return None
    if wload.reloc or wload.id != X86_INS_MOV or wload.raw[:1] != b"\xA1" \
            or len(wload.raw) != 3:
        return None
    word_off = int.from_bytes(wload.raw[1:3], "little")
    pos += 2
    store = insns[pos + 2]
    if store.reloc or store.id != X86_INS_MOV \
            or store.raw[:1] != b"\xA3" or len(store.raw) != 3:
        return None
    if int.from_bytes(store.raw[1:3], "little") != word_off:
        return None
    kinds: List[str] = []
    arg = None
    for op in insns[pos:pos + 2]:
        if op.reloc:
            return None
        if op.raw[:1] == b"\x2D" and len(op.raw) == 3:
            kinds.append("imm")
            arg = int.from_bytes(op.raw[1:3], "little")
        elif op.raw == b"\x2B\xC2":
            kinds.append("dx")
        else:
            return None
    if arg is None or arg >= 0x8000 or sorted(kinds) != ["dx", "imm"]:
        return None
    length = sum(len(insns[k].raw) for k in range(index, pos + 3))
    return (word_off, byte_off, doubled, arg, kinds[0] == "imm", length)


def word_sub_mul_assign(insns: List[Insn], index: int
                       ) -> Optional[Tuple[int, int, int, int, int]]:
    if _enabled():
        return _rust.word_sub_mul_assign(insns, index)
    return word_sub_mul_assign_py(insns, index)


def word_sub_mul_assign_py(insns: List[Insn], index: int
                       ) -> Optional[Tuple[int, int, int, int, int]]:
    """(word offset, term a, term b, mul, byte length), else None.

    Item 4 statement catalog: a word-destination subtraction of a
    scaled word difference, `G := G - (A - B) * N`, probes
    WT1/WT2/WT3 in probes/py/vn_wordmul_probe.py: TPC keeps the
    difference in a register pair, scales through `mul dx` for
    constants it does not strength-reduce, and subtracts through
    the dx save - the last reverse-ModRM form the level-up
    neighbourhood showed:

        mov ax, [A] ; sub ax, [B] ; mov dx, N ; mul dx ;
        mov dx, ax ; mov ax, [G] ; sub ax, dx ; mov [G], ax

    `(A - B) * N` and `N * (A - B)` compile identically (WT2),
    so the caller renders the difference-first spelling; a mul
    pair kept in a named variable instead stores the low word
    (WT3). Relocs never qualify.
    """
    if index + 9 > len(insns):
        return None
    load_a, sub_b, set_mul, mul, save, load_g, sub_dx, store = \
        insns[index:index + 8]
    if store.reloc or store.id != X86_INS_MOV or store.raw[:1] != b"\xA3" \
            or len(store.raw) != 3:
        return None
    if load_a.reloc or load_a.id != X86_INS_MOV \
            or load_a.raw[:1] != b"\xA1" or len(load_a.raw) != 3:
        return None
    if sub_b.reloc or sub_b.raw[:2] != b"\x2B\x06" \
            or len(sub_b.raw) != 4:
        return None
    if set_mul.reloc or set_mul.raw[:1] != b"\xBA" \
            or len(set_mul.raw) != 3:
        return None
    if mul.reloc or mul.raw != b"\xF7\xE2":
        return None
    if save.reloc or save.raw != b"\x8B\xD0":
        return None
    if load_g.reloc or load_g.id != X86_INS_MOV \
            or load_g.raw[:1] != b"\xA1" or len(load_g.raw) != 3:
        return None
    if sub_dx.reloc or sub_dx.raw != b"\x2B\xC2":
        return None
    word_off = int.from_bytes(store.raw[1:3], "little")
    if int.from_bytes(load_g.raw[1:3], "little") != word_off:
        return None
    term_a = int.from_bytes(load_a.raw[1:3], "little")
    term_b = int.from_bytes(sub_b.raw[2:4], "little")
    if term_a == term_b:
        return None
    mul_val = int.from_bytes(set_mul.raw[1:3], "little")
    length = sum(len(insns[index + k].raw) for k in range(8))
    return (word_off, term_a, term_b, mul_val, length)


def byte_expr_word(insns: List[Insn], index: int
                   ) -> Optional[Tuple[int, Optional[int], int, str, int, int]]:
    """(byte offset, mul, word offset, op, arg, byte length), else None.

    Item 4 statement catalog: a widened byte-destination
    expression `B := B + W op C` (`mul` None) or
    `B := B + W * 3 op C` (`mul` 3) with a ShortInt destination
    and an Integer addend compiles to load, cwde, add, tail,
    store (probes AR1/AR6/AR7 in probes/py/vn_modrm_probe.py:
    the reverse ModRM forms `8B F0`/`8B D0`/`03 C2` are TPC
    expression encodings, not a foreign compiler's, and a Word
    addend compiles a different chain, probe AR6):

        mov al, [B] ; cwde ; add ax, [W] ; <tail> ; mov [B], al
        mov ax, [W] ; mov si, ax ; shl ax, 1 ; add ax, si ;
        mov dx, ax ; mov al, [B] ; cwde ; add ax, dx ;
        <tail> ; mov [B], al                        (mul = 3)

    `tail` is `inc ax`, `dec ax`, `add ax, imm16` or
    `sub ax, imm16` and yields (op, arg) as +/-1 or +/-imm.
    Relocs never qualify.
    """
    if index + 5 > len(insns):
        return None
    mul: Optional[int] = None
    pos = index
    if insns[pos].raw[:1] == b"\xA1" and len(insns[pos].raw) == 3 \
            and index + 10 <= len(insns) \
            and insns[pos + 1].raw == b"\x8B\xF0" \
            and insns[pos + 2].raw == b"\xD1\xE0" \
            and insns[pos + 3].raw == b"\x01\xF0" \
            and insns[pos + 4].raw == b"\x8B\xD0" \
            and not any(insns[pos + k].reloc for k in range(5)):
        mul = 3
        pos = index + 5
    load, ext, add, tail, store = insns[pos:pos + 5]
    if load.reloc or load.id != X86_INS_MOV or load.raw[:1] != b"\xA0" \
            or len(load.raw) != 3:
        return None
    if ext.reloc or ext.raw != b"\x98":
        return None
    if add.reloc or add.id != X86_INS_ADD:
        return None
    if mul is None:
        if add.raw[:2] != b"\x03\x06" or len(add.raw) != 4:
            return None
        word_addr = int.from_bytes(add.raw[2:4], "little")
    else:
        if add.raw != b"\x03\xC2":
            return None
        word_addr = int.from_bytes(insns[index].raw[1:3], "little")
    if tail.reloc:
        return None
    if tail.raw == b"\x40":
        op, arg = "+", 1
    elif tail.raw == b"\x48":
        op, arg = "-", 1
    elif tail.raw[:1] == b"\x05" and len(tail.raw) == 3:
        op, arg = "+", int.from_bytes(tail.raw[1:3], "little")
    elif tail.raw[:1] == b"\x2D" and len(tail.raw) == 3:
        op, arg = "-", int.from_bytes(tail.raw[1:3], "little")
    else:
        return None
    if store.reloc or store.id != X86_INS_MOV or store.raw[:1] != b"\xA2" \
            or len(store.raw) != 3:
        return None
    byte_addr = int.from_bytes(load.raw[1:3], "little")
    if int.from_bytes(store.raw[1:3], "little") != byte_addr:
        return None
    length = sum(len(x.raw) for x in insns[index:pos + 5])
    return (byte_addr, mul, word_addr, op, arg, length)


def _const_word_push(insns: List[Insn], pos: int) -> Optional[Tuple[int, int]]:
    """(value, instruction count) for one constant word push, else None.

    A constant word argument compiles to `mov ax, imm; push
    ax` on an 8086 target and to a single `push imm` under
    {$G+} (imm8 sign-extended when it fits -128..127, else
    imm16; probes/py/gpluspush_probe.py). The value returns
    as an unsigned word either way.
    """
    if pos >= len(insns):
        return None
    ins = insns[pos]
    if ins.reloc:
        return None
    if ins.raw[:1] == b"\x6A" and len(ins.raw) == 2:
        return int.from_bytes(ins.raw[1:2], "little", signed=True) \
            & 0xFFFF, 1
    if ins.raw[:1] == b"\x68" and len(ins.raw) == 3:
        return int.from_bytes(ins.raw[1:3], "little"), 1
    if ins.raw[:1] == b"\xB8" and len(ins.raw) == 3 \
            and pos + 1 < len(insns) \
            and insns[pos + 1].raw == b"\x50" \
            and not insns[pos + 1].reloc:
        return int.from_bytes(ins.raw[1:3], "little"), 2
    return None


def writeln_call(insns: List[Insn], index: int,
                 helpers: Dict[int, HelperShape]
                 ) -> Optional[Tuple[int, int, int]]:
    """(file offset, literal offset, byte length) for `WriteLn(f, s)`, else None.

    Item 4 statement catalog. Compiler intrinsic (see the module docstring listing). `insns` is one gap's decoded instructions
    in address order and `index` a position in it; the shape is the
    28-byte argument sequence a `WriteLn(Text, 'literal')` call
    compiles to (probe WL1):

        mov di, file ; push ds ; push di
        mov di, lit  ; push cs ; push di
        xor ax, ax ; push ax
        call far Text.WriteStr ; call far Text.WriteLn ; call far IOResult

    The three helpers are matched by fingerprint (see helpers.py), not
    by offset, since System offsets move per program. The two `mov di`
    immediates are returned raw: `file` is a data-segment Text
    variable, `lit` a code-segment offset that must name a hoisted
    literal in the same procedure's run.
    """
    # Each entry is (mnemonic, opcode prefix, exact encoded length).
    want = ((X86_INS_MOV, b"\xbf", 3), (X86_INS_PUSH, b"\x1e", 1), (X86_INS_PUSH, b"\x57", 1),
            (X86_INS_MOV, b"\xbf", 3), (X86_INS_PUSH, b"\x0e", 1), (X86_INS_PUSH, b"\x57", 1),
            (X86_INS_XOR, b"\x31\xc0", 2), (X86_INS_PUSH, b"\x50", 1))
    names = ("text_write_str", "text_writeln", "io_check")
    if index + len(want) + len(names) > len(insns):
        return None
    window = insns[index:index + len(want)]
    for ins, (want_id, opcode, size) in zip(window, want):
        # The three far calls below carry a relocated segment word (the
        # loader rewrites it), but the argument setup is plain code, so
        # a relocated instruction here means the bytes are not this shape.
        if ins.id != want_id or ins.reloc \
                or not ins.raw.startswith(opcode) or len(ins.raw) != size:
            return None
    calls = insns[index + len(want):index + len(want) + len(names)]
    for ins, name in zip(calls, names):
        if ins.far_call is None or ins.id != X86_INS_LCALL:
            return None
        found = helpers.get(ins.far_call[1])
        if found is None or found.name != name:
            return None
    text_var = int.from_bytes(window[0].raw[1:3], "little")
    literal = int.from_bytes(window[3].raw[1:3], "little")
    length = sum(len(ins.raw) for ins in window) \
        + sum(len(ins.raw) for ins in calls)
    return text_var, literal, length


def les_ptr_load(insns: List[Insn], index: int
                 ) -> Optional[Tuple[int, int, bool, int]]:
    """(ptr offset, field addend, indexed, byte length) for a pointer load.

    Item 6 statement catalog. The two spellings probes M1/M2 in
    probes/py/les2_probe.py pin for typed-pointer access in a
    far procedure: `les di, [P]` (absolute, C4 3E) and
    `les di, [di+D]` (indexed, C4 BD, the index pre-scaled by
    the row's own shl/mul chain), each optionally followed by
    `add di, F` for a record-field offset (probes N1/N3 in
    probes/py/les3_probe.py). Only DI destinations occur;
    any relocated instruction stays bytes.
    """
    if index >= len(insns):
        return None
    first = insns[index]
    if first.reloc or first.id != X86_INS_LES or len(first.raw) != 4:
        return None
    if first.raw[:2] == b"\xc4\x3e":
        ptr = int.from_bytes(first.raw[2:4], "little")
        indexed = False
    elif first.raw[:2] == b"\xc4\xbd":
        ptr = int.from_bytes(first.raw[2:4], "little")
        indexed = True
    else:
        return None
    field = 0
    length = len(first.raw)
    if index + 1 < len(insns):
        nxt = insns[index + 1]
        if not nxt.reloc and nxt.id == X86_INS_ADD \
                and nxt.raw[:2] == b"\x81\xc7" and len(nxt.raw) == 4:
            field = int.from_bytes(nxt.raw[2:4], "little")
            length += len(nxt.raw)
    return ptr, field, indexed, length


def ptr_str_assign(insns: List[Insn], index: int,
                   helpers: Dict[int, HelperShape]
                   ) -> Optional[Tuple[int, int, int, int, int]]:
    """(ptr offset, field, literal, maxlen, byte length) for `P^.F := 'lit'`.

    Item 6 statement catalog. The through-pointer spelling of
    the `S := 'literal'` Insert-assign (probes N1/N3/Q1 in
    probes/py/les3_probe.py and probes/py/nfull_dump.py): the
    literal arm is unchanged (`mov di, lit ; push cs ;
    push di`), but the destination arrives far - `les di,
    [P]` or `les di, [di+D]`, optional `add di, F` - and
    pushes `es` instead of `ds`:

        mov di, lit ; push cs ; push di
        les di, [P] | les di, [di+D] ; [add di, F]
        push es ; push di
        mov ax, maxlen ; push ax
        call far bounded string copy

    The copy helper matches by fingerprint like str_const_assign.
    """
    want = ((X86_INS_MOV, b"\xbf", 3), (X86_INS_PUSH, b"\x0e", 1),
            (X86_INS_PUSH, b"\x57", 1))
    if index + len(want) + 1 > len(insns):
        return None
    window = insns[index:index + len(want)]
    for ins, (want_id, opcode, size) in zip(window, want):
        if ins.id != want_id or ins.reloc \
                or not ins.raw.startswith(opcode) or len(ins.raw) != size:
            return None
    got = les_ptr_load(insns, index + len(want))
    if got is None:
        return None
    ptr, field, _, loadlen = got
    loadcount = 1 + (1 if loadlen > 4 else 0)
    pos = index + len(want) + loadcount
    if pos + 5 > len(insns):
        return None
    push_es, push_di, mov_ax, push_ax = insns[pos:pos + 4]
    if push_es.raw != b"\x06" or push_es.reloc \
            or push_di.raw != b"\x57" or push_di.reloc \
            or mov_ax.raw[:1] != b"\xb8" or len(mov_ax.raw) != 3 \
            or mov_ax.reloc or push_ax.raw != b"\x50" \
            or push_ax.reloc:
        return None
    call = insns[pos + 4]
    if call.far_call is None or call.id != X86_INS_LCALL:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "str_insert":
        return None
    literal = int.from_bytes(window[0].raw[1:3], "little")
    maxlen = int.from_bytes(mov_ax.raw[1:3], "little")
    length = sum(len(ins.raw) for ins in insns[index:pos + 4]) \
        + len(call.raw)
    return ptr, field, literal, maxlen, length


def ptr_byte_store(insns: List[Insn], index: int
                   ) -> Optional[Tuple[int, int, int, int, int]]:
    """(ptr, field, disp, value, byte length) for `P^.B[d] := N`.

    Item 6 statement catalog. The through-pointer byte store
    (probe N2 in probes/py/les3_probe.py): `les di, [P]` or
    `les di, [di+D]`, optional `add di, F`, immediately
    followed by `mov byte es:[di+d], imm8` -

        les di, [P] | les di, [di+D] ; [add di, F]
        mov byte ptr es:[di+d], imm8

    Only the imm8 form occurs; any relocated instruction
    stays bytes.
    """
    got = les_ptr_load(insns, index)
    if got is None:
        return None
    ptr, field, _, loadlen = got
    loadcount = 1 + (1 if loadlen > 4 else 0)
    pos = index + loadcount
    if pos >= len(insns):
        return None
    store = insns[pos]
    if store.reloc or store.id != X86_INS_MOV or len(store.raw) != 5 \
            or store.raw[:3] != b"\x26\xc6\x45":
        return None
    disp = store.raw[3]
    value = store.raw[4]
    length = loadlen + len(store.raw)
    return ptr, field, disp, value, length


def ptr_str_source(insns: List[Insn], index: int,
                   helpers: Dict[int, HelperShape]
                   ) -> Optional[Tuple[int, int, int, int]]:
    """(ptr offset, var offset, maxlen, byte length) for `S := P^`.

    Item 6 statement catalog. The through-pointer source
    spelling of string assignment (probe Q1 in
    probes/py/q1_dump.py): the destination is an ordinary
    near string variable, the source arrives far -

        les di, [P]
        push es ; push di
        mov di, var ; push ds ; push di
        mov ax, maxlen ; push ax
        call far bounded string copy

    Only the whole-pointee form occurs (no `add di, F` -
    a fielded source is future work); the copy helper
    matches by fingerprint like str_const_assign. The
    destination maxlen types the destination, never the
    pointer.
    """
    got = les_ptr_load(insns, index)
    if got is None:
        return None
    ptr, field, _, loadlen = got
    if field:
        return None
    loadcount = 1 + (1 if loadlen > 4 else 0)
    pos = index + loadcount
    if pos + 6 > len(insns):
        return None
    push_es, push_di, mov_di, push_ds, push_di2, mov_ax = \
        insns[pos:pos + 6]
    if push_es.raw != b"\x06" or push_es.reloc \
            or push_di.raw != b"\x57" or push_di.reloc \
            or mov_di.id != X86_INS_MOV or mov_di.raw[:1] != b"\xbf" \
            or len(mov_di.raw) != 3 or mov_di.reloc \
            or push_ds.raw != b"\x1e" or push_ds.reloc \
            or push_di2.raw != b"\x57" or push_di2.reloc \
            or mov_ax.raw[:1] != b"\xb8" or len(mov_ax.raw) != 3 \
            or mov_ax.reloc:
        return None
    if pos + 8 > len(insns):
        return None
    push_ax, call = insns[pos + 6:pos + 8]
    if push_ax.raw != b"\x50" or push_ax.reloc:
        return None
    if call.far_call is None or call.id != X86_INS_LCALL:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "str_insert":
        return None
    var = int.from_bytes(mov_di.raw[1:3], "little")
    maxlen = int.from_bytes(mov_ax.raw[1:3], "little")
    length = sum(len(ins.raw) for ins in insns[index:pos + 7]) \
        + len(call.raw)
    return ptr, var, maxlen, length


def local_cmp_cond(insns: List[Insn], index: int
                   ) -> Optional[Tuple[str, int, int, bool, int, str,
                                        int, int]]:
    """(mem, depth, value, True, width, jcc, target, length) for local ifs.

    Item 6 statement catalog. The frame-local spelling of a
    numeric compare-and-skip (probe F1 in
    probes/py/framelocal_probe.py: counters compare through
    bare `[bp-N]` operands): `cmp` mem-imm plus a short skip
    jump, with the tuple conventions of num_cond (width 1
    for imm8, 2 for imm16, 0 for byte cells; `jcc` the skip
    jump) so if_cond_text and commit_cond render it
    unchanged. Only negative displacements (locals -
    parameters belong to the param rows) qualify; any
    relocated instruction stays bytes.
    """
    if index + 1 >= len(insns):
        return None
    first, second = insns[index], insns[index + 1]
    if first.reloc or second.reloc or first.id != X86_INS_CMP:
        return None
    if len(first.raw) == 4 and first.raw[:2] == b"\x83\x7e":
        width = 1
        disp = int.from_bytes(first.raw[2:3], "little", signed=True)
        value = first.raw[3]
    elif len(first.raw) == 6 and first.raw[:2] == b"\x81\xbe":
        width = 2
        disp = int.from_bytes(first.raw[2:4], "little", signed=True)
        value = int.from_bytes(first.raw[4:6], "little")
    elif len(first.raw) == 4 and first.raw[:2] == b"\x80\x7e":
        width = 0
        disp = int.from_bytes(first.raw[2:3], "little", signed=True)
        value = first.raw[3]
    elif len(first.raw) == 5 and first.raw[:2] == b"\x80\xbe":
        width = 0
        disp = int.from_bytes(first.raw[2:4], "little", signed=True)
        value = first.raw[4]
    else:
        return None
    if disp >= 0:
        return None
    if (JCC_SKIP_ID.get(second.id) if not _has_pfx(second.raw, b"\xf2") else None) is None \
            or len(second.raw) != 2 \
            or second.branch_target is None:
        return None
    length = len(first.raw) + len(second.raw)
    return ("mem", -disp, value, True, width, second.mnemonic,
            second.branch_target, length)


def _case_test(insns: List[Insn], index: int
               ) -> Optional[Tuple[int, bool, int, int, int]]:
    """(value, char form, next index, body addr, jne target) for one rung.

    A case test is `cmp ax, imm` (3D imm16 or 83 F8 imm8)
    or `cmp al, imm8` (3C) plus a short `jne` (probes
    C1..C5 in probes/py/case_probe.py): the selector rides
    ax/al from its single evaluation, and each test skips
    to the next rung, the else body, or the chain end.
    The imm8 form's value sign-extends; callers spell it
    by the selector kind.
    """
    if index + 1 >= len(insns):
        return None
    first, second = insns[index], insns[index + 1]
    if first.reloc or second.reloc or first.id != X86_INS_CMP \
            or (second.id != X86_INS_JNE or _has_pfx(second.raw, b"\xf2")) or len(second.raw) != 2 \
            or second.branch_target is None:
        return None
    if first.raw[:1] == b"\x3d" and len(first.raw) == 3:
        value, char_form = int.from_bytes(first.raw[1:3],
                                          "little"), False
    elif first.raw[:2] == b"\x83\xf8" and len(first.raw) == 3:
        # The imm8 sign-extends, so a high-bit byte is a
        # negative label; callers spell it by selector kind.
        value = int.from_bytes(first.raw[2:3], "little",
                               signed=True)
        char_form = False
    elif first.raw[:1] == b"\x3c" and len(first.raw) == 2:
        value, char_form = first.raw[1], True
    else:
        return None
    return value, char_form, index + 2, second.end, \
        second.branch_target


def case_chain(insns: List[Insn], index: int
               ) -> Optional[Tuple[Tuple[Tuple[int, bool, int, int,
                                                int, Optional[int]],
                                          ...],
                                   int, Optional[int], int]]:
    """Parse a `case` dispatch chain starting at its first test.

    Item 4 statement catalog. The selector value rides
    ax/al into a compare chain (probes C1..C5 in
    probes/py/case_probe.py): each arm is
    `cmp reg, imm ; jne NEXT` plus its body
    plus an exit `jmp END`, the last arm falls through to
    END, and an optional else body sits between the last
    exit jmp and END (the last test jumps to it). A user
    goto inside an arm still gets the compiler's own exit
    jmp behind it (probe C5), so the exit jmp is the
    arm's last instruction, never a Pascal goto.

    Returns (arms, end, else addr or None, byte length):
    each arm is (value, char form, test addr, body addr,
    body end, exit jmp addr or None for the fallthrough
    arm). Distinct values on one register only; any
    relocated comparison or transfer stays bytes.
    """
    # Cheap gate first: scan callers probe this at most
    # positions, and the address map below costs a full
    # pass over `insns` - only a real first rung pays it.
    if _case_test(insns, index) is None:
        return None
    by_addr = {ins.addr: pos for pos, ins in enumerate(insns)}

    def last_insn_before(addr: int) -> Optional[Insn]:
        pos = by_addr.get(addr)
        if pos is None or pos == 0:
            return None
        return insns[pos - 1]

    def exit_jmp(body_start: int, bound: int) -> Optional[Insn]:
        ins = last_insn_before(bound)
        if ins is None or ins.addr < body_start or ins.reloc \
                or (ins.id != X86_INS_JMP or _has_pfx(ins.raw, b"\xf2")) \
                or ins.branch_target is None \
                or ins.raw[:1] not in (b"\xeb", b"\xe9"):
            return None
        return ins

    arms: List[Tuple[int, bool, int, int, int, Optional[int]]] = []
    seen: Set[int] = set()
    char_form: Optional[bool] = None
    end: Optional[int] = None
    else_addr: Optional[int] = None
    cur = index
    while True:
        got = _case_test(insns, cur)
        if got is None:
            return None
        value, form, nxt, body_addr, target = got
        if char_form is None:
            char_form = form
        elif form != char_form:
            return None
        if value in seen:
            return None
        seen.add(value)
        test_addr = insns[cur].addr
        if target not in by_addr:
            return None
        following = _case_test(insns, by_addr[target]) \
            if end is None or target < end else None
        if following is not None:
            jmp = exit_jmp(body_addr, target)
            if jmp is None or jmp.branch_target is None \
                    or jmp.branch_target <= target:
                return None
            if end is None:
                end = jmp.branch_target
            elif jmp.branch_target != end:
                return None
            arms.append((value, form, test_addr, body_addr,
                         jmp.addr, jmp.addr))
            cur = by_addr[target]
            if len(arms) > 64:
                return None
            continue
        if end is not None and target == end:
            arms.append((value, form, test_addr, body_addr,
                         end, None))
            break
        jmp = exit_jmp(body_addr, target)
        if jmp is not None and jmp.branch_target is not None \
                and jmp.branch_target > target \
                and (end is None or jmp.branch_target == end):
            if end is None:
                end = jmp.branch_target
            else_addr = target
            arms.append((value, form, test_addr, body_addr,
                         jmp.addr, jmp.addr))
            break
        if end is None:
            end = target
            arms.append((value, form, test_addr, body_addr,
                         end, None))
            break
        return None
    if end is None or (end not in by_addr
                        and end != insns[-1].end):
        return None
    start = insns[index].addr
    return tuple(arms), end, else_addr, end - start


def param_copy_sequence(insns: List[Insn], index: int
                        ) -> Optional[Tuple[int, int, int, int,
                                            Optional[int]]]:
    """(param offset, temp depth, byte length, count, clamp).

    Item 6 statement catalog. The compiler-generated copy of
    a string value parameter into its frame temp
    (probes V1/V2 in probes/py/valstr_probe.py, V9/W9 temp
    packing, STRCAP in probes/py/strcapframe_probe.py):
    `lea di, [bp-D]` plus `lds si, [bp+O]` plus the
    length-first block move -

        lea di, [bp-D] ; lds si, [bp+O]
        lodsb ; stosb ; xchg cx, ax ; xor ch, ch ; rep movsb

    A `string[N]` parameter (N below 255; 255 compiles open)
    clamps the length first -

        lodsb ; cmp al, N ; jb +2 ; mov al, N ; stosb ; ...

    Only DI/SI destinations occur (the string instructions
    fix them); a relocated instruction inside the matched
    variant stays bytes. The veto covers only the variant's
    own instructions, so a relocated body instruction past
    an open copy (after the last copy of a prologue) still
    matches.
    Temp slots pack in parameter order with true sizes (W9: an
    array value temp shifts later string temps), so the
    depth need not be 256-aligned (an analyzed site copies
    to 0x102/0x202 under two unexplained prefix bytes -
    the slots still number by quotient, and a functioning
    build forces 256-byte open regions there). The caller
    checks O against the recovered value-string slots
    and D against the slot count, then drops the
    sequence - TPC regenerates it from the parameter
    declaration - recording D for temp references. `count`
    is the instruction count (7 open, 10 clamped) and
    `clamp` the clamped capacity, else None.
    """
    if index + 7 > len(insns):
        return None
    window = insns[index:index + 10]
    if window[0].reloc or window[1].reloc:
        return None
    lea, lds = window[0], window[1]
    if lea.id != X86_INS_LEA or len(lea.raw) not in (3, 4) \
            or lea.raw[:1] != b"\x8d":
        return None
    modrm = lea.raw[1]
    if modrm & 0xC7 not in (0x46, 0x86) \
            or (modrm >> 3) & 7 != 7:
        return None
    depth = int.from_bytes(lea.raw[2:], "little", signed=True)
    if depth >= 0:
        return None
    if lds.id != X86_INS_LDS or len(lds.raw) not in (3, 4) \
            or lds.raw[:1] != b"\xc5":
        return None
    modrm = lds.raw[1]
    if modrm & 0xC7 not in (0x46, 0x86) \
            or (modrm >> 3) & 7 != 6:
        return None
    param = int.from_bytes(lds.raw[2:], "little", signed=True)
    if param < 0:
        return None
    rest = [ins.raw for ins in window[2:]]
    if rest[:5] == [b"\xac", b"\xaa", b"\x91", b"\x30\xed",
                    b"\xf3\xa4"]:
        if any(ins.reloc for ins in window[2:7]):
            return None
        length = sum(len(ins.raw) for ins in window[:7])
        return param, -depth, length, 7, None
    if len(rest) < 8 or rest[0] != b"\xac":
        return None
    if len(rest[1]) != 2 or rest[1][:1] != b"\x3c":
        return None
    if rest[2] != b"\x72\x02":
        return None
    if len(rest[3]) != 2 or rest[3][:1] != b"\xb0":
        return None
    if rest[1][1] != rest[3][1]:
        return None
    if rest[4:] != [b"\xaa", b"\x91", b"\x30\xed",
                    b"\xf3\xa4"]:
        return None
    if any(ins.reloc for ins in window[2:10]):
        return None
    length = sum(len(ins.raw) for ins in window[:10])
    return param, -depth, length, 10, rest[1][1]


def param_copy_prologue(insns: List[Insn], index: int
                         ) -> Optional[Tuple[
                             Tuple[Tuple[int, int, Optional[int]],
                                   ...], int]]:
    """(copies, byte length) for a value-string copy prologue.

    Item 6 statement catalog. TPC's own prologue for
    value-string parameters (probes V1/V2 in
    probes/py/valstr_probe.py, STRCAP in
    probes/py/strcapframe_probe.py): the DS/ES setup, one copy
    per value parameter, then the DS restore -

        mov bx, ss ; mov es, bx ; mov bx, ds ; cld
        <copy> ...
        mov ds, bx

    The copies run from the highest parameter offset down, so
    the temp depths grow with the declaration order (V1: +0Eh
    copies to 100h, +0Ah to 200h). Each copy is (param offset,
    temp depth, clamp); the clamp is the `string[N]` capacity
    for clamped copies, else None. Dropping the whole prologue
    lets TPC regenerate it from the parameter declaration; the
    byte length covers every instruction of it.
    """
    if index + 5 > len(insns):
        return None
    setup = [b"\x8c\xd3", b"\x8e\xc3", b"\x8c\xdb", b"\xfc"]
    if [ins.raw for ins in insns[index:index + 4]] != setup:
        return None
    cursor = index + 4
    copies = []
    while cursor < len(insns):
        got = param_copy_sequence(insns, cursor)
        if got is None:
            break
        param, depth, _, count, clamp = got
        copies.append((param, depth, clamp))
        cursor += count
    if not copies or cursor >= len(insns):
        return None
    if insns[cursor].raw != b"\x8e\xdb":
        return None
    length = sum(len(ins.raw)
                 for ins in insns[index:cursor + 1])
    return tuple(copies), length


# First bytes that can open a string address arm: BF (mov
# di), 8D (lea), C4 (les), counter loads (8A/8B/A0/A1),
# B8 (immediate-first stride product, see str_table_arm).
_STR_ARM_FIRST = (0xBF, 0x8D, 0xC4, 0x8A, 0x8B, 0xA0,
                  0xA1, 0xB8)


def lea_str_arm(insns: List[Insn], index: int
                  ) -> Optional[Tuple[int, int]]:
    """(frame depth, byte length) for a local string address arm.

    Item 6 statement catalog. `lea di, [bp-D]` plus `push ss`
    plus `push di` (probe V1/V2 in probes/py/valstr_probe.py
    use the same arm for temp references): the frame-tier
    counterpart of the `mov di` plus `push ds`/`push cs`
    arms. Only DI destinations occur; the depth resolves
    through temp maps and locals maps at the row, never
    here. Any relocated instruction stays bytes.
    """
    if index + 3 > len(insns):
        return None
    lea, push_ss, push_di = insns[index:index + 3]
    if lea.id != X86_INS_LEA or lea.reloc or len(lea.raw) not in (3, 4) \
            or lea.raw[:1] != b"\x8d":
        return None
    modrm = lea.raw[1]
    if modrm & 0xC7 not in (0x46, 0x86) \
            or (modrm >> 3) & 7 != 7:
        return None
    depth = int.from_bytes(lea.raw[2:], "little", signed=True)
    if depth >= 0:
        return None
    if push_ss.raw != b"\x16" or push_ss.reloc \
            or push_di.raw != b"\x57" or push_di.reloc:
        return None
    return -depth, sum(len(ins.raw) for ins in (lea, push_ss, push_di))


def lea_str_assign(insns: List[Insn], index: int,
                   helpers: Dict[int, HelperShape]
                   ) -> Optional[Tuple[str, int, str, int, int, int]]:
    """(src kind, src, dst kind, dst, maxlen, length) for lea assigns.

    Item 6 statement catalog. Insert-assign shapes with a
    frame-tier or far-parameter arm (probes T2 in
    probes/py/strstmt_probe.py for arm order): two address
    arms - each a literal (`mov di ; push cs ; push di`), a
    near variable (`mov di ; push ds ; push di`), a local
    (`lea di ; push ss ; push di`, see lea_str_arm), or a far
    `var string` parameter (`les di, [bp+N] ; push es ; push
    di`) - plus `mov ax, maxlen ; push ax` plus the
    bounded-copy call.
    The first arm reads as the source, the second as the
    destination; at least one arm is frame-tier or a far
    parameter (all-near shapes belong to str_const_assign). The
    copy helper matches by fingerprint.
    """
    if index >= len(insns):
        return None
    head = insns[index]
    if head.reloc or not head.raw \
            or head.raw[0] not in _STR_ARM_FIRST:
        return None
    arms = []
    pos = index
    for _ in range(2):
        if pos + 3 > len(insns):
            return None
        first, second, third = insns[pos:pos + 3]
        if first.id == X86_INS_MOV and not first.reloc \
                and first.raw[:1] == b"\xbf" and len(first.raw) == 3 \
                and second.raw == b"\x0e" and not second.reloc \
                and third.raw == b"\x57" and not third.reloc:
            arms.append(("lit", int.from_bytes(first.raw[1:3],
                                                "little")))
            pos += 3
        elif first.id == X86_INS_MOV and not first.reloc \
                and first.raw[:1] == b"\xbf" and len(first.raw) == 3 \
                and second.raw == b"\x1e" and not second.reloc \
                and third.raw == b"\x57" and not third.reloc:
            arms.append(("mov", int.from_bytes(first.raw[1:3],
                                               "little")))
            pos += 3
        else:
            got = lea_str_arm(insns, pos)
            if got is not None:
                arms.append(("lea", got[0]))
                pos += 3
            else:
                # A scaled frame string-array element is a far
                # arm (`A[I] := ...`, probe farraydst_probe.py):
                # the element address plus `push ss ; push di`.
                try:
                    element = frame_array_arm(insns, pos)
                except Exception:
                    element = None
                if element is not None:
                    folded, stride, counter, arm_len = element
                    arms.append(("farray",
                                 (folded, stride, counter)))
                    pos += arm_len
                    if pos + 2 > len(insns):
                        return None
                    push_ss, push_di = insns[pos:pos + 2]
                    if push_ss.reloc or push_ss.raw != b"\x16" \
                            or push_di.reloc \
                            or push_di.raw != b"\x57":
                        return None
                    pos += 2
                elif first.id == X86_INS_LES and not first.reloc \
                        and first.raw[:2] == b"\xc4\x7e" \
                        and len(first.raw) == 3 \
                        and second.raw == b"\x06" and not second.reloc \
                        and third.raw == b"\x57" and not third.reloc:
                    # A far `var string` parameter arm.
                    depth = int.from_bytes(first.raw[2:3], "little",
                                           signed=True)
                    if depth <= 0:
                        return None
                    arms.append(("ptr", depth))
                    pos += 3
                else:
                    # A pointer table field is a far destination
                    # arm (`Tab[I]^.Name := local`).
                    push = ptr_table_push_arm(insns, pos)
                    if push is None:
                        # A scaled table element is a far arm
                        # (`L := Tab[I]` source,
                        # `Tab[I] := L` dest); the table layout
                        # and counter name resolve at the row
                        # (probe tablesrc_probe.py: the dest-first
                        # TPC order puts the element second).
                        table = str_table_arm(insns, pos)
                        if table is None:
                            return None
                        part, armlen = table
                        arms.append(("table", part))
                        pos += armlen
                        continue
                    part, field, armlen = push
                    arms.append(("ptable",
                                 ("ptable",) + part[1:] + (field,)))
                    pos += armlen
    if all(kind not in ("lea", "ptr", "farray", "table")
           for kind, _ in arms):
        return None
    if pos + 3 > len(insns):
        return None
    mov_ax, push_ax, call = insns[pos:pos + 3]
    if mov_ax.raw[:1] != b"\xb8" or len(mov_ax.raw) != 3 \
            or mov_ax.reloc or push_ax.raw != b"\x50" \
            or push_ax.reloc:
        return None
    if call.far_call is None or call.id != X86_INS_LCALL:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "str_insert":
        return None
    maxlen = int.from_bytes(mov_ax.raw[1:3], "little")
    length = sum(len(ins.raw) for ins in insns[index:pos + 2]) \
        + len(call.raw)
    (src_kind, src), (dst_kind, dst) = arms
    # All-near shapes belong to str_const_assign (and a future
    # var-to-var row, probe T2 in probes/py/strstmt_probe.py);
    # the arm gate above already requires a frame-tier side.
    return src_kind, src, dst_kind, dst, maxlen, length


def str_chain_arg_call(insns: List[Insn], index: int,
                       span_starts: Set[int],
                       ret_bytes: Dict[int, int],
                       helpers: Dict[int, HelperShape],
                       paragraph: Optional[int] = None,
                       cross_bytes: Optional[Dict[int, int]] = None
                       ) -> Optional[Tuple[int, List[Tuple[int, list]],
                                           int]]:
    """(target, args, byte length) for call arguments that are expressions.

    Main pre-entry pieces pass string expressions straight to a
    procedure (probe strarg_probe.py SA1 pins the lowering):
    each argument is evaluated into its own string temp, and its
    far pointer stays on the stack for the callee. TPC pushes
    arguments in declaration order, so the first definer is the
    first parameter. The bytes are a run of chain definers
    (str_expr_def) plus optional appends (str_expr_append), then
    the call:

        <definer Copy(S, 1, 4)>          (first parameter, level 1)
        <definer Copy(S, 5, 9)>          (second parameter, level 2)
        lcall callee

    Only expressions are accepted: a plain variable or literal
    argument rides the ordinary pushed-argument rows. `args`
    lists `(temp, parts)` in byte (declaration) order. The
    pushed total is four bytes per expression argument, which
    must equal the callee's `ret N` (`ret_bytes` for a near
    callee, `cross_bytes` for a far one); any other word
    arguments would sit before the first definer and stay
    unconverted. The call itself is an `lcall` with a resolved
    far target or a bare near `call`.
    """
    pos = index
    args: List[Tuple[int, list]] = []
    while True:
        hit = str_expr_def(insns, pos, helpers)
        if hit is None:
            break
        core, temp, inputs, deflen = hit
        parts: list = [("def", core, inputs)]
        pos = _adv_chain(insns, pos, deflen)
        if pos is None:
            return None
        while True:
            add = str_expr_append(insns, pos, helpers)
            if add is None:
                break
            parts.append(add[0])
            pos = _adv_chain(insns, pos, add[1])
            if pos is None:
                return None
        args.append((temp, parts))
    if not args or pos >= len(insns):
        return None
    call = insns[pos]
    if call.id == X86_INS_LCALL and call.far_call is not None             and len(call.raw) == 5:
        seg, off = call.far_call
        target = (seg << 16) | off
        want = (cross_bytes or {}).get(target)
        stop = pos + 1
    elif (call.id == X86_INS_CALL and not _has_pfx(call.raw, b"\xf2")) and call.raw[:1] == b"\xE8" \
            and len(call.raw) == 3 and not call.reloc:
        target = call.branch_target
        if target is None or target not in span_starts:
            return None
        want = ret_bytes.get(target)
        stop = pos + 1
    else:
        return None
    if want is None or want != 4 * len(args):
        return None
    length = sum(len(ins.raw) for ins in insns[index:stop])
    return target, args, length


def str_mixed_arg_call(insns: List[Insn], index: int,
                       span_starts: Set[int],
                       ret_bytes: Dict[int, int],
                       helpers: Dict[int, HelperShape],
                       paragraph: Optional[int] = None,
                       cross_bytes: Optional[Dict[int, int]] = None
                       ) -> Optional[Tuple[int, List[Tuple], int]]:
    """(target, items, byte length) for mixed chain/plain call args.

    String expressions beside plain arguments of one call
    (probe chainargmixed_probe.py M1-M8 pins the lowering):
    each chain evaluates into its own temp whose far pointer
    stays on the stack, and plain arguments push inline in
    declaration order -

        <definer 'zarcie:' + G>     (first parameter, level 1)
        <definer 'zarcie::' + G>    (second parameter, level 2)
        mov di, H ; push ds ; push di
        mov di, H ; push ds ; push di
        lea di, [bp-3] ; push ss ; push di
        lcall callee                (ret covers every argument)

    `items` lists ("chain", temp, parts) and ("plain", kind,
    pushes, start) in byte (declaration) order, with at
    least one of each (all-chain shapes stay with
    str_chain_arg_call, all-plain ones with call_with_args).
    Plain steps mirror call_with_args' renderable shapes
    (far, word, table, frame, long); the pushed total is
    four bytes per chain plus the plain bytes, which must
    equal the callee's `ret N`. The call itself is an
    `lcall` with a resolved far target or a bare near
    `call`. Any relocated setup stays bytes.
    """
    total = len(insns)
    items: List[Tuple] = []
    pushed = 0
    pos = index
    while pos < total:
        hit = str_expr_def(insns, pos, helpers)
        if hit is not None:
            core, temp, inputs, deflen = hit
            parts: list = [("def", core, inputs)]
            pos = _adv_chain(insns, pos, deflen)
            if pos is None:
                return None
            while True:
                add = str_expr_append(insns, pos, helpers)
                if add is None:
                    break
                parts.append(add[0])
                pos = _adv_chain(insns, pos, add[1])
                if pos is None:
                    return None
            items.append(("chain", temp, parts))
            pushed += 4
            continue
        ins = insns[pos]
        if ins.reloc:
            break
        # Scaled frame string-array element, then its far arm.
        frame_arm = frame_array_arm(insns, pos)
        if frame_arm is not None and pos + frame_arm[3] + 2 <= total:
            seg, off = insns[pos + frame_arm[3]:pos + frame_arm[3] + 2]
            if seg.raw == b"\x16" and not seg.reloc \
                    and off.raw == b"\x57" and not off.reloc:
                items.append(("plain", "frame", 2, pos))
                pushed += 4
                pos += frame_arm[3] + 2
                continue
        table = str_table_arm(insns, pos)
        if table is not None:
            _, arm = table
            items.append(("plain", "table", 2, pos))
            pushed += 4
            pos += arm
            continue
        # LongInt arg: word load, `cwd`, both halves pushed.
        if pos + 3 < total:
            setup, ext, hi, lo = insns[pos:pos + 4]
            if setup.id == X86_INS_MOV and not setup.reloc \
                    and setup.text.startswith("mov ax, ") \
                    and ext.raw == b"\x99" and not ext.reloc \
                    and hi.raw == b"\x52" and not hi.reloc \
                    and lo.raw == b"\x50" and not lo.reloc:
                items.append(("plain", "long", 2, pos))
                pushed += 4
                pos += 4
                continue
        # Far-pointer arg: setup + push seg + push off.
        if pos + 2 < total:
            setup, seg, off = insns[pos], insns[pos + 1], insns[pos + 2]
            if setup.id in (X86_INS_MOV, X86_INS_LEA, X86_INS_LES, X86_INS_LDS) \
                    and not setup.reloc \
                    and seg.id == X86_INS_PUSH and not seg.reloc \
                    and re.fullmatch(r"push (ds|ss|cs|es)",
                                     seg.text) \
                    and off.id == X86_INS_PUSH and not off.reloc \
                    and re.fullmatch(r"push (di|si|bx)", off.text):
                items.append(("plain", "far", 2, pos))
                pushed += 4
                pos += 3
                continue
        # Word arg: setup mov + push reg.
        if pos + 1 < total:
            setup, push = insns[pos], insns[pos + 1]
            if setup.id == X86_INS_MOV and not setup.reloc \
                    and push.id == X86_INS_PUSH and not push.reloc \
                    and push.raw in (b"\x50", b"\x53", b"\x51",
                                     b"\x52", b"\x56", b"\x57"):
                items.append(("plain", "word", 1, pos))
                pushed += 2
                pos += 2
                continue
        # Word arg: self-contained push mem.
        if ins.id == X86_INS_PUSH and not ins.reloc \
                and ((ins.raw[:2] == b"\xff\x36"
                      and len(ins.raw) == 4)
                     or (len(ins.raw) in (3, 4)
                         and ins.raw[:1] == b"\xff"
                         and (ins.raw[1] >> 3) & 7 == 6
                         and ins.raw[1] & 0xC7 in (0x46, 0x86)
                         and (len(ins.raw) == 4
                              or (ins.raw[1] & 0xC0) == 0x40))):
            items.append(("plain", "word", 1, pos))
            pushed += 2
            pos += 1
            continue
        break
    kinds = {item[0] for item in items}
    if kinds != {"chain", "plain"} or pos >= total:
        return None
    call = insns[pos]
    if call.id == X86_INS_LCALL and call.far_call is not None \
            and len(call.raw) == 5:
        seg, off = call.far_call
        target = (seg << 16) | off
        want = (cross_bytes or {}).get(target)
        stop = pos + 1
    elif (call.id == X86_INS_CALL and not _has_pfx(call.raw, b"\xf2")) and call.raw[:1] == b"\xE8" \
            and len(call.raw) == 3 and not call.reloc:
        target = call.branch_target
        if target is None or target not in span_starts:
            return None
        want = ret_bytes.get(target)
        stop = pos + 1
    else:
        return None
    if want is None or want != pushed:
        return None
    length = sum(len(ins.raw) for ins in insns[index:stop])
    return target, items, length


def str_table_eq_cmp(insns: List[Insn], index: int,
                     helpers: Dict[int, HelperShape]
                     ) -> Optional[Tuple[Tuple, int, int, int, str]]:
    """(part, literal, target, byte length, condition) for a table compare.

    One scaled string-table or record-field side compared with
    a code literal through the equality helper, then a bare
    je/jne (a record-field dispatch `if T[I].S = '...'`):

        <scaled table arm>        (see str_table_arm)
        mov di, lit ; push cs ; push di
        call far string equality
        je/jne target

    The table layout resolves at the row; `jne` spells `=`
    and `je` spells `<>` (probe EQB, same meaning as
    str_eq_cmp). Any relocated instruction stays bytes.
    """
    table = str_table_arm(insns, index)
    if table is None:
        return None
    part, arm = table
    pos = index + arm
    lit = str_chain_arm(insns, pos)
    if lit is None or lit[0] != "lit":
        return None
    _, literal, _ = lit
    pos += 3
    if pos + 2 > len(insns):
        return None
    call, jump = insns[pos], insns[pos + 1]
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "str_eq":
        return None
    if jump.reloc or not ((jump.id == X86_INS_JE and not _has_pfx(jump.raw, b"\xf2")) or (jump.id == X86_INS_JNE and not _has_pfx(jump.raw, b"\xf2"))) \
            or len(jump.raw) != 2 or jump.branch_target is None:
        return None
    text = "=" if (jump.id == X86_INS_JNE and not _has_pfx(jump.raw, b"\xf2")) else "<>"
    length = sum(len(ins.raw) for ins in insns[index:pos + 2])
    return part, literal, jump.branch_target, length, text


def str_operand_arm(insns: List[Insn], index: int
                    ) -> Optional[Tuple[str, object, int]]:
    """(kind, value, instruction count) for one non-literal string arm.

    The union of the string rows' address arms: a near variable
    (`mov`), a frame address (`lea`), a far `var string` parameter
    (`ptr`), a scaled table/record element (`table`, value the
    part tuple), or a pointer table field (`ptable`, value the
    full field part). The count is in instructions, the unit the
    pair matcher advances by. Literals decline - the literal rows
    own those compares.
    """
    if index < len(insns):
        head = insns[index]
        if head.reloc or not head.raw \
                or head.raw[0] not in _STR_ARM_FIRST:
            return None
    arm = str_chain_arm(insns, index)
    if arm is not None:
        kind, value, _ = arm
        if kind == "lit":
            return None
        # Every chain arm is three instructions (`mov`/`lea`/`les`
        # plus two pushes); str_chain_arm's third value is a byte
        # count, while this function's callers advance by
        # instruction index.
        return kind, value, 3
    table = str_table_arm(insns, index)
    if table is not None:
        part, length = table
        return "table", part, length
    push = ptr_table_push_arm(insns, index)
    if push is not None:
        part, field, length = push
        return "ptable", ("ptable",) + part[1:] + (field,), length
    return None


def str_pair_cmp(insns: List[Insn], index: int,
                 helpers: Dict[int, HelperShape]
                 ) -> Optional[Tuple[Tuple, Tuple, int, int, str]]:
    """(left, right, target, byte length, condition) for `S1 = S2`.

    Two non-literal string arms compared through the equality
    helper, then a bare je/jne (a two-variable compare
    `if A = B` / `until A = B`):

        <arm>                      (see str_operand_arm)
        <arm>
        call far string equality
        je/jne target

    Equality is symmetric, so the arm order needs no source
    distinction. `jne` spells `=` and `je` spells `<>` (probes
    EQB and SP1 in probes/py/strpair_probe.py, the same reading
    as str_eq_cmp). Any relocated instruction stays bytes.
    """
    left = str_operand_arm(insns, index)
    if left is None:
        return None
    pos = index + left[2]
    right = str_operand_arm(insns, pos)
    if right is None:
        return None
    pos += right[2]
    if pos + 2 > len(insns):
        return None
    call, jump = insns[pos], insns[pos + 1]
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "str_eq":
        return None
    if jump.reloc or not ((jump.id == X86_INS_JE and not _has_pfx(jump.raw, b"\xf2")) or (jump.id == X86_INS_JNE and not _has_pfx(jump.raw, b"\xf2"))) \
            or len(jump.raw) != 2 or jump.branch_target is None:
        return None
    text = "=" if (jump.id == X86_INS_JNE and not _has_pfx(jump.raw, b"\xf2")) else "<>"
    length = sum(len(ins.raw) for ins in insns[index:pos + 2])
    return ((left[0], left[1]), (right[0], right[1]),
            jump.branch_target, length, text)


def str_callres_cmp(insns: List[Insn], index: int,
                    span_starts: Set[int],
                    ret_plus: Dict[int, int],
                    helpers: Dict[int, HelperShape],
                    paragraph: Optional[int] = None
                    ) -> Optional[Tuple[Tuple, int, int, list, int, int,
                                        int, str]]:
    """(left, temp, target, args, call pos, jump target, length, cond).

    A parked string address compared against a string-function
    call result through the equality helper, then a bare
    je/jne (`if S = F(X)`; probes N1/K1 in
    probes/py/callres_probe.py):

        <arm>                      (see str_operand_arm)
        lea di, [bp-D] ; push ss ; push di (hidden result temp)
        <arg pushes> [push cs for manual-far]
        call target
        call far string equality
        je/jne target

    The call leaves its result pointer on the stack (only the
    explicit args pop), so the parked arm and the call result
    are the helper's two operands. `jne` spells `=` and `je`
    spells `<>` (the same reading as str_pair_cmp). The call
    position locates the argument pushes for the row; the
    hidden-temp depth feeds the frame workspace. Any
    relocated instruction stays bytes.
    """
    left = str_operand_arm(insns, index)
    if left is None:
        return None
    call_pos = index + left[2]
    try:
        calldef = str_expr_calldef(insns, call_pos, span_starts,
                                   ret_plus, helpers, paragraph)
    except Exception:
        calldef = None
    if calldef is None:
        return None
    temp, target, args, deflen = calldef
    pos = _adv_chain(insns, call_pos, deflen)
    if pos is None or pos + 2 > len(insns):
        return None
    call, jump = insns[pos], insns[pos + 1]
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "str_eq":
        return None
    if jump.reloc or not ((jump.id == X86_INS_JE and not _has_pfx(jump.raw, b"\xf2")) or (jump.id == X86_INS_JNE and not _has_pfx(jump.raw, b"\xf2"))) \
            or len(jump.raw) != 2 or jump.branch_target is None:
        return None
    text = "=" if (jump.id == X86_INS_JNE and not _has_pfx(jump.raw, b"\xf2")) else "<>"
    length = sum(len(ins.raw) for ins in insns[index:pos + 2])
    return ((left[0], left[1]), temp, target, args, call_pos,
            jump.branch_target, length, text)


def str_charelem_cmp(insns: List[Insn], index: int,
                     helpers: Dict[int, HelperShape]
                     ) -> Optional[Tuple[int, Tuple, Tuple, int, int,
                                         str]]:
    """(operand temp, char operand, right, jump target, length, condition).

    A char operand materialized through str_of_char compared
    against a following string address, then a bare je/jne
    (`if A1[I] = A0`; probes C2/C6 in
    probes/py/charelem_probe.py):

        lea di, [bp-D] ; push ss ; push di (operand temp)
        <char operand>              (see str_char_operand)
        call far str_of_char
        <arm>                       (see str_operand_arm)
        call far string equality
        je/jne target

    Split order only: the str_of_char result pointer stays on
    the stack across the second arm (the parked-first helper
    variant of probe C3 has no game site). `jne` spells `=`
    and `je` spells `<>` (the same reading as str_pair_cmp).
    The operand-temp depth feeds the frame workspace. Any
    relocated instruction stays bytes.
    """
    arm = str_chain_arm(insns, index)
    if arm is None or arm[0] != "lea":
        return None
    _, temp, _ = arm
    pos = index + 3
    chit = str_char_operand(insns, pos)
    if chit is None:
        return None
    (kind, ident, adjust), used = chit
    pos += used
    if pos >= len(insns):
        return None
    char_call = insns[pos]
    if char_call.id != X86_INS_LCALL or char_call.far_call is None:
        return None
    found = helpers.get(char_call.far_call[1])
    if found is None or found.name != "str_of_char":
        return None
    right = str_operand_arm(insns, pos + 1)
    if right is None:
        return None
    cpos = pos + 1 + right[2]
    if cpos + 2 > len(insns):
        return None
    call, jump = insns[cpos], insns[cpos + 1]
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "str_eq":
        return None
    if jump.reloc or not ((jump.id == X86_INS_JE and not _has_pfx(jump.raw, b"\xf2")) or (jump.id == X86_INS_JNE and not _has_pfx(jump.raw, b"\xf2"))) \
            or len(jump.raw) != 2 or jump.branch_target is None:
        return None
    text = "=" if (jump.id == X86_INS_JNE and not _has_pfx(jump.raw, b"\xf2")) else "<>"
    length = sum(len(ins.raw) for ins in insns[index:cpos + 2])
    return (temp, (kind, ident, adjust), (right[0], right[1]),
            jump.branch_target, length, text)


def str_idx_char_cmp(insns: List[Insn], index: int,
                     helpers: Dict[int, HelperShape]
                     ) -> Optional[Tuple[Optional[int], str, Tuple,
                                         str, int, int, int, str, int]]:
    """(temp, idxtype, idxval, basekind, baseval, imm, target, cond, length).

    Item 6 statement catalog. A string element compared
    against an immediate char with the index carried in di
    (probes C1/C2/C3 in probes/py/copyexpr_probe.py):

        <index producer> ; mov di, ax (8b f8, non-canonical)
        cmp [bp+di-N], imm8 ; jne/je A ; jmp B     (frame S)
        cmp [di+ABS], imm8 ; jne/je A ; jmp B      (global S)

    The producer is a zero-extended byte load (`mov al,
    [bp-I]/[ABS] ; xor ah, ah`, probe C2) or a Copy length
    (a `copyfn` definer plus `pop di ; pop es ;
    mov al, es:[di] ; xor ah, ah`, probes C1/C3: the
    core's `retf 8` leaves the hidden result pointer for
    the caller to pop, and the length rides es:[di]).
    A is the fallthrough (required at the jmp's end, the
    `if-then-goto` shape); `jne` spells `=` and `je`
    spells `<>` (the str_pair reading). Any relocated
    instruction stays bytes.
    """
    total = len(insns)
    if index >= total:
        return None
    temp = None
    idxtype = ""
    idxval: Tuple = ()
    pos = index
    try:
        got = str_expr_def(insns, index, helpers)
    except Exception:
        got = None
    if got is not None and got[0] == "copyfn":
        _, temp, inputs, deflen = got
        at = _adv_chain(insns, index, deflen)
        want = (b"\x5f", b"\x07", b"\x26\x8a\x05", b"\x30\xe4",
                b"\x8b\xf8")
        tails = (1, 1, 3, 2, 2)
        if at is None or at + 5 > total:
            return None
        tail = insns[at:at + 5]
        if any(t.reloc for t in tail):
            return None
        for ins, raw, size in zip(tail, want, tails):
            if ins.raw != raw or len(ins.raw) != size:
                return None
        idxtype = "copylen"
        idxval = inputs
        pos = at + 5
    else:
        load = insns[index]
        if load.reloc:
            return None
        ident = None
        space = ""
        if load.raw[:1] == b"\xa0" and len(load.raw) == 3:
            space = "global"
            ident = int.from_bytes(load.raw[1:3], "little")
        elif load.raw[:2] == b"\x8a\x46" and len(load.raw) == 3:
            disp = int.from_bytes(load.raw[2:3], "little",
                                  signed=True)
            if disp >= 0:
                return None
            space = "frame"
            ident = -disp
        elif load.raw[:2] == b"\x8a\x86" and len(load.raw) == 4:
            disp = int.from_bytes(load.raw[2:4], "little",
                                  signed=True)
            if disp >= 0:
                return None
            space = "frame"
            ident = -disp
        else:
            return None
        if index + 3 > total:
            return None
        clear, to_di = insns[index + 1:index + 3]
        if clear.reloc or to_di.reloc:
            return None
        if clear.raw != b"\x30\xe4" or len(clear.raw) != 2:
            return None
        if to_di.raw != b"\x8b\xf8" or len(to_di.raw) != 2:
            return None
        idxtype = "var"
        idxval = (space, ident)
        pos = index + 3
    if pos + 3 > total:
        return None
    cmp_, jcc, jump = insns[pos:pos + 3]
    if cmp_.reloc or jcc.reloc or jump.reloc:
        return None
    if len(cmp_.raw) != 5 or cmp_.raw[0] != 0x80:
        return None
    if cmp_.raw[1] == 0xBB:
        disp = int.from_bytes(cmp_.raw[2:4], "little",
                              signed=True)
        if disp >= 0:
            return None
        basekind, baseval = "frame", -disp
    elif cmp_.raw[1] == 0xBD:
        basekind = "global"
        baseval = int.from_bytes(cmp_.raw[2:4], "little")
    else:
        return None
    if not ((jcc.id == X86_INS_JE and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JNE and not _has_pfx(jcc.raw, b"\xf2"))) or len(jcc.raw) != 2 \
            or jcc.branch_target is None:
        return None
    if (jump.id != X86_INS_JMP or _has_pfx(jump.raw, b"\xf2")) or jump.branch_target is None \
            or len(jump.raw) not in (2, 3):
        return None
    if jcc.branch_target != jump.end \
            or jump.branch_target == jump.end:
        return None
    cond = "=" if (jcc.id == X86_INS_JNE and not _has_pfx(jcc.raw, b"\xf2")) else "<>"
    length = sum(len(ins.raw) for ins in insns[index:pos + 3])
    return (temp, idxtype, idxval, basekind, baseval,
            cmp_.raw[4], jump.branch_target, cond, length)


def _byte_counter_load(insns: List[Insn], index: int, scope: object
                       ) -> Optional[Tuple[Tuple[object, str, int],
                                           bool, int]]:
    """(counter, widened, endpos) for an unscaled frame index load.

    A frame counter loaded into di with no shift: byte
    widened (`mov al, [bp-N] ; xor ah, ah ; mov di, ax`)
    or word direct (`mov di, [bp-N]`, disp8 and disp16).
    Shared by the byte-table rows and matcher; the word
    rows use the scaled loader instead (disjoint by the
    shift).
    """
    total = len(insns)
    if index >= total:
        return None
    first = insns[index]
    if first.reloc:
        return None
    if first.raw[:1] == b"\x8a" \
            and ((len(first.raw) == 3 and first.raw[1] == 0x46)
                 or (len(first.raw) == 4 and first.raw[1] == 0x86)):
        if index + 3 > total:
            return None
        clear, to_di = insns[index + 1:index + 3]
        if clear.reloc or to_di.reloc:
            return None
        if clear.raw != b"\x30\xe4" or len(clear.raw) != 2:
            return None
        if to_di.raw != b"\x8b\xf8" or len(to_di.raw) != 2:
            return None
        disp = int.from_bytes(first.raw[2:], "little",
                              signed=True)
        if disp >= 0 or scope == "main":
            return None
        return (scope, "local", -disp), True, index + 3
    if first.raw[:1] == b"\x8b" \
            and ((len(first.raw) == 3 and first.raw[1] == 0x7E)
                 or (len(first.raw) == 4 and first.raw[1] == 0xBE)):
        disp = int.from_bytes(first.raw[2:], "little",
                              signed=True)
        if disp >= 0 or scope == "main":
            return None
        return (scope, "local", -disp), False, index + 1
    return None


def _byte_counter_load_adjust(insns: List[Insn], index: int,
                              scope: object
                              ) -> Optional[Tuple[Tuple[object, str, int],
                                                  bool, int, int]]:
    """(counter, widened, adjust, endpos) for an unscaled index load.

    The plain direct/widened loads (see _byte_counter_load,
    adjust 0) plus the single-`add ax, K` form (adjust cases
    in probes/py/bytetable_probe.py): a word counter loads
    ax (8B, not the di-direct form), a byte counter widens
    first, then exactly one imm16 add feeds `mov di, ax`.
    Sub adjusts and double adds are unobserved and stay
    out; the consumer decides the shift rules.
    """
    total = len(insns)
    if index >= total:
        return None
    got = _byte_counter_load(insns, index, scope)
    if got is not None:
        counter, widened, end = got
        return counter, widened, 0, end
    first = insns[index]
    if first.reloc or first.id != X86_INS_MOV:
        return None
    load = _index_counter_load(first)
    if load is None:
        return None
    space, ident, size = load
    if space != "local" or scope == "main":
        return None
    pos = index + 1
    if size == 1:
        if pos >= total or insns[pos].reloc \
                or insns[pos].raw != b"\x30\xe4":
            return None
        pos += 1
    if pos + 2 > total:
        return None
    add, mov_di = insns[pos], insns[pos + 1]
    if add.reloc or add.raw[:1] != b"\x05" or len(add.raw) != 3:
        return None
    if mov_di.reloc or mov_di.raw != b"\x8b\xf8":
        return None
    adjust = int.from_bytes(add.raw[1:3], "little")
    if not adjust:
        return None
    return (scope, "local", ident), size == 1, adjust, pos + 2


def word_table_idx_cmp(insns: List[Insn], index: int
                       ) -> Optional[Tuple[int, bool, str, int, int,
                                           int, str, str, int]]:
    """(depth, widened, width, base, imm, target, cond, jcc, length).

    Item 6 statement catalog. A word/integer/byte table
    element compared against a sign-extended immediate
    with a frame counter (probes IFBREAK1/GOTO1 in
    probes/py/table3732_probe.py, BCMPB/BCMPW in
    probes/py/bytetable_probe.py):

        <counter load> ; shl di, 1 ;
          cmp [di+ABS], imm8 ; jcc-over ; jmp-out    (word)
        <counter load> ;
          cmp byte [di+ABS], imm8 ; jcc-over ; jmp-out (byte)

    The counter load is shared (see _byte_counter_load);
    the shift decides the width. The over-jump lands on
    the jmp's end (the `if-then-goto` shape); its
    taken-meaning is the fallthrough, so `jne` spells
    `=`, `je` `<>`, and the signed/unsigned pairs their
    negations. Any relocated instruction stays bytes.
    """
    total = len(insns)
    got = _byte_counter_load(insns, index, None)
    if got is None:
        return None
    (_, _, depth), widened, pos = got
    width = "byte"
    if pos < total and not insns[pos].reloc \
            and insns[pos].raw == b"\xd1\xe7":
        width = "word"
        pos += 1
    if pos + 3 > total:
        return None
    cmp_, jcc, jump = insns[pos:pos + 3]
    want = b"\x83\xbd" if width == "word" else b"\x80\xbd"
    if cmp_.reloc or len(cmp_.raw) != 5 or cmp_.raw[:2] != want:
        return None
    if jump.reloc or (jump.id != X86_INS_JMP or _has_pfx(jump.raw, b"\xf2")) \
            or len(jump.raw) not in (2, 3) \
            or jump.branch_target is None:
        return None
    cond = {"jne": "=", "je": "<>", "jl": ">=", "jge": "<",
            "jle": ">", "jg": "<=", "jb": ">=", "jae": "<",
            "jbe": ">", "ja": "<="}.get(jcc.mnemonic)
    if cond is None or len(jcc.raw) != 2 or jcc.reloc \
            or jcc.branch_target is None:
        return None
    if jcc.branch_target != jump.end \
            or jump.branch_target == jump.end:
        return None
    base = int.from_bytes(cmp_.raw[2:4], "little")
    imm = cmp_.raw[4]
    if width == "word" and imm >= 0x80:
        imm -= 0x100
    length = sum(len(ins.raw) for ins in insns[index:pos + 3])
    return (depth, widened, width, base, imm, jump.branch_target,
            cond, jcc.mnemonic, length)


def str_chain_arm(insns: List[Insn], index: int
                  ) -> Optional[Tuple[str, int, int]]:
    """(kind, value, byte length) for one string address arm.

    Item 6 statement catalog. One address operand for the
    string-expression rows (see str_expr_chain): a literal
    (`mov di ; push cs ; push di`), a near variable (`mov di
    ; push ds ; push di`), a frame address (`lea di ;
    push ss ; push di`, see lea_str_arm), or a far `var
    string` parameter (`les di, [bp+N] ; push es ; push di`).
    Any relocated instruction stays bytes.
    """
    if index + 3 > len(insns):
        return None
    first, second, third = insns[index:index + 3]
    if first.id == X86_INS_MOV and not first.reloc \
            and first.raw[:1] == b"\xbf" and len(first.raw) == 3 \
            and second.raw == b"\x0e" and not second.reloc \
            and third.raw == b"\x57" and not third.reloc:
        return ("lit", int.from_bytes(first.raw[1:3], "little"),
                len(first.raw) + 2)
    if first.id == X86_INS_MOV and not first.reloc \
            and first.raw[:1] == b"\xbf" and len(first.raw) == 3 \
            and second.raw == b"\x1e" and not second.reloc \
            and third.raw == b"\x57" and not third.reloc:
        return ("mov", int.from_bytes(first.raw[1:3], "little"),
                len(first.raw) + 2)
    got = lea_str_arm(insns, index)
    if got is not None:
        depth, length = got
        return ("lea", depth, length)
    if not first.reloc and first.id == X86_INS_LES \
            and first.raw[:2] == b"\xc4\x7e" and len(first.raw) == 3 \
            and second.raw == b"\x06" and not second.reloc \
            and third.raw == b"\x57" and not third.reloc:
        # A far `var string` parameter: the slot holds the
        # pointer (`les di, [bp+N] ; push es ; push di`).
        depth = int.from_bytes(first.raw[2:3], "little", signed=True)
        if depth > 0:
            return ("ptr", depth, len(first.raw) + 2)
    return None


def _indexed_length_arg(insns, index):
    """(kind, value, byte length, insn count) or None.

    A frame-array element length byte, pushed as a Copy
    index/count word (probes T3/T4 in
    probes/py/threadcopy_probe.py): `mov al, [bp-I] ;
    xor ah, ah ; mov dx, S ; mul dx ; mov di, ax ;
    mov al, [bp+di-D] ; xor ah, ah ; push ax` (byte
    counter with widening, or the word-counter form
    without it). The scale repeats the element's own
    address arm, so the count reads the length byte at
    the element base; the row spells it as that element's
    Length. Any relocated setup stays bytes.
    """
    pos = index
    counter = None
    load = insns[pos] if pos < len(insns) else None
    if load is not None and load.id == X86_INS_MOV and not load.reloc:
        if load.raw[:2] == b"\x8a\x46" and len(load.raw) == 3:
            disp = int.from_bytes(load.raw[2:3], "little", signed=True)
            if disp < 0:
                counter = ("local", -disp)
        elif load.raw[:2] == b"\x8a\x86" and len(load.raw) == 4:
            disp = int.from_bytes(load.raw[2:4], "little", signed=True)
            if disp < 0:
                counter = ("local", -disp)
        elif load.raw[:2] == b"\x8b\x46" and len(load.raw) == 3:
            disp = int.from_bytes(load.raw[2:3], "little", signed=True)
            if disp < 0:
                counter = ("local", -disp)
        elif load.raw[:2] == b"\x8b\x86" and len(load.raw) == 4:
            disp = int.from_bytes(load.raw[2:4], "little", signed=True)
            if disp < 0:
                counter = ("local", -disp)
    if counter is not None:
        pos += 1
        if load.raw[0] == 0x8A:
            if pos >= len(insns) or insns[pos].reloc \
                    or insns[pos].raw != b"\x30\xe4":
                counter = None
            else:
                pos += 1
    if counter is not None:
        if pos + 3 > len(insns):
            return None
        stride_at, mul, mov_di = insns[pos:pos + 3]
        if stride_at.reloc or len(stride_at.raw) != 3 \
                or stride_at.raw[:1] not in (b"\xba", b"\xb9"):
            return None
        mul_op = b"\xf7\xe2" if stride_at.raw[0] == 0xBA else b"\xf7\xe1"
        if mul.reloc or mul.raw != mul_op:
            return None
        if mov_di.reloc or mov_di.raw != b"\x8b\xf8":
            return None
        stride = int.from_bytes(stride_at.raw[1:3], "little")
        if stride < 3:
            return None
        pos += 3
        if pos + 3 > len(insns):
            return None
        eload, widen, push = insns[pos:pos + 3]
        if eload.reloc or eload.id != X86_INS_MOV \
                or eload.raw[:1] != b"\x8a" or len(eload.raw) != 4 \
                or eload.raw[1] != 0x83:
            return None
        folded = -int.from_bytes(eload.raw[2:4], "little", signed=True)
        if folded <= 0:
            return None
        if widen.reloc or widen.raw != b"\x30\xe4" \
                or push.reloc or push.raw != b"\x50":
            return None
        length = sum(len(ins.raw) for ins in insns[index:pos + 3])
        return ("adj", ("farray", (folded, stride, counter), 0,
                        "byte"), length, pos + 3 - index)
    return None


def _word_push_cell(insns: List[Insn], index: int
                    ) -> Optional[Tuple[str, int, str]]:
    """(space, ident, kind) for a word-push cell load, else None.

    One `mov` loading a frame-local or global byte/word
    cell: the shared opener of plain, adjusted and
    differenced Copy index/count operands.
    """
    if index >= len(insns):
        return None
    first = insns[index]
    if first.id != X86_INS_MOV or first.reloc:
        return None
    for prefix, size, kind in ((b"\x8a\x46", 3, "byte"),
                               (b"\x8a\x86", 4, "byte"),
                               (b"\x8b\x46", 3, "word"),
                               (b"\x8b\x86", 4, "word")):
        if first.raw[:2] == prefix and len(first.raw) == size:
            disp = int.from_bytes(first.raw[2:], "little",
                                  signed=True)
            if disp < 0:
                return ("local", -disp, kind)
            return None
    if first.raw[:1] == b"\xa0" and len(first.raw) == 3:
        return ("global", int.from_bytes(first.raw[1:3], "little"),
                "byte")
    if first.raw[:1] == b"\xa1" and len(first.raw) == 3:
        return ("global", int.from_bytes(first.raw[1:3], "little"),
                "word")
    return None


def _word_push_adjust(insns: List[Insn], pos: int
                      ) -> Optional[Tuple[int, int, int]]:
    """(imm, steps, pos) for a cell adjustment run, else None.

    TPC emits repeated single-byte `inc`/`dec` for small
    constant adjustments on the widened byte path (probe
    AD1/AD2 in probes/py/copyadj_probe.py: `Length(T)+2`
    lowers to `inc ax ; inc ax`, each 1 byte against 3 for
    `add ax, imm16`); a lone imm add/sub covers the rest.
    Each source adjustment lowers separately without
    folding (probe copycomputed_probe.py K1/K2/K6: an imm
    add first, then the inc/dec run), so both may fire in
    that order.
    """
    imm = 0
    steps = 0
    if pos < len(insns):
        nxt = insns[pos]
        if not nxt.reloc and nxt.raw[:1] == b"\x05" \
                and len(nxt.raw) == 3:
            imm = int.from_bytes(nxt.raw[1:3], "little")
            pos += 1
        elif not nxt.reloc and nxt.raw[:1] == b"\x2d" \
                and len(nxt.raw) == 3:
            imm = -int.from_bytes(nxt.raw[1:3], "little")
            pos += 1
    while pos < len(insns):
        nxt = insns[pos]
        if nxt.reloc:
            break
        if nxt.raw == b"\x48":
            steps, pos = steps - 1, pos + 1
        elif nxt.raw == b"\x40":
            steps, pos = steps + 1, pos + 1
        else:
            break
    return imm, steps, pos


def _word_push_diff(insns: List[Insn], pos: int
                    ) -> Optional[Tuple[Tuple, int]]:
    """((minuend space, ident, kind, imm, steps), pos) else None.

    The minuend half of a two-cell difference (probe
    copycomputed_probe.py K1): a cell load with the shared
    adjustment grammar, without its own push (the caller
    takes `sub ax, dx ; push ax`).
    """
    mcell = _word_push_cell(insns, pos)
    if mcell is None:
        return None
    mspace, mident, mkind = mcell
    pos += 1
    if mkind == "byte":
        if pos >= len(insns) or insns[pos].raw != b"\x30\xe4" \
                or insns[pos].reloc:
            return None
        pos += 1
    got = _word_push_adjust(insns, pos)
    if got is None:
        return None
    mimm, msteps, pos = got
    return (mspace, mident, mkind, mimm, msteps), pos


def word_push_arg(insns: List[Insn], index: int
                  ) -> Optional[Tuple[str, int, int]]:
    """(kind, value, byte length, insn count) for one pushed word.

    Item 6 statement catalog. `mov ax, N ; push ax`
    (immediate), `push word [bp-N]` (frame local), or
    `push [w]` / `mov ax, [w] ; push ax` (global) - the
    index/count operands of Copy. A loaded cell takes one
    immediate add/sub and then an inc/dec run ("adj2" when
    both fire - probe copycomputed_probe.py K1/K2/K6), and
    a minuend cell minus a dx-staged subtrahend cell
    spells a two-cell difference ("sub2", same probe), with
    an optional post-sub inc run ("sub2a", probe IN2/Q in
    probes/py/insertdelete_probe.py). Any relocated
    instruction stays bytes.
    """
    if index >= len(insns):
        return None
    first = insns[index]
    if first.reloc:
        return None
    if first.id == X86_INS_MOV and first.raw[:1] == b"\xb8" \
            and len(first.raw) == 3 \
            and index + 1 < len(insns) \
            and insns[index + 1].raw == b"\x50" \
            and not insns[index + 1].reloc:
        return ("imm", int.from_bytes(first.raw[1:3], "little"), 4, 2)
    if first.id == X86_INS_PUSH and not first.reloc:
        if len(first.raw) == 4 and first.raw[:2] == b"\xff\xb6":
            depth = int.from_bytes(first.raw[2:4], "little",
                                   signed=True)
            if depth < 0:
                return ("local", -depth, 4, 1)
            return None
        if len(first.raw) == 3 and first.raw[:2] == b"\xff\x76":
            depth = int.from_bytes(first.raw[2:3], "little",
                                   signed=True)
            if depth < 0:
                return ("local", -depth, 3, 1)
            return None
        if len(first.raw) == 4 and first.raw[:2] == b"\xff\x36":
            return ("mov", int.from_bytes(first.raw[2:4],
                                          "little"), 4, 1)
        return None
    if first.id == X86_INS_MOV and first.raw[:1] == b"\xa1" \
            and len(first.raw) == 3 \
            and index + 1 < len(insns) \
            and insns[index + 1].raw == b"\x50" \
            and not insns[index + 1].reloc:
        return ("mov", int.from_bytes(first.raw[1:3], "little"), 6, 2)
    # A frame-array element length byte reads before the plain
    # cell below: the plain cell would consume the counter
    # load and decline at the missing push (see
    # _indexed_length_arg).
    try:
        got = _indexed_length_arg(insns, index)
    except Exception:
        got = None
    if got is not None:
        return got
    # A byte or word cell with an optional adjustment, pushed as
    # the Copy index/count: `mov al, [bp-N] ; xor ah, ah
    # [; add/sub ax, C] [; inc/dec ax ...] ; push ax`, and the
    # word forms without the widening. TPC lowers `Copy(S, 1,
    # Length(S) - 1)` this way.
    cell = _word_push_cell(insns, index)
    if cell is not None:
        space, ident, kind = cell
        pos = index + 1
        if kind == "byte":
            if pos >= len(insns) or insns[pos].raw != b"\x30\xe4" \
                    or insns[pos].reloc:
                return None
            pos += 1
        # A dx-staged subtrahend cell first spells a two-cell
        # difference (probe copycomputed_probe.py K1): the
        # subtrahend length stages into dx, then the minuend
        # with its own adjustment, `sub ax, dx`, push.
        if kind == "byte" and pos < len(insns) \
                and insns[pos].raw == b"\x8b\xd0" \
                and not insns[pos].reloc:
            got = _word_push_diff(insns, pos + 1)
            if got is None:
                return None
            (mspace, mident, mkind, mimm, msteps), stop = got
            if mimm != 0 and msteps != 0:
                minu = ("adj2", (mspace, mident, mimm, msteps,
                                 mkind))
            else:
                minu = ("adj", (mspace, mident, mimm + msteps,
                                mkind))
            if stop >= len(insns):
                return None
            sub = insns[stop]
            if sub.raw != b"\x2b\xc2" or sub.reloc:
                return None
            stop += 1
            # A post-sub inc run spells a positively adjusted
            # difference ("sub2a", probe IN2/Q in
            # probes/py/insertdelete_probe.py: `I - Length(T)
            # + 1` lowers to `sub ax, dx ; inc ax ; push
            # ax`). Imm and dec adjustments after a sub are
            # unprobed and decline.
            aimm, asteps, stop = _word_push_adjust(insns, stop)
            if aimm != 0 or asteps < 0 or stop >= len(insns):
                return None
            push = insns[stop]
            if push.raw != b"\x50" or push.reloc:
                return None
            stop += 1
            length = sum(len(i.raw) for i in insns[index:stop])
            if asteps == 0:
                return ("sub2", (minu, (space, ident)), length,
                        stop - index)
            return ("sub2a", (minu, (space, ident), asteps), length,
                    stop - index)
        got = _word_push_adjust(insns, pos)
        if got is None:
            return None
        imm, steps, pos = got
        if pos >= len(insns) or insns[pos].raw != b"\x50" \
                or insns[pos].reloc:
            return None
        length = sum(len(ins.raw) for ins in insns[index:pos + 1])
        if imm != 0 and steps != 0:
            return ("adj2", (space, ident, imm, steps, kind),
                    length, pos + 1 - index)
        return ("adj", (space, ident, imm + steps, kind), length,
                pos + 1 - index)


def delete_call(insns: List[Insn], index: int,
                helpers: Dict[int, HelperShape]
                ) -> Optional[Tuple[str, int, str, int, str, int, int]]:
    """(dst kind, dst, index kind, index, count kind, count, length).

    `Delete(Dest, Index, Count)` lowers to one far destination
    arm and two pushed words, then the delete core (probe
    insertdelete_probe.py: source order is index then count).
    The destination arm is a frame string (`lea di, [bp-D] ;
    push ss ; push di`), a near variable (`mov di, off ;
    push ds ; push di`), or a far `var string` parameter
    (`les di, [bp+P] ; push es ; push di`, probe IN2/R in
    probes/py/insertdelete_probe.py); a literal destination
    never occurs. The les may be shared with a preceding
    test (same probe: les, cmp, jne, then the pushes), in
    which case the match starts at `push es` and reports
    the "split" kind with a zero slot for the row to
    resolve. The words use the shared word_push_arg forms
    (immediates, frame locals with byte widening,
    globals). Any relocated setup or an unrecognized core
    stays bytes.
    """
    if index >= len(insns):
        return None
    pos = index
    first = insns[pos]
    if first.id == X86_INS_LEA and not first.reloc:
        got = lea_str_arm(insns, pos)
        if got is None:
            return None
        dst_kind, dst = "lea", got[0]
        pos += 3
    elif first.id == X86_INS_MOV and not first.reloc \
            and first.raw[:1] == b"\xbf" and len(first.raw) == 3 \
            and pos + 2 < len(insns) \
            and insns[pos + 1].raw == b"\x1e" \
            and not insns[pos + 1].reloc \
            and insns[pos + 2].raw == b"\x57" \
            and not insns[pos + 2].reloc:
        dst_kind = "mov"
        dst = int.from_bytes(first.raw[1:3], "little")
        pos += 3
    elif first.id == X86_INS_LES and not first.reloc \
            and pos + 2 < len(insns) \
            and insns[pos + 1].raw == b"\x06" \
            and not insns[pos + 1].reloc \
            and insns[pos + 2].raw == b"\x57" \
            and not insns[pos + 2].reloc:
        slot = None
        if first.raw[:2] == b"\xc4\x7e" and len(first.raw) == 3:
            disp = int.from_bytes(first.raw[2:3], "little",
                                  signed=True)
            if disp > 0:
                slot = disp
        elif first.raw[:2] == b"\xc4\xbe" and len(first.raw) == 4:
            disp = int.from_bytes(first.raw[2:4], "little",
                                  signed=True)
            if disp > 0:
                slot = disp
        if slot is None:
            return None
        dst_kind, dst = "ptr", slot
        pos += 3
    elif first.raw == b"\x06" and not first.reloc \
            and pos + 1 < len(insns) \
            and insns[pos + 1].raw == b"\x57" \
            and not insns[pos + 1].reloc:
        dst_kind, dst = "split", 0
        pos += 2
    else:
        return None
    got = word_push_arg(insns, pos)
    if got is None:
        return None
    index_kind, index_value, _, count = got
    pos += count
    got = word_push_arg(insns, pos)
    if got is None:
        return None
    count_kind, count_value, _, amount = got
    pos += amount
    if pos >= len(insns):
        return None
    call = insns[pos]
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "str_delete":
        return None
    length = sum(len(insns[k].raw) for k in range(index, pos + 1))
    return (dst_kind, dst, index_kind, index_value,
            count_kind, count_value, length)


def str_char_operand(insns: List[Insn], index: int
                     ) -> Optional[Tuple[Tuple[str, int, int], int]]:
    """((space, ident, adjust) char source, insn count) or None.

    Item 6 statement catalog. The `mov al, X ; [xor ah, ah ;]
    push ax` prefix of the str_of_char definer (probe CS1..CS8
    in probes/py/charassign_probe.py): a frame byte (`mov al,
    [bp-N]`, disp8 or disp16), a frame string element through
    an index register (`mov di, [bp-I] ; mov al, [bp+di-N]`,
    or a byte index through al: `mov al, [bp-I] ; xor ah, ah ;
    mov di, ax ; mov al, [bp+di-N]`, probe CS8), or a global
    byte (`mov al, [X]`), with the widening optional on the
    temp path. The row spells elements as `S[k]` and plain
    bytes as `Chr(B)`. Any relocated instruction stays bytes.
    """
    if index >= len(insns):
        return None
    first = insns[index]
    if first.reloc or first.id != X86_INS_MOV:
        return None
    if first.raw[:1] == b"\x8B" and len(first.raw) in (3, 4) \
            and first.raw[1] & 0xC7 in (0x46, 0x86) \
            and index + 1 < len(insns):
        # Indexed string element (`mov DI, [bp-I] ; mov al,
        # [bp+di-N]`, probe CS6/CS7): DI alone loads the
        # index (any address register does - the game form
        # uses DI), whose depth rides the operand, resolved
        # at the row.
        idepth = int.from_bytes(first.raw[2:], "little",
                                signed=True)
        if idepth < 0:
            second = insns[index + 1]
            if not second.reloc and second.raw[:1] == b"\x8A" \
                    and len(second.raw) == 4 \
                    and second.raw[1] == 0x83:
                base = int.from_bytes(second.raw[2:], "little",
                                      signed=True)
                if base < 0:
                    operand: Tuple[str, int, int] = (
                        "indexed", -base, -idepth)
                    pos = index + 2
                    if pos < len(insns) and not insns[pos].reloc \
                            and insns[pos].raw == b"\x30\xe4":
                        pos += 1
                    if pos < len(insns) and not insns[pos].reloc \
                            and insns[pos].raw == b"\x50":
                        return operand, pos + 1 - index
        return None
    if first.raw[:1] == b"\x8A" and len(first.raw) in (3, 4):
        modrm = first.raw[1]
        if modrm & 0xC7 in (0x46, 0x86):
            disp = int.from_bytes(first.raw[2:], "little",
                                  signed=True)
            if disp >= 0:
                return None
            if index + 3 < len(insns):
                # Byte index through al (probe CS8 in
                # probes/py/charassign_probe.py): the widened
                # index rides di into the element load, and
                # ah stays zero so no second widening follows.
                widen, to_di, elem = insns[index + 1:index + 4]
                if not widen.reloc and widen.raw == b"\x30\xe4" \
                        and not to_di.reloc \
                        and to_di.raw == b"\x8b\xf8" \
                        and not elem.reloc and len(elem.raw) == 4 \
                        and elem.raw[:2] == b"\x8a\x83":
                    base = int.from_bytes(elem.raw[2:], "little",
                                          signed=True)
                    if base < 0 and index + 4 < len(insns) \
                            and not insns[index + 4].reloc \
                            and insns[index + 4].raw == b"\x50":
                        return ("indexed", -base, -disp), 5
            operand = ("local", -disp, 0)
            pos = index + 1
        else:
            return None
    elif first.raw[:1] == b"\xA0" and len(first.raw) == 3 \
            and not first.reloc:
        operand = ("global", int.from_bytes(first.raw[1:3],
                                            "little"), 0)
        pos = index + 1
    else:
        return None
    if pos < len(insns) and not insns[pos].reloc \
            and insns[pos].raw == b"\x30\xe4":
        pos += 1
    if pos >= len(insns) or insns[pos].reloc \
            or insns[pos].raw != b"\x50":
        return None
    return operand, pos + 1 - index


def str_expr_def(insns: List[Insn], index: int,
                 helpers: Dict[int, HelperShape]
                 ) -> Optional[Tuple[str, int, Tuple, int]]:
    """(core, temp, inputs, byte length) opening a string chain.

    Item 6 statement catalog. The accumulator-defining call
    of a string expression (probes Q2/Q3 in
    probes/py/strexpr_probe.py): an explicit
    frame-temp destination arm plus inputs plus the core -

        lea di, [bp-D] ; push ss ; push di (temp T)
        <src arm> [plus index/count for Copy]
        call far concat/copy core

    `concat`/`copy` take (T, src); `copy_fn` takes (T, src,
    index, count) with index/count as pushed words (see
    word_push_arg). Cores match by fingerprint; temp
    depths resolve at the row. Any relocated instruction
    stays bytes.
    """
    if index >= len(insns) or insns[index].raw[:1] != b"\x8d":
        return None
    got = str_chain_arm(insns, index)
    if got is None or got[0] != "lea":
        return None
    _, temp, armlen = got
    pos = index + 3
    src = str_chain_arm(insns, pos)
    table_src = False
    if src is not None:
        pos += 3
    else:
        # A scaled table element or a pointer-table field can
        # open the chain too.
        table = str_table_arm(insns, pos)
        if table is not None:
            src, arm = table
            pos += arm
            table_src = True
        else:
            # A scaled frame string-array element source
            # (probes T3/T4 in probes/py/threadcopy_probe.py):
            # the element address plus `push ss ; push di`.
            # The row names it through the carved array.
            try:
                element = frame_array_arm(insns, pos)
            except Exception:
                element = None
            if element is not None:
                folded, stride, counter, arm_len = element
                if pos + arm_len + 2 > len(insns):
                    return None
                push_ss, push_di = insns[pos + arm_len:
                                        pos + arm_len + 2]
                if push_ss.reloc or push_ss.raw != b"\x16" \
                        or push_di.reloc or push_di.raw != b"\x57":
                    return None
                src = ("farray", (folded, stride, counter))
                pos += arm_len + 2
                table_src = False
            else:
                push = ptr_table_push_arm(insns, pos)
            if element is None and push is None:
                # A Char operand materialized through str_of_char
                # (probe CS1..CS7 in probes/py/charassign_probe.py):
                # `mov al, X ; [xor ah, ah ;] push ax` (or the
                # indexed `mov di, [bp-I] ; mov al, [bp+di-N]`
                # form) plus the char core - the operand is a
                # frame/global byte or string element (no
                # widening on the temp path). Any relocated
                # instruction stays bytes.
                chit = str_char_operand(insns, pos)
                if chit is None:
                    return None
                (kind, ident, adjust), used = chit
                pos += used
                if pos >= len(insns):
                    return None
                call = insns[pos]
                if call.id != X86_INS_LCALL \
                        or call.far_call is None:
                    return None
                found = helpers.get(call.far_call[1])
                if found is None or found.name != "str_of_char":
                    return None
                pos += 1
                length = sum(len(ins.raw)
                             for ins in insns[index:pos])
                return "char", temp, (kind, ident, adjust), length
            if element is None:
                part, field, arm = push
                src = ("ptable",) + part[1:] + (field,)
                pos += arm
                table_src = True
    if pos >= len(insns):
        return None
    call = None
    inputs: Tuple = (src,)
    nxt = insns[pos]
    if nxt.id == X86_INS_LCALL and nxt.far_call is not None:
        found = helpers.get(nxt.far_call[1])
        if found is not None and found.name == "str_copy":
            call = nxt
            core = "copy"
            pos += 1
        else:
            return None
    else:
        idx = word_push_arg(insns, pos)
        if idx is None:
            return None
        pos += idx[3]
        cnt = word_push_arg(insns, pos)
        if cnt is None:
            return None
        pos += cnt[3]
        if pos >= len(insns):
            return None
        call = insns[pos]
        if call.id != X86_INS_LCALL or call.far_call is None:
            return None
        found = helpers.get(call.far_call[1])
        if found is None or found.name != "str_copy_fn":
            return None
        core = "copyfn"
        inputs = (src, idx, cnt)
        pos += 1
    length = sum(len(ins.raw) for ins in insns[index:pos])
    return core, temp, inputs, length


def str_expr_calldef(insns: List[Insn], index: int,
                     span_starts: Set[int],
                     ret_plus: Dict[int, int],
                     helpers: Dict[int, HelperShape],
                     paragraph: Optional[int] = None
                     ) -> Optional[Tuple[int, int, list, int]]:
    """(temp, target, args, byte length) opening a chain at a call.

    Item 6 statement catalog. A string-function call
    defining a chain accumulator (probe R1 in
    probes/py/funcresult_probe.py): a
    frame-temp result arm plus argument pushes plus the
    (near or same-paragraph far) call -

        lea di, [bp-D] ; push ss ; push di (result temp T)
        <arg pushes> [push cs for manual-far]
        call target

    The call leaves its result pointer on the stack (only
    the explicit args pop - the hidden result reclaims at
    frame teardown), threading the destination exactly
    like copy/append cores. `ret_plus` maps each
    result-taking callee to its popped bytes plus the
    result pointer (4); callees without one never match.
    The temp depth and the argument shapes return raw;
    the caller validates names and capacities.
    """
    arm = lea_str_arm(insns, index)
    if arm is None:
        return None
    temp, _ = arm
    try:
        hit = call_with_args(insns, index, span_starts,
                             ret_plus, paragraph)
    except Exception:
        hit = None
    if hit is None:
        return None
    target, args, length = hit
    if not args or args[0][2] != index:
        return None
    return temp, target, args, length


def str_table_arm(insns: List[Insn], index: int
                  ) -> Optional[Tuple[Tuple, int]]:
    """(("table", space, id, adjust, factor, base), insns) or None.

    Item 6 statement catalog. One scaled table-element
    address used as a string source (probe W6 in
    probes/py/tableidx_probe.py): a word or
    byte counter, optional lower-bound subtract, stride
    multiply, base add, and the DS far arm. The byte
    counter shifts through DI for power-of-two strides
    (probe T2 in probes/py/strdstable_probe.py) and
    multiplies for the rest. The table layout
    and counter name resolve at the row; relocated
    instructions stay bytes.
    """
    pos = index
    total = len(insns)
    if pos >= total:
        return None
    load = insns[pos]
    space = None
    ident = 0
    size = 2
    if load.id == X86_INS_MOV and not load.reloc:
        if load.raw[:2] == b"\x8b\x86" and len(load.raw) == 4:
            disp = int.from_bytes(load.raw[2:4], "little", signed=True)
            if disp < 0:
                space, ident = "local", -disp
        elif load.raw[:2] == b"\x8b\x46" and len(load.raw) == 3:
            disp = int.from_bytes(load.raw[2:3], "little", signed=True)
            if disp < 0:
                space, ident = "local", -disp
        elif load.raw[:1] == b"\xa1" and len(load.raw) == 3:
            space, ident = "global", int.from_bytes(load.raw[1:3],
                                                    "little")
        elif load.raw[:2] == b"\x8a\x86" and len(load.raw) == 4:
            disp = int.from_bytes(load.raw[2:4], "little", signed=True)
            if disp < 0:
                space, ident, size = "local", -disp, 1
        elif load.raw[:2] == b"\x8a\x46" and len(load.raw) == 3:
            disp = int.from_bytes(load.raw[2:3], "little", signed=True)
            if disp < 0:
                space, ident, size = "local", -disp, 1
        elif load.raw[:1] == b"\xa0" and len(load.raw) == 3:
            space, ident, size = "global", int.from_bytes(load.raw[1:3],
                                                          "little"), 1
        elif load.raw[:2] == b"\x8b\x3e" and len(load.raw) == 4:
            # Word counter loaded into DI, then a shift-multiply.
            space, ident = "global", int.from_bytes(load.raw[2:4],
                                                    "little")
        elif load.raw[:2] == b"\x8b\xbe" and len(load.raw) == 4:
            disp = int.from_bytes(load.raw[2:4], "little", signed=True)
            if disp < 0:
                space, ident = "local", -disp
        elif load.raw[:2] == b"\x8b\x7e" and len(load.raw) == 3:
            disp = int.from_bytes(load.raw[2:3], "little", signed=True)
            if disp < 0:
                space, ident = "local", -disp
    if space is not None and size == 2 and pos + 3 <= total:
        # Word counter shifted in DI: `shl di,1` is factor 2;
        # `mov si,di ; shl di,1 ; add di,si` is factor 3.
        second = insns[pos + 1]
        factor = 0
        addpos = 0
        if second.raw == b"\xd1\xe7" and not second.reloc:
            factor, addpos = 2, pos + 2
        elif second.raw == b"\x8b\xf7" and not second.reloc \
                and pos + 4 <= total \
                and insns[pos + 2].raw == b"\xd1\xe7" \
                and not insns[pos + 2].reloc \
                and insns[pos + 3].raw in (b"\x01\xf7", b"\x03\xf7") \
                and not insns[pos + 3].reloc:
            factor, addpos = 3, pos + 4
        if factor:
            if addpos + 3 > total:
                return None
            add = insns[addpos]
            push_ds, push_di = insns[addpos + 1:addpos + 3]
            if add.raw[:2] != b"\x81\xc7" or len(add.raw) != 4 \
                    or add.reloc or push_ds.raw != b"\x1e" \
                    or push_ds.reloc or push_di.raw != b"\x57" \
                    or push_di.reloc:
                return None
            base = int.from_bytes(add.raw[2:4], "little")
            return (("table", space, ident, 0, factor, base),
                    addpos + 3 - index)
    if space is not None and size == 1 and pos + 4 <= total:
        # Byte counter shifted in DI (probe T2 in
        # probes/py/strdstable_probe.py): `mov al,I ; xor
        # ah,ah ; mov di,ax`, then the shl chain scaling by
        # powers of two. The mul-form path below owns the
        # multiply spelling.
        xor, mov_di = insns[pos + 1:pos + 3]
        if xor.raw == b"\x30\xe4" and not xor.reloc \
                and mov_di.raw == b"\x8b\xf8" and not mov_di.reloc:
            factor = 1
            addpos = pos + 3
            while addpos < total:
                shl = insns[addpos]
                if shl.reloc or shl.raw != b"\xd1\xe7":
                    break
                factor *= 2
                addpos += 1
            if factor > 1 and addpos + 3 <= total:
                add = insns[addpos]
                push_ds, push_di = insns[addpos + 1:addpos + 3]
                if add.raw[:2] == b"\x81\xc7" and len(add.raw) == 4 \
                        and not add.reloc and push_ds.raw == b"\x1e" \
                        and not push_ds.reloc \
                        and push_di.raw == b"\x57" \
                        and not push_di.reloc:
                    base = int.from_bytes(add.raw[2:4], "little")
                    return (("table", space, ident, 0, factor, base),
                            addpos + 3 - index)
    if space is None and load.raw[:1] == b"\xb8" \
            and len(load.raw) == 3 and not load.reloc \
            and pos + 6 <= total:
        # Immediate-first word product: TPC spells a Word
        # counter's stride multiply as `mov ax, K ; mul word
        # [bp-N]` instead of loading the counter into AX
        # first.
        factor = int.from_bytes(load.raw[1:3], "little")
        mul = insns[pos + 1]
        mov_di = insns[pos + 2]
        add = insns[pos + 3]
        ident = 0
        space = None
        if mul.raw[:2] == b"\xf7\xa6" and len(mul.raw) == 4 \
                and not mul.reloc:
            disp = int.from_bytes(mul.raw[2:4], "little",
                                  signed=True)
            if disp < 0:
                space, ident = "local", -disp
        elif mul.raw[:2] == b"\xf7\x26" and len(mul.raw) == 4 \
                and not mul.reloc:
            space, ident = "global", int.from_bytes(mul.raw[2:4],
                                                    "little")
        if space is None or factor == 0 \
                or mov_di.raw != b"\x8b\xf8" or mov_di.reloc \
                or add.raw[:2] != b"\x81\xc7" or len(add.raw) != 4 \
                or add.reloc:
            return None
        base = int.from_bytes(add.raw[2:4], "little")
        push_ds, push_di = insns[pos + 4:pos + 6]
        if push_ds.raw != b"\x1e" or push_ds.reloc \
                or push_di.raw != b"\x57" or push_di.reloc:
            return None
        return (("table", space, ident, 0, factor, base),
                pos + 6 - index)
    if space is None:
        return None
    pos += 1
    if size == 1:
        if pos >= total or insns[pos].raw != b"\x30\xe4" \
                or insns[pos].reloc:
            return None
        pos += 1
    adjust = 0
    if pos < total and insns[pos].raw[:1] == b"\x2d" \
            and len(insns[pos].raw) == 3 and not insns[pos].reloc:
        adjust = -int.from_bytes(insns[pos].raw[1:3], "little")
        pos += 1
    elif pos < total and insns[pos].raw[:1] == b"\x05" \
            and len(insns[pos].raw) == 3 and not insns[pos].reloc:
        # Pre-add adjust (`T[I + C]`, probe A1 in
        # probes/py/addadj_probe.py): small adds take `inc`
        # steps like the copyadj family, larger ones the imm
        # form here.
        adjust = int.from_bytes(insns[pos].raw[1:3], "little")
        pos += 1
    if pos + 4 > total:
        return None
    mov_dx, mul, mov_di, add = insns[pos:pos + 4]
    if mov_dx.raw[:1] != b"\xba" or len(mov_dx.raw) != 3 \
            or mov_dx.reloc or mul.raw != b"\xf7\xe2" or mul.reloc \
            or mov_di.raw != b"\x8b\xf8" or mov_di.reloc \
            or add.raw[:2] != b"\x81\xc7" or len(add.raw) != 4 \
            or add.reloc:
        return None
    factor = int.from_bytes(mov_dx.raw[1:3], "little")
    base = int.from_bytes(add.raw[2:4], "little")
    pos += 4
    if pos + 2 > total:
        return None
    push_ds, push_di = insns[pos:pos + 2]
    if push_ds.raw != b"\x1e" or push_ds.reloc \
            or push_di.raw != b"\x57" or push_di.reloc:
        return None
    return ("table", space, ident, adjust, factor, base), pos + 2 - index


def _index_counter_load(ins: Insn
                        ) -> Optional[Tuple[str, int, int]]:
    """(space, ident, size) for one index-counter load, else None.

    Byte/word counters from frame locals, globals, and caller
    params (positive bp displacement); size is 1 or 2. Shared
    by the scaled word-field arms.
    """
    if ins.reloc or ins.id != X86_INS_MOV:
        return None
    if ins.raw[:1] == b"\xa1" and len(ins.raw) == 3:
        return ("global", int.from_bytes(ins.raw[1:3], "little"), 2)
    if ins.raw[:1] == b"\xa0" and len(ins.raw) == 3:
        return ("global", int.from_bytes(ins.raw[1:3], "little"), 1)
    if ins.raw[:2] == b"\x8b\x86" and len(ins.raw) == 4:
        disp = int.from_bytes(ins.raw[2:4], "little", signed=True)
        if disp < 0:
            return ("local", -disp, 2)
        if disp > 0:
            return ("param", disp, 2)
    if ins.raw[:2] == b"\x8b\x46" and len(ins.raw) == 3:
        disp = int.from_bytes(ins.raw[2:3], "little", signed=True)
        if disp < 0:
            return ("local", -disp, 2)
        if disp > 0:
            return ("param", disp, 2)
    if ins.raw[:2] == b"\x8a\x86" and len(ins.raw) == 4:
        disp = int.from_bytes(ins.raw[2:4], "little", signed=True)
        if disp < 0:
            return ("local", -disp, 1)
        if disp > 0:
            return ("param", disp, 1)
    if ins.raw[:2] == b"\x8a\x46" and len(ins.raw) == 3:
        disp = int.from_bytes(ins.raw[2:3], "little", signed=True)
        if disp < 0:
            return ("local", -disp, 1)
        if disp > 0:
            return ("param", disp, 1)
    return None


def _index_di_load(ins: Insn) -> Optional[Tuple[str, int]]:
    """(space, ident) for `mov di, [counter]`, else None."""
    if ins.reloc or ins.id != X86_INS_MOV:
        return None
    if ins.raw[:2] == b"\x8b\x3e" and len(ins.raw) == 4:
        return ("global", int.from_bytes(ins.raw[2:4], "little"))
    if ins.raw[:2] == b"\x8b\xbe" and len(ins.raw) == 4:
        disp = int.from_bytes(ins.raw[2:4], "little", signed=True)
        if disp < 0:
            return ("local", -disp)
        if disp > 0:
            return ("param", disp)
    if ins.raw[:2] == b"\x8b\x7e" and len(ins.raw) == 3:
        disp = int.from_bytes(ins.raw[2:3], "little", signed=True)
        if disp < 0:
            return ("local", -disp)
        if disp > 0:
            return ("param", disp)
    return None


def _ifield_adjust(insns: Sequence[Insn], pos: int, total: int
                   ) -> Tuple[int, int]:
    """(adjust, endpos) for an index pre-add/subtract, else (0, pos)."""
    if pos < total and not insns[pos].reloc:
        raw = insns[pos].raw
        if raw[:1] == b"\x2d" and len(raw) == 3:
            return (-int.from_bytes(raw[1:3], "little"), pos + 1)
        if raw[:1] == b"\x05" and len(raw) == 3:
            return (int.from_bytes(raw[1:3], "little"), pos + 1)
    return (0, pos)


def _ifield_chain(insns: Sequence[Insn], index: int, total: int
                  ) -> Optional[Tuple[Tuple, int, int]]:
    """(counter, factor, endpos) for one loaded+scaled index."""
    first = insns[index]
    di_load = _index_di_load(first)
    if di_load is not None and index + 1 < total:
        space, ident = di_load
        got = _ifield_shifts(insns, index + 1, total)
        if got is not None:
            factor, end = got
            return (("counter", space, ident, 0), factor, end)
        return None
    load = _index_counter_load(first)
    if load is None:
        return None
    space, ident, size = load
    pos = index + 1
    if size == 1:
        if pos >= total or insns[pos].raw != b"\x30\xe4" \
                or insns[pos].reloc:
            return None
        pos += 1
    adjust, pos = _ifield_adjust(insns, pos, total)
    if pos + 3 <= total:
        mov_dx, mul, mov_di = insns[pos:pos + 3]
        if mov_dx.raw[:1] == b"\xba" and len(mov_dx.raw) == 3 \
                and not mov_dx.reloc and mul.raw == b"\xf7\xe2" \
                and not mul.reloc and mov_di.raw == b"\x8b\xf8" \
                and not mov_di.reloc:
            factor = int.from_bytes(mov_dx.raw[1:3], "little")
            if factor:
                return (("counter", space, ident, adjust), factor,
                        pos + 3)
    if pos >= total or insns[pos].raw != b"\x8b\xf8" \
            or insns[pos].reloc:
        return None
    got = _ifield_shifts(insns, pos + 1, total)
    if got is None:
        return None
    factor, end = got
    return (("counter", space, ident, adjust), factor, end)


def _ifield_shifts(insns: Sequence[Insn], pos: int, total: int
                   ) -> Optional[Tuple[int, int]]:
    """(factor, endpos) for one shl/factor-3 scale, else None."""
    if pos + 3 <= total:
        mov_si, shl, add = insns[pos:pos + 3]
        if not mov_si.reloc and mov_si.raw == b"\x8b\xf7" \
                and not shl.reloc and shl.raw == b"\xd1\xe7" \
                and not add.reloc \
                and add.raw in (b"\x01\xf7", b"\x03\xf7"):
            return (3, pos + 3)
    factor = 1
    end = pos
    while end < total:
        shl = insns[end]
        if shl.reloc or shl.raw != b"\xd1\xe7":
            break
        factor *= 2
        end += 1
    if factor == 1:
        return None
    return (factor, end)


def _ifield_outer_mul(insns: Sequence[Insn], pos: int, total: int
                      ) -> Optional[Tuple[int, int, int]]:
    """(factor, inner disp, endpos) for a nested index multiply."""
    if pos + 3 > total:
        return None
    mov_ax, mul, mov_di = insns[pos:pos + 3]
    if mov_ax.reloc or mov_ax.raw[:1] != b"\xb8" \
            or len(mov_ax.raw) != 3:
        return None
    if mul.reloc or mov_di.reloc or mov_di.raw != b"\x8b\xf8":
        return None
    if mul.raw[:2] not in (b"\xf7\xa5", b"\xf7\x65") \
            or len(mul.raw) not in (3, 4):
        return None
    factor = int.from_bytes(mov_ax.raw[1:3], "little")
    if not factor:
        return None
    disp = int.from_bytes(mul.raw[2:], "little")
    return (factor, disp, pos + 3)


def _ifield_consumer(insns: Sequence[Insn], pos: int, total: int
                     ) -> Optional[Tuple[int, int, int]]:
    """(disp, width, endpos) for one folded field load, else None."""
    if pos >= total:
        return None
    load = insns[pos]
    if load.reloc or load.id != X86_INS_MOV:
        return None
    if load.raw[:2] in (b"\x8b\x85", b"\x8b\x45") \
            and len(load.raw) in (3, 4):
        return (int.from_bytes(load.raw[2:], "little"), 2, pos + 1)
    if load.raw[:2] in (b"\x8a\x85", b"\x8a\x45") \
            and len(load.raw) in (3, 4):
        return (int.from_bytes(load.raw[2:], "little"), 1, pos + 1)
    return None


def _ifield_scaled(insns: Sequence[Insn], index: int, total: int
                   ) -> Optional[Tuple[Tuple, int, int]]:
    """((counterpart, factor), endpos) for one scaled index, else None.

    The shared chain behind scaled_word_field and
    scaled_word_mul: a loaded+scaled counter (see
    _ifield_chain, with an optional nested outer multiply,
    probe T462) or an immediate-first `mov ax, K ;
    mul <mem> ; mov di, ax` product over a direct memory
    counter (probe I1/I2 in probes/py/immfirst_probe.py).
    The counterpart is ("counter", space, ident, adjust)
    or a nested ("ifield", ...) part; the consumer reads
    past endpos.
    """
    got = _ifield_chain(insns, index, total)
    if got is not None:
        counter, factor, end = got
        outer = _ifield_outer_mul(insns, end, total)
        if outer is not None:
            # The inner chain's field feeds an outer
            # immediate-first multiply (probe T462 in
            # probes/py/idxscale_probe.py): the mul's
            # `[di + D]` operand is the inner consumer.
            factor_out, disp_in, end_out = outer
            inner = ("ifield", counter, factor, disp_in, 2)
            return ((inner, factor_out), end_out)
        return ((counter, factor), end)
    # Immediate-first word product with a direct memory
    # counter: `mov ax, K ; mul <mem> ; mov di, ax` (probe
    # I1/I2 in probes/py/immfirst_probe.py).
    first = insns[index]
    if first.id == X86_INS_MOV and not first.reloc \
            and first.raw[:1] == b"\xb8" and len(first.raw) == 3 \
            and index + 2 < total:
        factor = int.from_bytes(first.raw[1:3], "little")
        mul, mov_di = insns[index + 1:index + 3]
        counter = None
        if not mul.reloc and not mov_di.reloc \
                and mov_di.raw == b"\x8b\xf8" and factor:
            if mul.raw[:2] == b"\xf7\x26" and len(mul.raw) == 4:
                counter = ("counter", "global",
                           int.from_bytes(mul.raw[2:4], "little"), 0)
            elif mul.raw[:2] in (b"\xf7\xa6", b"\xf7\x66") \
                    and len(mul.raw) in (3, 4):
                disp = int.from_bytes(mul.raw[2:], "little",
                                      signed=True)
                if disp < 0:
                    counter = ("counter", "local", -disp, 0)
                elif disp > 0:
                    counter = ("counter", "param", disp, 0)
            if counter is not None:
                return ((counter, factor), index + 3)
    return None


def _ifield_mul_consumer(insns: Sequence[Insn], pos: int, total: int
                         ) -> Optional[Tuple[int, int, int]]:
    """(multiplier, disp, endpos) for a const-first field multiply."""
    if pos + 2 > total:
        return None
    mov_ax, mul = insns[pos:pos + 2]
    if mov_ax.reloc or mul.reloc or mov_ax.raw[:1] != b"\xb8" \
            or len(mov_ax.raw) != 3:
        return None
    if mul.raw[:2] not in (b"\xf7\xa5", b"\xf7\x65") \
            or len(mul.raw) not in (3, 4):
        return None
    mult = int.from_bytes(mov_ax.raw[1:3], "little")
    if not mult:
        return None
    return (mult, int.from_bytes(mul.raw[2:], "little"), pos + 2)


def scaled_word_field(insns: Sequence[Insn], index: int
                      ) -> Optional[Tuple[Tuple, int]]:
    """(("ifield", counter, factor, disp, width), length) or None.

    One scaled record-field value with a folded `[di + D]`
    consumer (probes T581/T461/T462 in
    probes/py/idxscale_probe.py): the counter loads, scales
    (shl chain, `mov dx,K ; mul dx`, or immediate-first
    `mov ax,K ; mul <mem>`), and a byte/word consumer reads
    the field. The counter is ("counter", space, ident,
    adjust) or a nested ("ifield", ...) part whose value
    indexes this one (the 15-stride table keyed by the
    stride-4 table's field). Layouts and names resolve at
    the row; relocated instructions stay bytes.
    """
    total = len(insns)
    if index >= total:
        return None
    got = _ifield_scaled(insns, index, total)
    if got is None:
        return None
    (counter, factor), end = got
    got = _ifield_consumer(insns, end, total)
    if got is None:
        return None
    disp, width, stop = got
    return (("ifield", counter, factor, disp, width),
            stop - index)


def scaled_word_mul(insns: Sequence[Insn], index: int
                    ) -> Optional[Tuple[Tuple, int, int]]:
    """(("ifield", counter, factor, disp, 2), multiplier, length).

    One const-first scaled record-field multiply (probe
    T465 in probes/py/idxscale_probe.py pins both source
    orders canonicalizing to `mov ax, K` first): the shared
    scaled index (see _ifield_scaled) feeds `mov ax, K ;
    mul word ptr [di + D]`. Layouts and names resolve at
    the row; relocated instructions stay bytes.
    """
    total = len(insns)
    if index >= total:
        return None
    got = _ifield_scaled(insns, index, total)
    if got is None:
        return None
    (counter, factor), end = got
    got = _ifield_mul_consumer(insns, end, total)
    if got is None:
        return None
    mult, disp, stop = got
    return (("ifield", counter, factor, disp, 2), mult,
            stop - index)


def ptr_table_arm(insns: List[Insn], index: int
                  ) -> Optional[Tuple[Tuple, int]]:
    """(("ptable", space, id, adjust, factor, base), length).

    A scaled index loads one far pointer from a table of
    pointers (`Tab[I]^`):

        mov di, [counter] [; shl di, 1 ...]
        les di, [di + BASE]

    The counter and factor spellings match str_table_arm; the
    base rides the LES displacement instead of an ADD. Any
    relocated instruction stays bytes.
    """
    pos = index
    total = len(insns)
    if pos >= total:
        return None
    load = insns[pos]
    space = None
    ident = 0
    size = 2
    if load.id == X86_INS_MOV and not load.reloc:
        if load.raw[:2] == b"\x8b\x86" and len(load.raw) == 4:
            disp = int.from_bytes(load.raw[2:4], "little", signed=True)
            if disp < 0:
                space, ident = "local", -disp
        elif load.raw[:2] == b"\x8b\x46" and len(load.raw) == 3:
            disp = int.from_bytes(load.raw[2:3], "little", signed=True)
            if disp < 0:
                space, ident = "local", -disp
        elif load.raw[:1] == b"\xa1" and len(load.raw) == 3:
            space, ident = "global", int.from_bytes(load.raw[1:3],
                                                    "little")
        elif load.raw[:2] == b"\x8a\x86" and len(load.raw) == 4:
            disp = int.from_bytes(load.raw[2:4], "little", signed=True)
            if disp < 0:
                space, ident, size = "local", -disp, 1
        elif load.raw[:2] == b"\x8a\x46" and len(load.raw) == 3:
            disp = int.from_bytes(load.raw[2:3], "little", signed=True)
            if disp < 0:
                space, ident, size = "local", -disp, 1
        elif load.raw[:1] == b"\xa0" and len(load.raw) == 3:
            space, ident, size = "global", int.from_bytes(load.raw[1:3],
                                                          "little"), 1
        elif load.raw[:2] == b"\x8b\x3e" and len(load.raw) == 4:
            space, ident = "global", int.from_bytes(load.raw[2:4],
                                                    "little")
        elif load.raw[:2] == b"\x8b\xbe" and len(load.raw) == 4:
            disp = int.from_bytes(load.raw[2:4], "little", signed=True)
            if disp < 0:
                space, ident = "local", -disp
        elif load.raw[:2] == b"\x8b\x7e" and len(load.raw) == 3:
            disp = int.from_bytes(load.raw[2:3], "little", signed=True)
            if disp < 0:
                space, ident = "local", -disp
    if space is None:
        return None
    pos += 1
    if size == 1:
        if pos + 2 > total:
            return None
        xor, mov_di = insns[pos:pos + 2]
        if xor.raw != b"\x30\xe4" or xor.reloc \
                or mov_di.raw != b"\x8b\xf8" or mov_di.reloc:
            return None
        pos += 2
    factor = 1
    if pos + 2 < total:
        mov_si, shl, add = insns[pos:pos + 3]
        if not mov_si.reloc and mov_si.raw == b"\x8b\xf7" \
                and not shl.reloc and shl.raw == b"\xd1\xe7" \
                and not add.reloc and add.raw in (b"\x01\xf7", b"\x03\xf7"):
            factor = 3
            pos += 3
    while factor != 3 and pos < total:
        shl = insns[pos]
        if shl.reloc or shl.raw != b"\xd1\xe7":
            break
        factor *= 2
        pos += 1
    if factor <= 1:
        return None
    if pos >= total:
        return None
    les = insns[pos]
    base = None
    if not les.reloc and les.id == X86_INS_LES:
        if les.raw[:2] == b"\xc4\xbd" and len(les.raw) == 4:
            base = int.from_bytes(les.raw[2:4], "little")
        elif les.raw[:2] == b"\xc4\x7d" and len(les.raw) == 3:
            base = les.raw[2]
    if base is None or factor != 4:
        return None
    return (("ptable", space, ident, 0, factor, base), pos + 1 - index)


def ptr_table_field_arm(insns: List[Insn], index: int
                        ) -> Optional[Tuple[Tuple, int, int]]:
    """(part, field offset, length) for a pointer table field load.

    `ptr_table_arm` plus an optional `add di, F` selecting
    a later field.
    """
    got = ptr_table_arm(insns, index)
    if got is None:
        return None
    part, length = got
    pos = index + length
    field = 0
    if pos < len(insns):
        add = insns[pos]
        if not add.reloc and add.id == X86_INS_ADD \
                and add.raw[:2] in (b"\x81\xc7", b"\x83\xc7") \
                and len(add.raw) in (4, 3):
            field = int.from_bytes(add.raw[2:], "little")
            length += 1
    return part, field, length


def ptr_table_push_arm(insns: List[Insn], index: int
                       ) -> Optional[Tuple[Tuple, int, int]]:
    """(part, field offset, length) for a pushed pointer table field."""
    got = ptr_table_field_arm(insns, index)
    if got is None:
        return None
    part, field, length = got
    pos = index + length
    if pos + 2 > len(insns):
        return None
    push_es, push_di = insns[pos:pos + 2]
    if push_es.raw != b"\x06" or push_es.reloc \
            or push_di.raw != b"\x57" or push_di.reloc:
        return None
    return part, field, length + 2


def ptr_table_empty_cmp(insns: List[Insn], index: int
                        ) -> Optional[Tuple[Tuple, int, int, int]]:
    """(part, field, value, length) for `Tab[I]^.S = ''`.

    The compiler tests a short string's length byte:
    `cmp byte ptr es:[di+d], 0` after the pointer table load
    (probe PT1 in probes/py/ptrfield_probe.py).
    """
    got = ptr_table_field_arm(insns, index)
    if got is None:
        return None
    part, field, length = got
    pos = index + length
    if pos >= len(insns):
        return None
    cmp = insns[pos]
    if cmp.reloc or cmp.id != X86_INS_CMP:
        return None
    disp = 0
    if cmp.raw[:3] == b"\x26\x80\x3d" and len(cmp.raw) == 4:
        value = cmp.raw[3]
    elif cmp.raw[:3] == b"\x26\x80\x7d" and len(cmp.raw) == 5:
        disp = cmp.raw[3]
        value = cmp.raw[4]
    else:
        return None
    return part, field + disp, value, length + 1


def ptr_table_byte_store(insns: List[Insn], index: int
                         ) -> Optional[Tuple[Tuple, int, int, int]]:
    """(part, field, value, length) for `Tab[I]^.B := N` or a clear."""
    got = ptr_table_field_arm(insns, index)
    if got is None:
        return None
    part, field, length = got
    pos = index + length
    if pos >= len(insns):
        return None
    store = insns[pos]
    if store.reloc or store.id != X86_INS_MOV:
        return None
    disp = 0
    if store.raw[:3] == b"\x26\xc6\x05" and len(store.raw) == 4:
        value = store.raw[3]
    elif store.raw[:3] == b"\x26\xc6\x45" and len(store.raw) == 5:
        disp = store.raw[3]
        value = store.raw[4]
    else:
        return None
    return part, field + disp, value, length + 1


def str_expr_append(insns: List[Insn], index: int,
                    helpers: Dict[int, HelperShape]
                    ) -> Optional[Tuple[Tuple, int]]:
    """(src part, byte length) appending to an open chain temp.

    Item 6 statement catalog. One source arm plus the
    append core (probes Q3 in probes/py/strexpr_probe.py):
    the destination is the chain's open
    temp, implicit. The source is a direct arm or a scaled
    table element (see str_table_arm). Any relocated
    instruction stays bytes.
    """
    src = str_chain_arm(insns, index)
    if src is not None:
        part = ("src", src[0], src[1])
        pos = index + 3
    else:
        table = str_table_arm(insns, index)
        if table is not None:
            part, arm = table
            pos = index + arm
        else:
            push = ptr_table_push_arm(insns, index)
            if push is None:
                return None
            got, field, arm = push
            part = ("ptable",) + got[1:] + (field,)
            pos = index + arm
    if pos >= len(insns):
        return None
    call = insns[pos]
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "str_append":
        return None
    length = sum(len(ins.raw) for ins in insns[index:pos + 1])
    return part, length


def str_expr_threaded_append(insns: List[Insn], index: int,
                             helpers: Dict[int, HelperShape]
                             ) -> Optional[Tuple[Tuple, int, int]]:
    """(char part, operand temp, byte length) for a threaded append.

    Item 6 statement catalog. A char definer plus a bare
    append core (probe C1 in probes/py/concatchain_probe.py):
    `D := Concat(D, S[K])` compiles the char operand into its
    own scratch temp, then a bare `call str_append` consumes
    the pending stack slots with no source arm of its own -

        lea di, [bp-D] ; push ss ; push di (operand temp)
        <char operand> ; call far str_of_char
        call far str_append (bare)

    The destination is the chain's open temp, implicit (the
    caller threads it from its own definer). Returns the
    char part, the operand temp depth, and the byte length.
    Any relocated instruction stays bytes.
    """
    got = str_chain_arm(insns, index)
    if got is None or got[0] != "lea":
        return None
    _, temp, armlen = got
    pos = index + 3
    chit = str_char_operand(insns, pos)
    if chit is None:
        return None
    (kind, ident, adjust), used = chit
    pos += used
    if pos + 1 >= len(insns):
        return None
    char_call, append = insns[pos:pos + 2]
    if char_call.id != X86_INS_LCALL or char_call.far_call is None:
        return None
    found = helpers.get(char_call.far_call[1])
    if found is None or found.name != "str_of_char":
        return None
    if append.id != X86_INS_LCALL or append.far_call is None:
        return None
    found = helpers.get(append.far_call[1])
    if found is None or found.name != "str_append":
        return None
    pos += 2
    length = sum(len(ins.raw) for ins in insns[index:pos])
    return ("char", kind, ident, adjust), temp, length


def str_expr_threaded_copyfn(insns: List[Insn], index: int,
                             helpers: Dict[int, HelperShape]
                             ) -> Optional[Tuple[Tuple, int, int]]:
    """(inputs, operand temp, byte length) for a threaded Copy.

    Item 6 statement catalog. A Copy function result used as
    one operand inside an open chain (probes T1-T4 in
    probes/py/threadcopy_probe.py): a copyfn definer into its
    own scratch temp (see str_expr_def) plus a bare append
    core, with no source arm of its own -

        lea di, [bp-D] ; push ss ; push di (operand temp)
        <src arm> <index> <count> ; call far str_copy_fn
        call far str_append (bare)

    The destination is the chain's open temp, implicit (the
    caller threads it from its own definer). The source arm
    takes every copyfn-definer shape, including the scaled
    frame-array element; the count takes the shared
    index/count words, including the element length byte.
    Returns the copyfn inputs, the operand temp depth, and
    the byte length. Any relocated instruction stays bytes.
    """
    try:
        got = str_expr_def(insns, index, helpers)
    except Exception:
        return None
    if got is None or got[0] != "copyfn":
        return None
    _, temp, inputs, deflen = got
    pos = _adv_chain(insns, index, deflen)
    if pos is None or pos >= len(insns):
        return None
    append = insns[pos]
    if append.id != X86_INS_LCALL or append.far_call is None:
        return None
    found = helpers.get(append.far_call[1])
    if found is None or found.name != "str_append":
        return None
    length = deflen + len(append.raw)
    return inputs, temp, length


def str_expr_append_calldef(
        insns: List[Insn], index: int, span_starts: Set[int],
        ret_plus: Dict[int, int], helpers: Dict[int, HelperShape],
        paragraph: Optional[int] = None
        ) -> Optional[Tuple[Tuple[str, int, Tuple], int]]:
    """(("call", target, args), length) appending a string result.

    Item 6 statement catalog. A string-function call used as
    one operand inside an open chain (probe R2 in
    probes/py/funcresult_probe.py):
    the hidden result arm and user arguments followed by the
    call, then the append core. The call leaves its result
    pointer on the stack, so the same pointer is the append
    source and `retf 4` consumes it while the chain
    destination survives. Args include the hidden result arm
    first; callers strip it and render the declarable slots.
    """
    try:
        hit = str_expr_calldef(insns, index, span_starts, ret_plus,
                               helpers, paragraph)
    except Exception:
        return None
    if hit is None:
        return None
    _, target, args, deflen = hit
    pos = _adv_chain(insns, index, deflen)
    if pos is None or pos >= len(insns):
        return None
    call = insns[pos]
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "str_append":
        return None
    length = deflen + len(call.raw)
    return ("call", target, args), length


def str_expr_tail(insns: List[Insn], index: int,
                  helpers: Dict[int, HelperShape]
                  ) -> Optional[Tuple[str, int, int, int]]:
    """(dst kind, dst, maxlen, length) closing a chain.

    Item 6 statement catalog. A destination arm plus
    `mov ax, maxlen ; push ax` plus the bounded-copy call
    with no source arm (probes Q2/Q3 in
    probes/py/strexpr_probe.py): the source is the chain's
    open temp, implicit. Any relocated instruction stays
    bytes.
    """
    arm = str_chain_arm(insns, index)
    table = None
    element = None
    if arm is not None:
        kind, val, _ = arm
        pos = index + 3
    else:
        # A scaled record string field or a pointer-table
        # field can close the chain.
        table = str_table_arm(insns, index)
        if table is not None:
            part, armlen = table
            kind, val = "table", part
            pos = index + armlen
        else:
            # A scaled frame string-array element can close
            # the chain (probes F1-F4 in
            # probes/py/farraytail_probe.py): the element
            # address plus `push ss ; push di`. The row names
            # it through the carved array with the element
            # capacity (stride minus one) as maxlen.
            try:
                element = frame_array_arm(insns, index)
            except Exception:
                element = None
            if element is not None:
                folded, stride, counter, arm_len = element
                if index + arm_len + 2 > len(insns):
                    return None
                push_ss, push_di = insns[index + arm_len:
                                         index + arm_len + 2]
                if push_ss.reloc or push_ss.raw != b"\x16" \
                        or push_di.reloc or push_di.raw != b"\x57":
                    return None
                kind, val = "farray", (folded, stride, counter)
                pos = index + arm_len + 2
            else:
                push = ptr_table_push_arm(insns, index)
                if push is None:
                    return None
                got, field, armlen = push
                kind, val = "ptable", ("ptable",) + got[1:] + (field,)
                pos = index + armlen
    if pos + 2 >= len(insns):
        return None
    mov_ax, push_ax, call = insns[pos:pos + 3]
    if mov_ax.raw[:1] != b"\xb8" or len(mov_ax.raw) != 3 \
            or mov_ax.reloc or push_ax.raw != b"\x50" \
            or push_ax.reloc:
        return None
    if call.far_call is None or call.id != X86_INS_LCALL:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "str_insert":
        return None
    maxlen = int.from_bytes(mov_ax.raw[1:3], "little")
    length = sum(len(ins.raw) for ins in insns[index:pos + 2]) \
        + len(call.raw)
    return kind, val, maxlen, length


def _adv_chain(insns: List[Insn], pos: int, bytelen: int) -> Optional[int]:
    """Index past the instructions covering bytelen bytes, else None."""
    total = 0
    while pos < len(insns) and total < bytelen:
        total += len(insns[pos].raw)
        pos += 1
    return pos if total == bytelen else None


def str_expr_chain(insns: List[Insn], index: int,
                   helpers: Dict[int, HelperShape],
                   span_starts: Optional[Set[int]] = None,
                   ret_plus: Optional[Dict[int, int]] = None,
                   paragraph: Optional[int] = None
                   ) -> Optional[Tuple[int, list, str, int, int, int]]:
    """(temp, parts, dst kind, dst, maxlen, length) for `D := expr`.

    Item 6 statement catalog. One string-expression chain,
    matched atomically (probes Q2/Q3 in
    probes/py/strexpr_probe.py): a definer
    (see str_expr_def) plus any number of accumulator
    appends (see str_expr_append, including a string
    function result through str_expr_append_calldef) plus
    the assignback (see str_expr_tail), all strictly
    adjacent - a gap means a separate statement, and an
    unclosed chain stays bytes (the order gate would strand
    its literals otherwise). Parts list the rendered inputs
    in order: ("src", kind, val), ("copyfn", src, idx, cnt),
    ("char", space, ident, adjust),
    ("callsrc", target, args), ("tcopyfn", src, idx, cnt, temp),
    and ("table", space, id, adjust, factor, base) tuples.
    A threaded Copy operand (see str_expr_threaded_copyfn)
    rides along like the threaded char one.
    """
    try:
        got = str_expr_def(insns, index, helpers)
    except Exception:
        return None
    if got is None:
        return None
    core, temp, inputs, deflen = got
    pos = _adv_chain(insns, index, deflen)
    if pos is None:
        return None
    if core == "copyfn":
        src, idx, cnt = inputs
        parts: list = [("copyfn", src, idx, cnt)]
    elif core == "char":
        parts = [("char",) + inputs]
    elif inputs[0][0] in ("table", "ptable"):
        parts = [inputs[0]]
    else:
        parts = [("src",) + inputs[0]]
    while True:
        try:
            got = str_expr_append(insns, pos, helpers)
        except Exception:
            got = None
        if got is None:
            try:
                tgot = str_expr_threaded_append(insns, pos, helpers)
            except Exception:
                tgot = None
            if tgot is not None:
                part, _temp, alen = tgot
                pos = _adv_chain(insns, pos, alen)
                if pos is None:
                    return None
                parts.append(("threaded",) + part + (_temp,))
                continue
            # Threaded Copy operands (un-parked): the operand
            # temp sits deeper than the accumulator, which is
            # the Concat lowering (probe T6), not plus (probe
            # T4 mirrors the slots); twin-sequential probes
            # (T22) reuse both slots exactly like the game.
            try:
                tgot = str_expr_threaded_copyfn(insns, pos,
                                                helpers)
            except Exception:
                tgot = None
            if tgot is not None:
                (src, idx, cnt), _temp, alen = tgot
                pos = _adv_chain(insns, pos, alen)
                if pos is None:
                    return None
                parts.append(("tcopyfn", src, idx, cnt, _temp))
                continue
        if got is None and span_starts is not None and ret_plus:
            try:
                cgot = str_expr_append_calldef(
                    insns, pos, span_starts, ret_plus, helpers,
                    paragraph)
            except Exception:
                cgot = None
            if cgot is not None:
                (_, target, args), alen = cgot
                pos = _adv_chain(insns, pos, alen)
                if pos is None:
                    return None
                parts.append(("callsrc", target, args))
                continue
        if got is None:
            break
        part, alen = got
        pos = _adv_chain(insns, pos, alen)
        if pos is None:
            return None
        parts.append(part)
    try:
        got = str_expr_tail(insns, pos, helpers)
    except Exception:
        return None
    if got is None:
        return None
    dst_kind, dst, maxlen, taillen = got
    stop = _adv_chain(insns, pos, taillen)
    if stop is None:
        return None
    length = sum(len(ins.raw) for ins in insns[index:stop])
    return temp, parts, dst_kind, dst, maxlen, length


def sweep_table_bounds(instructions: Sequence[Insn], scope: object = None
                       ) -> Dict[Tuple[object, str, int], int]:
    """(scope, space, id) -> max loop bound for table counts.

    Item 6 statement catalog. Equality compares against a
    counter (`cmp [bp-N]/[w], B` plus `je`/`jne`, either
    direction) observe the bound touched, so a 0-based
    table indexed by it holds bound + 1 elements (probe B1
    in probes/py/arraybase_probe.py: 1-based arrays fold
    the base instead, so an unadjusted base reads
    0-based). Counters live per frame: scope tags the
    span, so same-numbered locals in different frames
    never merge (and frameless main contributes no
    locals). Relational jumps stay out (directional
    ambiguity is future work); the maximum over all
    observations wins deterministically, and the link
    gates arbitrate exactness.
    """
    bounds = {}
    for first, second in zip(instructions, instructions[1:]):
        if first.id != X86_INS_CMP or first.reloc or second.reloc \
                or not ((second.id == X86_INS_JE and not _has_pfx(second.raw, b"\xf2")) or (second.id == X86_INS_JNE and not _has_pfx(second.raw, b"\xf2"))) \
                or second.branch_target is None:
            continue
        counter = None
        value = 0
        if len(first.raw) == 4 and first.raw[:2] == b"\x80\x7e":
            disp = int.from_bytes(first.raw[2:3], "little",
                                  signed=True)
            if disp < 0 and scope != "main":
                counter = (scope, "local", -disp)
            value = first.raw[3]
        elif len(first.raw) == 5 and first.raw[:2] == b"\x80\x3e":
            counter = (scope, "global", int.from_bytes(first.raw[2:4],
                                                       "little"))
            value = first.raw[4]
        elif len(first.raw) == 4 and first.raw[:2] == b"\x83\x7e":
            disp = int.from_bytes(first.raw[2:3], "little",
                                  signed=True)
            if disp < 0 and scope != "main":
                counter = (scope, "local", -disp)
            value = first.raw[3]
        elif len(first.raw) == 5 and first.raw[:2] == b"\x83\x3e":
            counter = (scope, "global", int.from_bytes(first.raw[2:4],
                                                       "little"))
            value = first.raw[4]
        elif len(first.raw) == 5 and first.raw[:2] == b"\x80\xbe":
            disp = int.from_bytes(first.raw[2:4], "little",
                                  signed=True)
            if disp < 0 and scope != "main":
                counter = (scope, "local", -disp)
            value = first.raw[4]
        elif len(first.raw) == 5 and first.raw[:2] == b"\x83\xbe":
            # Deep-frame word bound with a small constant
            # (`cmp word [bp-N], B`, the disp16 form; the
            # game 0D57:P0C13/P0FC7 loops test `I <= 30`
            # as `cmp; jne` against 0x1E).
            disp = int.from_bytes(first.raw[2:4], "little",
                                  signed=True)
            if disp < 0 and scope != "main":
                counter = (scope, "local", -disp)
            value = first.raw[4]
        elif len(first.raw) == 6 and first.raw[:2] == b"\x81\xbe":
            disp = int.from_bytes(first.raw[2:4], "little",
                                  signed=True)
            if disp < 0 and scope != "main":
                counter = (scope, "local", -disp)
            else:
                continue
            value = int.from_bytes(first.raw[4:6], "little")
        elif len(first.raw) == 5 and first.raw[:2] == b"\x81\x7e":
            # Deep-frame word bound with a large constant
            # (`cmp word [bp-N], B`, the disp8/imm16 form;
            # the game 0x7f44 fill loop tests `I <= 700` as
            # `cmp; jne` - probe F1 in
            # probes/py/strtablefill_probe.py).
            disp = int.from_bytes(first.raw[2:3], "little",
                                  signed=True)
            if disp < 0 and scope != "main":
                counter = (scope, "local", -disp)
            else:
                continue
            value = int.from_bytes(first.raw[3:5], "little")
        elif len(first.raw) == 6 and first.raw[:2] == b"\x81\x3e":
            counter = (scope, "global", int.from_bytes(first.raw[2:4],
                                                       "little"))
            value = int.from_bytes(first.raw[4:6], "little")
        if counter is None:
            continue
        if counter not in bounds or value > bounds[counter]:
            bounds[counter] = value
    return bounds


def _byte_index_load(ins: Insn, scope: object
                     ) -> Optional[Tuple[object, str, int]]:
    """Counter named by a byte load, else None."""
    if ins.reloc or ins.id != X86_INS_MOV:
        return None
    if ins.raw[:1] == b"\xa0" and len(ins.raw) == 3:
        return (scope, "global", int.from_bytes(ins.raw[1:3], "little"))
    if ins.raw[:2] == b"\x8a\x46" and len(ins.raw) == 3:
        disp = int.from_bytes(ins.raw[2:3], "little", signed=True)
        if disp < 0 and scope != "main":
            return (scope, "local", -disp)
    if ins.raw[:2] == b"\x8a\x86" and len(ins.raw) == 4:
        disp = int.from_bytes(ins.raw[2:4], "little", signed=True)
        if disp < 0 and scope != "main":
            return (scope, "local", -disp)
    return None


def _word_index_load(ins: Insn, scope: object
                     ) -> Optional[Tuple[object, str, int]]:
    """Counter named by a direct word load, else None."""
    if ins.reloc or ins.id != X86_INS_MOV:
        return None
    if ins.raw[:2] == b"\x8b\x7e" and len(ins.raw) == 3:
        disp = int.from_bytes(ins.raw[2:3], "little", signed=True)
        if disp < 0 and scope != "main":
            return (scope, "local", -disp)
    if ins.raw[:2] == b"\x8b\x3e" and len(ins.raw) == 4:
        return (scope, "global",
                int.from_bytes(ins.raw[2:4], "little"))
    return None


def _scaled_index(instructions: Sequence[Insn], pos: int,
                  scope: object
                  ) -> Optional[Tuple[Tuple[object, str, int], int, int]]:
    """(counter, factor, endpos) for one shl/word index chain."""
    n = len(instructions)
    if pos >= n:
        return None
    first = instructions[pos]
    # Immediate-first word product: TPC spells a Word
    # counter's stride multiply as `mov ax, K ; mul word
    # [I]` instead of loading the counter into AX first
    # (probe I1/I2 in probes/py/immfirst_probe.py).
    if first.id == X86_INS_MOV and not first.reloc \
            and first.raw[:1] == b"\xb8" and len(first.raw) == 3 \
            and pos + 3 <= n:
        mul, mov_di = instructions[pos + 1:pos + 3]
        counter = None
        if mul.raw[:2] == b"\xf7\xa6" and len(mul.raw) == 4 \
                and not mul.reloc:
            disp = int.from_bytes(mul.raw[2:4], "little",
                                  signed=True)
            if disp < 0 and scope != "main":
                counter = (scope, "local", -disp)
        elif mul.raw[:2] == b"\xf7\x26" and len(mul.raw) == 4 \
                and not mul.reloc:
            counter = (scope, "global",
                       int.from_bytes(mul.raw[2:4], "little"))
        elif mul.raw[:2] == b"\xf7\x66" and len(mul.raw) == 3 \
                and not mul.reloc:
            disp = int.from_bytes(mul.raw[2:3], "little",
                                  signed=True)
            if disp < 0 and scope != "main":
                counter = (scope, "local", -disp)
        if counter is not None and not mov_di.reloc \
                and mov_di.raw == b"\x8b\xf8":
            return counter, int.from_bytes(first.raw[1:3],
                                           "little"), pos + 3
    counter = _word_index_load(first, scope)
    cursor = pos + 1
    if counter is None:
        counter = _byte_index_load(first, scope)
        if counter is None or cursor + 2 > n:
            return None
        xor, mov_di = instructions[cursor:cursor + 2]
        if xor.raw != b"\x30\xe4" or xor.reloc \
                or mov_di.raw != b"\x8b\xf8" or mov_di.reloc:
            return None
        cursor += 2
    # TPC scales a record index either with repeated `shl di, 1`
    # or with `mov si, di ; shl di, 1 ; add di, si` for a factor
    # of three (probe W5 in probes/py/tableidx_probe.py).
    if cursor + 2 < n:
        mov_si, shl, add = instructions[cursor:cursor + 3]
        if not mov_si.reloc and mov_si.raw == b"\x8b\xf7" \
                and not shl.reloc and shl.raw == b"\xd1\xe7" \
                and not add.reloc and add.raw == b"\x01\xf7":
            return counter, 3, cursor + 3
    factor = 1
    while cursor < n:
        shl = instructions[cursor]
        if shl.reloc or shl.raw != b"\xd1\xe7":
            break
        factor *= 2
        cursor += 1
    if factor == 1:
        return None
    return counter, factor, cursor


def sweep_table_uses(instructions: Sequence[Insn], scope: object = None
                     ) -> List[Tuple[Tuple[object, str, int], int,
                                      Optional[int], int]]:
    """(counter, factor, base-or-None, endpos) per index chain.

    Item 6 statement catalog. Scaled-index computations
    (probes W1/W2 in probes/py/tableidx_probe.py):
    `mov al, MEM ; xor ah, ah ;
    mov dx, K ; mul dx ; mov di, ax`, optionally `add di,
    BASE`, with MEM a byte counter (frame-local depth or
    data offset, scope-tagged like the bounds). Word counters
    use the direct `mov di, MEM` load, and shl chains scale
    with repeated `shl di, 1` or the factor-three
    `mov si, di ; shl di, 1 ; add di, si` spelling (probes
    W3/W4/W5 in probes/py/tableidx_probe.py). Consumers
    attach tables by (factor, base); a folded `[di + D]`
    consumer leaves base None for the record/table sweeps.
    """
    uses = []
    n = len(instructions)
    pos = 0
    while pos < n:
        first = instructions[pos]
        scaled = _scaled_index(instructions, pos, scope)
        if scaled is not None:
            counter, factor, end = scaled
            base = None
            if end < n:
                add = instructions[end]
                if not add.reloc and add.id == X86_INS_ADD \
                        and add.raw[:2] in (b"\x81\xc7", b"\x83\xc7") \
                        and len(add.raw) in (4, 3):
                    base = int.from_bytes(add.raw[2:], "little")
                    end += 1
            uses.append((counter, factor, base, end))
            pos = end
            continue
        # The historical mul form starts with the byte load; its
        # window is one instruction longer than the shl form.
        if pos + 5 <= n:
            window = instructions[pos:pos + 6]
            counter = _byte_index_load(first, scope)
        else:
            window = []
            counter = None
        if counter is None:
            pos += 1
            continue
        xor, mov_dx, mul, mov_di = window[1:5]
        if xor.raw != b"\x30\xe4" or xor.reloc \
                or mov_dx.raw[:1] != b"\xba" \
                or len(mov_dx.raw) != 3 or mov_dx.reloc \
                or mul.raw != b"\xf7\xe2" or mul.reloc \
                or mov_di.raw != b"\x8b\xf8" or mov_di.reloc:
            pos += 1
            continue
        factor = int.from_bytes(mov_dx.raw[1:3], "little")
        if not factor:
            pos += 1
            continue
        end = pos + 5
        base = None
        if end < n:
            add = instructions[end]
            if not add.reloc and add.id == X86_INS_ADD \
                    and add.raw[:2] == b"\x81\xc7" \
                    and len(add.raw) == 4:
                base = int.from_bytes(add.raw[2:4], "little")
                end += 1
        uses.append((counter, factor, base, end))
        pos = end
    return uses



def sweep_byte_uses(instructions: Sequence[Insn], scope: object = None
                    ) -> List[Tuple[Tuple[object, str, int], int, int,
                                     str]]:
    """(counter, base, endpos, elem) per unscaled index use.

    Item 6 statement catalog. A frame/global counter loaded
    into di (byte widened, word direct, disp8 and disp16)
    consumed by a direct `[di + disp16]` access with no
    shift anywhere (probes BYTE1 in
    probes/py/bytetable_probe.py): byte compare/store/load
    evidence "byte", word compare/store/load "word";
    anything else stays out (the carve sees unanimous
    widths only, like the record path's base-None skip).
    Unlike the shared scaled sweep this reads disp16 word
    loads: no LES pairs here, so the coincidence the
    shared loader fears cannot form. Scaled (shifted)
    uses stay out: the scaled sweep owns them.
    """
    uses = []
    n = len(instructions)
    pos = 0
    while pos < n:
        first = instructions[pos]
        counter = None
        end = pos
        if not first.reloc and first.raw[:1] == b"\x8a" \
                and ((len(first.raw) == 3 and first.raw[1] == 0x46)
                     or (len(first.raw) == 4
                         and first.raw[1] == 0x86)):
            if pos + 3 <= n:
                clear, to_di = instructions[pos + 1:pos + 3]
                if not clear.reloc and not to_di.reloc \
                        and clear.raw == b"\x30\xe4" \
                        and to_di.raw == b"\x8b\xf8":
                    disp = int.from_bytes(first.raw[2:], "little",
                                          signed=True)
                    if disp < 0 and scope != "main":
                        counter = (scope, "local", -disp)
                        end = pos + 3
        elif not first.reloc and first.raw[:1] == b"\x8b" \
                and ((len(first.raw) == 3 and first.raw[1] == 0x7E)
                     or (len(first.raw) == 4
                         and first.raw[1] == 0xBE)):
            disp = int.from_bytes(first.raw[2:], "little",
                                  signed=True)
            if disp < 0 and scope != "main":
                counter = (scope, "local", -disp)
                end = pos + 1
        elif not first.reloc and first.raw[:1] == b"\xa0" \
                and len(first.raw) == 3:
            counter = (scope, "global",
                       int.from_bytes(first.raw[1:3], "little"))
            if pos + 3 > n:
                counter = None
            else:
                clear, to_di = instructions[pos + 1:pos + 3]
                if clear.reloc or to_di.reloc \
                        or clear.raw != b"\x30\xe4" \
                        or to_di.raw != b"\x8b\xf8":
                    counter = None
                else:
                    end = pos + 3
        elif not first.reloc and first.raw[:1] == b"\x8b" \
                and len(first.raw) == 4 \
                and first.raw[1] in (0x1E, 0x3E):
            counter = (scope, "global",
                       int.from_bytes(first.raw[2:4], "little"))
            end = pos + 1
        if counter is None or end >= n:
            pos += 1
            continue
        use = instructions[end]
        elem = None
        base = None
        if not use.reloc:
            raw = use.raw
            if raw[:2] == b"\x80\xbd" and len(raw) == 5:
                base = int.from_bytes(raw[2:4], "little")
                elem = "byte"
            elif raw[:2] == b"\xc6\x85" and len(raw) == 5:
                base = int.from_bytes(raw[2:4], "little")
                elem = "byte"
            elif raw[:2] in (b"\x88\x85", b"\x8a\x85") \
                    and len(raw) == 4:
                base = int.from_bytes(raw[2:4], "little")
                elem = "byte"
            elif raw[:2] == b"\x83\xbd" and len(raw) == 5:
                base = int.from_bytes(raw[2:4], "little")
                elem = "word"
            elif raw[:2] in (b"\x89\x85", b"\x8b\x85") \
                    and len(raw) == 4:
                base = int.from_bytes(raw[2:4], "little")
                elem = "word"
        if base is None or elem is None:
            pos += 1
            continue
        uses.append((counter, base, end, elem))
        pos = end + 1
    return uses


def indexed_str_assign(insns: List[Insn], index: int,
                       helpers: Dict[int, HelperShape]
                       ) -> Optional[Tuple[int, Tuple[str, int], int,
                                                      int, int, int]]:
    """(literal, counter, factor, base, maxlen, length) for `T[I] := 'lit'`.

    Item 6 statement catalog. Table-assign through a
    scaled index (probe W1 in probes/py/tableidx_probe.py):
    a literal arm, an index chain (`mov
    al, MEM ; xor ah, ah ; mov dx, K ; mul dx ;
    mov di, ax`), `add di, BASE`, a near destination arm,
    `mov ax, maxlen ; push ax`, and the bounded-copy call.
    The table, counter, and capacity resolve at the row.
    Any relocated instruction stays bytes.
    """
    lit = str_chain_arm(insns, index)
    if lit is None or lit[0] != "lit":
        return None
    pos = index + 3
    if pos + 5 > len(insns):
        return None
    load, xor, mov_dx, mul, mov_di = insns[pos:pos + 5]
    counter = None
    if load.id == X86_INS_MOV and not load.reloc:
        if load.raw[:1] == b"\xa0" and len(load.raw) == 3:
            counter = ("global", int.from_bytes(load.raw[1:3],
                                                "little"))
        elif load.raw[:2] == b"\x8a\x46" and len(load.raw) == 3:
            disp = int.from_bytes(load.raw[2:3], "little",
                                  signed=True)
            if disp < 0:
                counter = ("local", -disp)
        elif load.raw[:2] == b"\x8a\x86" and len(load.raw) == 4:
            disp = int.from_bytes(load.raw[2:4], "little",
                                  signed=True)
            if disp < 0:
                counter = ("local", -disp)
    if counter is None:
        return None
    if xor.raw != b"\x30\xe4" or xor.reloc \
            or mov_dx.raw[:1] != b"\xba" or len(mov_dx.raw) != 3 \
            or mov_dx.reloc or mul.raw != b"\xf7\xe2" \
            or mul.reloc or mov_di.raw != b"\x8b\xf8" \
            or mov_di.reloc:
        return None
    factor = int.from_bytes(mov_dx.raw[1:3], "little")
    if not factor:
        return None
    pos += 5
    base = None
    if pos < len(insns):
        add = insns[pos]
        if not add.reloc and add.id == X86_INS_ADD \
                and add.raw[:2] == b"\x81\xc7" \
                and len(add.raw) == 4:
            base = int.from_bytes(add.raw[2:4], "little")
            pos += 1
    if base is None or pos + 5 > len(insns):
        return None
    push_ds, push_di, mov_ax, push_ax = insns[pos:pos + 4]
    if push_ds.raw != b"\x1e" or push_ds.reloc \
            or push_di.raw != b"\x57" or push_di.reloc \
            or mov_ax.raw[:1] != b"\xb8" or len(mov_ax.raw) != 3 \
            or mov_ax.reloc or push_ax.raw != b"\x50" \
            or push_ax.reloc:
        return None
    call = insns[pos + 4]
    if call.far_call is None or call.id != X86_INS_LCALL:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "str_insert":
        return None
    maxlen = int.from_bytes(mov_ax.raw[1:3], "little")
    length = sum(len(ins.raw) for ins in insns[index:pos + 4]) \
        + len(call.raw)
    return lit[1], counter, factor, base, maxlen, length


def str_num_call(insns: List[Insn], index: int,
                 helpers: Dict[int, HelperShape]
                 ) -> Optional[Tuple[Tuple, Tuple, int, int]]:
    """(value, dest, maxlen, byte length) for `Str(v, s)`, else None.

    Item 6 statement catalog. The bounded integer-to-string
    core (probes S1/S2 in probes/py/str124e_probe.py):
    a dx:ax value, a zero width word, a string
    destination, a maxlen, and the fingerprinted call -

        push word [HI] ; push word [LO]               (LongInt global)
        | mov ax, MEM ; cdq|xor dx,dx ; push dx ; push ax
        | mov di, [bp-X] ; shl di, 1 ; mov ax, [di+BASE] ; cdq ;
          push dx ; push ax                           (indexed word table)
        | <scaled record field> ; cdq|xor dx,dx ; push dx ; push ax
                                                      (see scaled_word_field)
        xor ax, ax ; push ax                          (width 0)
        <dest arm>                                    (mov/lea, see str_chain_arm)
        mov ax, maxlen ; push ax
        lcall str_of_long

    The two global pushes read a LongInt hi/lo pair; the
    mem form zero/sign-extends one word (`xor dx, dx` for
    Word counters, `cdq` for Integers - probe S2) or
    one byte (`mov al` plus `cbw`), then pushes
    dx:ax. An indexed word-table element (probe W5
    in probes/py/strtable_probe.py) widens the same
    way; the match starts at the index setup since the
    row regenerates it. Only the default width
    converts; relocated setups stay bytes. Value returns
    ("long", hi, lo), ("mem", signed, space, id, size)
    with space in {"global", "local", "param"} and size
    in {1, 2}, or ("indexed", signed, base, slot) for
    the table element, or ("recfield", signed, part) for
    the scaled record field; dest returns the str_chain_arm
    (kind, val) with kind in {"mov", "lea"} - kinds and
    capacities resolve at the row.
    """
    pos = index
    total = len(insns)
    value = None
    if pos + 2 <= total:
        first, second = insns[pos:pos + 2]
        if first.id == X86_INS_PUSH and not first.reloc \
                and first.raw[:2] == b"\xff\x36" \
                and len(first.raw) == 4 \
                and second.id == X86_INS_PUSH and not second.reloc \
                and second.raw[:2] == b"\xff\x36" \
                and len(second.raw) == 4:
            hi = int.from_bytes(first.raw[2:4], "little")
            lo = int.from_bytes(second.raw[2:4], "little")
            value = ("long", hi, lo)
            pos += 2
    if value is None and pos + 5 <= total:
        load, cbw, zero, push_dx, push_ax = insns[pos:pos + 5]
        if load.id == X86_INS_MOV and not load.reloc \
                and cbw.raw == b"\x30\xe4" and not cbw.reloc \
                and zero.raw == b"\x31\xd2" and not zero.reloc \
                and push_dx.raw == b"\x52" and not push_dx.reloc \
                and push_ax.raw == b"\x50" and not push_ax.reloc:
            space = None
            ident = 0
            if load.raw[:2] == b"\x8a\x46" and len(load.raw) == 3:
                disp = int.from_bytes(load.raw[2:3], "little",
                                      signed=True)
                if disp < 0:
                    space, ident = "local", -disp
                elif disp > 0:
                    space, ident = "param", disp
            elif load.raw[:2] == b"\x8a\x86" and len(load.raw) == 4:
                disp = int.from_bytes(load.raw[2:4], "little",
                                      signed=True)
                if disp < 0:
                    space, ident = "local", -disp
                elif disp > 0:
                    space, ident = "param", disp
            if space is not None:
                value = ("mem", False, space, ident, 1)
                pos += 5
    if value is None and pos + 5 <= total:
        load, cbw, cwd, push_dx, push_ax = insns[pos:pos + 5]
        if load.id == X86_INS_MOV and not load.reloc \
                and cbw.raw == b"\x98" and not cbw.reloc \
                and cwd.raw == b"\x99" and not cwd.reloc \
                and push_dx.raw == b"\x52" and not push_dx.reloc \
                and push_ax.raw == b"\x50" and not push_ax.reloc:
            space = None
            ident = 0
            if load.raw[:1] == b"\xa0" and len(load.raw) == 3:
                space = "global"
                ident = int.from_bytes(load.raw[1:3], "little")
            elif load.raw[:2] == b"\x8a\x46" and len(load.raw) == 3:
                disp = int.from_bytes(load.raw[2:3], "little",
                                      signed=True)
                if disp < 0:
                    space, ident = "local", -disp
            elif load.raw[:2] == b"\x8a\x86" and len(load.raw) == 4:
                disp = int.from_bytes(load.raw[2:4], "little",
                                      signed=True)
                if disp < 0:
                    space, ident = "local", -disp
            if space is not None:
                value = ("mem", True, space, ident, 1)
                pos += 5
    if value is None and pos + 6 <= total:
        setup_lo, setup_shl, load, conv, push_dx, push_ax = \
            insns[pos:pos + 6]
        # An indexed word-table element: `mov di, [bp-X] ;
        # shl di, 1 ; mov ax, [di + BASE]` feeding cdq
        # (probe W5 in probes/py/strtable_probe.py). The
        # match starts at the index setup: the row
        # regenerates it, so leaving it out duplicates the
        # two instructions in the link (measured +20 bytes
        # over four sites when omitted).
        if setup_lo.raw[:2] == b"\x8b\x7e" \
                and len(setup_lo.raw) == 3 \
                and not setup_lo.reloc \
                and setup_shl.raw == b"\xd1\xe7" \
                and not setup_shl.reloc \
                and load.raw[:2] == b"\x8b\x85" \
                and len(load.raw) == 4 and not load.reloc \
                and conv.raw == b"\x99" and not conv.reloc \
                and push_dx.raw == b"\x52" and not push_dx.reloc \
                and push_ax.raw == b"\x50" and not push_ax.reloc:
            disp = int.from_bytes(setup_lo.raw[2:3],
                                  "little", signed=True)
            if disp < 0:
                value = ("indexed", True,
                         int.from_bytes(load.raw[2:4], "little"),
                         -disp)
                pos += 6
    if value is None:
        got = scaled_word_field(insns, pos)
        if got is not None:
            part, used = got
            after = pos + used
            if part[4] == 1 and after < total \
                    and insns[after].raw == b"\x30\xe4" \
                    and not insns[after].reloc:
                after += 1
            elif part[4] == 1:
                got = None
            if got is not None and after + 3 <= total:
                conv, push_dx, push_ax = insns[after:after + 3]
                signed = None
                if conv.raw == b"\x99" and not conv.reloc \
                        and part[4] == 2:
                    signed = True
                elif conv.raw == b"\x31\xd2" and not conv.reloc:
                    signed = False
                if signed is not None \
                        and push_dx.raw == b"\x52" \
                        and not push_dx.reloc \
                        and push_ax.raw == b"\x50" \
                        and not push_ax.reloc:
                    value = ("recfield", signed, part)
                    pos = after + 3
    if value is None and pos + 4 <= total:
        load, conv, push_dx, push_ax = insns[pos:pos + 4]
        if load.id == X86_INS_MOV and not load.reloc \
                and push_dx.raw == b"\x52" and not push_dx.reloc \
                and push_ax.raw == b"\x50" and not push_ax.reloc:
            signed = None
            if conv.raw == b"\x99" and not conv.reloc:
                signed = True
            elif conv.raw == b"\x31\xd2" and not conv.reloc:
                signed = False
            space = None
            ident = 0
            if signed is not None and load.raw[:1] == b"\xa1" \
                    and len(load.raw) == 3:
                space = "global"
                ident = int.from_bytes(load.raw[1:3], "little")
            elif signed is not None and load.raw[:2] == b"\x8b\x46" \
                    and len(load.raw) == 3:
                disp = int.from_bytes(load.raw[2:3], "little",
                                      signed=True)
                if disp < 0:
                    space, ident = "local", -disp
                elif disp > 0:
                    space, ident = "param", disp
            elif signed is not None and load.raw[:2] == b"\x8b\x86" \
                    and len(load.raw) == 4:
                disp = int.from_bytes(load.raw[2:4], "little",
                                      signed=True)
                if disp < 0:
                    space, ident = "local", -disp
                elif disp > 0:
                    space, ident = "param", disp
            if space is not None:
                value = ("mem", signed, space, ident, 2)
                pos += 4
    if value is None:
        return None
    if pos + 2 > total:
        return None
    xor_ax, push_ax = insns[pos:pos + 2]
    if xor_ax.raw != b"\x31\xc0" or xor_ax.reloc \
            or push_ax.raw != b"\x50" or push_ax.reloc:
        return None
    pos += 2
    try:
        arm = str_chain_arm(insns, pos)
    except Exception:
        return None
    if arm is None or arm[0] not in ("mov", "lea"):
        return None
    pos += 3
    if pos + 3 > total:
        return None
    mov_ax, push_max, call = insns[pos:pos + 3]
    if mov_ax.raw[:1] != b"\xb8" or len(mov_ax.raw) != 3 \
            or mov_ax.reloc or push_max.raw != b"\x50" \
            or push_max.reloc:
        return None
    if call.far_call is None or call.id != X86_INS_LCALL:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "str_of_long":
        return None
    maxlen = int.from_bytes(mov_ax.raw[1:3], "little")
    length = sum(len(ins.raw) for ins in insns[index:pos + 2]) \
        + len(call.raw)
    return value, (arm[0], arm[1]), maxlen, length


def str_const_assign(insns: List[Insn], index: int,
                     helpers: Dict[int, HelperShape]
                     ) -> Optional[Tuple[int, int, int, int]]:
    """(var offset, literal offset, maxlen, byte length) for `S := 'literal'`, else None.

    Item 4 statement catalog. Compiler intrinsic (see the module docstring listing). `insns` is one gap's decoded instructions
    in address order and `index` a position in it; the shape is the
    19-byte argument sequence a string constant assignment compiles to
    (probes ASGSTR/MIXU in probes/py/strassign_probe.py):

        mov di, lit  ; push cs ; push di
        mov di, var  ; push ds ; push di
        mov ax, maxlen ; push ax
        call far bounded string copy

    The copy helper is matched by fingerprint (see helpers.py), not by
    offset, since System offsets move per program. The `maxlen` word is
    the destination's declared size (0xFF for `string`, the capacity
    for `string[N]`); callers decide what a non-0xFF maxlen means -
    a sized destination needs its capacity (see the MAXLEN probe),
    anything else is not this statement. The two `mov
    di` immediates are returned raw: `lit` a code-segment offset that
    must name a hoisted literal in the same procedure's run, `var` a
    data-segment string variable. Unlike `writeln_call` there is no
    trailing check call.
    """
    # Each entry is (mnemonic, opcode prefix, exact encoded length).
    # The maxlen push after them spells two ways (see
    # _const_word_push), so it parses separately.
    want = ((X86_INS_MOV, b"\xbf", 3), (X86_INS_PUSH, b"\x0e", 1), (X86_INS_PUSH, b"\x57", 1),
            (X86_INS_MOV, b"\xbf", 3), (X86_INS_PUSH, b"\x1e", 1), (X86_INS_PUSH, b"\x57", 1))
    if index + len(want) + 2 > len(insns):
        return None
    window = insns[index:index + len(want)]
    for ins, (want_id, opcode, size) in zip(window, want):
        # The far call below carries a relocated segment word (the
        # loader rewrites it), but the argument setup is plain code, so
        # a relocated instruction here means the bytes are not this shape.
        if ins.id != want_id or ins.reloc \
                or not ins.raw.startswith(opcode) or len(ins.raw) != size:
            return None
    got = _const_word_push(insns, index + len(want))
    if got is None:
        return None
    maxlen, used = got
    call_at = index + len(want) + used
    if call_at >= len(insns):
        return None
    call = insns[call_at]
    if call.far_call is None or call.id != X86_INS_LCALL:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "str_insert":
        return None
    literal = int.from_bytes(window[0].raw[1:3], "little")
    variable = int.from_bytes(window[3].raw[1:3], "little")
    length = sum(len(ins.raw) for ins in insns[index:call_at]) \
        + len(call.raw)
    return variable, literal, maxlen, length


def str_eq_cmp(insns: List[Insn], index: int,
               helpers: Dict[int, HelperShape],
               local: bool = False,
               system_seg: Optional[int] = None
               ) -> Optional[Tuple[int, int, int, int, str]]:
    """(var, literal, jump target, byte length, condition) for a string compare.

    Item 4 statement catalog. Compiler intrinsic (see the module docstring listing). `insns` is one gap's decoded instructions
    in address order and `index` a position in it; the shape is a string
    variable and a code-segment literal compared through the equality
    helper with the flags consumed immediately (a string-variable
    command dispatch, e.g. `if S = 'MODE'`):

        mov di, var  ; push ds ; push di
        mov di, lit  ; push cs ; push di
        call far string equality
        je/jne target

    With `local` the variable side is a caller-frame local
    instead (`lea REG, [bp-N] ; push ss ; push REG`), and the
    returned var is its depth N (positive), never a data
    offset - callers resolve it through their frame-locals
    map, never the variable table. Positive (parameter)
    displacements decline: parameters render through their
    own slots, still dormant.

    The equality helper is matched by fingerprint (see helpers.py), not
    by offset, since System offsets move per program. The setup itself
    is signature-wide (probe SIGSTR in probes/py/sigstr_probe.py:
    user near and far `function (string, string): Boolean` callees
    marshal string arguments byte-identically; only the transfer and
    the result test differ - flags with a bare conditional jump for
    the helper versus `or al, al` plus a jump for a Boolean result).
    Only the helper callee renders here (user string callees need
    signature recovery first, e.g. unit-local callers -
    census in build/tmp/sigcensus_out.txt); the gate stays
    helper-specific by rendering reach, not by shape ownership.
    The trailing
    conditional jump must directly follow: x86 flags admit no
    intervening instruction, so its target is part of the shape. Which
    polarity (`=` vs `<>`) each jump encodes is probe-proven (EQB):
    `jne` means `=`, `je` means `<>`.
    """
    if index < len(insns):
        first_byte = insns[index].raw[:1]
        if first_byte != (b"\x8d" if local else b"\xbf"):
            return None
    # Each entry is (mnemonic, opcode prefix, exact encoded length).
    if local:
        want = ((X86_INS_LEA, b"\x8d", 0), (X86_INS_PUSH, b"\x16", 1),
                (X86_INS_PUSH, None, 1),
                (X86_INS_MOV, b"\xbf", 3), (X86_INS_PUSH, b"\x0e", 1),
                (X86_INS_PUSH, b"\x57", 1))
    else:
        want = ((X86_INS_MOV, b"\xbf", 3), (X86_INS_PUSH, b"\x1e", 1),
                (X86_INS_PUSH, b"\x57", 1),
                (X86_INS_MOV, b"\xbf", 3), (X86_INS_PUSH, b"\x0e", 1),
                (X86_INS_PUSH, b"\x57", 1))
    if index + len(want) + 2 > len(insns):
        return None
    window = insns[index:index + len(want)]
    for ins, (want_id, opcode, size) in zip(window, want):
        # The far call below carries a relocated segment word (the
        # loader rewrites it), but the argument setup is plain code, so
        # a relocated instruction here means the bytes are not this shape.
        if ins.id != want_id or ins.reloc \
                or (opcode is not None
                    and not ins.raw.startswith(opcode)) \
                or (size and len(ins.raw) != size):
            return None
    if local:
        # The variable side is `lea REG, [bp-N]` (disp8 or
        # disp16 to a frame slot): ModRM must address
        # `[bp+disp]`, the register must be an address
        # register, and the offset push must name it back.
        # The depth N (positive) identifies the slot; a
        # positive displacement (a parameter) declines.
        modrm = window[0].raw[1]
        if modrm & 0xC7 not in (0x46, 0x86):
            return None
        reg = (modrm >> 3) & 7
        if reg not in (3, 6, 7):
            return None
        if window[2].raw != bytes((0x50 + reg,)):
            return None
        disp = int.from_bytes(window[0].raw[2:], "little",
                              signed=True)
        if disp >= 0:
            return None
        variable = -disp
    call = insns[index + len(want)]
    if call.far_call is None or call.id != X86_INS_LCALL:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "str_eq":
        # A cross-unit call into the System segment is TPC's own
        # implicit string-equality call: probe STREQIF in
        # probes/py/streq_if_probe.py shows `if S = 'lit' then ...`
        # against implicit System emitting exactly this two-string-arm
        # setup plus the cross-unit call, where a user
        # `function (string, string): Boolean` callee tests its
        # result with `or al, al` instead (probe SIGSTR).
        if system_seg is None or call.far_call[0] != system_seg:
            return None
    jump = insns[index + len(want) + 1]
    if jump.branch_target is None or not ((jump.id == X86_INS_JE and not _has_pfx(jump.raw, b"\xf2")) or (jump.id == X86_INS_JNE and not _has_pfx(jump.raw, b"\xf2"))):
        return None
    if not local:
        variable = int.from_bytes(window[0].raw[1:3], "little")
    literal = int.from_bytes(window[3].raw[1:3], "little")
    length = sum(len(ins.raw) for ins in window) + len(call.raw) + len(jump.raw)
    # Polarity is probe-proven (EQB in probes/py/eqpolar_probe.py):
    # `if S = 'lit'` compiles to JNE over the body, `<>` to JE.
    cond = "=" if (jump.id == X86_INS_JNE and not _has_pfx(jump.raw, b"\xf2")) else "<>"
    return variable, literal, jump.branch_target, length, cond


def far_slot_ptr_load(insns: List[Insn], index: int
                      ) -> Optional[Tuple[int, int]]:
    """(stack depth, byte length) for `les di, [bp + D]`.

    A far procedure passes every `var` parameter as a far
    pointer (probe PT2 in probes/py/ptrfield_probe.py): the
    callee loads it with LES before an `es:` access.
    """
    if index >= len(insns):
        return None
    ins = insns[index]
    if ins.reloc or ins.id != X86_INS_LES:
        return None
    if ins.raw[:2] == b"\xc4\x7e" and len(ins.raw) == 3:
        return ins.raw[2], len(ins.raw)
    if ins.raw[:2] == b"\xc4\xbe" and len(ins.raw) == 4:
        return int.from_bytes(ins.raw[2:4], "little"), len(ins.raw)
    return None


def far_slot_store(insns: List[Insn], index: int
                   ) -> Optional[Tuple[int, str, int, int]]:
    """(depth, kind, value, byte length) for `A := N` far var params.

    Probes PT2 in probes/py/ptrfield_probe.py: a byte zero is
    `les di, [bp+D] ; mov byte ptr es:[di], 0`, a word zero is
    `... ; xor ax, ax ; mov word ptr es:[di], ax`, and other
    constants use `mov byte/word ptr es:[di], imm`.
    """
    got = far_slot_ptr_load(insns, index)
    if got is None:
        return None
    depth, length = got
    pos = index + 1
    if pos >= len(insns):
        return None
    first = insns[pos]
    if first.reloc:
        return None
    if first.raw == b"\x31\xc0" and pos + 1 < len(insns):
        store = insns[pos + 1]
        if not store.reloc and store.raw == b"\x26\x89\x05":
            return depth, "word", 0, length + 2 + len(store.raw)
        return None
    if first.raw[:3] == b"\x26\xc6\x05" and len(first.raw) == 4:
        return depth, "byte", first.raw[3], length + len(first.raw)
    if first.raw[:3] == b"\x26\xc7\x05" and len(first.raw) == 5:
        return (depth, "word",
                int.from_bytes(first.raw[3:5], "little"),
                length + len(first.raw))
    return None


def far_slot_random(insns: List[Insn], index: int,
                    helpers: Dict[int, HelperShape]
                    ) -> Optional[Tuple[int, str, int, bool, int,
                                       Tuple, int]]:
    """(depth, kind, limit, limit-is-var, addend, callee, length).

    The Random result stored through a far var parameter:
    the random_call head followed by
    `les di, [bp+D] ; mov byte/word ptr es:[di], al/ax`.
    """
    got = _random_head(insns, index, helpers)
    if got is None:
        return None
    hkind, limit, doublings, computed, addend, callee, head_len = got
    if doublings or computed or hkind not in ("imm", "varpush"):
        return None
    pos = index
    seen = 0
    while seen < head_len:
        seen += len(insns[pos].raw)
        pos += 1
    if seen != head_len or pos >= len(insns):
        return None
    rest = insns[pos:]
    load = far_slot_ptr_load(rest, 0)
    if load is None:
        return None
    depth, loadlen = load
    if len(rest) < 2:
        return None
    store = rest[1]
    if store.reloc:
        return None
    if store.raw == b"\x26\x88\x05":
        kind = "byte"
    elif store.raw == b"\x26\x89\x05":
        kind = "word"
    else:
        return None
    length = head_len + loadlen + len(store.raw)
    return depth, kind, limit, hkind == "varpush", addend, callee, \
        length


def far_slot_write_group(insns: List[Insn], index: int,
                         helpers: Dict[int, HelperShape]
                         ) -> Optional[Tuple[int, Optional[int], int]]:
    """(depth, width, length) for a far var param Write argument.

    A Byte var parameter written as a zero-extended LongInt:
    `les di, [bp+D] ; mov al, es:[di] ; xor ah, ah ;
    xor dx, dx ; push dx ; push ax ; <width> ; call WriteLong`.
    Returns the explicit field width when one is present.
    """
    got = far_slot_ptr_load(insns, index)
    if got is None:
        return None
    depth, loadlen = got
    pos = index + 1
    kind = None
    if pos < len(insns) and not insns[pos].reloc:
        load = insns[pos]
        if load.raw == b"\x26\x8a\x05":
            kind = "byte"
            pos += 1
            if pos < len(insns) and not insns[pos].reloc \
                    and insns[pos].raw == b"\x30\xe4":
                pos += 1
        elif load.raw == b"\x26\x8b\x05":
            kind = "word"
            pos += 1
    if kind is None or pos + 3 > len(insns):
        return None
    seq = insns[pos:pos + 3]
    if [ins.raw for ins in seq] != [b"\x31\xd2", b"\x52", b"\x50"] \
            or any(ins.reloc for ins in seq):
        return None
    pos += 3
    width = 0
    if pos >= len(insns) or insns[pos].reloc:
        return None
    if insns[pos].raw == b"\x31\xc0" \
            and pos + 1 < len(insns) \
            and insns[pos + 1].raw == b"\x50" \
            and not insns[pos + 1].reloc:
        pos += 2
    elif insns[pos].raw[:1] == b"\xb8" \
            and len(insns[pos].raw) == 3 \
            and pos + 1 < len(insns) \
            and insns[pos + 1].raw == b"\x50" \
            and not insns[pos + 1].reloc:
        width = int.from_bytes(insns[pos].raw[1:3], "little")
        pos += 2
    else:
        return None
    if pos >= len(insns):
        return None
    call = insns[pos]
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "text_write_long":
        return None
    length = sum(len(ins.raw) for ins in insns[index:pos + 1])
    return depth, width, length


def write_mixed_call(insns: List[Insn], index: int,
                     helpers: Dict[int, HelperShape]
                     ) -> Optional[Tuple[int, int, int, int, int, int]]:
    """(file, long1, literal, long2, char, length) for one Write arity, else None.

    Item 4 statement catalog. Compiler intrinsic (see the module docstring listing). `insns` is one gap's decoded instructions
    in address order and `index` a position in it; the shape is the
    67-byte sequence a `Write(Text, Long, String, Long, Char)` call with
    default widths compiles to (probe W5 in probes/py/width_probe.py):

        mov di, file ; push ds ; push di
        mov ax, [l1] ; cdq ; push dx ; push ax ; xor ax, ax ; push ax
        call far Write-Long arm
        mov di, lit  ; push cs ; push di ; xor ax, ax ; push ax
        call far Write-Str arm
        mov ax, [l2] ; cdq ; push dx ; push ax ; xor ax, ax ; push ax
        call far Write-Long arm
        mov al, c    ; push ax ; xor ax, ax ; push ax
        call far Write-Char arm
        call far Write closer ; call far IOResult

    Every helper is matched by fingerprint (see helpers.py), not by
    offset, since System offsets move per program. The long values are
    Integer variables promoted with `cdq` (a Word operand would take
    `xor dx, dx`); the widths are all default zero, which TPC emits the
    same as an omitted width. The `mov` immediates are returned raw:
    `file` a data-segment Text variable, `l1`/`l2` data-segment Integer
    variables, `lit` a code-segment offset that must name a hoisted
    literal in the same procedure's run.
    """
    # Each entry is (mnemonic, opcode prefix, exact encoded length).
    # The file setup comes once; each long value is an Integer variable
    # promoted with `cdq` (6 instructions).
    file_setup = ((X86_INS_MOV, b"\xbf", 3), (X86_INS_PUSH, b"\x1e", 1),
                  (X86_INS_PUSH, b"\x57", 1))
    long_setup = ((X86_INS_MOV, b"\xa1", 3),
                  (X86_INS_CDQ, b"\x99", 1), (X86_INS_PUSH, b"\x52", 1),
                  (X86_INS_PUSH, b"\x50", 1), (X86_INS_XOR, b"\x31\xc0", 2),
                  (X86_INS_PUSH, b"\x50", 1))
    lit_setup = ((X86_INS_MOV, b"\xbf", 3), (X86_INS_PUSH, b"\x0e", 1),
                 (X86_INS_PUSH, b"\x57", 1), (X86_INS_XOR, b"\x31\xc0", 2),
                 (X86_INS_PUSH, b"\x50", 1))
    char_setup = ((X86_INS_MOV, b"\xb0", 2), (X86_INS_PUSH, b"\x50", 1),
                  (X86_INS_XOR, b"\x31\xc0", 2), (X86_INS_PUSH, b"\x50", 1))
    names = ("text_write_long", "text_write_str", "text_write_long",
             "text_write_char", "text_write_close", "io_check")
    need = 3 + 6 + 1 + 5 + 1 + 6 + 1 + 4 + 1 + 1 + 1
    if index + need > len(insns):
        return None
    window = insns[index:index + need]
    parts = [window[0:3], window[3:9], window[10:15], window[16:22],
             window[23:27]]
    wants = (file_setup, long_setup, lit_setup, long_setup, char_setup)
    for part, want in zip(parts, wants):
        for ins, (want_id, opcode, size) in zip(part, want):
            # The far calls below carry relocated segment words (the
            # loader rewrites them), but the argument setups are plain
            # code, so a relocated instruction here means the bytes are
            # not this shape.
            if ins.id != want_id or ins.reloc \
                    or not ins.raw.startswith(opcode) \
                    or len(ins.raw) != size:
                return None
    calls = [window[9], window[15], window[22], window[27], window[28],
             window[29]]
    for call, name in zip(calls, names):
        if call.far_call is None or call.id != X86_INS_LCALL:
            return None
        found = helpers.get(call.far_call[1])
        if found is None or found.name != name:
            return None
    file_off = int.from_bytes(window[0].raw[1:3], "little")
    long1_off = int.from_bytes(window[3].raw[1:3], "little")
    lit_off = int.from_bytes(window[10].raw[1:3], "little")
    long2_off = int.from_bytes(window[16].raw[1:3], "little")
    char_byte = window[23].raw[1]
    length = sum(len(ins.raw) for ins in window)
    return file_off, long1_off, lit_off, long2_off, char_byte, length


# Argument-setup shapes carry no names; stock corroboration lives
# in the extracted signatures (see extract_signatures_from_tpus.py).
if TYPE_CHECKING:
    from .extract_signatures_from_tpus import Signature


def boolean_call(sigs: Dict[int, Dict[int, "Signature"]], seg: int,
                 off: int) -> Optional[str]:
    """Name of a known-Boolean call target, else None.

    Item 5 follow-up. `sigs` maps segment paragraphs to observed
    far-call entry signatures (see project); only a signature
    whose result type is Boolean qualifies, so a custom unit's
    same-shaped test stays bytes until its signature is known.
    The shape matchers never name a function themselves.
    """
    sig = (sigs.get(seg) or {}).get(off)
    return sig.name if sig is not None and sig.returns_bool else None


def trivial_call(insns: List[Insn], index: int,
             entries: Dict[int, Dict[int, str]],
             sigs: Dict[int, Dict[int, "Signature"]],
             custom: bool = False
             ) -> Optional[Tuple[str, Tuple[Tuple[str, int], ...], int]]:
    """(name, args, byte length) for a trivial far call, else None.

    Any library unit's 0/1-argument routines share one shape catalog:
    the argument setup decides the shape, the call address decides
    the name - never the reverse. A bare far call takes no
    arguments; otherwise one word (`mov ax, N` / direct `push [w]` /
    `push imm`) or one byte (`mov al, c` / `mov al, [b]`, low byte
    even of a word variable) is pushed immediately before. Shapes
    (probe probes/py/crtcall_probe.py) match any observed entry,
    stock or custom: a 20-unit app needs no catalogue, since the
    bytes are the arity. The G+ form pushes the constant directly
    (probes PAC/PAD in probes/py/gpluspush_probe.py pin
    imm8/imm16 over mov/push; IOR1/IOR2 in
    probes/py/ioresult_probe.py pin the same shapes before a
    cross-unit far call): imm8 spells non-negative values only
    (a negative would need a signed type the declaration cannot
    promise) and imm16 only values past imm8 range (TPC shortens
    the rest to imm8, so a narrow imm16 is never its lowering).
    The name resolves from the call address (see
    project.unit_entries); segments without entries - including
    System helpers - never match. Extracted signatures (see
    extract_signatures_from_tpus.py) corroborate the declaration count
    and callee cleanup below; routines without one convert on
    shape alone when `custom` holds. Callers without a splitter
    verify every conversion through the whole-segment gate, so
    units pass `custom=True`. The main block's bridge passes it
    too: its signature-less conversions must confirm the callee's
    arity against the active interface (`bridge_ifaces` in
    reconstruct; OMF-backed units declare their externals bare,
    so only bare shapes land there unless a unanimous-arity
    census published the entry's words) and keep out of
    `assembler;` pieces (see _unshape_asm_only_span_stmts).
    Either way the same procedure serves every library - no
    unit is special-cased.
    Rendering against the variable model is the caller's job -
    all stock parameters here are unsigned, so no signed
    adjustment ever applies.
    """
    if index >= len(insns):
        return None
    first = insns[index]
    arg = None
    pushed = 0
    long_arg = False
    if first.id == X86_INS_LCALL:
        if first.far_call is None:
            return None
        setup = [first]
    else:
        if first.reloc:
            return None
        # (setup insns, arg) for the four argument forms; the
        # variable word form has no push of its own. Every form
        # pushes exactly one word.
        if first.id == X86_INS_MOV and first.raw[:1] == b"\xa1" \
                and len(first.raw) == 3:
            # A sign-extended Integer argument: `mov ax, [w] ;
            # cwd ; push dx ; push ax` (the LongInt parameter
            # supplies the extension on recompile).
            if index + 4 >= len(insns):
                return None
            cwd, hi, lo, call = insns[index + 1:index + 5]
            if cwd.raw != b"\x99" or hi.raw != b"\x52" \
                    or lo.raw != b"\x50" or call.id != X86_INS_LCALL \
                    or call.far_call is None:
                return None
            setup = [first, cwd, hi, lo, call]
            arg = ("longvar", int.from_bytes(first.raw[1:3], "little"))
            pushed = 4
            long_arg = True
        elif first.id == X86_INS_MOV and first.raw[:1] == b"\xb8" \
                and len(first.raw) == 3:
            setup, arg = [first], ("imm", int.from_bytes(
                first.raw[1:3], "little"))
        elif first.id == X86_INS_PUSH and first.raw[:2] == b"\xff\x36" \
                and len(first.raw) == 4:
            setup, arg = [first], ("var", int.from_bytes(
                first.raw[2:4], "little"))
        elif first.id == X86_INS_MOV and first.raw[:1] == b"\xb0" \
                and len(first.raw) == 2:
            setup, arg = [first], ("imm", first.raw[1])
        elif first.id == X86_INS_MOV and first.raw[:1] == b"\xa0" \
                and len(first.raw) == 3:
            setup, arg = [first], ("var", int.from_bytes(
                first.raw[1:3], "little"))
        elif first.id == X86_INS_PUSH and first.raw[:1] == b"\x6a" \
                and len(first.raw) == 2 and first.raw[1] < 0x80:
            setup, arg = [first], ("imm", first.raw[1])
        elif first.id == X86_INS_PUSH and first.raw[:1] == b"\x68" \
                and len(first.raw) == 3:
            value = int.from_bytes(first.raw[1:3], "little")
            if value <= 0x7F:
                return None
            setup, arg = [first], ("imm", value)
        else:
            return None
        if not long_arg:
            pushed = 2
            rest = insns[index + 1:]
            if setup[0].id == X86_INS_PUSH \
                    and setup[0].raw[:1] in (b"\x6a", b"\x68"):
                # The push-immediate carries its own push; the
                # call follows directly with no `push ax`.
                pass
            elif setup[0].raw[:2] != b"\xff\x36":
                if not rest or rest[0].id != X86_INS_PUSH \
                        or rest[0].reloc or rest[0].raw != b"\x50":
                    return None
                setup = setup + [rest[0]]
                rest = rest[1:]
            if not rest or rest[0].id != X86_INS_LCALL \
                    or rest[0].far_call is None:
                return None
            setup = setup + [rest[0]]
    call = setup[-1]
    assert call.far_call is not None
    name = (entries.get(call.far_call[0]) or {}).get(call.far_call[1])
    if name is None:
        return None
    sig = (sigs.get(call.far_call[0]) or {}).get(call.far_call[1])
    if sig is None:
        # No library signature (a user unit's own entries):
        # units convert on shape alone, the main block keeps
        # its link machinery (see the `custom` note above).
        if not custom:
            return None
    else:
        # Declaration count and callee cleanup corroborate the
        # shape; either may be unknown for exotic routines,
        # which then convert on shape alone like custom ones.
        if sig.nargs != (0 if arg is None else 1):
            return None
        if sig.arg_bytes is not None and sig.arg_bytes != pushed:
            return None
    return name, (() if arg is None else (arg,)), \
        sum(len(ins.raw) for ins in setup)


def trivial_arg_text(args: Tuple[Tuple[str, int], ...],
                     word_names: Dict[int, Tuple[str, str]]
                     ) -> Optional[str]:
    """Pascal argument text for a trivial_call argument, else None.

    Shared by the main body and pre-entry renderers so the two
    never drift: bare calls take none, immediates spell
    numerically, and variables resolve through Word/Integer
    globals only (a byte variable, even feeding `mov al,
    [b]`, stays unnameable - the call site keeps BASM).
    """
    if not args:
        return ""
    if args[0][0] == "imm":
        return str(args[0][1])
    if args[0][0] == "longvar":
        entry = word_names.get(args[0][1])
        if entry is None or entry[1] != "integer":
            return None
        return entry[0]
    entry = word_names.get(args[0][1])
    if entry is None or entry[1] not in ("word", "integer"):
        return None
    return entry[0]


def word_copy(insns: List[Insn], index: int
              ) -> Optional[Tuple[int, int, int]]:
    """(dst offset, src offset, byte length) for `W := W`, else None.

    Item 4 statement catalog. The shape is the instruction pair a
    word-sized variable-to-variable store compiles to (probe WC in
    probes/py/wordcopy_goto_probe.py: Word and Integer pairs alike
    are exactly `mov ax, [src]` plus `mov [dst], ax`):

        mov ax, [src] ; mov [dst], ax

    Both words are absolute data addresses, so a relocated word
    (a loader-fixed segment value) never qualifies. There is no
    sign handling at this width - the value copies raw - so any
    word/integer pair is the caller's to accept. Longer shapes
    starting with `mov ax, [w]` (Write-Long groups, computed
    expressions) are the caller's to match first; this pair never
    spans one.
    """
    if index + 2 > len(insns):
        return None
    first, second = insns[index], insns[index + 1]
    if first.reloc or second.reloc:
        return None
    if first.id != X86_INS_MOV or first.raw[:1] != b"\xa1" \
            or len(first.raw) != 3:
        return None
    if second.id != X86_INS_MOV or second.raw[:1] != b"\xa3" \
            or len(second.raw) != 3:
        return None
    src = int.from_bytes(first.raw[1:3], "little")
    dst = int.from_bytes(second.raw[1:3], "little")
    return dst, src, len(first.raw) + len(second.raw)


def byte_copy(insns: List[Insn], index: int
              ) -> Optional[Tuple[int, int, int]]:
    """(dst offset, src offset, byte length) for `B := B`, else None.

    Item 4 statement catalog. The shape is the instruction pair a
    byte-sized variable-to-variable store compiles to (probe WC2 in
    probes/py/wordcopy_goto_probe.py: Byte and ShortInt pairs
    alike are exactly `mov al, [src]` plus `mov [dst], al`):

        mov al, [src] ; mov [dst], al

    Both bytes are absolute data addresses, so a relocated word
    never qualifies. Raw copy like the word form, so any
    byte/shortint pair is the caller's to accept.
    """
    if index + 2 > len(insns):
        return None
    first, second = insns[index], insns[index + 1]
    if first.reloc or second.reloc:
        return None
    if first.id != X86_INS_MOV or first.raw[:1] != b"\xa0" \
            or len(first.raw) != 3:
        return None
    if second.id != X86_INS_MOV or second.raw[:1] != b"\xa2" \
            or len(second.raw) != 3:
        return None
    src = int.from_bytes(first.raw[1:3], "little")
    dst = int.from_bytes(second.raw[1:3], "little")
    return dst, src, len(first.raw) + len(second.raw)


def dword_copy(insns: List[Insn], index: int
               ) -> Optional[Tuple[int, int, int]]:
    """(dst base, src base, byte length) for `L := L`, else None.

    Item 4 statement catalog. The shape is the four
    instructions a LongInt variable-to-variable store compiles
    to (probe WC2 in probes/py/wordcopy_goto_probe.py: low
    word through ax, high word through dx):

        mov ax, [src] ; mov dx, [src + 2] ;
        mov [dst], ax ; mov [dst + 2], dx

    All words are absolute data addresses, so any relocated
    instruction declines. The halves must sit adjacent to
    their bases; longer shapes opening with `mov ax, [w]`
    are the caller's to match first.
    """
    if index + 4 > len(insns):
        return None
    first, second, third, fourth = insns[index:index + 4]
    for ins in (first, second, third, fourth):
        if ins.reloc:
            return None
    if first.id != X86_INS_MOV or first.raw[:1] != b"\xa1" \
            or len(first.raw) != 3:
        return None
    if second.id != X86_INS_MOV or second.raw[:2] != b"\x8b\x16" \
            or len(second.raw) != 4:
        return None
    if third.id != X86_INS_MOV or third.raw[:1] != b"\xa3" \
            or len(third.raw) != 3:
        return None
    if fourth.id != X86_INS_MOV or fourth.raw[:2] != b"\x89\x16" \
            or len(fourth.raw) != 4:
        return None
    src = int.from_bytes(first.raw[1:3], "little")
    dst = int.from_bytes(third.raw[1:3], "little")
    if int.from_bytes(second.raw[2:4], "little") != src + 2:
        return None
    if int.from_bytes(fourth.raw[2:4], "little") != dst + 2:
        return None
    return dst, src, sum(len(ins.raw) for ins in
                         (first, second, third, fourth))


def repeat_bool_end(insns: List[Insn], index: int
                    ) -> Optional[Tuple[int, int, int, int, str]]:
    """(call segment, call offset, loop top, byte length, jcc).

    Item 4 statement catalog. The shape is a boolean-valued far
    call tested inline with a backward conditional jump (probe
    REP1 in probes/py/rep1_probe.py: `repeat ... until
    KeyPressed` is exactly `call`, `or al, al`, `je`-back;
    probe REP2: `until not KeyPressed` and `until KeyPressed
    = False` both close with `jne`-back):

        lcall seg:off ; or al, al ; je top
        lcall seg:off ; or al, al ; jne top

    The call carries a relocated segment word, so the caller
    resolves the entry name (KeyPressed here - the only observed
    boolean loop) instead of the offset, negating for `jne`.
    `test al, al` stays bytes: no source in the REP2 battery
    emits it.
    """
    if index + 3 > len(insns):
        return None
    call, test, jump = insns[index:index + 3]
    if call.far_call is None or call.id != X86_INS_LCALL:
        return None
    if test.reloc or test.raw != b"\x08\xc0":
        return None
    if jump.reloc or not ((jump.id == X86_INS_JE and not _has_pfx(jump.raw, b"\xf2")) or (jump.id == X86_INS_JNE and not _has_pfx(jump.raw, b"\xf2"))) \
            or len(jump.raw) != 2:
        return None
    # Backward only: the decoded target wraps unsigned, so read
    # the displacement signed straight off the raw byte.
    disp = jump.raw[1] - 0x100 if jump.raw[1] >= 0x80 else jump.raw[1]
    if disp >= 0:
        return None
    seg, off = call.far_call
    length = len(call.raw) + len(test.raw) + len(jump.raw)
    return seg, off, jump.addr + 2 + disp, length, jump.mnemonic or ""


def repeat_bool_far_end(insns: List[Insn], index: int
                        ) -> Optional[Tuple[int, int, int, int, str]]:
    """(call segment, call offset, loop top, byte length, jcc).

    Item 5 follow-up. The shape is the exit test of a `repeat
    body until cond` loop with a far body and a boolean-valued
    far call (probe REPEATFAR in probes/py/repeatfar_probe.py:
    a body past the short-jump range cannot close with short
    `je`-back, so the exit jumps forward over a near back-jump
    - which is always short, since it only clears the
    transfer; probe RPTFARNE pins the negated mirror):

        lcall seg:off ; or al, al ; jne exit ; jmp top
        lcall seg:off ; or al, al ; je exit ; jmp top

    (Near bodies test inline with a backward jump instead - see
    repeat_bool_end.) The call carries a relocated segment
    word, so the caller resolves the entry name (KeyPressed
    here - the only observed boolean loop) instead of the
    offset, negating for the `je`-over mirror. A shortenable
    E9 (which TPC would close short) or any other layout
    stays bytes.
    """
    if index + 4 > len(insns):
        return None
    call, test, over, back = insns[index:index + 4]
    if call.far_call is None or call.id != X86_INS_LCALL:
        return None
    if test.reloc or test.raw != b"\x08\xc0":
        return None
    if over.reloc or not ((over.id == X86_INS_JNE and not _has_pfx(over.raw, b"\xf2")) or (over.id == X86_INS_JE and not _has_pfx(over.raw, b"\xf2"))) \
            or len(over.raw) != 2 or over.branch_target is None:
        return None
    if back.reloc or (back.id != X86_INS_JMP or _has_pfx(back.raw, b"\xf2")) or back.raw[:1] != b"\xe9" \
            or len(back.raw) != 3 or back.branch_target is None:
        return None
    if shortenable_jump(back):
        return None
    if back.branch_target >= call.addr:
        return None
    if over.branch_target != back.end:
        return None
    seg, off = call.far_call
    length = len(call.raw) + len(test.raw) \
        + len(over.raw) + len(back.raw)
    return seg, off, back.branch_target, length, over.mnemonic or ""


def repeat_cond_text(entry: Optional[Tuple[str, str]], width: int,
                     value: int, jcc: str, prefix: str = ""
                     ) -> Optional[str]:
    """`A <> 5` text for a numeric repeat exit, else None.

    Item 4 statement catalog shared by the main-block R2 and
    unit repeat paths: the exit keeps the jump's taken-meaning
    (`jne` exits on not-equal, `ja` on greater - no inversion,
    unlike the `if` reading whose body runs on the untaken
    path). Rendering reuses the shared skip-meaning
    if_cond_text through the taken-to-skip complement, so the
    kind rules (unsigned jumps for Word, signed for Integer, a
    high-bit imm8 spelling a negative Integer constant only -
    probe COND2) stay in one place. `prefix` qualifies the
    name for guest units (empty in the main block).
    """
    if entry is None:
        return None
    return repeat_exit_text(
        ("mem", 0, value, width, jcc, 0, 0, 0),
        {0: entry}, prefix)


def repeat_exit_text(got: Tuple[str, int, int, int, str, int, int, int],
                     variables: Dict[int, Tuple[str, str]],
                     prefix: str = ""
                     ) -> Optional[str]:
    """`A rel B` text for a far-form repeat exit, else None.

    Item 4 statement catalog shared by the main-block R2 and
    the unit repeat path: `got` is a repeat_cond_end hit whose
    exit jump keeps its taken-meaning. Mem-imm exits render
    through the shared if_cond_text with the taken-to-skip
    complement; reg-mem exits (`mov ax, [A]` plus
    `cmp ax, [B]`, probes RPFARSI/RPFAR2 in
    probes/py/repfar_probe.py) render the same way, so
    same-kind and signedness checks match the `if` rows
    exactly.
    """
    form, a, b, width, jcc, _top, _exit, _length = got
    comp = _TAKEN_TO_SKIP.get(jcc)
    if comp is None:
        return None
    if form == "mem":
        return if_cond_text(
            ("mem", a, b, True, width, comp, 0, 0),
            variables, prefix)
    if form == "reg":
        return if_cond_text(
            ("reg", a, b, False, 0, comp, 0, 0),
            variables, prefix)
    return None


def or_rung_text(got: Tuple[str, int, int, bool, int, str, int, int],
                 variables: Dict[int, Tuple[str, str]],
                 prefix: str = ""
                 ) -> Optional[str]:
    """`A rel B` text for a numeric `or`-chain rung, else None.

    Item 4 statement catalog shared with the unit or path: a
    rung jumps to the body when its disjunct holds, so like a
    far repeat exit it keeps its taken-meaning (`je` runs on
    equal, `ja` on greater - probe ORREL in
    probes/py/condidiom_probe.py). Rendering reuses the shared
    if_cond_text through the taken-to-skip complement; the
    terminal keeps its own skip jump and renders through
    if_cond_text directly.
    """
    form, a, b, is_imm, width, jcc, _target, _length = got
    comp = _TAKEN_TO_SKIP.get(jcc)
    if comp is None:
        return None
    return if_cond_text(
        (form, a, b, is_imm, width, comp, 0, 0),
        variables, prefix)


def repeat_cond_end(insns: List[Insn], index: int
                    ) -> Optional[Tuple[str, int, int, int, str, int, int, int]]:
    """(form, a, b, width, jcc, top, exit, byte length) for repeat ends.

    Item 4 statement catalog. The shape is the exit test of a
    `repeat body until cond` loop with a far body (probe REP1:
    near bodies test inline with a backward jump, far bodies
    skip forward past the back-jump - which is always short,
    since it only clears the 3-byte transfer):

        cmp [D], C ; jcc exit ; jmp top      (exit past the transfer)

    `form` is "mem" (an 83/81/80-form mem-imm compare, widths
    1/2/0) or "reg" (`mov ax, [A]` plus `cmp ax, [B]`, probes
    RPFARSI/RPFAR2 in probes/py/repfar_probe.py); the exit
    keeps the jump's taken-meaning over all six relations
    (probes RPFAR6/RPFARSI/RPFAR2: `until W > 10` exits with
    `ja`, `until I > 10` with `jg`, `until not (W = 10)`
    normalizes to the `jne` exit). Constant rendering follows
    the destination kind exactly as in num_cond, which shares
    the width rules; the caller renders through
    repeat_exit_text.
    """
    if index + 3 > len(insns):
        return None
    first = insns[index]
    if first.reloc:
        return None
    form = ""
    width = 0
    dest = value = 0
    length = 0
    if first.id == X86_INS_MOV and first.raw[:1] == b"\xa1" \
            and len(first.raw) == 3 and index + 4 <= len(insns):
        second = insns[index + 1]
        if second.reloc or second.id != X86_INS_CMP \
                or second.raw[:2] != b"\x3b\x06" \
                or len(second.raw) != 4:
            return None
        form = "reg"
        dest = int.from_bytes(first.raw[1:3], "little")
        value = int.from_bytes(second.raw[2:4], "little")
        length = len(first.raw) + len(second.raw)
        skip = insns[index + 2]
        back = insns[index + 3]
    else:
        if first.id != X86_INS_CMP \
                or first.raw[:2] not in (b"\x83\x3e", b"\x81\x3e",
                                          b"\x80\x3e"):
            return None
        if (len(first.raw), first.raw[:2]) not in ((5, b"\x83\x3e"),
                                                   (6, b"\x81\x3e"),
                                                   (5, b"\x80\x3e")):
            return None
        form = "mem"
        width = 1 if first.raw[:2] == b"\x83\x3e" \
            else 2 if first.raw[:2] == b"\x81\x3e" else 0
        dest = int.from_bytes(first.raw[2:4], "little")
        value = first.raw[4] if width in (0, 1) \
            else int.from_bytes(first.raw[4:6], "little")
        length = len(first.raw)
        skip, back = insns[index + 1], insns[index + 2]
    if skip.reloc or (JCC_TAKEN_ID.get(skip.id) if not _has_pfx(skip.raw, b"\xf2") else None) is None \
            or len(skip.raw) != 2 or skip.branch_target is None:
        return None
    if back.reloc or (back.id != X86_INS_JMP or _has_pfx(back.raw, b"\xf2")) or back.raw[:1] != b"\xe9" \
            or len(back.raw) != 3 or back.branch_target is None:
        return None
    # Backward only; the decoded target wraps unsigned, so read
    # the displacement signed straight off the raw bytes.
    back_disp = int.from_bytes(back.raw[1:3], "little", signed=True)
    if back_disp >= 0:
        return None
    top = back.addr + 3 + back_disp
    if skip.branch_target != back.end:
        return None
    length += len(skip.raw) + len(back.raw)
    return form, dest, value, width, skip.mnemonic, top, \
        skip.branch_target, length


def repeat_cond_near_end(insns: List[Insn], index: int
                         ) -> Optional[Tuple[List[Tuple[str, int, int, bool,
                                                        int, str, int, int]],
                                             int, int]]:
    """Tests, top, and byte length for a near-form numeric repeat exit.

    Item 4 statement catalog. One or more `cmp` plus backward
    continue-jump tests to one top, with the exit falling through
    past the last test (probes REP1/REPCOND/REPROWS in
    probes/py/rep1_probe.py, probes/py/repcond_probe.py, and
    probes/py/reprows_probe.py: `repeat body until COND` with a
    near body tests inline as continue-while-not-done per
    disjunct, `and`-chained disjuncts falling through to the
    exit). Each test keeps its num_cond-style mem-imm tuple
    (width 0 for byte compares, see num_cond); reg-fed tests
    stay bytes (the one reg exit tests a computed value).
    The caller renders each through if_cond_text directly
    (the continue jump skips the exit, like an if-skip, on
    every probed row).
    """
    tests: List[Tuple[str, int, int, bool, int, str, int, int]] = []
    top = -1
    nbytes = 0
    pos = index
    while True:
        if pos >= len(insns):
            break
        first = insns[pos]
        if first.reloc:
            break
        step = 0
        test = None
        if first.id == X86_INS_CMP \
                and first.raw[:2] in (b"\x83\x3e", b"\x81\x3e",
                                      b"\x80\x3e") \
                and (len(first.raw), first.raw[:2]) in (
                    (5, b"\x83\x3e"), (6, b"\x81\x3e"),
                    (5, b"\x80\x3e")) \
                and pos + 1 < len(insns):
            width = 1 if first.raw[:2] == b"\x83\x3e" \
                else 2 if first.raw[:2] == b"\x81\x3e" else 0
            dest = int.from_bytes(first.raw[2:4], "little")
            value = first.raw[4] if width in (0, 1) \
                else int.from_bytes(first.raw[4:6], "little")
            test = ("mem", dest, value, True, width, "", 0, 0)
            step = 2
        else:
            break
        jump = insns[pos + step - 1]
        if jump.reloc or len(jump.raw) != 2 \
                or (JCC_SKIP_ID.get(jump.id) if not _has_pfx(jump.raw, b"\xf2") else None) is None \
                or jump.branch_target is None:
            return None
        if jump.branch_target >= jump.addr:
            # Far retry rung: taken-meaning to NEXT past a far
            # E9 transfer back to top (analyzed sites - AFAR
            # threading with a backward join: the
            # taken test continues while the fallthrough
            # retries). The tuple keeps the skip-meaning twin
            # so the row renders the until-disjunct through
            # if_cond_text like the bare rungs. Anything
            # failing keeps the bare prefix the loop holds.
            skip = (_TAKEN_TO_SKIP_ID.get(jump.id) if not _has_pfx(jump.raw, b"\xf2") else None)
            if skip is None or pos + step >= len(insns):
                break
            tr = insns[pos + step]
            if tr.reloc or (tr.id != X86_INS_JMP or _has_pfx(tr.raw, b"\xf2")) \
                    or tr.raw[:1] != b"\xe9" \
                    or len(tr.raw) != 3 \
                    or tr.branch_target is None:
                break
            if jump.branch_target != tr.end:
                break
            if top < 0:
                if tr.branch_target >= first.addr:
                    break
                top = tr.branch_target
            elif tr.branch_target != top:
                break
            if top - tr.end >= -127:
                break
            if pos + step + 1 >= len(insns) \
                    or insns[pos + step + 1].id != X86_INS_CMP:
                # Chain-final taken plus transfer belongs to
                # the far terminal below, not to a rung.
                break
            nbytes += sum(len(insns[pos + k].raw)
                          for k in range(step)) + len(tr.raw)
            form, a, b, is_imm, width, _, _, _ = test
            tests.append((form, a, b, is_imm, width, skip,
                          top, 0))
            pos += step + 1
            continue
        if top < 0:
            top = jump.branch_target
        elif jump.branch_target != top:
            return None
        nbytes += sum(len(insns[pos + k].raw) for k in range(step))
        form, a, b, is_imm, width, _, _, _ = test
        tests.append((form, a, b, is_imm, width, jump.mnemonic or "",
                      jump.branch_target, 0))
        pos += step
    if not tests:
        return None
    # Far terminal (probes RAND/RANDFAR in
    # probes/py/repand_probe.py): the last
    # disjunct jumps taken-meaning to the forward exit past a
    # far E9 transfer back to top - `until (A) and (B)` with a
    # top past short range threads every test by its own
    # distance, like the `or` far forms.
    xfer_term = False
    if pos + 2 < len(insns):
        cmp, jcc, tr = insns[pos:pos + 3]
        if not cmp.reloc and cmp.id == X86_INS_CMP \
                and (len(cmp.raw), cmp.raw[:2]) in (
                    (5, b"\x83\x3e"), (6, b"\x81\x3e"),
                    (5, b"\x80\x3e")) \
                and not jcc.reloc and len(jcc.raw) == 2 \
                and (JCC_TAKEN_ID.get(jcc.id) if not _has_pfx(jcc.raw, b"\xf2") else None) is not None \
                and not tr.reloc and (tr.id == X86_INS_JMP and not _has_pfx(tr.raw, b"\xf2")) \
                and tr.raw[:1] == b"\xe9" and len(tr.raw) == 3 \
                and tr.branch_target == top \
                and top - tr.end < -127 \
                and jcc.branch_target == tr.end \
                and tr.end > jcc.addr:
            width = 1 if cmp.raw[:2] == b"\x83\x3e" \
                else 2 if cmp.raw[:2] == b"\x81\x3e" else 0
            dest = int.from_bytes(cmp.raw[2:4], "little")
            value = cmp.raw[4] if width in (0, 1) \
                else int.from_bytes(cmp.raw[4:6], "little")
            tests.append(("mem", dest, value, True, width,
                          jcc.mnemonic or "", tr.end, 0))
            nbytes += len(cmp.raw) + len(jcc.raw) + len(tr.raw)
            xfer_term = True
    return tests, top, nbytes, xfer_term


def repeat_cond_or_end(insns: List[Insn], index: int
                       ) -> Optional[Tuple[List[Tuple[str, int, int, bool,
                                                      int, str, int, int]],
                                           int, int, int]]:
    """Tests, top, exit, and byte length for a numeric repeat-or exit.

    Item 4 statement catalog. One or more `cmp` plus
    taken-to-EXIT tests and one terminal `cmp` plus
    taken-to-EXIT plus E9 transfer back to top (an analyzed
    site, `repeat body until (A < 1) or (B < 1) or (D = 1)`):
    `repeat body until (A) or (B)` exits on any true
    disjunct, threading every test by its own distance like
    the `or` far forms - near exits stay bare taken while the
    far top takes skip plus transfer. Only the mem-imm forms
    occur; reg-fed tests stay bytes. The caller renders every
    test taken-meaning through or_rung_text.
    """
    tests: List[Tuple[str, int, int, bool, int, str, int, int]] = []
    top = -1
    exit = -1
    nbytes = 0
    pos = index
    while True:
        if pos + 1 >= len(insns):
            return None
        cmp, jcc = insns[pos:pos + 2]
        if cmp.reloc or cmp.id != X86_INS_CMP \
                or (len(cmp.raw), cmp.raw[:2]) not in (
                    (5, b"\x83\x3e"), (6, b"\x81\x3e"),
                    (5, b"\x80\x3e")) \
                or jcc.reloc or len(jcc.raw) != 2 \
                or (JCC_TAKEN_ID.get(jcc.id) if not _has_pfx(jcc.raw, b"\xf2") else None) is None \
                or jcc.branch_target is None \
                or jcc.branch_target <= jcc.addr:
            return None
        if exit < 0:
            exit = jcc.branch_target
        elif jcc.branch_target != exit:
            return None
        width = 1 if cmp.raw[:2] == b"\x83\x3e" \
            else 2 if cmp.raw[:2] == b"\x81\x3e" else 0
        dest = int.from_bytes(cmp.raw[2:4], "little")
        value = cmp.raw[4] if width in (0, 1) \
            else int.from_bytes(cmp.raw[4:6], "little")
        nxt = insns[pos + 2] if pos + 2 < len(insns) else None
        if nxt is not None and not nxt.reloc \
                and (nxt.id == X86_INS_JMP and not _has_pfx(nxt.raw, b"\xf2")) and nxt.raw[:1] == b"\xe9" \
                and len(nxt.raw) == 3 \
                and nxt.branch_target is not None \
                and nxt.branch_target < cmp.addr \
                and cmp.addr - nxt.branch_target > 127 \
                and nxt.end == exit:
            # Terminal: taken-to-EXIT past a far transfer back
            # to top. A near top threads bare (unobserved).
            top = nxt.branch_target
            tests.append(("mem", dest, value, True, width,
                          jcc.mnemonic or "", exit, 0))
            nbytes += len(cmp.raw) + len(jcc.raw) + len(nxt.raw)
            if len(tests) < 2:
                return None
            return tests, top, exit, nbytes
        if nxt is not None and (nxt.id == X86_INS_JMP and not _has_pfx(nxt.raw, b"\xf2")):
            return None
        tests.append(("mem", dest, value, True, width,
                      jcc.mnemonic or "", exit, 0))
        nbytes += len(cmp.raw) + len(jcc.raw)
        pos += 2


# Skip jump for `if A rel B then`, by mnemonic: the source relation
# plus, for ordering relations, the operand signedness the jump
# tests ("u" unsigned, "s" signed; equality is kind-free). Probes
# COND1/COND2 in probes/py/cond1_probe.py and cond2_probe.py map
# every row: `if W > C` skips with jbe, `if I > C` with jle, and
# a far then-block lowers as je-over-jmp (never a near conditional).
# Overflow/sign/parity jumps have no observed sites and stay bytes.
JCC_SKIP = {
    "je": ("<>", None), "jne": ("=", None),
    "ja": ("<=", "u"), "jae": ("<", "u"),
    "jb": (">=", "u"), "jbe": (">", "u"),
    "jg": ("<=", "s"), "jge": ("<", "s"),
    "jl": (">=", "s"), "jle": (">", "s"),
    "jo": None, "jno": None,
    "js": None, "jns": None, "jp": None, "jnp": None,
}


# Taken-meaning for `repeat ... until` far exits and numeric `or`
# rungs, by mnemonic: the exit/rung jumps when the condition holds
# (no inversion, unlike the if-skip table above). Probes RPFAR6
# (all six Word relations far), RPFARSI (signed far plus a reg-mem
# far exit), RPFAR2 (reg-mem relational, byte equality, and
# `until not (W = 10)` normalizing to the `<>` exit) in
# probes/py/repfar_probe.py, and ORREL (a relational or-chain:
# `ja BODY` rungs with a `jbe JOIN` terminal) in
# probes/py/condidiom_probe.py. Overflow/sign/parity jumps have no
# observed sites and stay bytes.
JCC_TAKEN = {
    "je": ("=", None), "jne": ("<>", None),
    "ja": (">", "u"), "jae": (">=", "u"),
    "jb": ("<", "u"), "jbe": ("<=", "u"),
    "jg": (">", "s"), "jge": (">=", "s"),
    "jl": ("<", "s"), "jle": ("<=", "s"),
}


# Skip jump spelling the same condition as a taken jump: the
# complement used to render taken-meaning shapes (far repeat exits,
# or-rungs) through the shared skip-meaning if_cond_text with no
# duplicated kind rules.
_TAKEN_TO_SKIP = {
    "je": "jne", "jne": "je",
    "ja": "jbe", "jbe": "ja", "jae": "jb", "jb": "jae",
    "jg": "jle", "jle": "jg", "jge": "jl", "jl": "jge",
}


# Skip-to-taken inversion for far `or` rungs: a far rung's
# skip jump spells the disjunct's complement, so the caller
# renders the taken-meaning twin through or_rung_text.
_SKIP_TO_TAKEN = {v: k for k, v in _TAKEN_TO_SKIP.items()}


# Numeric twins of the tables above for instruction-direct
# lookups (row-data lookups keep the string tables). Callers
# add the F2 guard: bnd-twins share the id but miss by spelling.
JCC_SKIP_ID = {MNEMONIC_TO_ID[k]: v for k, v in JCC_SKIP.items()}
JCC_TAKEN_ID = {MNEMONIC_TO_ID[k]: v for k, v in JCC_TAKEN.items()}
_TAKEN_TO_SKIP_ID = {MNEMONIC_TO_ID[k]: v
                      for k, v in _TAKEN_TO_SKIP.items()}


def _char_literal(byte: int) -> str:
    """Pascal spelling of one character code.

    Printable ASCII quotes (an apostrophe doubles, as TPC
    requires); controls and high bytes use the numeric
    character code form.
    """
    if 0x20 <= byte <= 0x7E:
        return "'" + chr(byte).replace("'", "''") + "'"
    return f"#{byte}"


def if_cond_text(got: Tuple[str, int, int, bool, int, str, int, int],
                 variables: Dict[int, Tuple[str, str]], prefix: str = ""
                 ) -> Optional[str]:
    """`A rel B` text for a numeric if condition, else None.

    Item 4 statement catalog shared by the main-block ifs and
    unit conditions: `je-over` tests equality into the body,
    otherwise the skip jump's taken-meaning decides (probes
    COND1/COND2 map every row: equality is kind-free,
    relationals skip unsigned for Word and signed for
    Integer); a high-bit imm8 spells a negative Integer
    constant only, and mixed word/integer pairs widen. Byte
    cells (kind "byte", width 0) render equality and unsigned
    relationals plain and signed relationals through ShortInt
    (probes BYTECMP/RPT for the signed rows, BYTEREL in
    probes/py/condidiom_probe.py for the unsigned rows).
    Length tests render equality and unsigned relationals
    through Length() (probes LENNE/LENEQ plus LENREL in
    probes/py/condidiom_probe.py); signed Length jumps have no
    observed sites and stay bytes.
    `prefix` qualifies the names for guest units (empty in
    main).
    """
    form, a, b, is_imm, width, jcc, target, length = got
    if form == "long":
        # LongInt comparisons over a hi:lo pair (jump_probe
        # P1-P4: `> imm` lowers to jg-body plus jl/jbe-past,
        # `< 0` to jl-body plus jg/jae-past, `< -k` to
        # jl-body plus jg/ja-past, `= 0` to mov/or plus
        # jne-past, bodies inline). Only a modeled LongInt
        # names the pair.
        op = {"gt": ">", "lt": "<", "le": "<=", "eq": "=",
                "ne": "<>", "ge": ">="}.get(jcc)
        entry = variables.get(a)
        if op is None or entry is None or entry[1] != "longint":
            return None
        return f"{prefix}{entry[0]} {op} {b}"
    if jcc == "je-over":
        rel, signed = "=", None
    else:
        entry = JCC_SKIP.get(jcc, None)
        if entry is None:
            return None
        rel, signed = entry
    if is_imm:
        entry = variables.get(a)
        if entry is None:
            return None
        if entry[1] == "string" and width == 0 \
                and signed in (None, "u"):
            # A length byte tested for equality inlines
            # Length() (probes LENNE/LENEQ); unsigned
            # relationals (`Length(S) > 3` skips with jbe,
            # probe LENREL) render the same way, since a
            # length is a byte range. Signed Length jumps
            # have no observed sites and stay bytes.
            # The zero tests read idiomatically as the empty
            # literal instead (probe LEN2: `S = ''` skips
            # with jne and `S <> ''` with je, exactly the
            # Length() rows; `> 0`/`<= 0` skip with jbe/ja
            # and keep Length()).
            if b == 0 and rel in ("=", "<>"):
                return f"{prefix}{entry[0]} {rel} ''"
            return f"Length({prefix}{entry[0]}) {rel} {b}"
        if entry[1] == "shortint":
            # ShortInt cells need no cast for signed and equality
            # rows; unsigned ordering takes the Byte cast, which
            # compiles to the same unsigned compare (probes SCAST,
            # cellkind_probe). Equality is sign-free: a raw byte
            # constant past 0x7F is spelled as its signed value
            # instead of casting the variable.
            if signed is None or signed == "s":
                value = b if b < 0x80 else b - 0x100
                return f"{prefix}{entry[0]} {rel} {value}"
            return f"Byte({prefix}{entry[0]}) {rel} {b}"
        if entry[1] == "char":
            # Char cells compare as unsigned ordinals (probe
            # RC7 in probes/py/readchar_probe.py: the until-or
            # rungs skip with je/jne over direct imm8
            # compares); the constant spells as a character
            # literal. Signed jumps have no observed Char
            # sites and stay bytes.
            if signed is None or signed == "u":
                return (f"{prefix}{entry[0]} {rel} "
                        f"{_char_literal(b)}")
            return None
        if entry[1] == "byte":
            # Byte cells compare widened to signed Integer:
            # TPC 7.01 emits unsigned jumps for Byte operands
            # (probes BYTECMP), so the original's signed jumps
            # reproduce only through ShortInt (probes
            # BYTECAST/RPT); equality is kind-free and needs no
            # cast. A ShortInt holds -128..127, so a raw byte
            # past 0x7F spells a negative constant (probe
            # NEG10: `<= -10` lowers to `80 3E F6` direct, while
            # `<= 246` widens through cbw). Unsigned rows render
            # plain: a Byte holds 0..255, so `B > 5` skips with
            # jbe exactly like a Word (probe BYTEREL).
            if signed is None or signed == "u":
                return f"{prefix}{entry[0]} {rel} {b}"
            if signed == "s":
                value = b if b < 0x80 else b - 0x100
                return f"ShortInt({prefix}{entry[0]}) {rel} {value}"
            return None
        if entry[1] not in ("word", "integer"):
            return None
        if signed == "s" and entry[1] != "integer":
            return None
        if signed == "u" and entry[1] != "word":
            return None
        if width == 1 and b >= 0x80 and entry[1] != "integer":
            return None
        if entry[1] == "integer":
            value = b - (0x100 if width == 1 and b >= 0x80
                         else 0x10000 if b >= 0x8000 else 0)
        else:
            value = b
        return f"{prefix}{entry[0]} {rel} {value}"
    entry = variables.get(a)
    bentry = variables.get(b)
    if form == "bregz" and entry is not None and bentry is not None:
        # Zero-extended Byte feed (probes BFZEQ/BFZNE/
        # BFZGT/BFZLT/BFZGI in probes/py/bytematrix_probe.py):
        # plain text, the jcc signedness following the
        # word operand (unsigned for Word, signed for
        # Integer). A ShortInt source would emit cbw
        # (Byte() casts unprobed) and stays out.
        if entry[1] != "byte" \
                or bentry[1] not in ("word", "integer"):
            return None
        if signed == "s" and bentry[1] != "integer":
            return None
        if signed == "u" and bentry[1] != "word":
            return None
        return f"{prefix}{entry[0]} {rel} {prefix}{bentry[0]}"
    if entry is not None and entry[1] in ("byte", "shortint") \
            and bentry is not None \
            and bentry[1] in ("word", "integer"):
        # Byte-fed register compares widen through cbw
        # (probes BFEQ/BFNE/BFLE): a ShortInt cell spells bare
        # (probe cellkind), a Byte source needs the ShortInt cast
        # because a plain Byte zeroes ah instead (probe
        # BYTEMATRIX). Unsigned rows stay bytes.
        if signed is None or signed == "s":
            native = entry[1] == "shortint"
            source = (f"{prefix}{entry[0]}" if native
                      else f"ShortInt({prefix}{entry[0]})")
            return f"{source} {rel} {prefix}{bentry[0]}"
        return None
    if entry is None or bentry is None \
            or entry[1] not in ("word", "integer") \
            or bentry[1] not in ("word", "integer"):
        return None
    # Mixed word/integer pairs widen to 32-bit under TPC (probe
    # ARTOP3 for stores; an analyzed comparison site proves it
    # too: `xor dx, dx` plus a long compare), so only
    # same-kind pairs convert.
    if entry[1] != bentry[1]:
        return None
    if signed == "s" and entry[1] != "integer":
        return None
    if signed == "u" and entry[1] != "word":
        return None
    return f"{prefix}{entry[0]} {rel} {prefix}{bentry[0]}"


def arith_test(insns: List[Insn], index: int
               ) -> Optional[Tuple[str, int, int, int, str, int, int]]:
    """(kind, a, b, c, jcc, target, byte length) for computed compares.

    Item 4 statement catalog. `kind` is "mul" (`mov ax, N`
    plus `mul [V]` plus `cmp ax, [W]`, probes MULIF/MULREP in
    probes/py/arith_probe.py: `if 10 * V < W` tests inline
    with a skip, `repeat until 10 * V > W` continues
    backward) with (a, b, c) = (N, V offset, W offset),
    "sub" (`mov ax, [A]` plus `sub ax, N` plus `cmp ax, [B]`,
    probe SUBFAR: `if (A - 10) >= B` threads taken-first
    far) with (a, b, c) = (A offset, N, B offset), or "add"
    (`mov ax, [A]` plus `add ax, N` plus `cmp ax, [B]`,
    probes ADDAND/ADDSKIP: `if (A > B) and ((C + 30) > D)`
    lowers as concatenated skips to one join, standalone
    `if (C + 29) < D` skips with jge) with (a, b, c) =
    (A offset, N, B offset). Only the
    exact commodity threadings occur (imm16 multiply, imm16
    subtract, word register compares); anything else stays
    bytes. The caller renders through arith_cond_text with
    the jump's role (skip-meaning for if-skips like an
    if-test, taken-meaning for rungs and exits).
    """
    if index + 3 >= len(insns):
        return None
    first, second, third, fourth = insns[index:index + 4]
    for ins in (first, second, third, fourth):
        if ins.reloc:
            return None
    if len(fourth.raw) != 2 or fourth.branch_target is None:
        return None
    jcc = fourth.mnemonic or ""
    if JCC_SKIP.get(jcc) is None and JCC_TAKEN.get(jcc) is None:
        return None
    if first.id == X86_INS_MOV and first.raw[:1] == b"\xb8" \
            and len(first.raw) == 3 \
            and second.id == X86_INS_MUL \
            and second.raw[:2] == b"\xf7\x26" \
            and len(second.raw) == 4 \
            and third.id == X86_INS_CMP \
            and third.raw[:2] == b"\x3b\x06" \
            and len(third.raw) == 4:
        mult = int.from_bytes(first.raw[1:3], "little")
        voff = int.from_bytes(second.raw[2:4], "little")
        woff = int.from_bytes(third.raw[2:4], "little")
        length = len(first.raw) + len(second.raw) \
            + len(third.raw) + len(fourth.raw)
        return ("mul", mult, voff, woff, jcc,
                fourth.branch_target, length)
    if first.id == X86_INS_MOV and first.raw[:1] == b"\xa1" \
            and len(first.raw) == 3 \
            and (second.id == X86_INS_SUB and not _has_pfx(second.raw, b"\xf0")) \
            and second.raw[:1] == b"\x2d" \
            and len(second.raw) == 3 \
            and third.id == X86_INS_CMP \
            and third.raw[:2] == b"\x3b\x06" \
            and len(third.raw) == 4:
        aoff = int.from_bytes(first.raw[1:3], "little")
        sub = int.from_bytes(second.raw[1:3], "little")
        boff = int.from_bytes(third.raw[2:4], "little")
        length = len(first.raw) + len(second.raw) \
            + len(third.raw) + len(fourth.raw)
        return ("sub", aoff, sub, boff, jcc,
                fourth.branch_target, length)
    if first.id == X86_INS_MOV and first.raw[:1] == b"\xa1" \
            and len(first.raw) == 3 \
            and second.id == X86_INS_ADD \
            and second.raw[:1] == b"\x05" \
            and len(second.raw) == 3 \
            and third.id == X86_INS_CMP \
            and third.raw[:2] == b"\x3b\x06" \
            and len(third.raw) == 4:
        aoff = int.from_bytes(first.raw[1:3], "little")
        add = int.from_bytes(second.raw[1:3], "little")
        boff = int.from_bytes(third.raw[2:4], "little")
        length = len(first.raw) + len(second.raw) \
            + len(third.raw) + len(fourth.raw)
        return ("add", aoff, add, boff, jcc,
                fourth.branch_target, length)
    return None


def arith_cond_text(got: Tuple[str, int, int, int, str, int, int],
                       variables: Dict[int, Tuple[str, str]],
                       prefix: str = "", taken: bool = False
                       ) -> Optional[str]:
    """`N * V` / `(A - N)` / `(A + N) rel B` text for a computed test.

    Item 4 statement catalog shared by the arith rows: like
    if_cond_text for plain compares, the relation keeps the
    jump's taken-meaning for rungs and exits (probe ORREL
    convention) and its skip-meaning for if-skips, with the
    same word/integer kind rules (signed jumps need Integer
    pairs, unsigned Word pairs - probes MULIF/MULREP/SUBFAR/
    ADDAND/ADDSKIP in probes/py/arith_probe.py).
    """
    kind, a, b, c, jcc, _target, _length = got
    table = JCC_TAKEN if taken else JCC_SKIP
    entry = table.get(jcc, None)
    if entry is None:
        return None
    rel, signed = entry
    if kind == "mul":
        mult, voff, woff = a, b, c
        ventry = variables.get(voff)
        wentry = variables.get(woff)
        if ventry is None or wentry is None \
                or ventry[1] not in ("word", "integer") \
                or ventry[1] != wentry[1]:
            return None
        if signed == "s" and ventry[1] != "integer":
            return None
        if signed == "u" and ventry[1] != "word":
            return None
        return f"{mult} * {prefix}{ventry[0]} {rel} " \
            f"{prefix}{wentry[0]}"
    if kind == "sub":
        aoff, sub, boff = a, b, c
        aentry = variables.get(aoff)
        bentry = variables.get(boff)
        if aentry is None or bentry is None \
                or aentry[1] not in ("word", "integer") \
                or aentry[1] != bentry[1]:
            return None
        if signed == "s" and aentry[1] != "integer":
            return None
        if signed == "u" and aentry[1] != "word":
            return None
        return f"({prefix}{aentry[0]} - {sub}) {rel} " \
            f"{prefix}{bentry[0]}"
    if kind == "add":
        aoff, add, boff = a, b, c
        aentry = variables.get(aoff)
        bentry = variables.get(boff)
        if aentry is None or bentry is None \
                or aentry[1] not in ("word", "integer") \
                or aentry[1] != bentry[1]:
            return None
        if signed == "s" and aentry[1] != "integer":
            return None
        if signed == "u" and aentry[1] != "word":
            return None
        return f"({prefix}{aentry[0]} + {add}) {rel} " \
            f"{prefix}{bentry[0]}"
    return None


def num_cond(insns: List[Insn], index: int, over_ok: bool = False
             ) -> Optional[Tuple[str, int, int, bool, int, str, int, int]]:
    """(form, a, b, is_imm, width, jcc, target, byte length) for ifs.

    Item 4 statement catalog. `form` is "mem" (`cmp [D], C`),
    "reg" (`mov ax, [A]` plus `cmp ax, [B]`), or "over"
    (`cmp [D], C` plus je-over-jmp for a far then-block). For
    "mem"/"over", `a` is the variable offset and `b` the raw
    constant (`width` 1 for imm8, 2 for imm16); for "reg", `a`
    and `b` are the two variable offsets. `jcc` is the skip
    jump's mnemonic and `target` the join address. Shapes follow
    probes COND1/COND2: `if W1 = W2` loads then compares with
    `3b 06`, `if A = C` compares in memory directly (never
    `cmp ax, imm`), and immediates 226/255 take the `81` form
    while -128..127 take `83` - so a high-bit imm8 can only
    spell a negative Integer constant. Whether a constant
    renders signed, and whether a jump's signedness fits the
    operand kinds, is the caller's call (see _body_items); byte
    compares (`80 3e`) qualify with width 0 for byte cells
    (ShortInt-cast text, see if_cond_text - the main block
    declines them through its var model), nor do relocated
    words or non-short skip jumps.
    """
    if index + 2 > len(insns):
        return None
    first = insns[index]
    if first.reloc:
        return None
    if first.id == X86_INS_MOV and first.raw[:1] == b"\xa1" \
            and len(first.raw) == 3 and index + 3 <= len(insns):
        second = insns[index + 1]
        if second.reloc or second.id != X86_INS_CMP \
                or second.raw[:2] != b"\x3b\x06" or len(second.raw) != 4:
            return None
        third = insns[index + 2]
        entry = (JCC_SKIP_ID.get(third.id) if not _has_pfx(third.raw, b"\xf2") else None)
        if third.reloc or entry is None or len(third.raw) != 2 \
                or third.branch_target is None:
            return None
        a = int.from_bytes(first.raw[1:3], "little")
        b = int.from_bytes(second.raw[2:4], "little")
        length = len(first.raw) + len(second.raw) + len(third.raw)
        return "reg", a, b, False, 0, third.mnemonic, \
            third.branch_target, length
    if first.id != X86_INS_CMP or first.raw[:2] not in (b"\x83\x3e",
                                                       b"\x81\x3e",
                                                       b"\x80\x3e"):
        return None
    if (len(first.raw), first.raw[:2]) not in ((5, b"\x83\x3e"),
                                               (6, b"\x81\x3e"),
                                               (5, b"\x80\x3e")):
        return None
    width = 1 if first.raw[:2] == b"\x83\x3e" \
        else 2 if first.raw[:2] == b"\x81\x3e" else 0
    dest = int.from_bytes(first.raw[2:4], "little")
    value = first.raw[4] if width == 1 \
        else int.from_bytes(first.raw[4:6], "little")
    second = insns[index + 1]
    if second.reloc:
        return None
    entry = (JCC_SKIP_ID.get(second.id) if not _has_pfx(second.raw, b"\xf2") else None)
    if entry is not None and len(second.raw) == 2 \
            and second.branch_target is not None \
            and index + 3 <= len(insns):
        # A jcc-past plus transfer (`cmp; je +3; jmp FAR` into
        # the body, probes WG/BGOTO: the then-only if would
        # need the body inline, so a past-jump over a transfer
        # always reads as `if <jcc-cond> then goto`). The
        # historical je-over-E9 match stays unconditional;
        # other skips and EB transfers read as over only
        # where the caller owns the transfer (over_ok).
        third = insns[index + 2]
        if (third.id == X86_INS_JMP and not _has_pfx(third.raw, b"\xf2")) and not third.reloc \
                and third.branch_target is not None \
                and second.branch_target == third.end \
                and ((third.raw[:1] == b"\xe9" and len(third.raw) == 3)
                     or (over_ok and third.raw[:1] == b"\xeb"
                         and len(third.raw) == 2)) \
                and ((second.id == X86_INS_JE and not _has_pfx(second.raw, b"\xf2")) or over_ok):
            length = len(first.raw) + len(second.raw) + len(third.raw)
            return "mem", dest, value, True, width, \
                second.mnemonic + "-over", third.branch_target, length
    if entry is None or len(second.raw) != 2 \
            or second.branch_target is None:
        return None
    length = len(first.raw) + len(second.raw)
    return "mem", dest, value, True, width, second.mnemonic, \
        second.branch_target, length


def _long_imm(raw: bytes, width: int) -> Optional[int]:
    """Signed immediate of an 83/81-form compare, else None."""
    if width == 1 and len(raw) == 5:
        value = raw[4]
        return value - 0x100 if value >= 0x80 else value
    if width == 2 and len(raw) == 6:
        value = int.from_bytes(raw[4:6], "little")
        return value - 0x10000 if value >= 0x8000 else value
    return None


def _long_cmp(ins: Insn) -> Optional[Tuple[int, int]]:
    """(var offset, signed imm) for an 83/81 mem-compare, else None."""
    if ins.reloc or ins.id != X86_INS_CMP or len(ins.raw) not in (5, 6):
        return None
    if ins.raw[:2] != b"\x83\x3e" and ins.raw[:2] != b"\x81\x3e":
        return None
    width = 1 if ins.raw[:2] == b"\x83\x3e" else 2
    if (len(ins.raw), width) not in ((5, 1), (6, 2)):
        return None
    value = _long_imm(ins.raw, width)
    if value is None:
        return None
    return int.from_bytes(ins.raw[2:4], "little"), value


def _long_jcc(ins: Insn, want: int) -> bool:
    """Whether ins is the wanted short conditional jump."""
    return ins.id == want and not ins.reloc \
        and len(ins.raw) == 2 and ins.branch_target is not None


def long_cond(insns: List[Insn], index: int
              ) -> Optional[Tuple[str, int, int, bool, int, str, int, int]]:
    """(form, lo-off, value, is_imm, width, op, past, length) for LongInt ifs.

    Item 4 statement catalog. LongInt relational tests over a
    hi:lo variable pair with inline bodies: `> imm` is
    `cmp hi,0 ; jg body ; jl past ; cmp lo,imm ; jbe past`
    (jump_probe P2), `< imm` is `cmp hi,0 ; jl body ; jg
    past ; cmp lo,imm ; jae past` (jump_probe P1/Q1 for
    imm 0, longcmp_probe LT200/LT40000 past it), `<= -k`
    is `cmp hi,-1 ; jl body ; jg past ; cmp lo,imm ; ja
    past` (observed, bundle-gate verified), and `= 0` is
    `mov ax,lo ; or ax,hi ; jne past` (jump_probe P4), and the
    mirror images `mov ax,lo ; or ax,hi ; je past` (`<> 0`)
    and `cmp hi,0 ; jl past ; jg body ; cmp lo,imm ; jb
    past` (`>= imm`). A `> imm` join past short range
    threads `cmp hi,0 ; jg body ; jge mid ; jmp past ;
    cmp lo,imm ; ja body ; jmp past` instead (longcmp_probe
    GT199F/GT40000F).
    right after the header; past joins after the body. All
    jumps short; hi is lo + 2. The caller renders through
    if_cond_text with op `gt`/`lt`/`le`/`eq`, which requires
    a modeled LongInt at lo.
    """
    if index >= len(insns):
        return None
    first = insns[index]
    if first.id == X86_INS_MOV and first.raw[:1] == b"\xa1" \
            and len(first.raw) == 3 and not first.reloc \
            and index + 3 <= len(insns):
        lo = int.from_bytes(first.raw[1:3], "little")
        second = insns[index + 1]
        third = insns[index + 2]
        if second.id == X86_INS_OR and second.raw[:2] == b"\x0b\x06" \
                and len(second.raw) == 4 and not second.reloc \
                and int.from_bytes(second.raw[2:4], "little") == lo + 2:
            if (_long_jcc(third, X86_INS_JNE) and not _has_pfx(third.raw, b"\xf2")):
                length = len(first.raw) + len(second.raw) \
                    + len(third.raw)
                return ("long", lo, 0, True, 2, "eq",
                        third.branch_target, length)
            if (_long_jcc(third, X86_INS_JE) and not _has_pfx(third.raw, b"\xf2")):
                length = len(first.raw) + len(second.raw) \
                    + len(third.raw)
                return ("long", lo, 0, True, 2, "ne",
                        third.branch_target, length)
        return None
    got = _long_cmp(first)
    if got is None or index + 5 > len(insns):
        return None
    hi, hiv = got
    if hiv == -1 and index + 8 <= len(insns):
        # Far taken-first `<=` (probe LN10 in
        # probes/py/longle10_probe.py): one
        # check split in hi/lo halves, each threading
        # taken-to-BODY plus a far transfer to JOIN -
        #
        #     cmp hi, hiv ; jl BODY ; jle NEXT ; jmp JOIN
        #     cmp lo, lov ; jbe BODY ; jmp JOIN
        #
        # with BODY past the second transfer. Only this
        # threading occurs; anything else stays bytes. Every
        # transfer must clear short range (near joins thread
        # transferless, like all far forms).
        jcc1, jcc2 = insns[index + 1], insns[index + 2]
        hi_tr, lotest, lojcc, lotr = insns[index + 3:index + 7]
        nxt = insns[index + 7] if index + 7 < len(insns) else None
        if (_long_jcc(jcc1, X86_INS_JL) and not _has_pfx(jcc1.raw, b"\xf2")) and (_long_jcc(jcc2, X86_INS_JLE) and not _has_pfx(jcc2.raw, b"\xf2")) \
                and jcc2.branch_target == lotest.addr \
                and (hi_tr.id == X86_INS_JMP and not _has_pfx(hi_tr.raw, b"\xf2")) and not hi_tr.reloc \
                and hi_tr.raw[:1] == b"\xe9" \
                and len(hi_tr.raw) == 3 \
                and hi_tr.branch_target is not None \
                and lotest.id == X86_INS_CMP and not lotest.reloc:
            got_lo = _long_cmp(lotest)
            if got_lo is not None:
                lo2, lov2 = got_lo
                if lo2 + 2 == hi \
                        and (_long_jcc(lojcc, X86_INS_JBE) and not _has_pfx(lojcc.raw, b"\xf2")) \
                        and lojcc.branch_target is not None \
                        and (lotr.id == X86_INS_JMP and not _has_pfx(lotr.raw, b"\xf2")) \
                        and not lotr.reloc \
                        and lotr.raw[:1] == b"\xe9" \
                        and len(lotr.raw) == 3 \
                        and lotr.branch_target is not None \
                        and lotr.branch_target == hi_tr.branch_target \
                        and jcc1.branch_target == lotr.end \
                        and lojcc.branch_target == lotr.end \
                        and nxt is not None and nxt.addr == lotr.end \
                        and lotr.branch_target - lotr.end > 122 \
                        and lotr.branch_target - hi_tr.end > 122:
                    join = lotr.branch_target
                    value = hiv * 0x10000 + (lov2 if lov2 >= 0
                                             else lov2 + 0x10000)
                    if value >= 0x80000000:
                        value -= 0x100000000
                    length = sum(len(ins.raw)
                                 for ins in insns[index:index + 7])
                    return ("long", lo2, value, True, 2, "le",
                            join, length)
    if hiv == 0 and index + 7 <= len(insns):
        # Far taken-first `>` (probes GT199F/GT40000F in
        # probes/py/longcmp_probe.py): the near-join
        # spelling takes the short `gt` threading below,
        # while a join past short range threads each half
        # taken-to-BODY plus a near transfer to JOIN -
        #
        #     cmp hi, 0 ; jg BODY ; jge MID ; jmp JOIN
        #     MID: cmp lo, imm ; ja BODY ; jmp JOIN
        #
        # with BODY past the second transfer. Only this
        # threading occurs; anything else stays bytes. Every
        # transfer must clear short range (near joins thread
        # transferless, like all far forms).
        jcc1, jcc2 = insns[index + 1], insns[index + 2]
        hi_tr, lotest, lojcc, lotr = insns[index + 3:index + 7]
        nxt = insns[index + 7] if index + 7 < len(insns) else None
        if (_long_jcc(jcc1, X86_INS_JG) and not _has_pfx(jcc1.raw, b"\xf2")) and (_long_jcc(jcc2, X86_INS_JGE) and not _has_pfx(jcc2.raw, b"\xf2")) \
                and jcc2.branch_target == lotest.addr \
                and (hi_tr.id == X86_INS_JMP and not _has_pfx(hi_tr.raw, b"\xf2")) and not hi_tr.reloc \
                and hi_tr.raw[:1] == b"\xe9" \
                and len(hi_tr.raw) == 3 \
                and hi_tr.branch_target is not None \
                and lotest.id == X86_INS_CMP and not lotest.reloc:
            got_lo = _long_cmp(lotest)
            if got_lo is not None:
                lo2, lov2 = got_lo
                if lo2 + 2 == hi \
                        and (_long_jcc(lojcc, X86_INS_JA) and not _has_pfx(lojcc.raw, b"\xf2")) \
                        and lojcc.branch_target is not None \
                        and (lotr.id == X86_INS_JMP and not _has_pfx(lotr.raw, b"\xf2")) \
                        and not lotr.reloc \
                        and lotr.raw[:1] == b"\xe9" \
                        and len(lotr.raw) == 3 \
                        and lotr.branch_target is not None \
                        and lotr.branch_target == hi_tr.branch_target \
                        and jcc1.branch_target == lotr.end \
                        and lojcc.branch_target == lotr.end \
                        and nxt is not None and nxt.addr == lotr.end \
                        and lotr.branch_target - lotr.end > 122 \
                        and lotr.branch_target - hi_tr.end > 122:
                    join = lotr.branch_target
                    value = lov2 if lov2 >= 0 else lov2 + 0x10000
                    length = sum(len(ins.raw)
                                 for ins in insns[index:index + 7])
                    return ("long", lo2, value, True, 2, "gt",
                            join, length)
    if hiv == 0 and index + 7 <= len(insns):
        # Far taken-first `<` (probe LT199F in
        # probes/py/longcmp_probe.py): the `<` mirror of
        # the far `>` above -
        #
        #     cmp hi, 0 ; jl BODY ; jle MID ; jmp JOIN
        #     MID: cmp lo, imm ; jb BODY ; jmp JOIN
        #
        # with BODY past the second transfer. Same range
        # gates as every far form.
        jcc1, jcc2 = insns[index + 1], insns[index + 2]
        hi_tr, lotest, lojcc, lotr = insns[index + 3:index + 7]
        nxt = insns[index + 7] if index + 7 < len(insns) else None
        if (_long_jcc(jcc1, X86_INS_JL) and not _has_pfx(jcc1.raw, b"\xf2")) and (_long_jcc(jcc2, X86_INS_JLE) and not _has_pfx(jcc2.raw, b"\xf2")) \
                and jcc2.branch_target == lotest.addr \
                and (hi_tr.id == X86_INS_JMP and not _has_pfx(hi_tr.raw, b"\xf2")) and not hi_tr.reloc \
                and hi_tr.raw[:1] == b"\xe9" \
                and len(hi_tr.raw) == 3 \
                and hi_tr.branch_target is not None \
                and lotest.id == X86_INS_CMP and not lotest.reloc:
            got_lo = _long_cmp(lotest)
            if got_lo is not None:
                lo2, lov2 = got_lo
                if lo2 + 2 == hi \
                        and (_long_jcc(lojcc, X86_INS_JB) and not _has_pfx(lojcc.raw, b"\xf2")) \
                        and lojcc.branch_target is not None \
                        and (lotr.id == X86_INS_JMP and not _has_pfx(lotr.raw, b"\xf2")) \
                        and not lotr.reloc \
                        and lotr.raw[:1] == b"\xe9" \
                        and len(lotr.raw) == 3 \
                        and lotr.branch_target is not None \
                        and lotr.branch_target == hi_tr.branch_target \
                        and jcc1.branch_target == lotr.end \
                        and lojcc.branch_target == lotr.end \
                        and nxt is not None and nxt.addr == lotr.end \
                        and lotr.branch_target - lotr.end > 122 \
                        and lotr.branch_target - hi_tr.end > 122:
                    join = lotr.branch_target
                    value = lov2 if lov2 >= 0 else lov2 + 0x10000
                    length = sum(len(ins.raw)
                                 for ins in insns[index:index + 7])
                    return ("long", lo2, value, True, 2, "lt",
                            join, length)
    if hiv == 0 and index + 7 <= len(insns):
        # Far taken-first `>=` (probe GE199F): the far-`>`
        # hi prefix with a `jae` low terminal -
        #
        #     cmp hi, 0 ; jg BODY ; jge MID ; jmp JOIN
        #     MID: cmp lo, imm ; jae BODY ; jmp JOIN
        #
        # with BODY past the second transfer. Same range
        # gates as every far form.
        jcc1, jcc2 = insns[index + 1], insns[index + 2]
        hi_tr, lotest, lojcc, lotr = insns[index + 3:index + 7]
        nxt = insns[index + 7] if index + 7 < len(insns) else None
        if (_long_jcc(jcc1, X86_INS_JG) and not _has_pfx(jcc1.raw, b"\xf2")) and (_long_jcc(jcc2, X86_INS_JGE) and not _has_pfx(jcc2.raw, b"\xf2")) \
                and jcc2.branch_target == lotest.addr \
                and (hi_tr.id == X86_INS_JMP and not _has_pfx(hi_tr.raw, b"\xf2")) and not hi_tr.reloc \
                and hi_tr.raw[:1] == b"\xe9" \
                and len(hi_tr.raw) == 3 \
                and hi_tr.branch_target is not None \
                and lotest.id == X86_INS_CMP and not lotest.reloc:
            got_lo = _long_cmp(lotest)
            if got_lo is not None:
                lo2, lov2 = got_lo
                if lo2 + 2 == hi \
                        and (_long_jcc(lojcc, X86_INS_JAE) and not _has_pfx(lojcc.raw, b"\xf2")) \
                        and lojcc.branch_target is not None \
                        and (lotr.id == X86_INS_JMP and not _has_pfx(lotr.raw, b"\xf2")) \
                        and not lotr.reloc \
                        and lotr.raw[:1] == b"\xe9" \
                        and len(lotr.raw) == 3 \
                        and lotr.branch_target is not None \
                        and lotr.branch_target == hi_tr.branch_target \
                        and jcc1.branch_target == lotr.end \
                        and lojcc.branch_target == lotr.end \
                        and nxt is not None and nxt.addr == lotr.end \
                        and lotr.branch_target - lotr.end > 122 \
                        and lotr.branch_target - hi_tr.end > 122:
                    join = lotr.branch_target
                    value = lov2 if lov2 >= 0 else lov2 + 0x10000
                    length = sum(len(ins.raw)
                                 for ins in insns[index:index + 7])
                    return ("long", lo2, value, True, 2, "ge",
                            join, length)
    if hiv == 0 and index + 6 <= len(insns):
        # Far `=` (probe EQ199F): the hi half continues
        # into the lo test on equality, each half jumping
        # past on mismatch -
        #
        #     cmp hi, 0 ; je MID ; jmp JOIN
        #     MID: cmp lo, imm ; je BODY ; jmp JOIN
        #
        # with BODY past the second transfer. Same range
        # gates as every far form.
        jcc1 = insns[index + 1]
        hi_tr, lotest, lojcc, lotr = insns[index + 2:index + 6]
        nxt = insns[index + 6] if index + 6 < len(insns) else None
        if (_long_jcc(jcc1, X86_INS_JE) and not _has_pfx(jcc1.raw, b"\xf2")) \
                and jcc1.branch_target == lotest.addr \
                and (hi_tr.id == X86_INS_JMP and not _has_pfx(hi_tr.raw, b"\xf2")) and not hi_tr.reloc \
                and hi_tr.raw[:1] == b"\xe9" \
                and len(hi_tr.raw) == 3 \
                and hi_tr.branch_target is not None \
                and lotest.id == X86_INS_CMP and not lotest.reloc:
            got_lo = _long_cmp(lotest)
            if got_lo is not None:
                lo2, lov2 = got_lo
                if lo2 + 2 == hi \
                        and (_long_jcc(lojcc, X86_INS_JE) and not _has_pfx(lojcc.raw, b"\xf2")) \
                        and lojcc.branch_target is not None \
                        and (lotr.id == X86_INS_JMP and not _has_pfx(lotr.raw, b"\xf2")) \
                        and not lotr.reloc \
                        and lotr.raw[:1] == b"\xe9" \
                        and len(lotr.raw) == 3 \
                        and lotr.branch_target is not None \
                        and lotr.branch_target == hi_tr.branch_target \
                        and lojcc.branch_target == lotr.end \
                        and nxt is not None and nxt.addr == lotr.end \
                        and lotr.branch_target - lotr.end > 122 \
                        and lotr.branch_target - hi_tr.end > 122:
                    join = lotr.branch_target
                    value = lov2 if lov2 >= 0 else lov2 + 0x10000
                    length = sum(len(ins.raw)
                                 for ins in insns[index:index + 6])
                    return ("long", lo2, value, True, 2, "eq",
                            join, length)
    if hiv == 0 and index + 5 <= len(insns):
        # Far `<>` (probe NE199F): either half matching
        # takes the body; a single transfer jumps past -
        #
        #     cmp hi, 0 ; jne BODY
        #     cmp lo, imm ; jne BODY ; jmp JOIN
        #
        # with BODY past the transfer. Same range gate.
        jcc1 = insns[index + 1]
        lotest, lojcc, lotr = insns[index + 2:index + 5]
        nxt = insns[index + 5] if index + 5 < len(insns) else None
        if (_long_jcc(jcc1, X86_INS_JNE) and not _has_pfx(jcc1.raw, b"\xf2")) \
                and jcc1.branch_target is not None \
                and lotest.id == X86_INS_CMP and not lotest.reloc:
            got_lo = _long_cmp(lotest)
            if got_lo is not None:
                lo2, lov2 = got_lo
                if lo2 + 2 == hi \
                        and (_long_jcc(lojcc, X86_INS_JNE) and not _has_pfx(lojcc.raw, b"\xf2")) \
                        and lojcc.branch_target is not None \
                        and (lotr.id == X86_INS_JMP and not _has_pfx(lotr.raw, b"\xf2")) \
                        and not lotr.reloc \
                        and lotr.raw[:1] == b"\xe9" \
                        and len(lotr.raw) == 3 \
                        and lotr.branch_target is not None \
                        and jcc1.branch_target == lotr.end \
                        and lojcc.branch_target == lotr.end \
                        and nxt is not None and nxt.addr == lotr.end \
                        and lotr.branch_target - lotr.end > 122:
                    join = lotr.branch_target
                    value = lov2 if lov2 >= 0 else lov2 + 0x10000
                    length = sum(len(ins.raw)
                                 for ins in insns[index:index + 5])
                    return ("long", lo2, value, True, 2, "ne",
                            join, length)
    jcc1, jcc2, cmplo, jcc3 = insns[index + 1:index + 5]
    if cmplo.id != X86_INS_CMP:
        return None
    got2 = _long_cmp(cmplo)
    if got2 is None:
        return None
    lo, lov = got2
    if lo + 2 != hi:
        return None
    if hiv == 0 and (_long_jcc(jcc1, X86_INS_JG) and not _has_pfx(jcc1.raw, b"\xf2")) \
            and (_long_jcc(jcc2, X86_INS_JL) and not _has_pfx(jcc2.raw, b"\xf2")) \
            and jcc1.branch_target == jcc3.end \
            and jcc2.branch_target is not None:
        past = jcc2.branch_target
        if (_long_jcc(jcc3, X86_INS_JBE) and not _has_pfx(jcc3.raw, b"\xf2")) and jcc3.branch_target == past:
            length = sum(len(ins.raw) for ins in insns[index:index + 5])
            return ("long", lo, lov, True, 2, "gt", past, length)
        if (_long_jcc(jcc3, X86_INS_JB) and not _has_pfx(jcc3.raw, b"\xf2")) and jcc3.branch_target == past:
            length = sum(len(ins.raw) for ins in insns[index:index + 5])
            return ("long", lo, lov, True, 2, "ge", past, length)
        return None
    if hiv == 0 and (_long_jcc(jcc1, X86_INS_JL) and not _has_pfx(jcc1.raw, b"\xf2")) \
            and (_long_jcc(jcc2, X86_INS_JG) and not _has_pfx(jcc2.raw, b"\xf2")) \
            and jcc1.branch_target == jcc3.end \
            and jcc2.branch_target is not None:
        past = jcc2.branch_target
        if not ((_long_jcc(jcc3, X86_INS_JAE) and not _has_pfx(jcc3.raw, b"\xf2"))
                and jcc3.branch_target == past):
            return None
        value = lov if lov >= 0 else lov + 0x10000
        length = sum(len(ins.raw) for ins in insns[index:index + 5])
        return ("long", lo, value, True, 2, "lt", past, length)
    if hiv == -1 and (_long_jcc(jcc1, X86_INS_JL) and not _has_pfx(jcc1.raw, b"\xf2")) \
            and (_long_jcc(jcc2, X86_INS_JG) and not _has_pfx(jcc2.raw, b"\xf2")) \
            and jcc1.branch_target == jcc3.end \
            and jcc2.branch_target is not None:
        past = jcc2.branch_target
        if not ((_long_jcc(jcc3, X86_INS_JA) and not _has_pfx(jcc3.raw, b"\xf2"))
                and jcc3.branch_target == past):
            return None
        value = hiv * 0x10000 + (lov if lov >= 0
                                 else lov + 0x10000)
        if value >= 0x80000000:
            value -= 0x100000000
        length = sum(len(ins.raw) for ins in insns[index:index + 5])
        return ("long", lo, value, True, 2, "le", past, length)
    return None


def goto_cond(insns: List[Insn], index: int, forward: bool = False,
                over_ok: bool = False
              ) -> Optional[Tuple[str, int, int, bool, int, str, int, int]]:
    """(form, a, b, is_imm, width, jcc, goto-target, byte length) for if-goto.

    Item 4 statement catalog. `if C then goto L` with a near
    body lowers as the condition's skip jump past a near
    transfer to L (probes WG in probes/py/wordgoto_probe.py,
    BGOTO/SGOTO rounds: `cmp; jg fall; jmp L`). The skip must
    land exactly past the transfer. A jcc-past already fused
    with its transfer by num_cond (`*-over`: the skip lands
    past the jmp, whose target is the goto target) qualifies
    directly with the base jump for the condition text. Backward targets (the
    default) suit retry loops; forward targets suit exits,
    validated by the caller (labels resolve in opposite
    order). The caller renders the condition through
    if_cond_text with the skip jump, exactly like a
    then-only if.
    """
    try:
        got = num_cond(insns, index, over_ok=over_ok)
    except Exception:
        got = None
    if got is None:
        try:
            got = bytefed_cond(insns, index)
        except Exception:
            got = None
    if got is None:
        return None
    form, a, b, is_imm, width, jcc, target, length = got
    if jcc.endswith("-over") and not over_ok:
        # Over-forms read as gotos only where the caller owns
        # the transfer (unit spans); the main consider() path
        # keeps its historical decline (its je-over sites keep
        # their Pascal-label rendering through other rows).
        return None
    if jcc.endswith("-over"):
        # The transfer rides inside the shape (num_cond's
        # over match): it is the last shape instruction.
        base = jcc[:-len("-over")]
        step = {"mem": 2, "reg": 3, "breg": 4, "bregz": 4}[form]
        if index + step >= len(insns):
            return None
        head = insns[index]
        back = insns[index + step]
        if (back.id != X86_INS_JMP or _has_pfx(back.raw, b"\xf2")) or back.reloc \
                or back.branch_target is None \
                or back.end != head.addr + length:
            return None
        if forward == (target < back.addr):
            return None
        return (form, a, b, is_imm, width, base, target, length)
    step = {"mem": 2, "reg": 3, "breg": 4, "bregz": 4}[form]
    if index + step >= len(insns):
        return None
    head = insns[index]
    back = insns[index + step]
    if back.addr != head.addr + length or back.reloc \
            or (back.id != X86_INS_JMP or _has_pfx(back.raw, b"\xf2")) or back.raw[:1] != b"\xe9" \
            or len(back.raw) != 3 or back.branch_target is None:
        return None
    if target != back.end:
        return None
    if forward == (back.branch_target < back.addr):
        return None
    return (form, a, b, is_imm, width, jcc, back.branch_target,
            length + len(back.raw))


def bytefed_cond(insns: List[Insn], index: int
                 ) -> Optional[Tuple[str, int, int, bool, int, str, int, int]]:
    """(form, byte-off, word-off, is_imm, width, jcc, target, length) for ifs.

    Item 4 statement catalog. A byte cell tested against a
    word variable loads through al with cbw (`mov al, [B] ;
    cbw ; cmp ax, [W] ; jcc`, probes BFEQ/BFNE/BFLE in
    probes/py/bytematrix_probe.py) or, for a plain Byte
    source, zero-extended (`xor ah, ah`, probes BFZEQ/BFZNE/
    BFZGT/BFZLT/BFZGI). Form "breg" (cbw) or "bregz"
    (zero-extended) with width 0; the caller renders
    through if_cond_text exactly like a reg compare.
    """
    if index + 4 > len(insns):
        return None
    load, ext, cmp, jump = insns[index:index + 4]
    if load.reloc or load.id != X86_INS_MOV or load.raw[:1] != b"\xA0" \
            or len(load.raw) != 3:
        return None
    if ext.reloc or ext.raw not in (b"\x98", b"\x30\xe4"):
        return None
    if cmp.reloc or cmp.id != X86_INS_CMP or cmp.raw[:2] != b"\x3B\x06" \
            or len(cmp.raw) != 4:
        return None
    entry = (JCC_SKIP_ID.get(jump.id) if not _has_pfx(jump.raw, b"\xf2") else None)
    if jump.reloc or entry is None or len(jump.raw) != 2 \
            or jump.branch_target is None:
        return None
    form = "breg" if ext.raw == b"\x98" else "bregz"
    return (form, int.from_bytes(load.raw[1:3], "little"),
            int.from_bytes(cmp.raw[2:4], "little"), False, 0,
            jump.mnemonic, jump.branch_target,
            len(load.raw) + len(ext.raw) + len(cmp.raw) + len(jump.raw))


def check_then_body(insns: List[Insn], pos: int, nhdr: int, target: int,
                    body_end: int, by_addr: Dict[int, int],
                    label_addrs, jumpers, exit_ok: bool = False,
                    past_ok: bool = False
                    ) -> Optional[Tuple[int, int]]:
    """(fall_idx, stop_idx) for a then-block body, else None.

    Item 4 shared validator for the main-block consider() and
    the unit conds branches: the join must follow the header
    at an instruction start (or at the body end, whose exit
    falls through), no jump may leave the body, labels inside
    join only from within, and no jump from outside the
    header may land in the header middle (a middle label fed
    only from the header itself is the header's own rung and
    folds with it). Costs, statement limits, span crossing,
    and nesting stay caller-side. With exit_ok, jumps to the
    body end may leave (the early-exit idiom: the transfer
    renders as an exit statement nested in the body). With
    past_ok, unconditional forward jumps past the join may
    leave (the break-out idiom: the transfer stays data in
    the opaque body, as pinned by BCT3).
    """
    first = insns[pos].addr
    if target != body_end and target not in by_addr:
        return None
    if target != body_end and by_addr[target] <= pos + nhdr - 1:
        return None
    stop_idx = len(insns) if target == body_end else by_addr[target]
    if stop_idx <= pos + nhdr:
        return None
    fall_addr = insns[pos + nhdr].addr
    for m in range(pos + nhdr, stop_idx):
        ins = insns[m]
        if ins.branch_target is not None and (ins.id != X86_INS_CALL or _has_pfx(ins.raw, b"\xf2")) \
                and not fall_addr <= ins.branch_target <= target \
                and not (exit_ok and ins.branch_target == body_end) \
                and not (past_ok and (ins.id == X86_INS_JMP and not _has_pfx(ins.raw, b"\xf2"))
                         and ins.branch_target > target):
            return None
        if ins.addr in label_addrs:
            for origin in jumpers.get(ins.addr, []):
                if origin < first \
                        or (target != body_end and origin >= target):
                    return None
    taken = [insns[k].addr for k in range(pos, pos + nhdr)]
    owned = set(taken)
    for addr in taken[1:]:
        if addr not in label_addrs:
            continue
        # A header-middle label fed only from the header
        # itself (the far LongInt join's MID rung) folds
        # away with the header; one fed from outside would
        # dangle and still rejects.
        if any(origin not in owned
               for origin in jumpers.get(addr, [])):
            return None
    return (pos + nhdr, stop_idx)


def check_then_else_body(insns: List[Insn], pos: int, nhdr: int,
                         else_start: int, body_end: int,
                         by_addr: Dict[int, int], label_addrs,
                         jumpers, exit_ok: bool = False
                         ) -> Optional[Tuple[int, int, int, int]]:
    """(fall_idx, trail_idx, else_idx, stop_idx) for if/else, else None.

    Item 4 shared validator for far if/else lowerings
    (probes IE4/IE5 in probes/py/ifelse_probe.py): a
    je-over header whose transfer names the ELSE start,
    a body ending in a trailing skip over the else, and
    the join past the else. Both blocks validate like
    then-only bodies (no jump leaves past the join,
    labels inside join only from within); the trailing
    skip and the else start fold away, so no outside
    edge may target them, while the join keeps its label
    as before. Costs, statement limits, span crossing,
    and nesting stay caller-side. With exit_ok, jumps to
    the body end may leave either block (nested exits).
    """
    first = insns[pos].addr
    if else_start not in by_addr:
        return None
    else_idx = by_addr[else_start]
    if else_idx <= pos + nhdr:
        return None
    trail_idx = else_idx - 1
    trail = insns[trail_idx]
    if trail.end != else_start or trail.reloc \
            or (trail.id != X86_INS_JMP or _has_pfx(trail.raw, b"\xf2")) \
            or trail.raw[:1] not in (b"\xeb", b"\xe9") \
            or len(trail.raw) not in (2, 3) \
            or trail.branch_target is None:
        return None
    join = trail.branch_target
    if join != body_end and join not in by_addr:
        return None
    if join != body_end and by_addr[join] <= else_idx:
        return None
    if join <= else_start:
        return None
    stop_idx = len(insns) if join == body_end else by_addr[join]
    if stop_idx <= else_idx or trail_idx <= pos + nhdr:
        # Both arms are non-empty (an empty then-block is a
        # goto shape, which owns its own row).
        return None
    fall_addr = insns[pos + nhdr].addr
    for m in list(range(pos + nhdr, trail_idx)) \
            + list(range(else_idx, stop_idx)):
        ins = insns[m]
        if ins.branch_target is not None and (ins.id != X86_INS_CALL or _has_pfx(ins.raw, b"\xf2")) \
                and not fall_addr <= ins.branch_target <= join \
                and not (exit_ok and ins.branch_target == body_end):
            return None
        if ins.addr in label_addrs:
            for origin in jumpers.get(ins.addr, []):
                if origin < first \
                        or (join != body_end and origin >= join):
                    return None
    for addr in (trail.addr, else_start):
        if addr in label_addrs:
            for origin in jumpers.get(addr, []):
                if origin < first \
                        or (join != body_end and origin >= join):
                    return None
    taken = [insns[k].addr for k in range(pos, pos + nhdr)]
    owned = set(taken)
    for addr in taken[1:]:
        if addr not in label_addrs:
            continue
        if any(origin not in owned
               for origin in jumpers.get(addr, [])):
            return None
    return (pos + nhdr, trail_idx, else_idx, stop_idx)


def len_cond(insns: List[Insn], index: int
             ) -> Optional[Tuple[str, int, int, bool, int, str, int, int]]:
    """(form, string-off, imm, is_imm, width, jcc, target, length) for ifs.

    Item 4 statement catalog. `Length(S)` inlines as a length-byte
    compare (`cmp byte [S], N ; jcc`, probes LENNE/LENEQ as
    recorded in docs/analysis-log.md, plus LENREL in
    probes/py/condidiom_probe.py for the unsigned relational
    rows); signed relationals have no observed sites and stay
    bytes. Form "len" with width 0; the caller renders through
    if_cond_text like any imm compare.
    """
    if index + 2 > len(insns):
        return None
    first, second = insns[index], insns[index + 1]
    if first.reloc or first.id != X86_INS_CMP \
            or first.raw[:2] != b"\x80\x3e" or len(first.raw) != 5:
        return None
    entry = (JCC_SKIP_ID.get(second.id) if not _has_pfx(second.raw, b"\xf2") else None)
    if second.reloc or entry is None or len(second.raw) != 2 \
            or second.branch_target is None:
        return None
    return ("len", int.from_bytes(first.raw[2:4], "little"), first.raw[4],
            True, 0, second.mnemonic, second.branch_target,
            len(first.raw) + len(second.raw))


def num_or_chain(insns: List[Insn], index: int
                 ) -> Optional[Tuple[List[Tuple[str, int, int, bool, int,
                                                str, int, int]],
                                     int, int, int]]:
    """Disjuncts, body, join, and byte length for a numeric `or` chain.

    Item 4 statement catalog. (n - 1) `cmp` plus taken-jump-to-BODY
    rungs and one terminal `cmp` plus skip jump to JOIN, with the
    body starting immediately past the terminal (probes
    JEOR/JEOR3 in probes/py/jeorfull_probe.py: TPC threads an
    `or` of equalities as je-to-body per disjunct with a final
    skip-to-join and no trailing jump; probe ORREL in
    probes/py/condidiom_probe.py proves the relational form:
    `ja BODY` rungs with a `jbe JOIN` terminal). Each disjunct
    keeps its num_cond tuple; the caller renders rungs through
    or_rung_text (taken-meaning into the body) and the terminal
    through its own jump. Over-forms (a jcc-past fused with its
    transfer) never open or close a chain: they belong to the
    goto row.
    Distance-driven far forms (probe OR24 in
    probes/py/or24_probe.py: each rung threads by its own
    distance - near rungs stay bare taken while far ones take
    skip plus transfer; probes ORMIX2/BFLIP and observed sites
    show the terminal the same way when the join is
    far): a rung may instead be `cmp` plus skip-past plus an
    E9 transfer to BODY, and the terminal may instead be
    `cmp` plus taken-to-BODY plus an E9 transfer to JOIN,
    with the body starting immediately past the transfer.
    Every transfer must clear short range (near targets
    thread bare - probes ORGOTO/ORINEQ), and both stay
    forward: backward or-bodies are unobserved.
    """
    try:
        first = num_cond(insns, index)
    except Exception:
        return None
    if first is None or first[5].endswith("-over"):
        return None
    body = -1
    disjuncts: List[Tuple[str, int, int, bool, int, str, int, int]] = []
    nbytes = 0
    pos = index
    first_rung = True
    while True:
        if pos >= len(insns):
            return None
        if not first_rung:
            try:
                got = num_cond(insns, pos)
            except Exception:
                return None
            if got is None:
                return None
        else:
            got = first
        form, _, _, _, _, jcc, target, length = got
        step = 2 if form == "mem" else 3
        # Far rung or far terminal: an E9 transfer rides
        # directly behind the test.
        tr = insns[pos + step] if pos + step < len(insns) else None
        tr_ok = tr is not None and not tr.reloc \
            and (tr.id == X86_INS_JMP and not _has_pfx(tr.raw, b"\xf2")) and tr.raw[:1] == b"\xe9" \
            and len(tr.raw) == 3 and tr.branch_target is not None
        if not first_rung and JCC_TAKEN.get(jcc) is not None \
                and target == body and tr_ok \
                and tr.branch_target != body \
                and tr.branch_target - tr.end > 127 \
                and pos + step + 1 < len(insns) \
                and insns[pos + step + 1].addr == body:
            # Far terminal: taken-to-BODY plus a far transfer
            # to JOIN, the body past the transfer.
            disjuncts.append(
                (form, got[1], got[2], got[3], got[4], jcc,
                 target, length + len(tr.raw)))
            nbytes += length + len(tr.raw)
            pos += step + 1
            return disjuncts, body, tr.branch_target, nbytes
        if jcc == "je-over" and not first_rung and target != body \
                and got[0] == "mem" \
                and insns[pos].addr + length == body \
                and target - (insns[pos].addr + length) > 127:
            # Far terminal in fused form: `cmp` plus je-to-BODY
            # past a far transfer to JOIN (num_cond fuses the
            # skip with its transfer). The tuple already reads
            # equality and covers the transfer.
            disjuncts.append(got)
            nbytes += length
            pos += step + 1
            return disjuncts, body, target, nbytes
        if JCC_TAKEN.get(jcc) is not None \
                and (target == body or body < 0) and not tr_ok:
            # A bare rung: taken-to-BODY with nothing behind
            # (a transfer behind means far-rung or terminal
            # form - handled above and below). The opener
            # adopts its target as the body.
            if body < 0:
                body = target
            disjuncts.append(got)
            nbytes += length
            pos += step
            first_rung = False
            continue
        if tr_ok and tr.branch_target is not None \
                and (body < 0 or tr.branch_target == body) \
                and tr.branch_target - tr.end > 127 \
                and target == tr.end:
            # Far rung: skip-past plus transfer to BODY. The
            # skip spells the disjunct's complement, so the
            # rendered tuple carries the taken-meaning jump.
            taken = _SKIP_TO_TAKEN.get(jcc)
            if taken is None:
                return None
            if body < 0:
                body = tr.branch_target
            disjuncts.append(
                (form, got[1], got[2], got[3], got[4], taken,
                 body, length + len(tr.raw)))
            nbytes += length + len(tr.raw)
            pos += step + 1
            first_rung = False
            continue
        if jcc == "je-over" and target == body \
                and got[0] == "mem" \
                and target - (insns[pos].addr + length) > 127:
            # Far rung in fused form: `cmp` plus je-past plus
            # a far transfer to BODY (num_cond fuses the skip
            # with its transfer). Reads equality taken-meaning.
            disjuncts.append(
                (form, got[1], got[2], got[3], got[4], "je",
                 target, length))
            nbytes += length
            pos += step + 1
            first_rung = False
            continue
        if first_rung:
            return None
        if jcc in ("je", "je-over") or target == body:
            return None
        disjuncts.append(got)
        nbytes += length
        pos += step
        if pos >= len(insns) or insns[pos].addr != body:
            return None
        return disjuncts, body, target, nbytes


def _and_head(insns: List[Insn], pos: int
              ) -> Optional[Tuple[Tuple[str, int, int, bool, int, str,
                                        int, int], int, int]]:
    """(num-tuple, transfer end, join) for one far-`and` rung, else None.

    One rung is a mem-imm compare plus a short taken jump to the
    next test (or the body) plus an E9 transfer to the shared
    join: `cmp [D], C ; jcc NEXT ; jmp JOIN` with the jump
    landing exactly past the transfer. Only the mem-imm forms
    (83/81/80, widths 1/2/0) occur; reg-fed and relocated
    heads stay bytes. The num-tuple keeps the taken jump for
    the caller, which renders through or_rung_text.
    """
    if pos + 3 > len(insns):
        return None
    cmp, jcc, tr = insns[pos:pos + 3]
    if cmp.reloc or cmp.id != X86_INS_CMP \
            or (len(cmp.raw), cmp.raw[:2]) not in (
                (5, b"\x83\x3e"), (6, b"\x81\x3e"),
                (5, b"\x80\x3e")):
        return None
    if jcc.reloc or len(jcc.raw) != 2 \
            or (JCC_TAKEN_ID.get(jcc.id) if not _has_pfx(jcc.raw, b"\xf2") else None) is None \
            or jcc.branch_target is None:
        return None
    if tr.reloc or (tr.id != X86_INS_JMP or _has_pfx(tr.raw, b"\xf2")) or tr.raw[:1] != b"\xe9" \
            or len(tr.raw) != 3 or tr.branch_target is None:
        return None
    if jcc.branch_target != tr.end:
        return None
    width = 1 if cmp.raw[:2] == b"\x83\x3e" \
        else 2 if cmp.raw[:2] == b"\x81\x3e" else 0
    dest = int.from_bytes(cmp.raw[2:4], "little")
    value = cmp.raw[4] if width in (0, 1) \
        else int.from_bytes(cmp.raw[4:6], "little")
    nbytes = len(cmp.raw) + len(jcc.raw) + len(tr.raw)
    return (("mem", dest, value, True, width, jcc.mnemonic or "",
             tr.end, nbytes), tr.end, tr.branch_target)


def and_chain(insns: List[Insn], index: int
              ) -> Optional[Tuple[List[Tuple[str, int, int, bool, int,
                                             str, int, int]],
                                  int, int, int]]:
    """Disjuncts, body, join, and byte length for a far-body `and` chain.

    Item 4 statement catalog. One or more `cmp` plus
    taken-jump-to-NEXT rungs and one terminal `cmp` plus
    taken-jump-to-BODY, every test carrying its own E9
    transfer to the shared JOIN, with the body starting
    immediately past the terminal (probes AFAR/AFAR125 in
    probes/py/andfar_probe.py: TPC threads an `and` with a
    far body as taken-to-next per rung - the join stays past
    short range from every test, so each needs the transfer -
    and nested then-only ifs lower identically). Each disjunct
    keeps its num-style tuple; the caller renders every rung
    and the terminal through or_rung_text (taken-meaning) and
    validates the body like a numeric `or`. A lone terminal
    with no rung is not an `and` (a far then-only if owns
    that shape); a head veering to another join voids the
    whole chain.
    """
    heads: List[Tuple[Tuple[str, int, int, bool, int, str, int, int],
                        int, int]] = []
    pos = index
    join = -1
    nbytes = 0
    while pos < len(insns):
        got = _and_head(insns, pos)
        if got is None:
            break
        num, nxt, jn = got
        if join < 0:
            join = jn
        elif jn != join:
            return None
        heads.append(got)
        nbytes += num[7]
        pos += 3
    if len(heads) < 2:
        return None
    disjuncts = [num for num, _, _ in heads]
    for k, (_, nxt, _) in enumerate(heads):
        want = insns[index + 3 * (k + 1)].addr \
            if index + 3 * (k + 1) < len(insns) else -1
        if nxt != want:
            return None
    body = heads[-1][1]
    if join <= insns[index].addr:
        return None
    return disjuncts, body, join, nbytes


def word_zero_assign(insns: List[Insn], index: int
                     ) -> Optional[Tuple[int, int]]:
    """(dst offset, byte length) for `W := 0`, else None.

    Item 4 statement catalog. The shape is the instruction pair a
    zero assignment compiles to (probe ARTOP in
    probes/py/artop_probe.py: `W := 0` is exactly `xor ax, ax`
    plus `mov [dst], ax`, while the constant form `G := N` takes
    the C7 06 spelling word_const_assign matches):

        xor ax, ax ; mov [dst], ax

    Both words are absolute data addresses, so a relocated word
    never qualifies. The caller checks the destination kind and
    claims longer shapes first: a LongInt zero opens with this
    same pair (see long_arith_assign).
    """
    if index + 2 > len(insns):
        return None
    first, second = insns[index], insns[index + 1]
    if first.reloc or second.reloc:
        return None
    if (first.id != X86_INS_XOR or _has_pfx(first.raw, b"\xf0")) or first.raw != b"\x31\xc0":
        return None
    if second.id != X86_INS_MOV or second.raw[:1] != b"\xa3" \
            or len(second.raw) != 3:
        return None
    return int.from_bytes(second.raw[1:3], "little"), 5


def word_arith_assign(insns: List[Insn], index: int
                      ) -> Optional[Tuple[int, int, str, int, bool, int]]:
    """(dst, src, op, arg, is_imm, byte length) for `W := A +/- B/C`.

    Item 4 statement catalog. `op` is "+" or "-"; with `is_imm`
    `arg` is the unsigned constant, else the second variable
    offset. The shapes are what the probe pair ARTOP/ARTOP2 in
    probes/py/artop_probe.py emits per spelling:

        mov ax, [src] ; inc ax [; inc ax] ; mov [dst], ax      (+1/+2)
        mov ax, [src] ; dec ax [; dec ax] ; mov [dst], ax      (-1/-2)
        mov ax, [src] ; add ax, imm16 ; mov [dst], ax          (+C)
        mov ax, [src] ; sub ax, imm16 ; mov [dst], ax          (-C)
        mov ax, [src] ; add ax, [var] ; mov [dst], ax          (+B)
        mov ax, [src] ; sub ax, [var] ; mov [dst], ax          (-B)

    `W := A + 1` takes the inc form, so `Inc(W)` - the mem-form
    `inc word ptr [w]` - never matches, and add/sub immediates 1
    and 2 never match either (TPC always takes inc/dec there, so
    such bytes are not this shape). All words are absolute data
    addresses, so any relocated instruction rejects the shape.
    Whether a constant renders signed follows the destination
    kind, exactly as in word_const_assign. Constant operands are
    kind-free (probes ARTOP4: mixed dest/src with 1/2/200 stay
    pure), but a variable addend must share the source's kind:
    probes ARTOP3 show TPC widens a mixed word/integer pair to
    a 32-bit form, so the caller only accepts same-kind pairs
    and leaves mixed ones as bytes.
    """
    if index + 3 > len(insns):
        return None
    first = insns[index]
    if first.reloc or first.id != X86_INS_MOV \
            or first.raw[:1] != b"\xa1" or len(first.raw) != 3:
        return None
    middle = insns[index + 1:]
    if ((middle[0].id == X86_INS_INC and not _has_pfx(middle[0].raw, b"\xf0")) or (middle[0].id == X86_INS_DEC and not _has_pfx(middle[0].raw, b"\xf0"))) \
            and middle[0].raw in (b"\x40", b"\x48") \
            and not middle[0].reloc:
        repeat = 1
        if len(middle) > 1 and middle[1].raw == middle[0].raw \
                and middle[1].mnemonic == middle[0].mnemonic \
                and not middle[1].reloc:
            repeat = 2
        op = "+" if middle[0].raw == b"\x40" else "-"
        arg = repeat
        is_imm = True
        used = repeat
    elif ((middle[0].id == X86_INS_ADD or middle[0].id == X86_INS_SUB) and not _has_pfx(middle[0].raw, b"\xf0") and not middle[0].reloc) \
            and len(middle[0].raw) == 3 \
            and middle[0].raw[:1] in (b"\x05", b"\x2d"):
        op = "+" if middle[0].raw[:1] == b"\x05" else "-"
        arg = int.from_bytes(middle[0].raw[1:3], "little")
        if arg in (1, 2):
            return None
        is_imm = True
        used = 1
    elif ((middle[0].id == X86_INS_ADD or middle[0].id == X86_INS_SUB) and not _has_pfx(middle[0].raw, b"\xf0") and not middle[0].reloc) \
            and len(middle[0].raw) == 4 \
            and middle[0].raw[:1] in (b"\x03", b"\x2b"):
        op = "+" if middle[0].raw[:1] == b"\x03" else "-"
        # ModR/M form: the offset follows the modrm byte.
        arg = int.from_bytes(middle[0].raw[2:4], "little")
        is_imm = False
        used = 1
    else:
        return None
    if index + 1 + used >= len(insns):
        return None
    last = insns[index + 1 + used]
    if last.reloc or last.id != X86_INS_MOV or last.raw[:1] != b"\xa3" \
            or len(last.raw) != 3:
        return None
    src = int.from_bytes(first.raw[1:3], "little")
    dst = int.from_bytes(last.raw[1:3], "little")
    length = len(first.raw) + sum(len(ins.raw) for ins in middle[:used]) \
        + len(last.raw)
    return dst, src, op, arg, is_imm, length


def word_div_assign(insns: List[Insn], index: int
                    ) -> Optional[Tuple[int, int, int, int]]:
    """(dst, src, divisor, byte length) for `J := I div K`.

    Item 4 statement catalog. The shape is what probe DV1 in
    probes/py/arithchain_probe.py emits for an Integer
    divide by a constant (probes DV2/DV3/DV8/DV16 thread
    the same with their own immediates, DVNS
    off-destination):

        mov ax, [src] ; cwd ; mov cx, imm16 ; idiv cx ;
            mov [dst], ax                         (J := I div K)

    The cwd/idiv pair reads Integer only (probe DV0: a Word
    quotient never takes this form - see word_shr_div_assign),
    so the caller gates on the integer kind. Only the probed
    divisors {2, 3, 4, 8, 16} match: other divisors need
    threading probes first (TPC may strength-reduce some).
    All words are absolute data addresses, so any relocated
    instruction rejects the shape.
    """
    if index + 5 > len(insns):
        return None
    first = insns[index]
    if first.reloc or first.id != X86_INS_MOV \
            or first.raw[:1] != b"\xa1" or len(first.raw) != 3:
        return None
    wide = insns[index + 1]
    if wide.reloc or wide.raw != b"\x99" or len(wide.raw) != 1 \
            or wide.mnemonic not in ("cwd", "cdq"):
        return None
    denom = insns[index + 2]
    if denom.reloc or denom.id != X86_INS_MOV \
            or denom.raw[:1] != b"\xb9" or len(denom.raw) != 3:
        return None
    divisor = int.from_bytes(denom.raw[1:3], "little")
    if divisor not in (2, 3, 4, 8, 16):
        return None
    quo = insns[index + 3]
    if quo.reloc or quo.id != X86_INS_IDIV or quo.raw != b"\xf7\xf9":
        return None
    last = insns[index + 4]
    if last.reloc or last.id != X86_INS_MOV or last.raw[:1] != b"\xa3" \
            or len(last.raw) != 3:
        return None
    src = int.from_bytes(first.raw[1:3], "little")
    dst = int.from_bytes(last.raw[1:3], "little")
    length = sum(len(ins.raw) for ins in insns[index:index + 5])
    return dst, src, divisor, length


def word_mod_assign(insns: List[Insn], index: int
                    ) -> Optional[Tuple[int, int, int, int]]:
    """(dst, src, divisor, byte length) for `I := I mod 4`.

    Item 4 statement catalog. The shape is the idiv threading
    plus `xchg ax, dx` moving the remainder into ax for the
    store (probe MOD4 in probes/py/arithchain_probe.py):

        mov ax, [src] ; cwd ; mov cx, 4 ; idiv cx ;
            xchg ax, dx ; mov [dst], ax        (I := I mod 4)

    Only the probed divisor 4 and self destinations convert;
    anything else (other divisors, other destinations, any
    relocated word) stays bytes. The caller gates on the
    integer kind like word_div_assign.
    """
    if index + 6 > len(insns):
        return None
    first, widen, setup, divide, swap, store = insns[index:index + 6]
    if first.reloc or first.id != X86_INS_MOV \
            or first.raw[:1] != b"\xa1" or len(first.raw) != 3:
        return None
    if widen.reloc or widen.raw != b"\x99":
        return None
    if setup.reloc or setup.id != X86_INS_MOV \
            or setup.raw[:1] != b"\xb9" or len(setup.raw) != 3:
        return None
    if int.from_bytes(setup.raw[1:3], "little") != 4:
        return None
    if divide.reloc or divide.id != X86_INS_IDIV \
            or divide.raw != b"\xf7\xf9":
        return None
    if swap.reloc or swap.raw != b"\x92":
        return None
    if store.reloc or store.id != X86_INS_MOV \
            or store.raw[:1] != b"\xa3" or len(store.raw) != 3:
        return None
    src = int.from_bytes(first.raw[1:3], "little")
    dst = int.from_bytes(store.raw[1:3], "little")
    if dst != src:
        return None
    length = sum(len(ins.raw) for ins in insns[index:index + 6])
    return dst, src, 4, length


def word_shr_div_assign(insns: List[Insn], index: int
                        ) -> Optional[Tuple[int, int, int, int]]:
    """(dst, src, divisor, byte length) for `V := W div K`.

    Item 4 statement catalog. The shape is what a Word divide
    by a power-of-two constant compiles to (probes
    SHR2/SHR4/SHR8/SHR16/SHRNS in
    probes/py/arithchain_probe.py): counts 1-2 repeat `shr
    ax, 1`, counts 3-4 take `mov cl, N` plus `shr ax, cl`
    (the same threshold as `shl`, probes SH1/SH4/SH8/SH16):

        mov ax, [s] ; shr ax, 1 [; shr ax, 1] ; mov [d], ax
        mov ax, [s] ; mov cl, N ; shr ax, cl ; mov [d], ax

    The divisor is 2**count. Destinations may differ from the
    source (probe SHRNS); any relocated word declines. The
    caller gates both endpoints on the Word kind - Integer
    dividends take idiv (see word_div_assign).
    """
    if index + 3 > len(insns):
        return None
    first = insns[index]
    if first.reloc or first.id != X86_INS_MOV \
            or first.raw[:1] != b"\xa1" or len(first.raw) != 3:
        return None
    pos = index + 1
    count = 0
    while pos < len(insns) and count < 2:
        shr = insns[pos]
        if shr.reloc or shr.raw != b"\xd1\xe8":
            break
        count += 1
        pos += 1
    if count == 0:
        if pos + 1 >= len(insns):
            return None
        setup, shr = insns[pos], insns[pos + 1]
        if setup.reloc or setup.raw[:1] != b"\xb1" \
                or len(setup.raw) != 2:
            return None
        if shr.reloc or shr.raw != b"\xd3\xe8":
            return None
        count = setup.raw[1]
        if count not in (3, 4):
            return None
        pos += 2
    if pos >= len(insns):
        return None
    store = insns[pos]
    if store.reloc or store.id != X86_INS_MOV \
            or store.raw[:1] != b"\xa3" or len(store.raw) != 3:
        return None
    src = int.from_bytes(first.raw[1:3], "little")
    dst = int.from_bytes(store.raw[1:3], "little")
    length = sum(len(ins.raw) for ins in insns[index:pos + 1])
    return dst, src, 1 << count, length


def long_arith_assign(insns: List[Insn], index: int
                      ) -> Optional[Tuple[int, int, str, Optional[int], bool,
                                          Optional[str], int]]:
    """(lo, src, op, arg, is_imm, sext, byte length) for LongInt stores.

    Item 4 statement catalog. `op` is "=", "+", or "-": with "="
    the shape is a LongInt zero and `arg`/`sext` are None; with a
    constant `is_imm` holds and `arg` is the unsigned value; with
    a variable addend `is_imm` is clear, `src` is its offset, and
    `sext` names the extension the shape used ("word" for
    `xor dx, dx`, "integer" for `cwd`). The shapes are what the
    probe pair ARTOP/ARTOP2 in probes/py/artop_probe.py emits
    (loads and stores name the same pair throughout, which all
    observed sites satisfy):

        xor ax, ax ; mov [lo], ax ; mov [lo+2], ax        (L := 0)
        mov ax, [lo] ; mov dx, [lo+2] ; add ax, imm16 ;
            adc dx, 0 ; mov [lo], ax ; mov [lo+2], dx     (L := L + C)
        mov ax, [lo] ; mov dx, [lo+2] ; sub ax, imm16 ;
            sbb dx, 0 ; mov [lo], ax ; mov [lo+2], dx     (L := L - C)
        mov ax, [v] ; xor dx, dx | cwd ; add ax, [lo] ;
            adc dx, [lo+2] ; mov [lo], ax ; mov [lo+2], dx (L := L + V)

    All words are absolute data addresses, so any relocated
    instruction rejects the shape. The caller checks the longint
    destination (and the addend kind against `sext`), and claims
    this before the word shapes sharing its opening pair.
    """
    if index + 1 > len(insns):
        return None
    first = insns[index]
    if first.reloc:
        return None
    if (first.id == X86_INS_XOR and not _has_pfx(first.raw, b"\xf0")) and first.raw == b"\x31\xc0":
        if index + 3 > len(insns):
            return None
        second, third = insns[index + 1], insns[index + 2]
        if second.reloc or third.reloc:
            return None
        if second.id == X86_INS_MOV and second.raw[:1] == b"\xa3" \
                and len(second.raw) == 3 \
                and third.id == X86_INS_MOV and third.raw[:1] == b"\xa3" \
                and len(third.raw) == 3:
            lo = int.from_bytes(second.raw[1:3], "little")
            hi = int.from_bytes(third.raw[1:3], "little")
            if hi == lo + 2:
                return lo, lo, "=", None, True, None, 8
        return None
    if index + 6 > len(insns):
        return None
    window = insns[index:index + 6]
    if any(ins.reloc for ins in window):
        return None
    load0, load1, op_ins, carry, slo, shi = window
    if load0.id != X86_INS_MOV or load0.raw[:1] != b"\xa1" \
            or len(load0.raw) != 3:
        return None
    if load1.id == X86_INS_MOV and load1.raw[:1] == b"\x8b" \
            and len(load1.raw) == 4:
        # Constant forms: the load pair is the stored pair.
        lo = int.from_bytes(load0.raw[1:3], "little")
        lob = lo.to_bytes(2, "little")
        hib = (lo + 2).to_bytes(2, "little")
        if load1.raw != b"\x8b\x16" + hib:
            return None
        if op_ins.id == X86_INS_ADD and op_ins.raw[:1] == b"\x05" \
                and len(op_ins.raw) == 3 and carry.raw == b"\x83\xd2\x00":
            op, arg = "+", int.from_bytes(op_ins.raw[1:3], "little")
        elif (op_ins.id == X86_INS_SUB and not _has_pfx(op_ins.raw, b"\xf0")) and op_ins.raw[:1] == b"\x2d" \
                and len(op_ins.raw) == 3 and carry.raw == b"\x83\xda\x00":
            op, arg = "-", int.from_bytes(op_ins.raw[1:3], "little")
        else:
            return None
        if slo.id != X86_INS_MOV or slo.raw != b"\xa3" + lob:
            return None
        if shi.id != X86_INS_MOV or shi.raw != b"\x89\x16" + hib:
            return None
        return lo, lo, op, arg, True, None, \
            sum(len(ins.raw) for ins in window)
    if load1.raw == b"\x31\xd2":
        sext = "word"
    elif load1.raw == b"\x99":
        sext = "integer"
    else:
        return None
    var = int.from_bytes(load0.raw[1:3], "little")
    if op_ins.id != X86_INS_ADD or op_ins.raw[:1] != b"\x03" \
            or len(op_ins.raw) != 4:
        return None
    # ModR/M form: the offset follows the modrm byte.
    lo = int.from_bytes(op_ins.raw[2:4], "little")
    lob = lo.to_bytes(2, "little")
    hib = (lo + 2).to_bytes(2, "little")
    if carry.id != X86_INS_ADC or carry.raw != b"\x13\x16" + hib:
        return None
    if slo.id != X86_INS_MOV or slo.raw != b"\xa3" + lob:
        return None
    if shi.id != X86_INS_MOV or shi.raw != b"\x89\x16" + hib:
        return None
    return lo, var, "+", None, False, sext, \
        sum(len(ins.raw) for ins in window)


def expr_store_assign(insns: List[Insn], index: int) -> Optional[Tuple]:
    """(dst, first, ops, byte length) for a word expression store, else None.

    Item 4 statement catalog. `first` is ("imm", value) or ("var",
    offset); `ops` is a tuple of ("mul", offset) / ("shl2", None) /
    ("shl", count) / ("add", imm) / ("sub", imm) / ("addv",
    offset) / ("subv", offset), with ("add", 1) / ("add", 2)
    also matching one/two `inc ax` and ("sub", 1) / ("sub", 2)
    one/two `dec ax`.
    The shapes are what TPC emits per source spelling
    (probes EXPR/EXPR2 in probes/py/expr_probe.py and
    expr2_probe.py):

        mov ax, imm16 ; mul [v] ; add [w] ; mov [d], ax
            (D := C * V + W - C rides only on mul)
        mov ax, [s] ; add [u] ; add [v] ; sub imm ; mov [d], ax
            (D := S + U + V - C, any mix of the ops repeating)
        mov ax, [s] ; shl ax, 1 ; add [w] ; sub imm ;
            mov [d], ax                       (D := S * 2 + W - C)
        mov ax, [s] ; mul [v] ; mov [d], ax   (A * B)
        mov ax, [s] ; shl ax, 1 ; mov [d], ax (A * 2)
        mov ax, [s] ; mov cl, N ; shl ax, cl ; ... ; mov [d], ax
            (D := S * 2**N + ..., N in {3, 4}; probes SH8/SH16
            in probes/py/arithchain_probe.py - counts 1-2
            repeat `shl ax, 1` instead, probes SH1/SH4)

    TPC reorders a leading constant onto the variable (`C + A`
    compiles to the variable-first form, probe EXPR), so an imm
    first term followed by anything but `mul` declines: those
    bytes never come from TPC. All operands are absolute data
    addresses, so any relocated instruction declines. The caller
    checks the kinds (same-kind operands only: a mixed
    word/integer chain widens to 32 bits, probes ARTOP3/EXPR2)
    and renders the source spelling back. The one-op forms share
    their opening pair with the shorter word shapes, so the
    caller claims this where they do not.
    """
    if index + 2 > len(insns):
        return None
    first = insns[index]
    if first.reloc or first.id != X86_INS_MOV:
        return None
    if first.raw[:1] == b"\xb8" and len(first.raw) == 3:
        start: Tuple[str, Optional[int]] = (
            "imm", int.from_bytes(first.raw[1:3], "little"))
    elif first.raw[:1] == b"\xa1" and len(first.raw) == 3:
        start = ("var", int.from_bytes(first.raw[1:3], "little"))
    else:
        return None
    ops: List[Tuple[str, Optional[int]]] = []
    pos = index + 1
    while pos < len(insns) and len(ops) <= 8:
        ins = insns[pos]
        if ins.reloc:
            return None
        raw = ins.raw
        if raw[:1] == b"\xa3":
            if len(raw) != 3 or not ops:
                return None
            if start[0] == "imm" and ops[0][0] != "mul":
                return None
            return (int.from_bytes(raw[1:3], "little"), start, tuple(ops),
                    ins.end - first.addr)
        if raw[:1] == b"\x05" and len(raw) == 3:
            ops.append(("add", int.from_bytes(raw[1:3], "little")))
        elif raw[:1] == b"\x2d" and len(raw) == 3:
            ops.append(("sub", int.from_bytes(raw[1:3], "little")))
        elif raw[:2] == b"\x03\x06" and len(raw) == 4:
            ops.append(("addv", int.from_bytes(raw[2:4], "little")))
        elif raw[:2] == b"\x2b\x06" and len(raw) == 4:
            ops.append(("subv", int.from_bytes(raw[2:4], "little")))
        elif raw[:2] == b"\xd1\xe0" and len(raw) == 2:
            ops.append(("shl2", None))
        elif raw[:1] == b"\xb1" and len(raw) == 2:
            # `mov cl, N ; shl ax, cl` (probes SH8/SH16):
            # counts 1-2 repeat `shl ax, 1` and never take
            # this form.
            if pos + 1 >= len(insns):
                return None
            shl = insns[pos + 1]
            if shl.reloc or shl.raw != b"\xd3\xe0":
                return None
            count = raw[1]
            if count not in (3, 4):
                return None
            ops.append(("shl", count))
            pos += 1
        elif raw[:2] == b"\xf7\x26" and len(raw) == 4:
            ops.append(("mul", int.from_bytes(raw[2:4], "little")))
        elif raw in (b"\x40", b"\x48") and len(raw) == 1:
            op, one = ("add", 1) if raw == b"\x40" else ("sub", 1)
            if ops and ops[-1] == (op, one):
                ops[-1] = (op, 2)
            elif ops and ops[-1] == (op, 2):
                return None
            else:
                ops.append((op, one))
        else:
            return None
        pos += 1
    return None


def long_random_assign(insns: List[Insn], index: int,
                       helpers: Dict[int, HelperShape]
                       ) -> Optional[Tuple]:
    """(dst offset, limit offset, callee, byte length) for `I := I + Random(G * 2)`.

    Item 4 statement catalog. One TPC right-first long
    combine over shared parts: a stashed call on a doubled
    variable limit, a bare widened Integer side,
    `add`/`adc`, low-only store (probe MONFREE in
    probes/py/monfree_probe.py banks it byte-exact
    cast-free - TPC widens the mixed Integer/Word pair to
    32-bit, probe ARTOP3; probe SIGRAND in
    probes/py/sigrand_probe.py proves the slot
    signature-wide across far and near user callees).

    `callee` names the call transfer (see _stashed_random);
    the caller renders only the helper callee and declines
    the rest with cause. The caller checks both offsets
    name Integer globals. All data words are absolute, so
    any relocated setup instruction rejects the shape; only
    a far call itself carries a reloc.
    """
    rpart = _stashed_random(insns, index, helpers)
    if rpart is None:
        return None
    _, lim, doublings, callee, rlen = rpart
    if rpart[0] != "mem" or doublings != 1:
        return None
    pos = index
    total = len(insns)
    seen = 0
    while pos < total and seen < rlen:
        seen += len(insns[pos].raw)
        pos += 1
    if seen != rlen:
        return None
    mpart = _widened_minteger(insns, pos)
    if mpart is None or mpart[1] != "":
        return None
    mem, _, _, mlen = mpart
    seen = 0
    while pos < total and seen < mlen:
        seen += len(insns[pos].raw)
        pos += 1
    if seen != mlen:
        return None
    for raw, want in ((b"\x03\xc1", X86_INS_ADD), (b"\x13\xd3", X86_INS_ADC)):
        if pos >= total or insns[pos].reloc \
                or insns[pos].id != want \
                or insns[pos].raw != raw:
            return None
        pos += 1
    if pos >= total or insns[pos].reloc \
            or insns[pos].id != X86_INS_MOV \
            or len(insns[pos].raw) != 3 \
            or insns[pos].raw[:1] != b"\xa3":
        return None
    dst = int.from_bytes(insns[pos].raw[1:3], "little")
    if mem != dst:
        return None
    pos += 1
    return dst, lim, callee, \
        sum(len(ins.raw) for ins in insns[index:pos])

def _widened_minteger(insns: List[Insn], index: int
                      ) -> Optional[Tuple[int, str, int, int]]:
    """(mem, op, const, byte length) for a widened Integer operand.

    Item 4 long-expression parts catalog, shared by the
    Random-bearing long stores (probes LONGASG/MONFREE in
    probes/py/longasg_probe.py, probes/py/monfree_probe.py):
    `mov ax, [J]`, an optional `sub`/`add ax, imm16`, then
    `cwd` - an Integer (minus/plus a constant) widened late
    to dx:ax for a mixed 32-bit combine (probe ARTOP3).
    `op` is "", "+" or "-" (`const` 0 when absent). Every
    instruction is absolute, so any reloc rejects.
    """
    if index + 2 > len(insns):
        return None
    first = insns[index]
    if first.reloc or first.id != X86_INS_MOV \
            or len(first.raw) != 3 or first.raw[:1] != b"\xa1":
        return None
    op = ""
    const = 0
    pos = index + 1
    if pos < len(insns) and not insns[pos].reloc \
            and insns[pos].id in (X86_INS_SUB, X86_INS_ADD) \
            and len(insns[pos].raw) == 3 \
            and insns[pos].raw[:1] in (b"\x2d", b"\x05"):
        op = "-" if insns[pos].raw[:1] == b"\x2d" else "+"
        const = int.from_bytes(insns[pos].raw[1:3], "little")
        pos += 1
    if pos >= len(insns) or insns[pos].reloc \
            or insns[pos].id != X86_INS_CDQ \
            or insns[pos].raw != b"\x99":
        return None
    pos += 1
    return int.from_bytes(first.raw[1:3], "little"), op, const, \
        sum(len(ins.raw) for ins in insns[index:pos])


def _widened_byteprod(insns: List[Insn], index: int
                      ) -> Optional[Tuple[int, int, int]]:
    """(byte off, factor, byte length) for a widened byte product.

    Item 4 long-expression parts catalog, shared by the
    Random-bearing long stores (probe MONFREE in
    probes/py/monfree_probe.py): `mov al, [B] ; cbw ;
    mov si, ax`, one or two `shl ax, 1`, an optional
    `add ax, si`, then `cwd` - `factor * ShortInt(B)` (2,
    3, 4, or 5 from the shift/add pattern, like the dxshl
    Write values) widened late to dx:ax. Every instruction
    is absolute, so any reloc rejects.
    """
    if index + 3 > len(insns):
        return None
    first = insns[index]
    if first.reloc or first.id != X86_INS_MOV \
            or len(first.raw) != 3 or first.raw[:1] != b"\xa0":
        return None
    second, third = insns[index + 1], insns[index + 2]
    if second.reloc or second.id != X86_INS_CWDE \
            or second.raw != b"\x98":
        return None
    if third.reloc or third.id != X86_INS_MOV \
            or third.raw != b"\x8b\xf0":
        return None
    pos = index + 3
    shifts = 0
    while pos < len(insns) and shifts < 2 \
            and not insns[pos].reloc \
            and insns[pos].id == X86_INS_SHL \
            and insns[pos].raw == b"\xd1\xe0":
        shifts += 1
        pos += 1
    if shifts == 0:
        return None
    factor = 1 << shifts
    if pos < len(insns) and not insns[pos].reloc \
            and insns[pos].id == X86_INS_ADD \
            and insns[pos].raw == b"\x01\xf0":
        factor += 1
        pos += 1
    if pos >= len(insns) or insns[pos].reloc \
            or insns[pos].id != X86_INS_CDQ \
            or insns[pos].raw != b"\x99":
        return None
    pos += 1
    return int.from_bytes(first.raw[1:3], "little"), factor, \
        sum(len(ins.raw) for ins in insns[index:pos])


def _stashed_random(insns: List[Insn], index: int,
                    helpers: Dict[int, HelperShape]
                    ) -> Optional[Tuple[str, int, int, Tuple, int]]:
    """(kind, value, doublings, callee, byte length) for a stashed call.

    Item 4 long-expression parts catalog, shared by the
    Random-bearing long stores and Write values: a constant
    limit (`mov ax, L`) or a variable one (`mov ax, [V]`
    with at most one doubling `shl ax, 1`, rendering
    `V * 2`), or a pushed variable (`push word ptr [V]`,
    probe SIGCALL2 in probes/py/sigcall2_probe.py - no
    doubling follows a self-pushed limit), pushed and
    called, the Word result
    zero-extended (`xor dx, dx`) and stashed
    (`mov cx, ax ; mov bx, dx`) for a 32-bit combine.

    The call transfer is signature-wide (probe SIGRAND in
    probes/py/sigrand_probe.py: user far and near
    `function (Word): Word` callees lower the identical
    surroundings; only the transfer differs): `callee` is
    ("helper", name) for a fingerprinted far helper,
    ("far", segment, offset) for any other far target,
    ("manual", target) for `push cs` plus a near call,
    ("near", target) for a bare near call. Callers render
    only callees they can name and decline the rest with
    cause (unit/near callees need signature recovery).
    Every setup instruction is absolute, so any reloc
    there rejects (only a far call itself carries one).
    """
    got = _random_head(insns, index, helpers)
    if got is None:
        return None
    kind, value, doublings, computed, addend, callee, head_len = got
    if addend or computed or kind not in ("imm", "mem", "varpush"):
        return None
    pos = index
    seen = 0
    while seen < head_len:
        seen += len(insns[pos].raw)
        pos += 1
    if seen != head_len:
        return None
    total = len(insns)
    for raw in (b"\x31\xd2", b"\x8b\xc8", b"\x8b\xda"):
        if pos >= total:
            return None
        want = X86_INS_XOR if raw == b"\x31\xd2" else X86_INS_MOV
        if insns[pos].reloc or insns[pos].id != want \
                or insns[pos].raw != raw:
            return None
        pos += 1
    return kind, value, doublings, callee, \
        sum(len(ins.raw) for ins in insns[index:pos])


def long_sub_random_assign(insns: List[Insn], index: int,
                           helpers: Dict[int, HelperShape]
                           ) -> Optional[Tuple]:
    """(dst, m_op, m_mem, m_const, r_kind, r_val, r_shl, r_callee, byteoff, factor, length) for long minus-Random-minus-byteprod stores.

    Item 4 statement catalog. One TPC right-first long
    combine over shared parts: a widened byte product
    pushed across the call, a stashed Random, a widened
    Integer side, `add`/`adc` combine, pop, `sub`/`sbb`,
    low-only store (probe MONFREE in
    probes/py/monfree_probe.py banks the
    `I - 250 + Random(50) - 5 * ShortInt(B)` member
    byte-exact - TPC widens each mixed pair to 32-bit,
    probe ARTOP3):

        <byteprod> ; push dx ; push ax ;
        <random> ; <minteger> ;
        add ax, cx ; adc dx, bx ;
        pop cx ; pop bx ; sub ax, cx ; sbb dx, bx ;
        mov [dst], ax

    `m_op` is "", "+" or "-" (see _widened_minteger);
    `r_kind` is "imm" or "mem" with `r_shl` doublings (see
    _stashed_random); `factor` is the byte-side multiplier
    (see _widened_byteprod); `r_callee` names the call
    transfer (see _stashed_random). The caller renders only
    the helper callee and declines the rest with cause;
    it checks the destination and M side name Integers and
    the byte names a Byte; constants render signed like
    every Integer immediate.
    """
    apart = _widened_byteprod(insns, index)
    if apart is None:
        return None
    byteoff, factor, alen = apart
    pos = index
    total = len(insns)

    def skip(byte_length: int) -> bool:
        """Advance `pos` past `byte_length` bytes, else False."""
        nonlocal pos
        total_seen = 0
        while pos < total and total_seen < byte_length:
            total_seen += len(insns[pos].raw)
            pos += 1
        return total_seen == byte_length

    def expect(want: int, raw: bytes) -> bool:
        ins = insns[pos]
        return not ins.reloc and ins.id == want \
            and ins.raw == raw

    if not skip(alen):
        return None
    for raw in (b"\x52", b"\x50"):
        if pos >= total or not expect(X86_INS_PUSH, raw):
            return None
        pos += 1
    rpart = _stashed_random(insns, pos, helpers)
    if rpart is None:
        return None
    r_kind, r_val, r_shl, r_callee, rlen = rpart
    if not skip(rlen):
        return None
    mpart = _widened_minteger(insns, pos)
    if mpart is None:
        return None
    m_mem, m_op, m_const, mlen = mpart
    if not skip(mlen):
        return None
    for raw, want in ((b"\x03\xc1", X86_INS_ADD), (b"\x13\xd3", X86_INS_ADC),
                      (b"\x59", X86_INS_POP), (b"\x5b", X86_INS_POP),
                      (b"\x2b\xc1", X86_INS_SUB), (b"\x1b\xd3", X86_INS_SBB)):
        if pos >= total or not expect(want, raw):
            return None
        pos += 1
    if pos >= total or insns[pos].reloc \
            or insns[pos].id != X86_INS_MOV \
            or len(insns[pos].raw) != 3 \
            or insns[pos].raw[:1] != b"\xa3":
        return None
    dst = int.from_bytes(insns[pos].raw[1:3], "little")
    pos += 1
    return dst, m_op, m_mem, m_const, r_kind, r_val, r_shl, \
        r_callee, byteoff, factor, \
        sum(len(ins.raw) for ins in insns[index:pos])


def long_sub_call_assign(insns: List[Insn], index: int,
                           helpers: Dict[int, HelperShape]
                           ) -> Optional[Tuple]:
    """(dst offset, limit kind, limit value, callee, byte length) for `L := L - F(N)`.

    Item 4 statement catalog. One TPC right-first long
    combine over shared parts: a stashed call (constant or
    pushed-variable limit - probes SIGCALL/SIGCALL2 in
    probes/py/sigcall_probe.py,
    probes/py/sigcall2_probe.py), a LongInt pair load,
    `sub`/`sbb`, pair store:

        <random> ; mov ax, [L] ; mov dx, [L+2] ;
        sub ax, cx ; sbb dx, bx ;
        mov [L], ax ; mov [L+2], dx

    `lim_kind` is "imm" or "varpush" (doubled-variable
    limits combine only in the randsub Write values, and
    the sub-minus form with them is unprobed); `callee`
    names the call transfer (see _stashed_random). The
    load and store name the same pair. The caller renders
    helper callees as `Random` and recovered unit functions
    by name, declining the rest with cause; it checks the
    pair names a LongInt and a variable limit names a
    word-or-Integer global.
    """
    rpart = _stashed_random(insns, index, helpers)
    if rpart is None:
        return None
    kind, value, doublings, callee, rlen = rpart
    if kind not in ("imm", "varpush") or doublings != 0:
        return None
    pos = index
    total = len(insns)

    def skip(byte_length: int) -> bool:
        nonlocal pos
        seen = 0
        while pos < total and seen < byte_length:
            seen += len(insns[pos].raw)
            pos += 1
        return seen == byte_length

    def expect(want: int, raw: bytes) -> bool:
        ins = insns[pos]
        return not ins.reloc and ins.id == want \
            and ins.raw == raw

    if not skip(rlen):
        return None
    if pos + 1 >= total:
        return None
    load_lo, load_hi = insns[pos], insns[pos + 1]
    if load_lo.reloc or load_lo.id != X86_INS_MOV \
            or len(load_lo.raw) != 3 \
            or load_lo.raw[:1] != b"\xa1":
        return None
    if load_hi.reloc or load_hi.id != X86_INS_MOV \
            or len(load_hi.raw) != 4 \
            or load_hi.raw[:2] != b"\x8b\x16":
        return None
    dst = int.from_bytes(load_lo.raw[1:3], "little")
    if int.from_bytes(load_hi.raw[2:4], "little") != dst + 2:
        return None
    pos += 2
    for raw, want in ((b"\x2b\xc1", X86_INS_SUB), (b"\x1b\xd3", X86_INS_SBB)):
        if pos >= total or not expect(want, raw):
            return None
        pos += 1
    if pos + 1 >= total:
        return None
    store_lo, store_hi = insns[pos], insns[pos + 1]
    if store_lo.reloc or store_lo.id != X86_INS_MOV \
            or len(store_lo.raw) != 3 \
            or store_lo.raw != b"\xa3" + dst.to_bytes(2, "little"):
        return None
    if store_hi.reloc or store_hi.id != X86_INS_MOV \
            or len(store_hi.raw) != 4 \
            or store_hi.raw != b"\x89\x16" + (dst + 2).to_bytes(
                2, "little"):
        return None
    pos += 2
    return dst, kind, value, callee, \
        sum(len(ins.raw) for ins in insns[index:pos])


def _long_wordside_leaf(insns: List[Insn], index: int
                        ) -> Optional[Tuple[int, int]]:
    """(mem, byte length) for a zero-widened Word operand.

    Item 4 long-expression parts catalog (probe LONGEXPR L07
    in probes/py/longexpr_probe.py): `mov ax, [W] ;
    xor dx, dx` - an unsigned side widened for a 32-bit
    combine. Any reloc rejects.
    """
    if index + 2 > len(insns):
        return None
    first, second = insns[index], insns[index + 1]
    if first.reloc or first.id != X86_INS_MOV \
            or len(first.raw) != 3 or first.raw[:1] != b"\xa1":
        return None
    if second.reloc or (second.id != X86_INS_XOR or _has_pfx(second.raw, b"\xf0")) \
            or second.raw != b"\x31\xd2":
        return None
    return int.from_bytes(first.raw[1:3], "little"), \
        len(first.raw) + len(second.raw)


def _long_constside_leaf(insns: List[Insn], index: int
                         ) -> Optional[Tuple[int, int]]:
    """(const uint16, byte length) for a widened constant operand.

    Item 4 long-expression parts catalog (probes LONGEXPR
    L05/L17 in probes/py/longexpr_probe.py): `mov ax, C` plus
    `xor dx, dx` for non-negative C or `mov dx, 0xFFFF` for
    negative C. A widening that disagrees with the
    constant's sign declines. Any reloc rejects.
    """
    if index + 2 > len(insns):
        return None
    first, second = insns[index], insns[index + 1]
    if first.reloc or first.id != X86_INS_MOV \
            or len(first.raw) != 3 or first.raw[:1] != b"\xb8":
        return None
    value = int.from_bytes(first.raw[1:3], "little")
    if second.reloc:
        return None
    if value < 0x8000:
        if (second.id != X86_INS_XOR or _has_pfx(second.raw, b"\xf0")) or second.raw != b"\x31\xd2":
            return None
    elif second.id != X86_INS_MOV or second.raw != b"\xba\xff\xff":
        return None
    return value, len(first.raw) + len(second.raw)


def _long_byteprod_leaf(insns: List[Insn], index: int
                        ) -> Optional[Tuple[int, int, bool, int]]:
    """(byte off, factor, signed, byte length) for a shift product.

    Item 4 long-expression parts catalog (probes LONGEXPR
    L01/L04/L15/L16 in probes/py/longexpr_probe.py):
    `mov al, [B]`, `cbw` (signed) or `xor ah, ah`
    (unsigned), an optional `mov si, ax`, one or two
    `shl ax, 1`, an optional `add ax, si`, then `cwd` -
    factor 2, 3, 4, or 5. The si move rides with the add
    (factors 3 and 5); a lone si move or a lone add
    declines. Any reloc rejects.
    """
    total = len(insns)
    if index + 3 > total:
        return None
    first = insns[index]
    if first.reloc or first.id != X86_INS_MOV \
            or len(first.raw) != 3 or first.raw[:1] != b"\xa0":
        return None
    second = insns[index + 1]
    if second.reloc:
        return None
    if second.id == X86_INS_CWDE and second.raw == b"\x98":
        signed = True
    elif (second.id == X86_INS_XOR and not _has_pfx(second.raw, b"\xf0")) and second.raw == b"\x30\xe4":
        signed = False
    else:
        return None
    pos = index + 2
    has_si = pos < total and not insns[pos].reloc \
        and insns[pos].id == X86_INS_MOV \
        and insns[pos].raw == b"\x8b\xf0"
    if has_si:
        pos += 1
    shifts = 0
    while pos < total and shifts < 2 and not insns[pos].reloc \
            and insns[pos].id == X86_INS_SHL \
            and insns[pos].raw == b"\xd1\xe0":
        shifts += 1
        pos += 1
    if shifts == 0:
        return None
    has_add = pos < total and not insns[pos].reloc \
        and insns[pos].id == X86_INS_ADD \
        and insns[pos].raw == b"\x01\xf0"
    if has_add:
        pos += 1
    if has_si != has_add:
        return None
    if pos >= total or insns[pos].reloc \
            or insns[pos].id != X86_INS_CDQ \
            or insns[pos].raw != b"\x99":
        return None
    pos += 1
    factor = (1 << shifts) + (1 if has_add else 0)
    return int.from_bytes(first.raw[1:3], "little"), factor, signed, \
        sum(len(ins.raw) for ins in insns[index:pos])


def _long_random_leaf(insns: List[Insn], index: int,
                      helpers: Dict[int, HelperShape]
                      ) -> Optional[Tuple[str, int, int, int, int, int]]:
    """(kind, value, doublings, computed, addend, byte length) for Random.

    Item 4 long-expression parts catalog: the shared
    _random_head (constant, variable, or self-pushed limit)
    with a helper callee, then `xor dx, dx`. Unscaled
    constants, at-most-once-doubled variables, and undoubled
    self-pushed limits (probes LONGEXPR L01/L06, MONFREE,
    SIGRAND, SIGCALL2); one decoration at most: a computed
    `Random(V + C)` limit (probe LONGEXPR L25; TPC folds
    constant limits, and pushed limits take no add), or a
    parenthesized 16-bit `(Random(N) + C)` group (probe
    LONGEXPR L26; unparenthesized chains carry addends
    32-bit, probes LONGEXPR L02/L03). Any relocated setup
    rejects; the call itself carries the transfer reloc.
    """
    got = _random_head(insns, index, helpers)
    if got is None:
        return None
    kind, value, doublings, computed, addend, callee, head_len = got
    if callee != ("helper", "random_limit"):
        return None
    if sum(1 for part in (doublings, computed, addend) if part) > 1:
        return None
    if kind == "imm":
        if doublings != 0 or computed:
            return None
    elif kind == "mem":
        if doublings not in (0, 1):
            return None
    elif kind == "varpush":
        if doublings != 0 or computed:
            return None
    else:
        return None
    pos = index
    seen = 0
    total = len(insns)
    while pos < total and seen < head_len:
        seen += len(insns[pos].raw)
        pos += 1
    if seen != head_len or pos >= total:
        return None
    widen = insns[pos]
    if widen.reloc or (widen.id != X86_INS_XOR or _has_pfx(widen.raw, b"\xf0")) \
            or widen.raw != b"\x31\xd2":
        return None
    pos += 1
    return kind, value, doublings, computed, addend, \
        sum(len(ins.raw) for ins in insns[index:pos])


def _long_fold_side(insns: List[Insn], index: int
                    ) -> Optional[Tuple[str, int]]:
    """(op, mem offset) for a 16-bit fold after a call, else None.

    TPC evaluates a 16-bit `call +/- mem` group before the
    late widening (probes LONGEXPR L19/L21/L27): `add/sub
    ax, [mem]` with no reloc. Immediate folds are unprobed
    and decline.
    """
    if index >= len(insns):
        return None
    fold = insns[index]
    if fold.reloc or len(fold.raw) != 4:
        return None
    if fold.raw[:1] == b"\x03":
        op = "+"
    elif fold.raw[:1] == b"\x2b":
        op = "-"
    else:
        return None
    if fold.raw[1:2] != b"\x06":
        return None
    return op, int.from_bytes(fold.raw[2:4], "little")


def _long_paramside_leaf(insns: List[Insn], index: int
                         ) -> Optional[Tuple[int, str, int, int]]:
    """(disp, op, const, byte length) for a widened param side.

    The _widened_minteger shape over a value parameter
    (retired random_long_combine minuend, game 13ED
    `.523/.564/.902/.1018`): `mov ax, [bp+N]`, an optional
    `sub`/`add ax, imm16`, then `cwd`. N must be positive
    (a parameter, never a frame local).
    """
    if index + 2 > len(insns):
        return None
    first = insns[index]
    if first.reloc or first.id != X86_INS_MOV \
            or len(first.raw) != 3 or first.raw[:2] != b"\x8b\x46":
        return None
    disp = int.from_bytes(first.raw[2:3], "little", signed=True)
    if disp <= 0:
        return None
    op = ""
    const = 0
    pos = index + 1
    if pos < len(insns) and not insns[pos].reloc \
            and insns[pos].id in (X86_INS_SUB, X86_INS_ADD) \
            and len(insns[pos].raw) == 3 \
            and insns[pos].raw[:1] in (b"\x2d", b"\x05"):
        op = "-" if insns[pos].raw[:1] == b"\x2d" else "+"
        const = int.from_bytes(insns[pos].raw[1:3], "little")
        pos += 1
    if pos >= len(insns) or insns[pos].reloc \
            or insns[pos].id != X86_INS_CDQ \
            or insns[pos].raw != b"\x99":
        return None
    pos += 1
    return disp, op, const, \
        sum(len(ins.raw) for ins in insns[index:pos])


def _long_helpcall_leaf(insns: List[Insn], index: int,
                        helpers: Dict[int, HelperShape]
                        ) -> Optional[Tuple[str, str, int, int]]:
    """(name, fold op, fold offset, byte length) for a helper fold side.

    Item 4 value-call leaf for fingerprinted System helpers
    (probe LONGEXPR L19): an `lcall` to the IOResult core
    (no arguments, Integer result in ax), a 16-bit mem fold,
    then `cwd`. Solo helper calls without a fold decline:
    unprobed in chains. The call carries its transfer
    reloc; setup is absolute.
    """
    if index >= len(insns):
        return None
    call = insns[index]
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "ioresult":
        return None
    got = _long_fold_side(insns, index + 1)
    if got is None:
        return None
    op, off = got
    pos = index + 2
    if pos >= len(insns):
        return None
    widen = insns[pos]
    if widen.reloc or widen.id != X86_INS_CDQ \
            or widen.raw != b"\x99":
        return None
    return "IOResult", op, off, \
        sum(len(ins.raw) for ins in insns[index:pos + 1])


def long_expr_chain(insns: List[Insn], index: int,
                    helpers: Dict[int, HelperShape],
                    extra_leaf: Optional[Callable[
                        [int], Optional[Tuple[tuple, int]]]] = None
                    ) -> Optional[Tuple[int, tuple, int]]:
    """(dst, tree, byte length) for a long +/- chain, else None.

    dst is a global offset or ("far", disp) for a var-param
    low-only store.

    Item 4 statement catalog, piece-wise (probe LONGEXPR in
    probes/py/longexpr_probe.py banks L01-L29): TPC lowers a
    LongInt-valued `+`/`-` chain right-first over dx:ax
    (acc), bx:cx (stash), and a spill stack. Leaves widen
    solo into acc (an Integer side with optional const, a
    zero-widened Word side, a widened constant, a shift
    product, a Random call with at most one decoration, a
    helper call with a 16-bit fold side, or the caller's
    extra leaf);
    moves shuttle acc to stash (`mov cx, ax ; mov bx, dx`)
    or the spill stack (`push dx ; push ax`, restored by
    `pop cx ; pop bx`); combines fold stash into acc
    (`add/sub ax, cx ; adc/sbb dx, bx`); const tails adjust
    acc 32-bit (`add/sub ax, C ; adc/sbb dx, 0`); a
    low-only store ends the chain. The tree nests ("bin",
    op, left, right) and ("adj", op, const, sub) over
    ("mem", off, op, const, widen), ("const", value),
    ("random", kind, value, shl, computed, addend),
    ("byteprod", off, factor, signed), ("helpercall",
    name), ("fmem", off), ("param", disp, op, const),
    and the extra leaf's nodes; callers render names and
    decline unnameable operands. A full-long
    store (`mov [D+2], dx` right after) declines - that
    family owns it - as does any leftover stash, spill, or
    pre-combine tail.
    """
    total = len(insns)

    def leaves(pos: int) -> Optional[Tuple[tuple, int]]:
        """(node, byte length) for one leaf at `pos`, else None."""
        got = _widened_minteger(insns, pos)
        if got is not None:
            mem, op, const, length = got
            return ("mem", mem, op, const, "cwd"), length
        got = _long_paramside_leaf(insns, pos)
        if got is not None:
            disp, op, const, length = got
            return ("param", disp, op, const), length
        got = _long_wordside_leaf(insns, pos)
        if got is not None:
            mem, length = got
            return ("mem", mem, "", 0, "xor"), length
        got = _long_constside_leaf(insns, pos)
        if got is not None:
            value, length = got
            return ("const", value), length
        got = _long_byteprod_leaf(insns, pos)
        if got is not None:
            off, factor, signed, length = got
            return ("byteprod", off, factor, signed), length
        got = _long_random_leaf(insns, pos, helpers)
        if got is not None:
            kind, value, shl, computed, addend, length = got
            return ("random", kind, value, shl, computed,
                    addend), length
        got = _long_helpcall_leaf(insns, pos, helpers)
        if got is not None:
            name, op, off, length = got
            return ("bin", op, ("helpercall", name),
                    ("fmem", off)), length
        if extra_leaf is not None:
            return extra_leaf(pos)
        return None

    def expect(pos: int, want: int, raw: bytes) -> bool:
        return pos < total and not insns[pos].reloc \
            and insns[pos].id == want \
            and insns[pos].raw == raw

    pos = index
    acc = None
    stash = None
    spills: list = []
    did_combine = False
    while True:
        if pos >= total:
            return None
        if acc is None:
            got = leaves(pos)
            if got is None:
                return None
            node, length = got
            end = _adv_chain(insns, pos, length)
            if end is None:
                return None
            acc = node
            pos = end
            continue
        if expect(pos, X86_INS_MOV, b"\x8b\xc8") \
                and expect(pos + 1, X86_INS_MOV, b"\x8b\xda"):
            if stash is not None:
                return None
            stash = acc
            acc = None
            pos += 2
            continue
        if expect(pos, X86_INS_PUSH, b"\x52") \
                and expect(pos + 1, X86_INS_PUSH, b"\x50"):
            spills.append(acc)
            acc = None
            pos += 2
            continue
        if expect(pos, X86_INS_POP, b"\x59") \
                and expect(pos + 1, X86_INS_POP, b"\x5b"):
            if stash is not None or not spills:
                return None
            stash = spills.pop()
            pos += 2
            continue
        if pos + 1 < total:
            pair = (insns[pos].raw, insns[pos + 1].raw)
            clean = not insns[pos].reloc \
                and not insns[pos + 1].reloc
            op = None
            if clean and pair == (b"\x03\xc1", b"\x13\xd3"):
                op = "+"
            elif clean and pair == (b"\x2b\xc1", b"\x1b\xd3"):
                op = "-"
            if op is not None:
                if stash is None:
                    return None
                acc = ("bin", op, acc, stash)
                stash = None
                did_combine = True
                pos += 2
                continue
        if pos + 1 < total and did_combine and stash is None:
            first, second = insns[pos], insns[pos + 1]
            op = None
            const = None
            if not first.reloc and not second.reloc \
                    and len(first.raw) == 3 \
                    and first.raw[:1] in (b"\x05", b"\x2d"):
                is_add = first.raw[:1] == b"\x05"
                want = b"\x83\xd2\x00" if is_add else b"\x83\xda\x00"
                want_mn = X86_INS_ADC if is_add else X86_INS_SBB
                if first.id == (X86_INS_ADD if is_add else X86_INS_SUB) \
                        and second.id == want_mn \
                        and second.raw == want:
                    op = "+" if is_add else "-"
                    const = int.from_bytes(first.raw[1:3], "little")
            if op is not None:
                acc = ("adj", op, const, acc)
                pos += 2
                continue
        ins = insns[pos]
        if ins.id == X86_INS_MOV and not ins.reloc \
                and len(ins.raw) == 3 and ins.raw[:1] == b"\xa3" \
                and stash is None and not spills and did_combine:
            dst = int.from_bytes(ins.raw[1:3], "little")
            nxt = pos + 1
            if nxt < total and not insns[nxt].reloc \
                    and insns[nxt].raw == b"\x89\x16" + \
                    (dst + 2).to_bytes(2, "little"):
                return None
            end = pos + 1
            return dst, acc, sum(
                len(ins.raw) for ins in insns[index:end])
        if pos + 1 < total and stash is None and not spills \
                and did_combine:
            # Far low-only store through a var parameter
            # (retired random_long_combine sink, game 13ED
            # `.523/.564/.902/.1018`); a high-word store
            # right after declines like the global form.
            les, mov = insns[pos], insns[pos + 1]
            if les.id == X86_INS_LES and not les.reloc \
                    and len(les.raw) == 3 \
                    and les.raw[:2] == b"\xc4\x7e" \
                    and mov.id == X86_INS_MOV and not mov.reloc \
                    and mov.raw == b"\x26\x89\x05":
                disp = int.from_bytes(les.raw[2:3], "little",
                                      signed=True)
                if disp <= 0:
                    return None
                nxt = pos + 2
                if nxt < total and not insns[nxt].reloc \
                        and insns[nxt].raw == b"\x26\x89\x55\x02":
                    return None
                end = pos + 2
                return ("far", disp), acc, sum(
                    len(ins.raw) for ins in insns[index:end])
        return None


def near_call_pair(insns: List[Insn], index: int,
                   span_starts: Set[int],
                   declined: Optional[Dict[int, int]] = None
                   ) -> Optional[Tuple[int, int]]:
    """(target offset, byte length) for a manual far call, else None.

    Item 5 statement catalog. The shape is what calling a far
    procedure in the same unit compiles to (probe FC in
    probes/py/farcall_probe.py): TPC emits a manual far call
    instead of a 9A transfer:

        push cs ; call near target

    The target must be a located span start of the same unit; a
    bare near call or a mid-span target stays assembled. Whether
    the call carries arguments is the caller's to decide: no
    observed span takes arguments (a `Pxxxx;` statement
    regenerates the pair byte-exactly). A call whose reloc
    target overflows the near range keeps its on-disk zero
    displacement (the forge declines it rather than wrapping);
    `declined` maps such a call's address to the reloc's
    target, which converts under the same span-start rule.
    """
    if index + 2 > len(insns):
        return None
    prefix, call = insns[index], insns[index + 1]
    if prefix.reloc or call.reloc:
        return None
    if prefix.id != X86_INS_PUSH or prefix.raw != b"\x0e":
        return None
    if (call.id != X86_INS_CALL or _has_pfx(call.raw, b"\xf2")) or call.raw[:1] != b"\xE8" \
            or len(call.raw) != 3:
        return None
    target = call.branch_target
    if target is None or target not in span_starts:
        if declined is None or call.addr not in declined:
            return None
        target = declined[call.addr]
        if target not in span_starts:
            return None
    return target, len(prefix.raw) + len(call.raw)


def call_with_args(insns: List[Insn], index: int,
                   span_starts: Set[int],
                   ret_bytes: Dict[int, int],
                   paragraph: Optional[int] = None,
                   shapes_only: bool = False,
                   cross_bytes: Optional[Dict[int, int]] = None,
                   pushed_bias: int = 0,
                   ) -> Optional[Tuple[int, List[Tuple[str, int, int]], int]]:
    """(target, args, byte length) for a near call with arguments.

    Item 6 parameter work. The shape is what calling a
    parameterized near procedure compiles to (TPC Pascal
    convention, probe PARAM in tests/probes.py): pushed
    arguments in declaration order, then a bare near call -
    the callee pops N, so call sites carry nothing after:

        mov ax, 1 ; push ax                     (word arg)
        mov di, 0x142 ; push ds ; push di       (far arg)
        lea di, [bp - 0x100] ; push ss ; push di (far arg)
        call target

    A byte argument rides a word slot (`mov al, 2 ; push
    ax` - the high byte is padding, so it parses as a word
    arg and matches a 2-byte slot); the callee's access
    width decides Byte versus Word, not the setup register.
    Two far forms share the argument rows: a same-segment
    far call synthesizes its return address with a `push cs`
    immediately before a near call (intra-unit sites),
    and a true far call spells `lcall`
    (the main-code sites) - both validate the pushed
    argument bytes, excluding the synthesizing `push cs`,
    against the target's `ret N`. The `lcall` form needs
    `paragraph` (its segment must equal it, and its offset
    must be a located span start); without it an `lcall`
    never matches.

    Each argument is one simple shape: a word arg is an
    optional `mov` setup plus one `push` (or a self-contained
    `push word ptr [...]`); a far-pointer arg is a
    `mov`/`lea` setup plus `push seg` plus `push off`; a
    scaled string-table element is the `str_table_arm`
    sequence through its `push ds ; push di`; a scaled frame
    string-array element is the `frame_array_arm` sequence
    through its `lea di, [bp+di-D] ; push ss ; push di`. Bare
    `push reg` with no setup in this window never matches
    (the value is computed earlier - a renderer cannot name
    it). Shape-only parsing additionally accepts three
    forms that hole sizing can count but rendering cannot
    name: `push imm` (a {$G+} constant actual, probes
    PAC/PAD in probes/py/gpluspush_probe.py), bare `push
    bp` (a nested call's static link: PARAM pins `push
    [bp+4]; push bp` with the link inside `ret N`, and
    every push counts 2 like the push-total rules), and a
    computed far-pointer setup (`mov reg, ... ; add reg,
    imm` before the seg/off pushes: a caller-frame-derived
    pointer, probes/py/staticlink_probe.py SLG/SLN). The
    call target must be a located span start, and
    the pushed total must equal its `ret N` (from
    `ret_bytes`). Returns per-arg (kind, push_count,
    start_offset) with kind "word"/"far"/"table"/"frame",
    push_count 1/2, and start_offset the setup position -
    plus the total byte length from the first setup through
    the call.
    Anything else (computed pushes, gaps, push totals
    disagreeing with `ret N`, a `push cs` not immediately
    before the call) returns None. With `shapes_only` (hole
    sizing in parameter recovery: only push shapes matter,
    never renderable names), relocated setups count - a
    loader fixup changes no push bytes, and the target plus
    total still validate exactly.
    """
    total = len(insns)
    if index >= total:
        return None
    args: List[Tuple[str, int, int]] = []
    pushed = 0
    pos = index
    while pos < total:
        ins = insns[pos]
        if ins.reloc and not shapes_only:
            # A true `lcall seg:off` carries its target segment
            # fixup on the call instruction itself (TPC emits the
            # fixup and regenerates it from the unit or same-unit
            # reference on recompile) - the far-call branches
            # below validate it, so let it through; anything else
            # stays bytes.
            if not (ins.id == X86_INS_LCALL and len(ins.raw) == 5
                    and ins.far_call is not None
                    and (paragraph is not None or cross_bytes)):
                return None
        # Bare near call ends the sequence.
        if (ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")) and ins.raw[:1] == b"\xE8" \
                and len(ins.raw) == 3:
            target = ins.branch_target
            if target is None or target not in span_starts:
                return None
            want = ret_bytes.get(target)
            if want is None or pushed + pushed_bias != want \
                    or (not args and not pushed_bias):
                return None
            length = sum(len(insns[k].raw)
                         for k in range(index, pos + 1))
            return target, args, length
        # Manual-far synthesis: a `push cs` immediately
        # before a near call is the caller's return address,
        # never a far-pointer argument (those always push
        # the offset after the segment - see _call_push_total
        # for the shared rule). The pushed argument bytes
        # exclude it.
        if ins.id == X86_INS_PUSH and ins.raw == b"\x0E" \
                and (shapes_only or not ins.reloc) and pos + 1 < total:
            nxt = insns[pos + 1]
            if (nxt.id == X86_INS_CALL and not _has_pfx(nxt.raw, b"\xf2")) and nxt.raw[:1] == b"\xE8" \
                    and len(nxt.raw) == 3 \
                    and (shapes_only or not nxt.reloc):
                target = nxt.branch_target
                if target is None or target not in span_starts:
                    return None
                want = ret_bytes.get(target)
                if want is None or pushed + pushed_bias != want \
                        or (not args and not pushed_bias):
                    return None
                length = sum(len(insns[k].raw)
                             for k in range(index, pos + 2))
                return target, args, length
            return None
        # True far call into the same paragraph: the main-code
        # shape for unit procedures (`lcall seg:off` after the
        # same pushed arguments). Relocated (every real far call
        # carries its segment fixup) - the bytes still decode,
        # and TPC regenerates the fixup from the unit reference.
        # A cross-paragraph target matches only through
        # `cross_bytes` (recovered cross-unit callee pop counts,
        # key seg << 16 | off), returning the encoded target so
        # callers disambiguate by range; the trailing contract
        # stays (target, args, length) with target <= 0xFFFF
        # meaning same-paragraph.
        if ins.id == X86_INS_LCALL and len(ins.raw) == 5 \
                and ins.far_call is not None:
            seg, off = ins.far_call
            if seg == paragraph and off in span_starts:
                want = ret_bytes.get(off)
                if want is None or pushed + pushed_bias != want \
                        or (not args and not pushed_bias):
                    return None
                length = sum(len(insns[k].raw)
                             for k in range(index, pos + 1))
                return off, args, length
            if cross_bytes is not None:
                key = (seg << 16) | off
                want = cross_bytes.get(key)
                if want is None or pushed + pushed_bias != want \
                        or (not args and not pushed_bias):
                    return None
                length = sum(len(insns[k].raw)
                             for k in range(index, pos + 1))
                return key, args, length
            return None
        # Scaled frame string-array element (probe
        # framearray_probe.py): the index load through `mul`,
        # `mov di, ax`, and the folded `lea di, [bp+di-D]`, then
        # the frame far arm `push ss ; push di`. The caller names
        # `A[i]` through the frame array model.
        frame_arm = frame_array_arm(insns, pos)
        if frame_arm is not None and pos + frame_arm[3] + 2 <= total:
            seg, off = insns[pos + frame_arm[3]:pos + frame_arm[3] + 2]
            if seg.raw == b"\x16" and not seg.reloc \
                    and off.raw == b"\x57" and not off.reloc:
                args.append(("frame", 2, pos))
                pushed += 4
                pos += frame_arm[3] + 2
                continue
        # Scaled table-element arg: the same DS far arm a
        # string expression source uses (str_table_arm).
        if not shapes_only:
            table = str_table_arm(insns, pos)
            if table is not None:
                _, arm = table
                args.append(("table", 2, pos))
                pushed += 4
                pos += arm
                continue
        # A folded/record-table Word element (shape-only):
        # callers compute `base + stride*index` and push the
        # word, e.g. `mov al,[bp+4] ; xor ah,ah ; mov dx,0Fh ;
        # mul dx ; mov di,ax ; push word [di+BASE]`. Rendering
        # needs the table row, so only hole sizing accepts it.
        if shapes_only and pos + 6 <= total:
            seq = insns[pos:pos + 6]
            if seq[0].id == X86_INS_MOV \
                    and seq[0].raw[:2] in (b"\x8a\x46",
                                           b"\x8a\x86") \
                    and seq[1].raw == b"\x30\xe4" \
                    and seq[2].raw[:1] == b"\xba" \
                    and len(seq[2].raw) == 3 \
                    and seq[3].raw == b"\xf7\xe2" \
                    and seq[4].raw == b"\x8b\xf8" \
                    and seq[5].id == X86_INS_PUSH \
                    and seq[5].raw[:2] in (b"\xff\xb5",
                                           b"\xff\x75"):
                args.append(("word", 1, pos))
                pushed += 2
                pos += 6
                continue
        # A scaled record/table far pointer (shape-only): the same
        # multiply as above, then `add di,BASE ; push ds ; push di`.
        if shapes_only and pos + 8 <= total:
            seq = insns[pos:pos + 8]
            if seq[0].id == X86_INS_MOV \
                    and seq[0].raw[:2] in (b"\x8a\x46",
                                           b"\x8a\x86") \
                    and seq[1].raw == b"\x30\xe4" \
                    and seq[2].raw[:1] == b"\xba" \
                    and len(seq[2].raw) == 3 \
                    and seq[3].raw == b"\xf7\xe2" \
                    and seq[4].raw == b"\x8b\xf8" \
                    and seq[5].id == X86_INS_ADD \
                    and seq[5].raw[:2] in (b"\x81\xc7",
                                           b"\x83\xc7") \
                    and seq[6].raw == b"\x1e" \
                    and seq[7].raw == b"\x57":
                args.append(("far", 2, pos))
                pushed += 4
                pos += 8
                continue
        # LongInt arg: a word load promoted by `cwd`, then the
        # high and low halves pushed. The source expression is
        # the word value itself (the parameter's LongInt type
        # supplies the sign extension).
        if pos + 3 < total:
            setup, ext, hi, lo = insns[pos:pos + 4]
            if setup.id == X86_INS_MOV \
                    and (shapes_only or not setup.reloc) \
                    and setup.text.startswith("mov ax, ") \
                    and ext.raw == b"\x99" and not ext.reloc \
                    and hi.raw == b"\x52" and not hi.reloc \
                    and lo.raw == b"\x50" and not lo.reloc:
                args.append(("long", 2, pos))
                pushed += 4
                pos += 4
                continue
        # Far-pointer arg with a computed setup (shape-only):
        # `mov reg, ... ; add reg, imm` before `push seg ; push
        # reg` (a nested call passing a caller-frame-derived
        # pointer: the link value plus a folded offset -
        # probes/py/staticlink_probe.py SLG/SLN; only hole
        # sizing accepts it, rendering cannot name the
        # computed base).
        if shapes_only and pos + 3 < total:
            setup, add, seg, off = insns[pos:pos + 4]
            regno = {"bx": 3, "si": 6, "di": 7}
            base = setup.text[4:].partition(",")[0] \
                if setup.id == X86_INS_MOV else ""
            if base in regno \
                    and add.id == X86_INS_ADD \
                    and add.text[4:].partition(",")[0] == base \
                    and add.raw[:1] in (b"\x81", b"\x83") \
                    and len(add.raw) >= 3 \
                    and add.raw[1] == 0xC0 | regno[base] \
                    and seg.id == X86_INS_PUSH \
                    and re.fullmatch(r"push (ds|ss|cs|es)",
                                     seg.text) \
                    and off.text == f"push {base}":
                args.append(("far", 2, pos))
                pushed += 4
                pos += 4
                continue
        # Far-pointer arg: setup + push seg + push off. An `add`
        # setup is shape-only: a folded table base is added to a
        # scaled index before the far push, but rendering needs
        # the table row.
        if pos + 2 < total:
            setup, seg, off = insns[pos], insns[pos + 1], insns[pos + 2]
            if (setup.id in (X86_INS_MOV, X86_INS_LEA, X86_INS_LES, X86_INS_LDS)
                    or (shapes_only and (setup.id == X86_INS_ADD and not _has_pfx(setup.raw, b"\xf0")))) \
                    and (shapes_only or not setup.reloc) \
                    and seg.id == X86_INS_PUSH \
                    and (shapes_only or not seg.reloc) \
                    and re.fullmatch(r"push (ds|ss|cs|es)",
                                     seg.text) \
                    and off.id == X86_INS_PUSH \
                    and (shapes_only or not off.reloc) \
                    and re.fullmatch(r"push (di|si|bx)", off.text):
                args.append(("far", 2, pos))
                pushed += 4
                pos += 3
                continue
        # Word arg: setup mov + push reg.
        if pos + 1 < total:
            setup, push = insns[pos], insns[pos + 1]
            if setup.id == X86_INS_MOV \
                    and (shapes_only or not setup.reloc) \
                    and push.id == X86_INS_PUSH \
                    and (shapes_only or not push.reloc) \
                    and push.raw in (b"\x50", b"\x53", b"\x51",
                                     b"\x52", b"\x56", b"\x57"):
                args.append(("word", 1, pos))
                pushed += 2
                pos += 2
                continue
        # Word arg: self-contained push mem.
        if ins.id == X86_INS_PUSH \
                and (shapes_only or not ins.reloc) \
                and ((ins.raw[:2] == b"\xff\x36"
                      and len(ins.raw) == 4)
                     or (len(ins.raw) in (3, 4)
                         and ins.raw[:1] == b"\xff"
                         and (ins.raw[1] >> 3) & 7 == 6
                         and ins.raw[1] & 0xC7 in (0x46, 0x86)
                         and (len(ins.raw) == 4
                              or (ins.raw[1] & 0xC0) == 0x40))):
            args.append(("word", 1, pos))
            pushed += 2
            pos += 1
            continue
        # Word arg: self-contained push imm (shape-only). A
        # {$G+} constant actual rides one push (probes PAC/PAD
        # in probes/py/gpluspush_probe.py); the constant is
        # nameable in principle, but only hole sizing needs
        # it, so rendering keeps declining to BASM.
        if shapes_only and ins.id == X86_INS_PUSH \
                and ((len(ins.raw) == 2
                      and ins.raw[:1] == b"\x6a")
                     or (len(ins.raw) == 3
                         and ins.raw[:1] == b"\x68")):
            args.append(("word", 1, pos))
            pushed += 2
            pos += 1
            continue
        # Word arg: bare push bp (shape-only). A nested call
        # passes its static link last (PARAM pins `push
        # [bp+4]; push bp` with the link inside `ret N`); the
        # link declares as Word by policy, but no Pascal
        # expression names the caller's frame, so rendering
        # keeps declining to BASM.
        if shapes_only and ins.id == X86_INS_PUSH \
                and ins.raw == b"\x55":
            args.append(("word", 1, pos))
            pushed += 2
            pos += 1
            continue
        return None
    return None


def or_chain(insns: List[Insn], index: int,
             helpers: Dict[int, HelperShape], local: bool = False
             ) -> Optional[Tuple[List[Tuple[int, int]], int, int, int]]:
    """(disjuncts, H, T, byte length) for `if (S=..) or .. then`, else None.

    Item 4 statement catalog. `insns` is decoded instructions in
    address order and `index` a position in it; the shape is what an
    `or` of string equalities compiles to under short-circuit
    evaluation (probes ORN/ORE in probes/py/bool_probe.py): every
    disjunct but the last jumps to the then-part on equality, the
    last jumps to the join on inequality -

        mov di, var ; push ds ; push di
        mov di, lit ; push cs ; push di
        call far string equality
        je H                                      (each but last)
        ...
        mov di, var ; push ds ; push di
        mov di, lit ; push cs ; push di
        call far string equality
        jne T                                     (last)

    With `local` every rung takes the caller-frame form instead
    (`lea REG, [bp-N] ; push ss ; push REG`, probe LOR in
    probes/py/localor_probe.py) and the disjunct var offsets are
    frame depths, never data offsets. Mixed chains decline: all
    rungs take one form.

    Each disjunct is the fixed 8-instruction str_eq_cmp shape; the
    helper is matched by fingerprint, not offset. The disjuncts
    return as (var offset, literal offset) pairs in order; H must
    equal the end of the last jump (the required shape - anything
    else is not this threading), and T must move forward past it. A lone
    `je` run without the terminal `jne` is not an `or` (it may be
    sequential empty-then ifs, which TPC keeps as `74 00` per probe
    EMT and which the plain condition path handles).
    Distance-driven far forms (probe STROR in
    probes/py/stror_probe.py: each rung threads
    by its own distance like the numeric far forms): a rung may
    instead be str_eq plus `jne`-past plus an E9 transfer to
    H (taken-to-NEXT on difference, transfer on equality),
    and the terminal may instead be str_eq plus taken-to-H
    plus an E9 transfer to T, with H starting immediately
    past the transfer. Every transfer must clear short range
    (near targets thread bare) and stay forward.
    """
    disjuncts: List[Tuple[int, int]] = []
    pos = index
    total = len(insns)
    head = None
    nbytes = 0
    while pos + 8 <= total:
        try:
            found = str_eq_cmp(insns, pos, helpers, local=local)
        except Exception:
            found = None
        if found is None:
            break
        var_off, literal, target, byte_length, cond = found
        # Far transfer directly behind the test, if any.
        tr = insns[pos + 8] if pos + 8 < total else None
        tr_ok = tr is not None and not tr.reloc \
            and (tr.id == X86_INS_JMP and not _has_pfx(tr.raw, b"\xf2")) and tr.raw[:1] == b"\xe9" \
            and len(tr.raw) == 3 and tr.branch_target is not None
        if cond == "<>":
            if head is None:
                head = target
            elif target != head:
                break
            if tr_ok:
                # A transfer behind a bare taken rung closes
                # the chain only as a far terminal (taken to
                # H plus transfer to a far join, H past the
                # transfer) after at least one rung - a lone
                # test with a transfer is a far then-only if
                # (or guard-goto), owned by other rows; any
                # other threading ends it.
                if not disjuncts \
                        or tr.branch_target == head \
                        or tr.branch_target - tr.end <= 127 \
                        or pos + 9 >= total \
                        or insns[pos + 9].addr != head:
                    break
                disjuncts.append((var_off, literal))
                nbytes += byte_length + len(tr.raw)
                return disjuncts, head, tr.branch_target, nbytes
            disjuncts.append((var_off, literal))
            nbytes += byte_length
        else:
            if tr_ok and target == tr.end \
                    and (head is None
                         or tr.branch_target == head) \
                    and tr.branch_target - tr.end > 127:
                # Far rung: difference continues past the
                # transfer, equality transfers to H. The head
                # adopts from the transfer (opener) or must
                # match (later rung).
                if head is None:
                    head = tr.branch_target
                disjuncts.append((var_off, literal))
                nbytes += byte_length + len(tr.raw)
                pos += 9
                continue
            disjuncts.append((var_off, literal))
            length = nbytes + byte_length
            if not disjuncts[:-1] or head is None:
                return None
            end = insns[pos].addr + byte_length
            if end != head:
                return None
            if target <= head:
                return None
            return disjuncts, head, target, length
        pos += 8
    return None


def random_call(insns: List[Insn], index: int,
                helpers: Dict[int, HelperShape]
                ) -> Optional[Tuple[int, int, bool, int, Tuple, int]]:
    """(var offset, limit, limit-is-var, addend, callee, byte length) for Random.

    Item 4 statement catalog. Compiler intrinsic (see the module docstring listing). `insns` is decoded instructions in
    address order and `index` a position in it; the shape is what
    `W := Random(N)` and `W := Random(N) + C` compile to (probes
    RND1/RNDF in probes/py/random_probe.py, RNDADD in
    probes/py/rndadd_probe.py):

        mov ax, N    ; push ax            (constant limit)
        - or -
        push word ptr [V]                 (variable limit)
        call (any signature-wide transfer)
        [inc ax]*                          (each `+ 1`, probe R3)
        [add ax, C]                       (`+ C`, probe RNDADD)
        mov word ptr [W], ax | mov byte ptr [B], al

    The call transfer is signature-wide (probe SIGRAND in
    probes/py/sigrand_probe.py: user far and near
    `function (Word): Word` callees lower the identical
    surroundings; only the transfer differs): the returned
    `callee` is ("helper", name) for a fingerprinted far
    helper, ("far", segment, offset) for any other far target,
    ("manual", target) for `push cs` plus a near call,
    ("near", target) for a bare near call. Callers render
    only the helper callee and decline the rest with cause
    (unit and near callees need signature recovery).
    The far call carries a relocated segment word (the
    loader rewrites it), but the argument setup and result
    store are plain code, so a relocated instruction there
    means the bytes are not this shape.
    The addend is the inc chain plus the add immediate (`+ 2` is
    the two-inc form, probe R4); the destination width rides
    along untouched (word and byte stores share the 3-byte form),
    so callers tell them apart by the offset, not the tuple.
    Long-scaled results (`xor dx, dx` etc.) belong to the future
    longint-expression family.
    """
    got = _random_head(insns, index, helpers)
    if got is None:
        return None
    kind, limit, doublings, computed, addend, callee, head_len = got
    if doublings or computed or kind not in ("imm", "varpush"):
        return None
    pos = index
    seen = 0
    while seen < head_len:
        seen += len(insns[pos].raw)
        pos += 1
    if seen != head_len or pos >= len(insns):
        return None
    store = insns[pos]
    if store.id != X86_INS_MOV or store.reloc \
            or store.raw[:1] not in (b"\xa3", b"\xa2") \
            or len(store.raw) != 3:
        return None
    var_off = int.from_bytes(store.raw[1:3], "little")
    length = sum(len(ins.raw) for ins in insns[index:pos + 1])
    return var_off, limit, kind == "varpush", addend, callee, length


def _random_head(insns: List[Insn], index: int,
                 helpers: Dict[int, HelperShape]
                 ) -> Optional[Tuple[str, int, object, Tuple, int]]:
    """(limit kind, value, doubling-or-computed, callee, byte length).

    The shared call prefix of every Random-bearing shape (probes
    RND1/RNDF in probes/py/random_probe.py, RNDADD in
    probes/py/rndadd_probe.py, RF1 in probes/py/randframe_probe.py,
    SIGRAND in probes/py/sigrand_probe.py, the RNDAR battery in
    probes/py/randar_probe.py, and the RNDLIM battery in
    probes/py/rndlim_probe.py): a limit, an optional single `shl
    ax, 1` doubling or `add ax, C` computed limit, the argument
    push, the call transfer, and the `inc`/`add` addend. Limit
    kinds: "imm" (`mov ax, N`), "mem" (`mov ax, [V]`),
    "varpush" (`push [V]`, probes SIGCALL2/V5), "byte"
    (`mov al, [B] ; xor ah, ah`, RNDAR B01), "cbwbyte"
    (`mov al, [B] ; cbw`, RNDAR B02), "frame" (`push [bp-N]`,
    a frame-local limit), "local" (`push [bp+N]`, a value
    parameter, probe RF1), "regax" (a bare `push ax`, a
    computed limit already in ax, RNDAR B09/B12 / RNDLIM L1).
    "mem" and "imm" take one `shl ax, 1` doubling (`Random(V *
    2)`, RNDAR B11 / RNDLIM L3) or one `add ax, C` computed
    limit (`Random(V + C)`, RNDLIM L2): the third tuple item is
    the 1 doubling, the C constant, or 0.

    The call transfer is signature-wide (probe SIGRAND):
    ("helper", name) for a fingerprinted helper, ("far",
    segment, offset), ("manual", target), ("near", target).
    Argument setup is absolute, so any reloc there rejects;
    only a far call itself carries a reloc.
    """
    total = len(insns)
    if index >= total:
        return None
    first = insns[index]
    if first.reloc:
        return None
    kind = ""
    value = 0
    pos = index
    if first.id == X86_INS_MOV and first.raw[:1] == b"\xb8" \
            and len(first.raw) == 3:
        kind = "imm"
        value = int.from_bytes(first.raw[1:3], "little")
        pos += 1
    elif first.id == X86_INS_MOV and first.raw[:1] == b"\xa1" \
            and len(first.raw) == 3:
        kind = "mem"
        value = int.from_bytes(first.raw[1:3], "little")
        pos += 1
    elif first.id == X86_INS_MOV and first.raw[:1] == b"\xa0" \
            and len(first.raw) == 3:
        kind = "byte"
        value = int.from_bytes(first.raw[1:3], "little")
        pos += 1
        if pos >= total or insns[pos].reloc \
                or insns[pos].raw not in (b"\x30\xe4", b"\x98"):
            return None
        if insns[pos].raw == b"\x98":
            kind = "cbwbyte"
        pos += 1
    elif first.id == X86_INS_PUSH and not first.reloc \
            and len(first.raw) in (3, 4) \
            and first.raw[:2] in (b"\xff\x36", b"\xff\x76",
                                   b"\xff\xb6"):
        if first.raw[:2] == b"\xff\x36" and len(first.raw) == 4:
            kind = "varpush"
            value = int.from_bytes(first.raw[2:4], "little")
        else:
            size = 4 if first.raw[:2] == b"\xff\xb6" else 3
            if len(first.raw) != size:
                return None
            disp = int.from_bytes(first.raw[2:], "little",
                                  signed=True)
            if disp >= 0:
                kind = "local"
                value = disp
            else:
                kind = "frame"
                value = -disp
        pos += 1
    elif first.id == X86_INS_PUSH and not first.reloc \
            and first.raw == b"\x50":
        kind = "regax"
        pos += 1
    else:
        return None
    doublings = 0
    computed = 0
    if kind in ("imm", "mem") and pos < total \
            and not insns[pos].reloc \
            and insns[pos].id == X86_INS_SHL \
            and insns[pos].raw == b"\xd1\xe0":
        doublings = 1
        pos += 1
    if kind in ("imm", "mem") and pos + 1 < total \
            and not insns[pos].reloc and not insns[pos + 1].reloc \
            and insns[pos].id == X86_INS_ADD \
            and len(insns[pos].raw) == 3 \
            and insns[pos].raw[:1] == b"\x05" \
            and insns[pos + 1].id == X86_INS_PUSH \
            and insns[pos + 1].raw == b"\x50":
        # A computed limit (`Random(V + C)`, probe RNDAR B10 /
        # RNDLIM L2): the addend folds into the pushed limit.
        computed = int.from_bytes(insns[pos].raw[1:3], "little")
        pos += 2
    if kind not in ("varpush", "regax", "local", "frame"):
        if computed:
            # The computed-limit branch already consumed the
            # argument push with the addend.
            pass
        elif pos >= total or insns[pos].reloc \
                or insns[pos].id != X86_INS_PUSH \
                or insns[pos].raw != b"\x50":
            return None
        else:
            pos += 1
    if pos >= total:
        return None
    call = insns[pos]
    callee: Tuple
    if call.id == X86_INS_LCALL and call.far_call is not None:
        found = helpers.get(call.far_call[1])
        callee = ("helper", found.name) if found is not None \
            else ("far", call.far_call[0], call.far_call[1])
        pos += 1
    elif call.id == X86_INS_PUSH and call.raw == b"\x0e" \
            and not call.reloc and pos + 1 < total \
            and (insns[pos + 1].id == X86_INS_CALL and not _has_pfx(insns[pos + 1].raw, b"\xf2")) \
            and not insns[pos + 1].reloc \
            and insns[pos + 1].raw[:1] == b"\xE8" \
            and len(insns[pos + 1].raw) == 3:
        callee = ("manual", insns[pos + 1].branch_target)
        pos += 2
    elif (call.id == X86_INS_CALL and not _has_pfx(call.raw, b"\xf2")) and not call.reloc \
            and call.raw[:1] == b"\xE8" \
            and len(call.raw) == 3:
        callee = ("near", call.branch_target)
        pos += 1
    else:
        return None
    addend = 0
    while pos < total and (insns[pos].id == X86_INS_INC and not _has_pfx(insns[pos].raw, b"\xf0")) \
            and not insns[pos].reloc and insns[pos].raw == b"\x40":
        addend += 1
        pos += 1
    if pos < total and insns[pos].id == X86_INS_ADD \
            and not insns[pos].reloc and insns[pos].raw[:1] == b"\x05" \
            and len(insns[pos].raw) == 3:
        addend += int.from_bytes(insns[pos].raw[1:3], "little")
        pos += 1
    length = sum(len(ins.raw) for ins in insns[index:pos])
    return kind, value, doublings, computed, addend, callee, length


def random_feed_trunc(insns: List[Insn], index: int,
                        helpers: Dict[int, HelperShape]
                        ) -> Optional[Tuple[int, bool, int, int]]:
    """(limit, limit-is-var, addend, byte length) for `Trunc(Random(N))`.

    TPC evaluates a Random call inline when its word value feeds
    a trunc directly (probe probes/py/randfeed_probe.py F1..F3):
    `mov ax, N ; push ax ; call Random ; [inc ax]* ; [add ax, C] ;
    xor dx, dx` opens the trunc's zeroed input - the parse stops
    there and the epilogue rows (`attempt_real_trunc*`) consume the
    conversion and trunc through `_real_parses`. The `random_call`
    head declines (it needs a store); this names the numerator so
    a caller can spell `Trunc(Random(N)[ + C])`.
    """
    got = _random_head(insns, index, helpers)
    if got is None:
        return None
    kind, value, doublings, computed, addend, callee, head_len = got
    if doublings or computed or callee != ("helper", "random_limit") \
            or kind not in ("imm", "varpush"):
        return None
    pos = index
    seen = 0
    while seen < head_len:
        seen += len(insns[pos].raw)
        pos += 1
    if seen != head_len or pos >= len(insns) or insns[pos].reloc \
            or insns[pos].raw != b"\x31\xd2":
        return None
    length = sum(len(ins.raw)
                 for ins in insns[index:pos + 1])
    return value, kind == "varpush", addend, length


def random_arith_tail(insns: List[Insn], index: int,
                      stop_at: Optional[int] = None,
                      no_zero: bool = False
                      ) -> Optional[Tuple[List[Tuple], int]]:
    # `stop_at` caps the tail: a following `xor dx, dx` plus the
    # stashed-combine epilogue (game 13ED `.523`) belongs to the
    # long-combine row, never to a word tail. `no_zero` drops a
    # bare `xor dx, dx` opener instead: the zeroing opens a
    # conversion (probe RNDAR Q01: `xor dx, dx ; call
    # int_to_real`), and a tail must not eat a conversion's own
    # zeroing.
    """(ops, byte length) for a word-arithmetic tail on ax, else None.

    The operations TPC applies to a Random result still in ax
    (RNDAR battery in probes/py/randar_probe.py): `inc ax`
    (R02/R03/C05), `dec ax`, `add ax, imm16` (R04/A01/A14/C08),
    `sub ax, imm16` (A02/A03), `add ax, [V]` / `sub ax, [V]`
    (A06/A07, absolute data words only), `shl ax, 1` (M01/M03,
    `* 2`), `shr ax, 1` (M04, `div 2`), and `mul word ptr [V]`
    (M02). Each op is ("inc"), ("dec"), ("add", value, None),
    ("sub", value, None), ("add", None, off), ("sub", None,
    off), ("shl",), ("shr",), ("mul", off). At least one op
    must match; a relocated instruction declines. `inc`/`dec`
    never spell 1/2 through add/sub (TPC always takes inc/dec
    there, probe ARTOP), and `shl`/`shr` only spell *2/div-2.

    `stop_at` caps the tail at the given instruction index: a
    following `xor dx, dx` plus the stashed-combine epilogue
    (game 13ED `.523`) belongs to the long-combine row, never
    to a word tail, so rows matching a combine pass the
    epilogue start to keep the tail from eating the addend.
    """
    total = len(insns)
    pos = index
    ops: List[Tuple] = []
    limit = len(insns) if stop_at is None else stop_at
    if no_zero and pos < total and insns[pos].raw == b"\x31\xd2" \
            and not insns[pos].reloc:
        # A bare zeroing opens a conversion, never a tail op:
        # the row consumes it as part of its head length (probe
        # RNDAR Q01).
        pos += 1
        head_zero = True
    else:
        head_zero = False
    while pos < total and pos < limit:
        ins = insns[pos]
        if ins.reloc:
            break
        raw = ins.raw
        if (ins.id == X86_INS_INC and not _has_pfx(ins.raw, b"\xf0")) and raw == b"\x40":
            ops.append(("inc",))
            pos += 1
        elif (ins.id == X86_INS_DEC and not _has_pfx(ins.raw, b"\xf0")) and raw == b"\x48":
            ops.append(("dec",))
            pos += 1
        elif ins.id in (X86_INS_ADD, X86_INS_SUB) and len(raw) == 3 \
                and raw[:1] in (b"\x05", b"\x2d"):
            value = int.from_bytes(raw[1:3], "little")
            if value in (1, 2):
                break
            ops.append(("add" if raw[:1] == b"\x05" else "sub",
                        value, None))
            pos += 1
        elif ins.id in (X86_INS_ADD, X86_INS_SUB) and len(raw) == 4 \
                and raw[:1] in (b"\x03", b"\x2b"):
            if raw[1] != 0x06:
                break
            off = int.from_bytes(raw[2:4], "little")
            ops.append(("add" if raw[:1] == b"\x03" else "sub",
                        None, off))
            pos += 1
        elif ins.id == X86_INS_SHL and raw == b"\xd1\xe0":
            ops.append(("shl",))
            pos += 1
        elif ins.id == X86_INS_SHR and raw == b"\xd1\xe8":
            ops.append(("shr",))
            pos += 1
        elif ins.id == X86_INS_MUL and len(raw) == 4 \
                and raw[:2] == b"\xf7\x26":
            ops.append(("mul", int.from_bytes(raw[2:4], "little")))
            pos += 1
        else:
            break
    if not ops and not head_zero:
        return None
    if not ops:
        return [], sum(len(ins.raw) for ins in insns[index:pos])
    return ops, sum(len(ins.raw) for ins in insns[index:pos])


def random_word_sink(insns: List[Insn], index: int
                     ) -> Optional[Tuple[str, int, int, int]]:
    """(sink kind, value, width, byte length) for a Random word sink.

    Where a Random result in ax lands (RNDAR battery): a global
    store (`mov [V], ax`, kind "global"), a frame-local store
    (`mov [bp-N], ax|al`, kind "frame", value the depth, width
    2/1), a far var-parameter store (`les di, [bp+D] ;
    mov es:[di], ax|al`, kind "far", value the depth, width
    2/1), or a call-argument push (`push ax`, kind "push").
    Any reloc declines.
    """
    total = len(insns)
    if index >= total:
        return None
    first = insns[index]
    if first.reloc:
        return None
    raw = first.raw
    if first.id == X86_INS_MOV and len(raw) == 3 \
            and raw[:1] == b"\xa3":
        return ("global", int.from_bytes(raw[1:3], "little"), 2,
                len(raw))
    if first.id == X86_INS_MOV and len(raw) in (3, 4) \
            and raw[:2] in (b"\x89\x46", b"\x89\x86",
                             b"\x88\x46", b"\x88\x86"):
        size = 4 if raw[1] & 0xC0 == 0x80 else 3
        if len(raw) != size:
            return None
        disp = int.from_bytes(raw[2:], "little", signed=True)
        if disp >= 0:
            return None
        width = 2 if raw[:1] == b"\x89" else 1
        return ("frame", -disp, width, len(raw))
    if first.id == X86_INS_LES and len(raw) in (3, 4) \
            and raw[:1] == b"\xc4" and raw[1] == 0x7E:
        size = 4 if len(raw) == 4 else 3
        disp = int.from_bytes(raw[2:], "little", signed=True)
        if disp < 0 or index + 1 >= total:
            return None
        store = insns[index + 1]
        if store.reloc or store.raw not in (b"\x26\x89\x05",
                                             b"\x26\x88\x05"):
            return None
        width = 2 if store.raw == b"\x26\x89\x05" else 1
        return ("far", disp, width,
                len(raw) + len(store.raw))
    if first.id == X86_INS_PUSH and raw == b"\x50":
        return ("push", 0, 2, len(raw))
    return None


def random_index_use(insns: List[Insn], index: int
                     ) -> Optional[Tuple[str, int, int, int]]:
    """(form, base, factor, byte length) past `mov di, ax`.

    A Random result feeding a scaled index (RNDAR B05/B06/B08):
    `mov di, ax` opens; form "wordtab" is `shl di, 1` plus
    `mov ax, [di + D]` (a word-table element load, factor 2),
    form "bytetab" is `mov al, [di + D] ; xor ah, ah` (a byte
    element, factor 1), and form "store" is `mov di, [G]` ...
    no - form "store" is `shl di, 1` plus `mov [di + D], ax`
    (a word-table element store). Base D is the code address.
    Any reloc declines.
    """
    total = len(insns)
    if index + 2 > total:
        return None
    first = insns[index]
    if first.reloc or first.id != X86_INS_MOV \
            or first.raw != b"\x8b\xf8":
        return None
    pos = index + 1
    if pos < total and not insns[pos].reloc \
            and insns[pos].raw == b"\xd1\xe7":
        pos += 1
        if pos < total and not insns[pos].reloc:
            load = insns[pos]
            if load.id == X86_INS_MOV and len(load.raw) == 4 \
                    and load.raw[:2] == b"\x8b\x85":
                return ("wordtab",
                        int.from_bytes(load.raw[2:4], "little"),
                        2, sum(len(i.raw)
                               for i in insns[index:pos + 1]))
            if load.id == X86_INS_MOV and len(load.raw) == 4 \
                    and load.raw[:2] == b"\x89\x85":
                return ("store",
                        int.from_bytes(load.raw[2:4], "little"),
                        2, sum(len(i.raw)
                               for i in insns[index:pos + 1]))
        return None
    if pos + 1 < total and not insns[pos].reloc \
            and not insns[pos + 1].reloc \
            and insns[pos].id == X86_INS_MOV \
            and len(insns[pos].raw) == 4 \
            and insns[pos].raw[:2] == b"\x8a\x85" \
            and insns[pos + 1].raw == b"\x30\xe4":
        return ("bytetab",
                int.from_bytes(insns[pos].raw[2:4], "little"), 1,
                sum(len(i.raw) for i in insns[index:pos + 2]))
    return None


def random_rev_sub(insns: List[Insn], index: int,
                   helpers: Dict[int, HelperShape]
                   ) -> Optional[Tuple[str, int, object, str, int]]:
    """(limit kind, limit, subtrahend, byte length) for rev-subs.

    TPC stashes the Random result in dx first (RNDAR
    A04/A05/A14, rndnop N1/N2): the head, `mov dx, ax`,
    `mov ax|al, C|[V]` plus widening (`xor ah, ah` for a byte
    source), `add|sub ax, dx`. The subtrahend is ("imm",
    value) or ("mem", offset); the op is "+" (`mov dx, ax`
    then add, the N1 form) or "-" (the A04 form). Byte sources
    widen like the byte-fed limit arms. A zeroing instead of a
    stash (`xor dx, dx`) is a conversion's numerator, never a
    reversed subtract and never a bare tail start (probe
    RNDAR Q01); the fed rows own it. Only the Random helper
    matches.
    """
    total = len(insns)
    got = _random_head(insns, index, helpers)
    if got is None:
        return None
    kind, value, doublings, computed, addend, callee, head_len = got
    if doublings or computed or addend or callee != ("helper", "random_limit") \
            or kind not in ("imm", "mem", "varpush"):
        return None
    pos = index
    seen = 0
    while seen < head_len:
        seen += len(insns[pos].raw)
        pos += 1
    if seen != head_len or pos + 2 > total:
        return None
    stash = insns[pos]
    load = insns[pos + 1]
    if stash.reloc or stash.raw != b"\x8b\xd0":
        return None
    subtr: object
    op = "-"
    if load.id == X86_INS_MOV and not load.reloc \
            and load.raw[:1] == b"\xb8" and len(load.raw) == 3:
        subtr = ("imm", int.from_bytes(load.raw[1:3], "little"))
        width = pos + 2
    elif load.id == X86_INS_MOV and not load.reloc \
            and load.raw[:1] == b"\xa1" and len(load.raw) == 3:
        subtr = ("mem", int.from_bytes(load.raw[1:3], "little"))
        width = pos + 2
    elif load.id == X86_INS_MOV and not load.reloc \
            and load.raw[:1] == b"\xa0" and len(load.raw) == 3 \
            and pos + 3 < total and not insns[pos + 2].reloc \
            and insns[pos + 2].raw == b"\x30\xe4":
        # A byte source widens like the byte-fed limit arms
        # (probe RNDAR B01): `mov al, [B] ; xor ah, ah`.
        subtr = ("mem", int.from_bytes(load.raw[1:3], "little"))
        width = pos + 3
    else:
        return None
    if width + 1 > total:
        return None
    sub = insns[width]
    if sub.reloc or sub.raw not in (b"\x2b\xc2", b"\x03\xc2"):
        return None
    if sub.raw == b"\x03\xc2":
        op = "+"
    return kind, value, subtr, op, sum(
        len(ins.raw) for ins in insns[index:width + 1])


def random_pushed_trunc_long(insns: List[Insn], index: int,
                             helpers: Dict[int, HelperShape]
                             ) -> Optional[Tuple]:
    """(...) for long `M + Trunc(M * C1) + Random(Trunc(M * C0))`.

    TPC pushes a whole `Trunc(...)` result as a Random limit and
    combines the call 32-bit beside a second trunc (game 13ED
    blocks `.2D8D/.2EA6/.2F11/.2F6B`, probe RNDAR Q04/Q05):
    `Widen(M) ; int_to_real ; Const ; mul ; trunc ; push ax ;
    call Random ; [inc|add addend] ; xor dx, dx ; push dx ;
    push ax ; Widen(M) ; int_to_real ; Const ; mul ; trunc ;
    mov cx, ax ; mov bx, dx ; Widen(M) ; add|sub ax, cx ;
    adc|sbb dx, bx ; pop cx ; pop bx ; add|sub ax, cx ;
    adc|sbb dx, bx`. All three widened leaves must name the
    same cell (the probe covers the same-variable form).
    Returns (ref, signed, const0, const1, addend, is_add, byte
    length) with ref ("mem", off) / ("frame+", disp), consts
    raw six-byte Reals, and is_add for the final combine.
    Only named helpers match; any reloc in setup declines.
    """
    total = len(insns)

    def hname(ins: Insn) -> Optional[str]:
        if ins.id != X86_INS_LCALL or ins.far_call is None:
            return None
        got = helpers.get(ins.far_call[1])
        return got.name if got is not None else None

    def widen(pos: int) -> Optional[Tuple[Tuple, bool, int]]:
        if pos + 1 >= total:
            return None
        load, wide = insns[pos:pos + 2]
        if load.reloc or load.id != X86_INS_MOV:
            return None
        raw = load.raw
        ref: object = None
        if len(raw) == 3 and raw[:1] == b"\xa1":
            ref = ("mem", int.from_bytes(raw[1:3], "little"))
        elif len(raw) == 3 and raw[:2] == b"\x8b\x46":
            disp = int.from_bytes(raw[2:3], "little", signed=True)
            if disp <= 0:
                return None
            ref = ("frame+", disp)
        else:
            return None
        if wide.reloc:
            return None
        if wide.raw == b"\x99":
            return ref, True, pos + 2
        if wide.raw == b"\x31\xd2":
            return ref, False, pos + 2
        return None

    def const(pos: int) -> Optional[Tuple[bytes, int]]:
        if pos + 2 >= total:
            return None
        cx, si, di = insns[pos:pos + 3]
        if cx.reloc or si.reloc or di.reloc:
            return None
        if len(cx.raw) != 3 or cx.raw[:1] != b"\xb9":
            return None
        if len(si.raw) != 3 or si.raw[:1] != b"\xbe":
            return None
        if len(di.raw) == 3 and di.raw[:1] == b"\xbf":
            dival = int.from_bytes(di.raw[1:3], "little")
        elif di.raw == b"\x31\xff":
            dival = 0
        else:
            return None
        cxval = int.from_bytes(cx.raw[1:3], "little")
        sival = int.from_bytes(si.raw[1:3], "little")
        raw = bytes([cxval & 0xFF, (cxval >> 8) & 0xFF,
                     sival & 0xFF, (sival >> 8) & 0xFF,
                     dival & 0xFF, (dival >> 8) & 0xFF])
        return raw, pos + 3

    def trunc_at(pos: int) -> Optional[int]:
        if pos >= total:
            return None
        ins = insns[pos]
        if hname(ins) != "real_trunc":
            return None
        return pos + 1

    def int_to_real_at(pos: int) -> Optional[int]:
        if pos >= total:
            return None
        ins = insns[pos]
        if hname(ins) != "int_to_real":
            return None
        return pos + 1

    def mul_at(pos: int) -> Optional[int]:
        if pos >= total:
            return None
        ins = insns[pos]
        if hname(ins) != "real_mul":
            return None
        return pos + 1

    # Limit trunc: widen, convert, const, mul, trunc.
    got = widen(index)
    if got is None:
        return None
    ref, signed, pos = got
    pos2 = int_to_real_at(pos)
    if pos2 is None:
        return None
    gotc = const(pos2)
    if gotc is None:
        return None
    const0, pos = gotc
    pos2 = mul_at(pos)
    if pos2 is None:
        return None
    pos2 = trunc_at(pos2)
    if pos2 is None:
        return None
    pos = pos2
    # Pushed limit into a bare-push Random head.
    if pos + 1 >= total:
        return None
    push, call = insns[pos:pos + 2]
    if push.reloc or push.raw != b"\x50":
        return None
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "random_limit":
        return None
    pos += 2
    addend = 0
    while pos < total and not insns[pos].reloc \
            and insns[pos].raw == b"\x40":
        addend += 1
        pos += 1
    if pos < total and not insns[pos].reloc \
            and insns[pos].id == X86_INS_ADD \
            and len(insns[pos].raw) == 3 \
            and insns[pos].raw[:1] == b"\x05":
        addend += int.from_bytes(insns[pos].raw[1:3], "little")
        pos += 1
    # Stashed as a pushed dx:ax pair for the later long combine.
    if pos + 2 >= total:
        return None
    zero, pdx, pax = insns[pos:pos + 3]
    if zero.reloc or zero.raw != b"\x31\xd2":
        return None
    if pdx.reloc or pdx.raw != b"\x52":
        return None
    if pax.reloc or pax.raw != b"\x50":
        return None
    pos += 3
    # Main trunc into cx:bx.
    got = widen(pos)
    if got is None:
        return None
    ref2, _, pos = got
    if ref2 != ref:
        return None
    pos2 = int_to_real_at(pos)
    if pos2 is None:
        return None
    gotc = const(pos2)
    if gotc is None:
        return None
    const1, pos = gotc
    pos2 = mul_at(pos)
    if pos2 is None:
        return None
    pos2 = trunc_at(pos2)
    if pos2 is None:
        return None
    pos = pos2
    if pos + 1 >= total:
        return None
    movcx, movbx = insns[pos:pos + 2]
    if movcx.reloc or movcx.raw != b"\x8b\xc8":
        return None
    if movbx.reloc or movbx.raw != b"\x8b\xda":
        return None
    pos += 2
    # Minuend widen, first combine, pops, final combine.
    got = widen(pos)
    if got is None:
        return None
    ref3, _, pos = got
    if ref3 != ref:
        return None
    if pos + 1 >= total:
        return None
    combine, carry = insns[pos:pos + 2]
    if combine.reloc or combine.raw not in (b"\x03\xc1",
                                            b"\x2b\xc1"):
        return None
    want = b"\x13\xd3" if combine.raw == b"\x03\xc1" \
        else b"\x1b\xd3"
    if carry.reloc or carry.raw != want:
        return None
    pos += 2
    if pos + 3 >= total:
        return None
    popcx, popbx, combine2, carry2 = insns[pos:pos + 4]
    if popcx.reloc or popcx.raw != b"\x59":
        return None
    if popbx.reloc or popbx.raw != b"\x5b":
        return None
    if combine2.reloc or combine2.raw not in (b"\x03\xc1",
                                              b"\x2b\xc1"):
        return None
    want2 = b"\x13\xd3" if combine2.raw == b"\x03\xc1" \
        else b"\x1b\xd3"
    if carry2.reloc or carry2.raw != want2:
        return None
    if combine.raw != combine2.raw:
        return None
    pos += 4
    return ref, signed, const0, const1, addend, \
        combine.raw == b"\x03\xc1", sum(
            len(ins.raw) for ins in insns[index:pos])


def random_two_call(insns: List[Insn], index: int,
                    helpers: Dict[int, HelperShape]
                    ) -> Optional[Tuple]:
    """(...) for `Random(A) +/- Random(B)` two-call combines.

    Right-first evaluation (RNDAR A08/A09/M08/M09, probe
    RNDFULL): the first head with its addend, `push ax`, the
    second head with its addend, `pop dx`, then `add ax, dx`
    (A09), `sub ax, dx` (A08) or `mul dx` (M08/M09). Returns
    (first..., second..., op, byte length) with each side
    (limit kind, limit, addend). Only Random helpers match.
    """

    def one(pos: int):
        got = _random_head(insns, pos, helpers)
        if got is None:
            return None
        kind, value, doublings, computed, addend, callee, head_len = got
        if doublings or computed or callee != ("helper", "random_limit") \
                or kind not in ("imm", "mem", "varpush", "byte",
                                "cbwbyte"):
            return None
        end = pos
        seen = 0
        while seen < head_len:
            seen += len(insns[end].raw)
            end += 1
        if seen != head_len:
            return None
        return kind, value, addend, end

    total = len(insns)
    first = one(index)
    if first is None:
        return None
    _, _, _, end = first
    if end >= total or insns[end].reloc or insns[end].raw != b"\x50":
        return None
    second = one(end + 1)
    if second is None:
        return None
    _, _, _, end2 = second
    if end2 + 1 >= total:
        return None
    pop, combine = insns[end2:end2 + 2]
    if pop.reloc or pop.raw != b"\x5a":
        return None
    if combine.reloc or combine.raw not in (b"\x03\xc2", b"\x2b\xc2",
                                             b"\xf7\xe2"):
        return None
    op = "add" if combine.raw == b"\x03\xc2" else \
        "sub" if combine.raw == b"\x2b\xc2" else "mul"
    return first[:3], second[:3], op, sum(
        len(ins.raw) for ins in insns[index:end2 + 2])


def random_call_push(insns: List[Insn], index: int,
                     helpers: Dict[int, HelperShape]
                     ) -> Optional[Tuple[str, int, int, int]]:
    """(limit kind, limit, addend, byte length) through `push ax`.

    A Random result passed straight as a call argument (RNDAR
    C04/C05/C07, game 0D57:5411 `Delay(Random(9))`): the head
    with its inc/add addend, then `push ax`. The callee
    resolution stays with the caller (entries/sigs name far
    calls, slots name near ones). Any relocated setup
    declines; the call itself carries the transfer reloc.
    """
    got = _random_head(insns, index, helpers)
    if got is None:
        return None
    kind, value, doublings, computed, addend, callee, head_len = got
    if doublings or computed or callee != ("helper", "random_limit"):
        return None
    pos = index
    seen = 0
    while seen < head_len:
        seen += len(insns[pos].raw)
        pos += 1
    if seen != head_len or pos >= len(insns) \
            or insns[pos].reloc or insns[pos].raw != b"\x50":
        return None
    return kind, value, addend, sum(
        len(ins.raw) for ins in insns[index:pos + 1])


def random_cond_cmp(insns: List[Insn], index: int,
                    helpers: Dict[int, HelperShape]
                    ) -> Optional[Tuple[str, int, int, int, int]]:
    """(limit kind, limit, addend, constant, byte length) for compares.

    `if Random(N)[ + C] <rel> K` (RNDAR C01): the head with its
    addend, then `cmp ax, imm16`. The jump stays with the
    caller. Only the Random helper matches. Any relocated
    setup declines.
    """
    got = _random_head(insns, index, helpers)
    if got is None:
        return None
    kind, value, doublings, computed, addend, callee, head_len = got
    if doublings or computed or callee != ("helper", "random_limit"):
        return None
    pos = index
    seen = 0
    while seen < head_len:
        seen += len(insns[pos].raw)
        pos += 1
    if seen != head_len or pos >= len(insns):
        return None
    cmp_ = insns[pos]
    if cmp_.reloc or cmp_.id != X86_INS_CMP \
            or cmp_.raw[:1] != b"\x3d" or len(cmp_.raw) != 3:
        return None
    return kind, value, addend, int.from_bytes(
        cmp_.raw[1:3], "little"), sum(
            len(ins.raw) for ins in insns[index:pos + 1])


def random_divmod(insns: List[Insn], index: int,
                  helpers: Dict[int, HelperShape]
                  ) -> Optional[Tuple[str, int, int, str, object, int]]:
    """(limit kind, limit, addend, form, divisor, length) for div/mod.

    `Random(N)[ + C] div|mod K|V` (RNDAR M05/M06): the head with
    its addend, `xor dx, dx`, `div cx` (constant divisor, M05)
    or `div word ptr [V]` (M06), then `xchg dx, ax` for `mod`
    (the quotient form has no xchg). The divisor is ("imm",
    value) or ("mem", offset); form is "mod" or "div". Only
    the Random helper matches. Any relocated setup declines.
    """
    got = _random_head(insns, index, helpers)
    if got is None:
        return None
    kind, value, doublings, computed, addend, callee, head_len = got
    if doublings or computed or callee != ("helper", "random_limit"):
        return None
    pos = index
    seen = 0
    while seen < head_len:
        seen += len(insns[pos].raw)
        pos += 1
    if seen != head_len or pos + 1 >= len(insns):
        return None
    zero, div = insns[pos:pos + 2]
    if zero.reloc or zero.raw != b"\x31\xd2":
        return None
    pos += 1
    if pos + 1 >= len(insns):
        return None
    # The constant divisor rides `mov cx, K` after the zeroing
    # (RNDAR M05); a variable divisor is `div word ptr [V]`
    # (RNDAR M06).
    movcx, div = insns[pos:pos + 2]
    if not movcx.reloc and movcx.id == X86_INS_MOV \
            and movcx.raw[:1] == b"\xb9" and len(movcx.raw) == 3 \
            and not div.reloc and div.raw == b"\xf7\xf1":
        divisor = ("imm", int.from_bytes(movcx.raw[1:3], "little"))
        pos += 2
    elif not div.reloc and div.id == X86_INS_DIV \
            and len(div.raw) == 4 and div.raw[:2] == b"\xf7\x36":
        divisor = ("mem", int.from_bytes(div.raw[2:4], "little"))
        pos += 1
    else:
        return None
    form = "div"
    if pos < len(insns) and not insns[pos].reloc \
            and insns[pos].raw == b"\x92":
        form = "mod"
        pos += 1
    length = sum(len(ins.raw) for ins in insns[index:pos])
    return kind, value, addend, form, divisor, length


def random_frame_call(insns: List[Insn], index: int,
                      helpers: Dict[int, HelperShape]
                      ) -> Optional[Tuple[int, int, str, int, int, int]]:
    """(depth, width, limit kind, limit, addend, length) for a frame store.

    `L := Random(N)` with L a frame local (probe RF1 in
    probes/py/randframe_probe.py): the random_call head with a
    constant limit, a value parameter push (`push [bp+N]`) or a
    global word limit, the fingerprinted Random core, optional
    inc/add addends, then a direct store of ax (Word/Integer
    destination) or al (Byte/ShortInt destination):

        mov ax, N ; push ax
        | push word ptr [bp+N]      (value parameter)
        | push word ptr [V]         (global word)
        call far Random
        [inc ax]* [add ax, C]
        mov [bp-N], ax | mov [bp-N], al

    Only the Random helper matches: a user function result needs
    its signature. The addend is the inc chain plus the add
    immediate (as in random_call). Any relocated instruction but
    the call declines.
    """
    got = _random_head(insns, index, helpers)
    if got is None:
        return None
    kind, limit, doublings, computed, addend, callee, head_len = got
    if doublings or computed or callee != ("helper", "random_limit") \
            or kind not in ("imm", "varpush", "local", "mem",
                            "byte", "cbwbyte", "frame"):
        return None
    lkind = {"imm": "imm", "varpush": "var",
             "local": "local", "mem": "mem", "byte": "byte",
             "cbwbyte": "cbwbyte", "frame": "frame"}[kind]
    pos = index
    seen = 0
    while seen < head_len:
        seen += len(insns[pos].raw)
        pos += 1
    if seen != head_len or pos >= len(insns):
        return None
    store = insns[pos]
    if store.reloc or len(store.raw) not in (3, 4):
        return None
    width = 0
    if store.raw[:2] in (b"\x89\x46", b"\x89\x86"):
        width = 2
    elif store.raw[:2] in (b"\x88\x46", b"\x88\x86"):
        width = 1
    else:
        return None
    depth = int.from_bytes(store.raw[2:], "little", signed=True)
    if depth >= 0:
        return None
    length = sum(len(ins.raw) for ins in insns[index:pos + 1])
    return -depth, width, lkind, limit, addend, length


def random_add_call(insns: List[Insn], index: int,
                    helpers: Dict[int, HelperShape]
                    ) -> Optional[Tuple[int, int, int, int]]:
    """(dst offset, byte offset, const, byte length) for Random sums.

    Item 4 statement catalog. `W := Random(N) + Random(X)`
    with X byte-fed (probes RNDADD/RNDFULL in
    probes/py/arith_probe.py and probes/py/min1610_probe.py):
    TPC evaluates right to left, so the byte-fed call comes
    first in bytes -

        mov al, [B] ; cbw ; push ax
        call far Random-limit helper          (t1)
        push ax
        mov ax, N ; push ax
        call far Random-limit helper          (t2)
        pop dx
        add ax, dx
        mov word ptr [W], ax

    Both helpers match by fingerprint like random_call; the
    argument setups and the store carry no relocations. Only
    this operand order occurs (a const-first byte layout
    would read `Random(X) + Random(N)` instead).
    """
    if index + 10 >= len(insns):
        return None
    mov, ext, push, call, save, mov2, push2, call2, pop, add, \
        store = insns[index:index + 11]
    for ins in (mov, ext, push, save, mov2, push2, pop, add,
                store):
        if ins.reloc:
            return None
    if mov.id != X86_INS_MOV or mov.raw[:1] != b"\xa0" \
            or len(mov.raw) != 3:
        return None
    if ext.raw != b"\x98" or len(ext.raw) != 1:
        return None
    if push.id != X86_INS_PUSH or push.raw != b"\x50":
        return None
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "random_limit":
        return None
    if save.id != X86_INS_PUSH or save.raw != b"\x50":
        return None
    if mov2.id != X86_INS_MOV or mov2.raw[:1] != b"\xb8" \
            or len(mov2.raw) != 3:
        return None
    if push2.id != X86_INS_PUSH or push2.raw != b"\x50":
        return None
    if call2.id != X86_INS_LCALL or call2.far_call is None:
        return None
    found2 = helpers.get(call2.far_call[1])
    if found2 is None or found2.name != "random_limit":
        return None
    if pop.id != X86_INS_POP or pop.raw != b"\x5a":
        return None
    if add.id != X86_INS_ADD or add.raw != b"\x03\xc2":
        return None
    if store.id != X86_INS_MOV or store.raw[:1] != b"\xa3" \
            or len(store.raw) != 3:
        return None
    byte_off = int.from_bytes(mov.raw[1:3], "little")
    const = int.from_bytes(mov2.raw[1:3], "little")
    dst_off = int.from_bytes(store.raw[1:3], "little")
    length = sum(len(ins.raw)
                 for ins in (mov, ext, push, call, save, mov2,
                             push2, call2, pop, add, store))
    return dst_off, byte_off, const, length


def random_sub_call(insns: List[Insn], index: int,
                    helpers: Dict[int, HelperShape]
                    ) -> Optional[Tuple[int, int, int, int]]:
    """(dst offset, limit, subtrahend, byte length) for Random drains.

    Item 4 statement catalog. `G := G - Random(N) - M` with G
    Integer (probe PI: plain Integer source already lowers
    long - the zero-extended Random plus a sign-widened
    minuend, truncated back on the word store):

        mov ax, N ; push ax
        call far Random-limit helper
        xor dx, dx
        mov cx, ax
        mov bx, dx
        mov ax, [G]
        cwd
        sub ax, cx
        sbb dx, bx
        sub ax, M
        sbb dx, 0
        mov word ptr [G], ax

    The helper matches by fingerprint like random_call; the
    argument setup and the store carry no relocations. Only
    this shape occurs (a Word destination stays word-form).
    """
    if index + 12 >= len(insns):
        return None
    mov, push, call, xor, movcx, movbx, load, cwd, subax, sbbdx, \
        subax2, sbbdx2, store = insns[index:index + 13]
    for ins in (mov, push, xor, movcx, movbx, load, cwd, subax,
                sbbdx, subax2, sbbdx2, store):
        if ins.reloc:
            return None
    if mov.id != X86_INS_MOV or mov.raw[:1] != b"\xb8" \
            or len(mov.raw) != 3:
        return None
    if push.id != X86_INS_PUSH or push.raw != b"\x50":
        return None
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "random_limit":
        return None
    if (xor.id != X86_INS_XOR or _has_pfx(xor.raw, b"\xf0")) or xor.raw != b"\x31\xd2":
        return None
    if movcx.raw != b"\x8b\xc8" or movbx.raw != b"\x8b\xda":
        return None
    if load.id != X86_INS_MOV or load.raw[:1] != b"\xa1" \
            or len(load.raw) != 3:
        return None
    if cwd.raw != b"\x99" or len(cwd.raw) != 1:
        return None
    if subax.raw != b"\x2b\xc1" or sbbdx.raw != b"\x1b\xd3":
        return None
    if (subax2.id != X86_INS_SUB or _has_pfx(subax2.raw, b"\xf0")) or subax2.raw[:1] != b"\x2d" \
            or len(subax2.raw) != 3:
        return None
    if sbbdx2.raw != b"\x83\xda\x00":
        return None
    if store.id != X86_INS_MOV or store.raw[:1] != b"\xa3" \
            or len(store.raw) != 3:
        return None
    limit = int.from_bytes(mov.raw[1:3], "little")
    dst_off = int.from_bytes(load.raw[1:3], "little")
    if dst_off != int.from_bytes(store.raw[1:3], "little"):
        return None
    sub = int.from_bytes(subax2.raw[1:3], "little")
    length = sum(len(ins.raw)
                 for ins in (mov, push, call, xor, movcx, movbx,
                             load, cwd, subax, sbbdx, subax2, sbbdx2,
                             store))
    return dst_off, limit, sub, length


def _self_op_cell(raw: bytes) -> Optional[Tuple[str, int]]:
    if _enabled():
        return _rust.self_op_cell(raw)
    return _self_op_cell_py(raw)


def _self_op_cell_py(raw: bytes) -> Optional[Tuple[str, int]]:
    """(space, ident) for one self-op accumulator access, else None.

    Shared by the Random self-op matchers: the accumulator is
    a global (`A0`-`A3` plus a 2-byte address) or a frame
    slot (`[bp-N]`, disp8 or disp16, never a parameter), and
    the register field must name al/ax. Only the pinned
    accumulator spellings qualify.
    """
    if len(raw) < 2:
        return None
    if raw[0] in (0xA0, 0xA1, 0xA2, 0xA3):
        if len(raw) != 3:
            return None
        return "global", int.from_bytes(raw[1:3], "little")
    modrm = raw[1]
    if (modrm >> 3) & 7 != 0:
        return None
    if modrm & 0xC7 == 0x46:
        if len(raw) != 3:
            return None
        disp = int.from_bytes(raw[2:3], "little", signed=True)
    elif modrm & 0xC7 == 0x86:
        if len(raw) != 4:
            return None
        disp = int.from_bytes(raw[2:4], "little", signed=True)
    else:
        return None
    if disp >= 0:
        return None
    return "local", -disp


def random_byte_self_op(insns: List[Insn], index: int,
                        helpers: Dict[int, HelperShape]
                        ) -> Optional[Tuple[str, int, int, str, int]]:
    """(space, ident, limit, op, byte length) for `B := B +/- Random(N)`.

    Item 4 statement catalog. A Byte self-op with a Random
    right operand (probes N1/N2 in probes/py/rndnop_probe.py
    over globals, F1/F2 over frame locals): the limit head,
    the Random call, the word park in dx, the zero-extended
    byte load, the word combine, and the truncated byte
    store:

        mov ax, N ; push ax
        call far Random-limit helper
        mov dx, ax                      (8B D0, non-canonical)
        mov al, [G] / [bp-N]            (A0 / 8A46 / 8A86)
        xor ah, ah
        add/sub ax, dx                  (03 C2 / 2B C2, non-canonical)
        mov [G] / [bp-N], al            (A2 / 8846 / 8886)

    The helper matches by fingerprint like random_call; the
    park and combine keep TPC's non-canonical direction
    (probe DU), so only Pascal regeneration reproduces
    them - BASM text would assemble the other way. `space`
    is "global" (ident the data offset) or "local" (ident
    the frame depth); load and store must name the same
    cell. Only the immediate-limit head occurs.
    """
    if index + 8 > len(insns):
        return None
    mov, push, call, park, load, zero, combine, store = \
        insns[index:index + 8]
    for ins in (mov, push, park, load, zero, combine, store):
        if ins.reloc:
            return None
    if mov.id != X86_INS_MOV or mov.raw[:1] != b"\xb8" \
            or len(mov.raw) != 3:
        return None
    if push.id != X86_INS_PUSH or push.raw != b"\x50":
        return None
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "random_limit":
        return None
    if park.raw != b"\x8b\xd0":
        return None
    if load.id != X86_INS_MOV:
        return None
    cell = _self_op_cell(load.raw)
    if cell is None or load.raw[0] not in (0xA0, 0x8A):
        return None
    if zero.raw != b"\x30\xe4":
        return None
    if combine.raw == b"\x03\xc2":
        op = "+"
    elif combine.raw == b"\x2b\xc2":
        op = "-"
    else:
        return None
    if store.id != X86_INS_MOV:
        return None
    scell = _self_op_cell(store.raw)
    if scell is None or store.raw[0] not in (0xA2, 0x88) \
            or scell != cell:
        return None
    limit = int.from_bytes(mov.raw[1:3], "little")
    length = sum(len(ins.raw)
                 for ins in (mov, push, call, park, load, zero,
                             combine, store))
    return cell[0], cell[1], limit, op, length


def random_int_self_op(insns: List[Insn], index: int,
                       helpers: Dict[int, HelperShape]
                       ) -> Optional[Tuple[str, int, int, str, int]]:
    """(space, ident, limit, op, byte length) for `I := I +/- Random(N)`.

    Item 4 statement catalog. An Integer self-op with a
    Random right operand (probes N3/N4 in
    probes/py/rndnop_probe.py over globals, F3/F4 over
    frame locals): the limit head, the Random call, the
    long stash in cx:bx, the sign-widened load, the long
    combine, and the truncated word store:

        mov ax, N ; push ax
        call far Random-limit helper
        xor dx, dx
        mov cx, ax                      (8B C8, non-canonical)
        mov bx, dx                      (8B DA, non-canonical)
        mov ax, [G] / [bp-N]            (A1 / 8B46 / 8B86)
        cwd
        add/sub ax, cx                  (03 C1 / 2B C1)
        adc/sbb dx, bx                  (13 D3 / 1B D3)
        mov [G] / [bp-N], ax            (A3 / 8946 / 8986)

    The helper matches by fingerprint like random_call.
    The long lowering truncated back on the word store is
    the Integer spelling (probe PI pins it for Integer
    drains); probes F5/F6 prove Word destinations stay
    word-form, so Word never matches here. `space` is
    "global" or "local" like random_byte_self_op; load and
    store must name the same cell. Only the immediate-limit
    head occurs.
    """
    if index + 11 > len(insns):
        return None
    mov, push, call, xor, movcx, movbx, load, cwd, low, high, \
        store = insns[index:index + 11]
    for ins in (mov, push, xor, movcx, movbx, load, cwd, low,
                high, store):
        if ins.reloc:
            return None
    if mov.id != X86_INS_MOV or mov.raw[:1] != b"\xb8" \
            or len(mov.raw) != 3:
        return None
    if push.id != X86_INS_PUSH or push.raw != b"\x50":
        return None
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "random_limit":
        return None
    if xor.raw != b"\x31\xd2":
        return None
    if movcx.raw != b"\x8b\xc8" or movbx.raw != b"\x8b\xda":
        return None
    if load.id != X86_INS_MOV:
        return None
    cell = _self_op_cell(load.raw)
    if cell is None or load.raw[0] not in (0xA1, 0x8B):
        return None
    if cwd.raw != b"\x99" or len(cwd.raw) != 1:
        return None
    if low.raw == b"\x03\xc1" and high.raw == b"\x13\xd3":
        op = "+"
    elif low.raw == b"\x2b\xc1" and high.raw == b"\x1b\xd3":
        op = "-"
    else:
        return None
    if store.id != X86_INS_MOV:
        return None
    scell = _self_op_cell(store.raw)
    if scell is None or store.raw[0] not in (0xA3, 0x89) \
            or scell != cell:
        return None
    limit = int.from_bytes(mov.raw[1:3], "little")
    length = sum(len(ins.raw)
                 for ins in (mov, push, call, xor, movcx, movbx,
                             load, cwd, low, high, store))
    return cell[0], cell[1], limit, op, length


def text_file_arm(insns: List[Insn], index: int
                  ) -> Optional[Tuple[int, int]]:
    """(file offset, instruction count) for a Text file setup.

    A near Text variable is `mov di, F ; push ds ; push di`; a
    frame-local Text is `lea di, [bp-N] ; push ss ; push di`.
    The local form returns the negative displacement, which the
    rows resolve against the declared frame Text (see
    _render_write and the read rows). Any relocation declines.
    """
    if index < len(insns) \
            and insns[index].raw[:1] not in (b"\xbf", b"\x8d"):
        return None
    if index + 3 > len(insns):
        return None
    first, push_seg, push_di = insns[index:index + 3]
    if first.reloc or push_seg.reloc or push_di.reloc \
            or push_di.id != X86_INS_PUSH or push_di.raw != b"\x57":
        return None
    if first.id == X86_INS_MOV and first.raw[:1] == b"\xbf" \
            and len(first.raw) == 3 and push_seg.raw == b"\x1e":
        return int.from_bytes(first.raw[1:3], "little"), 3
    if first.id == X86_INS_LEA \
            and first.raw[:2] in (b"\x8d\xbe", b"\x8d\x7e") \
            and len(first.raw) in (4, 3) and push_seg.raw == b"\x16":
        disp = int.from_bytes(first.raw[2:], "little", signed=True)
        if disp < 0:
            return disp, 3
    return None


def read_int_call(insns: List[Insn], index: int,
                    helpers: Dict[int, HelperShape]
                    ) -> Optional[Tuple[int, Tuple[str, int], bool, int]]:
    """(file offset, destination, terminator, byte length) for Read/ReadLn.

    Item 4 statement catalog. Compiler intrinsic (see the module docstring listing). `insns` is decoded instructions in
    address order and `index` a position in it; the shape is the
    argument sequence a numeric `Read`/`ReadLn` call compiles to
    (probe RD701 in probes/py/rd701_probe.py: same skeleton as the
    string form, but the integer arm takes the file alone and the
    value lands by store width):

        mov di, file ; push ds ; push di
        call far Read-Int arm
        mov [W], ax  |  mov [B], al  |  mov [L], ax ; mov [L+2], dx
        call far Write closer | call far ReadLn terminator
        call far IOResult

    The helpers are matched by fingerprint (see helpers.py), not by
    offset, since System offsets move per program. The destination
    returns as ("word", offset), ("byte", offset), or ("long", low
    offset); a long pair must be contiguous. The far calls carry
    relocated segment words (the loader rewrites them), but the
    argument setup and stores are plain code, so a relocated
    instruction there means the bytes are not this shape. Some
    builds read integers through a dedicated 072D-class arm while
    the stock toolchain reuses the string arm, so converted sites
    substitute the helper exactly like every other helper move.
    The file arm may also be frame-local (`lea di, [bp-N] ;
    push ss ; push di`): the negative depth is returned so the
    row can name the declared local.
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, setup_len = file_arm
    if index + setup_len + 1 > len(insns):
        return None
    setup = insns[index:index + setup_len]
    arm = insns[index + setup_len]
    if arm.far_call is None or arm.id != X86_INS_LCALL:
        return None
    found = helpers.get(arm.far_call[1])
    if found is None or found.name != "text_read_int":
        return None
    rest = insns[index + setup_len + 1:]
    if not rest:
        return None
    first = rest[0]
    if first.reloc:
        return None
    # Longest match first: a LongInt pair opens with a word store.
    if first.id == X86_INS_MOV and first.raw[:1] == b"\xa3" \
            and len(first.raw) == 3 and len(rest) > 1 \
            and rest[1].id == X86_INS_MOV and not rest[1].reloc \
            and rest[1].raw[:1] == b"\x89" and len(rest[1].raw) == 4:
        low = int.from_bytes(first.raw[1:3], "little")
        high = int.from_bytes(rest[1].raw[2:4], "little")
        if high != low + 2:
            return None
        dest: Tuple[str, int] = ("long", low)
        used = list(setup) + [arm, first, rest[1]]
        tail = rest[2:]
    elif first.id == X86_INS_MOV and first.raw[:1] == b"\xa3" \
            and len(first.raw) == 3:
        dest = ("word", int.from_bytes(first.raw[1:3], "little"))
        used = list(setup) + [arm, first]
        tail = rest[1:]
    elif first.id == X86_INS_MOV and first.raw[:1] == b"\xa2" \
            and len(first.raw) == 3:
        dest = ("byte", int.from_bytes(first.raw[1:3], "little"))
        used = list(setup) + [arm, first]
        tail = rest[1:]
    else:
        return None
    if len(tail) < 2:
        return None
    closer, check = tail[0], tail[1]
    if closer.far_call is None or closer.id != X86_INS_LCALL \
            or check.far_call is None or check.id != X86_INS_LCALL:
        return None
    middle = helpers.get(closer.far_call[1])
    last = helpers.get(check.far_call[1])
    if middle is None or last is None or last.name != "io_check":
        return None
    if middle.name == "text_write_close":
        terminator = False
    elif middle.name == "text_readln":
        terminator = True
    else:
        return None
    used.extend((closer, check))
    return file_off, dest, terminator, sum(len(ins.raw) for ins in used)


def read_char_call(insns: List[Insn], index: int,
                   helpers: Dict[int, HelperShape]
                   ) -> Optional[Tuple[int, Tuple[str, int], bool, int]]:
    """(file offset, destination, terminator, byte length) for Read/ReadLn.

    Item 4 statement catalog. The `Read`/`ReadLn(Text, c)` shape
    with a Char destination (probes RC2/RC5/RC6/RC7 in
    probes/py/readchar_probe.py: the same skeleton as
    read_int_call, but the char arm returns the character in
    al; a Byte destination reads a number through a wider
    core instead, RC3/RC4):

        mov di, file ; push ds ; push di
        call far Read-Char arm
        mov [C], al  |  mov [bp-N], al
        call far Write closer | call far ReadLn terminator
        call far IOResult

    The destination returns as ("global", offset) for the
    A2 store or ("frame", depth) for the 88 46/86 store
    (positive depth, like frame locals are keyed). Helpers
    match by fingerprint; any relocated instruction in the
    setup or store means the bytes are not this shape.
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, setup_len = file_arm
    if index + setup_len + 1 > len(insns):
        return None
    setup = insns[index:index + setup_len]
    arm = insns[index + setup_len]
    if arm.far_call is None or arm.id != X86_INS_LCALL:
        return None
    found = helpers.get(arm.far_call[1])
    if found is None or found.name != "text_read_char":
        return None
    rest = insns[index + setup_len + 1:]
    if not rest:
        return None
    first = rest[0]
    if first.reloc or first.id != X86_INS_MOV:
        return None
    if first.raw[:1] == b"\xa2" and len(first.raw) == 3:
        dest: Tuple[str, int] = ("global",
                                 int.from_bytes(first.raw[1:3],
                                                "little"))
    elif first.raw[:2] == b"\x88\x46" and len(first.raw) == 3:
        disp = int.from_bytes(first.raw[2:3], "little", signed=True)
        if disp >= 0:
            return None
        dest = ("frame", -disp)
    elif first.raw[:2] == b"\x88\x86" and len(first.raw) == 4:
        disp = int.from_bytes(first.raw[2:4], "little", signed=True)
        if disp >= 0:
            return None
        dest = ("frame", -disp)
    else:
        return None
    tail = rest[1:]
    if len(tail) < 2:
        return None
    closer, check = tail[0], tail[1]
    if closer.far_call is None or closer.id != X86_INS_LCALL \
            or check.far_call is None or check.id != X86_INS_LCALL:
        return None
    middle = helpers.get(closer.far_call[1])
    last = helpers.get(check.far_call[1])
    if middle is None or last is None or last.name != "io_check":
        return None
    if middle.name == "text_write_close":
        terminator = False
    elif middle.name == "text_readln":
        terminator = True
    else:
        return None
    used = list(setup) + [arm, first, closer, check]
    return file_off, dest, terminator, sum(len(ins.raw) for ins in used)


def read_int_tablecell_call(insns: List[Insn], index: int,
                            helpers: Dict[int, HelperShape]
                            ) -> Optional[Tuple[int, Tuple, bool, int]]:
    """(file offset, table part, terminator, byte length).

    A `Read`/`ReadLn` of one Integer into a scaled record byte
    cell (probes T1/T3 in probes/py/readcell_probe.py):

        <file arm>
        call far text_read_int
        mov cl, al                          ($8A $C8 park)
        mov al, [counter] ; xor ah, ah      (byte counter)
        mov dx, imm16 ; mul dx              (stride)
        mov di, ax                          ($8B $F8)
        mov [di + disp], cl                 (byte cell store)
        call far ReadLn terminator or Write closer
        call far io_check

    The value parks in cl while ax builds the mul index (the
    park encoding is probe-pinned: TPC codegen emits $8A
    here). The part mirrors str_table_arm ("table", space,
    ident, adjust, factor, base) with the store displacement
    as the folded base; no index adjust occurs. Both
    terminator closers share the parse; the word-park twin
    (probe T2) is a different store shape and stays out.
    Any relocated instruction stays bytes.
    """
    setup_len = 0
    setup: List[Insn] = []
    file_off: Optional[int] = None
    arm = text_file_arm(insns, index)
    if arm is not None:
        file_off, setup_len = arm
        setup = insns[index:index + setup_len]
    if file_off is None:
        return None
    pos = index + setup_len
    if pos + 10 > len(insns):
        return None
    call, park = insns[pos], insns[pos + 1]
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "text_read_int":
        return None
    if park.raw != b"\x8a\xc8" or park.reloc:
        return None
    load, widen = insns[pos + 2], insns[pos + 3]
    space = None
    ident = 0
    if load.raw[:2] == b"\x8a\x86" and len(load.raw) == 4 \
            and not load.reloc:
        disp = int.from_bytes(load.raw[2:4], "little", signed=True)
        if disp < 0:
            space, ident = "local", -disp
    elif load.raw[:2] == b"\x8a\x46" and len(load.raw) == 3 \
            and not load.reloc:
        disp = int.from_bytes(load.raw[2:3], "little", signed=True)
        if disp < 0:
            space, ident = "local", -disp
    elif load.raw[:1] == b"\xa0" and len(load.raw) == 3 \
            and not load.reloc:
        space, ident = "global", int.from_bytes(load.raw[1:3],
                                                "little")
    if space is None or widen.raw != b"\x30\xe4" or widen.reloc:
        return None
    mov_dx, mul, mov_di = insns[pos + 4:pos + 7]
    if mov_dx.raw[:1] != b"\xba" or len(mov_dx.raw) != 3 \
            or mov_dx.reloc or mul.raw != b"\xf7\xe2" or mul.reloc \
            or mov_di.raw != b"\x8b\xf8" or mov_di.reloc:
        return None
    factor = int.from_bytes(mov_dx.raw[1:3], "little")
    if factor == 0:
        return None
    store = insns[pos + 7]
    if store.id != X86_INS_MOV or store.reloc \
            or store.raw[:1] != b"\x88" or len(store.raw) not in (3, 4):
        return None
    modrm = store.raw[1]
    want = 0x85 if len(store.raw) == 4 else 0x45
    if modrm & 0xC7 != want or (modrm >> 3) & 7 != 1:
        return None
    base = int.from_bytes(store.raw[2:], "little", signed=True)
    closer, check = insns[pos + 8], insns[pos + 9]
    if closer.far_call is None or closer.id != X86_INS_LCALL \
            or check.far_call is None or check.id != X86_INS_LCALL:
        return None
    middle = helpers.get(closer.far_call[1])
    last = helpers.get(check.far_call[1])
    if middle is None or last is None or last.name != "io_check":
        return None
    if middle.name == "text_write_close":
        terminator = False
    elif middle.name == "text_readln":
        terminator = True
    else:
        return None
    length = sum(len(ins.raw) for ins in insns[index:pos + 10])
    return file_off, ("table", space, ident, 0, factor, base), \
        terminator, length


def read_int_wordcell_call(insns: List[Insn], index: int,
                           helpers: Dict[int, HelperShape]
                           ) -> Optional[Tuple[int, Tuple, bool, int]]:
    """(file offset, field part, terminator, byte length).

    A `Read`/`ReadLn` of one Integer into a scaled record word
    cell (probe T464 in probes/py/idxscale_probe.py):

        <file arm>
        call far text_read_int
        mov cx, ax
        <scaled index>                  (see _ifield_scaled)
        mov [di + D], cx
        call far ReadLn terminator or Write closer
        call far io_check

    The value parks in cx while ax builds the index (any
    scaled spelling, including the nested 15-stride table
    keyed by the stride-4 table's field). The part is the
    ("ifield", ...) scaled_word_field shape with width 2;
    layouts and names resolve at the row. Any relocated
    instruction stays bytes.
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, setup_len = file_arm
    pos = index + setup_len
    total = len(insns)
    if pos + 1 >= total:
        return None
    call, park = insns[pos], insns[pos + 1]
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "text_read_int":
        return None
    if park.raw != b"\x8b\xc8" or park.reloc:
        return None
    try:
        scaled = _ifield_scaled(insns, pos + 2, total)
    except Exception:
        scaled = None
    if scaled is None:
        return None
    (counter, factor), end = scaled
    if end + 3 > total:
        return None
    store = insns[end]
    if store.id != X86_INS_MOV or store.reloc \
            or store.raw[:2] not in (b"\x89\x8d", b"\x89\x4d") \
            or len(store.raw) not in (3, 4):
        return None
    if len(store.raw) == 4 and store.raw[:2] != b"\x89\x8d":
        return None
    if len(store.raw) == 3 and store.raw[:2] != b"\x89\x4d":
        return None
    disp = int.from_bytes(store.raw[2:], "little")
    closer, check = insns[end + 1], insns[end + 2]
    if closer.far_call is None or closer.id != X86_INS_LCALL \
            or check.far_call is None or check.id != X86_INS_LCALL:
        return None
    middle = helpers.get(closer.far_call[1])
    last = helpers.get(check.far_call[1])
    if middle is None or last is None or last.name != "io_check":
        return None
    if middle.name == "text_write_close":
        terminator = False
    elif middle.name == "text_readln":
        terminator = True
    else:
        return None
    length = sum(len(ins.raw) for ins in insns[index:end + 3])
    return file_off, ("ifield", counter, factor, disp, 2), \
        terminator, length


def _plaintable_byte_arm(insns: Sequence[Insn], pos: int
                         ) -> Optional[Tuple[Tuple[str, int], int]]:
    """((counter space, ident), instruction count) for a shl table arm.

    A byte counter scaled once (`mov al, I ; xor ah, ah ;
    mov di, ax ; shl di, 1`) addressing stride-2 cells: the
    frame-local, value-param, and global counter spellings
    TPC emits ahead of a folded `[di + D]` word access
    (probes R1/A4 in probes/py/absoverlay_probe.py pin the
    param form, the 13ED P3082 game bytes the frame form).
    The xor-zeroed ah is unsigned-only, so the counter is
    Byte-typed at the row. Any relocation declines.
    """
    total = len(insns)
    if pos + 4 > total:
        return None
    load = insns[pos]
    if load.reloc or load.id != X86_INS_MOV:
        return None
    raw = load.raw
    if raw[:1] == b"\xa0" and len(raw) == 3:
        space, ident = "global", int.from_bytes(raw[1:3], "little")
    elif raw[:1] == b"\x8a" and len(raw) in (3, 4):
        modrm = raw[1]
        if modrm & 0xC7 == 0x46 and (modrm >> 3) & 7 == 0:
            disp = int.from_bytes(raw[2:], "little", signed=True)
            if disp >= 0:
                if disp < 4:
                    return None
                space, ident = "param", disp
            else:
                space, ident = "local", -disp
        elif modrm & 0xC7 == 0x86 and (modrm >> 3) & 7 == 0 \
                and len(raw) == 4:
            disp = int.from_bytes(raw[2:4], "little", signed=True)
            if disp >= 0:
                if disp < 4:
                    return None
                space, ident = "param", disp
            else:
                space, ident = "local", -disp
        else:
            return None
    else:
        return None
    zero, mov_di, shl = insns[pos + 1:pos + 4]
    if zero.reloc or zero.raw != b"\x30\xe4" \
            or mov_di.reloc or mov_di.raw != b"\x8b\xf8" \
            or shl.reloc or shl.raw != b"\xd1\xe7":
        return None
    return (space, ident), 4


def write_int_plaintable_call(
        insns: List[Insn], index: int, helpers: Dict[int, HelperShape]
        ) -> Optional[Tuple[int, Tuple, bool, bool, int, int]]:
    """(file, part, signed, terminator, width, length) for Write/WriteLn.

    A `Write`/`WriteLn` of one plain-table Integer/Word
    element (vision_absoverlay.md; probe T4 in
    probes/py/tablewrite_probe.py pins the value triple,
    R1/A4 in probes/py/absoverlay_probe.py the arm):

        <file arm>
        mov al, I ; xor ah, ah ; mov di, ax ; shl di, 1
        mov ax, [di + D]
        cwd | xor dx, dx
        push dx ; push ax
        <width>
        call far text_write_long
        call far WriteLn terminator or Write closer
        call far io_check

    The part is the ("table", space, ident, adjust,
    factor, base) tuple str_table_arm leaves, with the
    folded base and factor 2; layouts and names resolve
    at the row. A cwd widens signed (Integer element or
    Integer()-wrapped Word), `xor dx, dx` zero-extends
    (Word element). Any relocated instruction stays
    bytes.
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, setup_len = file_arm
    pos = index + setup_len
    total = len(insns)
    try:
        arm = _plaintable_byte_arm(insns, pos)
    except Exception:
        arm = None
    if arm is None:
        return None
    (space, ident), arm_len = arm
    pos += arm_len
    if pos + 4 > total:
        return None
    load, wide, push_dx, push_ax = insns[pos:pos + 4]
    if load.reloc or load.raw[:2] != b"\x8b\x85" \
            or len(load.raw) != 4:
        return None
    base = int.from_bytes(load.raw[2:4], "little")
    if wide.reloc:
        return None
    if wide.raw == b"\x99":
        signed = True
    elif wide.raw == b"\x31\xd2":
        signed = False
    else:
        return None
    if push_dx.reloc or push_dx.raw != b"\x52" \
            or push_ax.reloc or push_ax.raw != b"\x50":
        return None
    width_at = _width_at(insns, pos + 4, total)
    if width_at is None:
        return None
    width, call_pos = width_at
    if call_pos + 3 > total:
        return None
    call, closer, check = insns[call_pos:call_pos + 3]
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "text_write_long":
        return None
    if closer.far_call is None or closer.id != X86_INS_LCALL \
            or check.far_call is None or check.id != X86_INS_LCALL:
        return None
    middle = helpers.get(closer.far_call[1])
    last = helpers.get(check.far_call[1])
    if middle is None or last is None or last.name != "io_check":
        return None
    if middle.name == "text_write_close":
        terminator = False
    elif middle.name == "text_writeln":
        terminator = True
    else:
        return None
    length = sum(len(ins.raw) for ins in insns[index:call_pos + 3])
    return file_off, ("table", space, ident, 0, 2, base), signed, \
        terminator, width, length


def read_int_plaintable_call(insns: List[Insn], index: int,
                             helpers: Dict[int, HelperShape]
                             ) -> Optional[Tuple[int, Tuple, bool, int]]:
    """(file offset, part, terminator, byte length) for Read/ReadLn.

    A `Read`/`ReadLn` of one Integer into a plain-table
    cell (vision_absoverlay.md; probe R1 in
    probes/py/absoverlay_probe.py pins the park and the
    store twin):

        <file arm>
        call far text_read_int
        mov dx, ax
        mov al, I ; xor ah, ah ; mov di, ax ; shl di, 1
        mov [di + D], dx
        call far ReadLn terminator or Write closer
        call far io_check

    The value parks in dx while ax builds the index; the
    part is the ("table", space, ident, adjust, factor,
    base) tuple with the folded base and factor 2.
    Layouts and names resolve at the row. A store does
    not widen, so Word and Integer cells take it alike.
    Any relocated instruction stays bytes.
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, setup_len = file_arm
    pos = index + setup_len
    total = len(insns)
    if pos + 2 > total:
        return None
    call, park = insns[pos], insns[pos + 1]
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "text_read_int":
        return None
    if park.raw != b"\x8b\xd0" or park.reloc:
        return None
    try:
        arm = _plaintable_byte_arm(insns, pos + 2)
    except Exception:
        arm = None
    if arm is None:
        return None
    (space, ident), arm_len = arm
    end = pos + 2 + arm_len
    if end + 3 > total:
        return None
    store = insns[end]
    if store.id != X86_INS_MOV or store.reloc \
            or store.raw[:2] != b"\x89\x95" \
            or len(store.raw) != 4:
        return None
    base = int.from_bytes(store.raw[2:4], "little")
    closer, check = insns[end + 1], insns[end + 2]
    if closer.far_call is None or closer.id != X86_INS_LCALL \
            or check.far_call is None or check.id != X86_INS_LCALL:
        return None
    middle = helpers.get(closer.far_call[1])
    last = helpers.get(check.far_call[1])
    if middle is None or last is None or last.name != "io_check":
        return None
    if middle.name == "text_write_close":
        terminator = False
    elif middle.name == "text_readln":
        terminator = True
    else:
        return None
    length = sum(len(ins.raw) for ins in insns[index:end + 3])
    return file_off, ("table", space, ident, 0, 2, base), \
        terminator, length


def _val_store(insns: List[Insn], index: int
               ) -> Optional[Tuple[Tuple[str, int], List[Insn]]]:
    """(value descriptor, store instructions) for one Val result.

    The compiler stores the value the Val core returns in dx:ax
    itself, by the destination's width (probe VAL in
    probes/py/val_probe.py): a word or byte store, a LongInt
    pair, a frame local (`[bp-N]`), or a far var parameter
    through `les di, [bp+D]`. Descriptors are ("word" | "byte" |
    "long", offset) for data-segment cells, ("lword" |
    "lbyte" | "llong", depth) for frame locals, and ("fword" |
    "fbyte" | "flong", depth) for far var parameters.
    """
    if index >= len(insns):
        return None
    first = insns[index]
    if first.reloc:
        return None
    raw = first.raw
    if raw[:1] == b"\xa3" and len(raw) == 3:
        low = int.from_bytes(raw[1:3], "little")
        if index + 1 < len(insns):
            second = insns[index + 1]
            if not second.reloc and second.id == X86_INS_MOV \
                    and second.raw[:2] == b"\x89\x16" \
                    and len(second.raw) == 4 \
                    and int.from_bytes(second.raw[2:4], "little") \
                    == low + 2:
                return ("long", low), [first, second]
        return ("word", low), [first]
    if raw[:1] == b"\xa2" and len(raw) == 3:
        return ("byte", int.from_bytes(raw[1:3], "little")), [first]
    # Frame store: mov [bp+disp], ax/al, mod 01 or 10.
    if raw[0] in (0x89, 0x88) and len(raw) in (3, 4) \
            and (raw[1] & 0xC0) in (0x40, 0x80) \
            and (raw[1] & 0x07) == 6 and (raw[1] >> 3) & 7 == 0:
        size = 3 if (raw[1] & 0xC0) == 0x40 else 4
        if len(raw) != size:
            return None
        disp = int.from_bytes(raw[2:size], "little", signed=True)
        if disp >= 0:
            return None
        depth = -disp
        if raw[0] == 0x88:
            return ("lbyte", depth), [first]
        if index + 1 < len(insns):
            second = insns[index + 1]
            if not second.reloc and len(second.raw) in (3, 4) \
                    and second.raw[0] == 0x89 \
                    and (second.raw[1] & 0xC0) in (0x40, 0x80) \
                    and (second.raw[1] & 0x07) == 6 \
                    and (second.raw[1] >> 3) & 7 == 2:
                size2 = 3 if (second.raw[1] & 0xC0) == 0x40 else 4
                if len(second.raw) == size2:
                    high = int.from_bytes(second.raw[2:size2], "little",
                                          signed=True)
                    if high == disp + 2:
                        return ("llong", depth), [first, second]
        return ("lword", depth), [first]
    # Far var parameter: les di, [bp+D] then an es: store.
    if raw[0] == 0xC4 and len(raw) in (3, 4) \
            and (raw[1] & 0xC0) in (0x40, 0x80) \
            and (raw[1] & 0x07) == 6 and (raw[1] >> 3) & 7 == 7:
        size = 3 if (raw[1] & 0xC0) == 0x40 else 4
        if len(raw) != size:
            return None
        disp = int.from_bytes(raw[2:size], "little", signed=True)
        if disp <= 0 or index + 1 >= len(insns):
            return None
        store = insns[index + 1]
        if store.reloc:
            return None
        if store.raw == b"\x26\x89\x05":
            if index + 2 < len(insns):
                high = insns[index + 2]
                if not high.reloc and high.raw == b"\x26\x89\x55\x02":
                    return ("flong", disp), [first, store, high]
            return ("fword", disp), [first, store]
        if store.raw == b"\x26\x88\x05":
            return ("fbyte", disp), [first, store]
    return None


def val_call(insns: List[Insn], index: int,
             helpers: Dict[int, HelperShape]
             ) -> Optional[Tuple[Tuple[str, int], Tuple[str, int],
                                Tuple, int]]:
    """(value, code, source, byte length) for `Val(S, V, Code)`.

    Item 4 statement catalog. The compiler passes only the source
    string and the code variable to the Val core, then stores the
    returned value itself (probe probes/py/val_probe.py, same
    bytes in both TPL builds and the game link):

        <source arm> ; <code arm> ; call far Val core ;
        <value store>

    The source arm is a literal, a data-segment string, or a
    frame string (see str_chain_arm); the code arm is a
    data-segment or frame word variable (see text_file_arm); the
    value store is parsed by _val_store. A char source
    materializes through its own operand temp first (probes
    V1/V2 in probes/py/valchar_probe.py):

        lea di, [bp-D] ; push ss ; push di (operand temp)
        <char operand> ; call far str_of_char

    and returns ("char", temp, space, ident, adjust). Every
    instruction must be reloc-free: converted sites substitute
    the core exactly like every other helper call.
    """
    src = str_chain_arm(insns, index)
    if src is None:
        return None
    src_kind, src_val, src_len = src
    pos = index
    taken = 0
    while taken < src_len and pos < len(insns):
        taken += len(insns[pos].raw)
        pos += 1
    if taken != src_len:
        return None
    source: Tuple = (src_kind, src_val)
    code_arm = text_file_arm(insns, pos)
    if code_arm is None and src_kind == "lea":
        chit = str_char_operand(insns, pos)
        if chit is not None:
            (space, ident, adjust), used = chit
            cpos = pos + used
            if cpos < len(insns):
                char_call = insns[cpos]
                if char_call.id == X86_INS_LCALL \
                        and char_call.far_call is not None:
                    found = helpers.get(char_call.far_call[1])
                    if found is not None \
                            and found.name == "str_of_char":
                        source = ("char", src_val, space, ident,
                                  adjust)
                        code_arm = text_file_arm(insns, cpos + 1)
                        if code_arm is not None:
                            pos = cpos + 1
    if code_arm is None:
        return None
    code_off, code_len = code_arm
    call_at = pos + code_len
    if call_at >= len(insns):
        return None
    call = insns[call_at]
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "val_core":
        return None
    stored = _val_store(insns, call_at + 1)
    if stored is None:
        return None
    value, used = stored
    length = sum(len(ins.raw) for ins in insns[index:call_at + 1])
    length += sum(len(ins.raw) for ins in used)
    return value, ("global" if code_off >= 0 else "local",
                   abs(code_off)), source, length


def close_call(insns: List[Insn], index: int,
                 helpers: Dict[int, HelperShape]
                 ) -> Optional[Tuple[int, int]]:
    """(file offset, byte length) for `Close(f)`, else None.

    Item 4 statement catalog. Compiler intrinsic (see the module docstring listing). `insns` is decoded instructions in
    address order and `index` a position in it; the shape is the
    argument sequence a `Close(f)` call compiles to (probe RD701
    in probes/py/rd701_probe.py: file setup, the close core, and
    the I/O check, with no store and no terminator):

        mov di, file ; push ds ; push di
        call far Close core
        call far IOResult

    The helpers are matched by fingerprint (see helpers.py), not by
    offset, since System offsets move per program; the text and
    untyped/typed Close cores share this shape (probe CLS2 in
    probes/py/close_probe.py pins the untyped core). The far calls
    carry relocated segment words (the loader rewrites them), but
    the argument setup is plain code, so a relocated instruction
    there means the bytes are not this shape.
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, skip = file_arm
    closers = ("file_close", "file_close_untyped")
    if index + skip + 2 > len(insns):
        return None
    close, check = insns[index + skip:index + skip + 2]
    for ins in (close, check):
        if ins.far_call is None or ins.id != X86_INS_LCALL:
            return None
    found = helpers.get(close.far_call[1])
    if found is None or found.name not in closers:
        return None
    found = helpers.get(check.far_call[1])
    if found is None or found.name != "io_check":
        return None
    length = sum(len(ins.raw) for ins in insns[index:index + skip + 2])
    return file_off, length


def close_call_unchecked(insns: List[Insn], index: int,
                         helpers: Dict[int, HelperShape]
                         ) -> Optional[Tuple[int, int]]:
    """(file offset, byte length) for `Close(f)` under {$I-}, else None.

    Item 4 statement catalog. Compiler intrinsic (see the module docstring listing). `insns` is decoded instructions in
    address order and `index` a position in it; the shape is the
    argument sequence a `Close(f)` call compiles to without
    I/O checking (probe CLS1 in probes/py/close_probe.py:
    file setup plus the close core, no trailing check - an
    explicit `IOResult` test, when present, converts as its own
    statement):

        mov di, file ; push ds ; push di
        call far Close core

    The helper is matched by fingerprint (see helpers.py), not by
    offset, since System offsets move per program. The far call
    carries a relocated segment word (the loader rewrites it),
    but the argument setup is plain code, so a relocated
    instruction there means the bytes are not this shape.
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, skip = file_arm
    if index + skip + 1 > len(insns):
        return None
    call = insns[index + skip]
    if call.far_call is None or call.id != X86_INS_LCALL:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name not in ("file_close",
                                           "file_close_untyped"):
        return None
    length = sum(len(ins.raw) for ins in insns[index:index + skip + 1])
    return file_off, length


def randomize_call(insns: List[Insn], index: int,
                   helpers: Dict[int, HelperShape]
                   ) -> Optional[int]:
    """Byte length for a bare `Randomize;`, else None.

    Item 4 statement catalog. Compiler intrinsic (see the module docstring listing). `insns` is decoded instructions in
    address order and `index` a position in it; the shape is the
    whole statement a `Randomize` call compiles to (probe
    RANDRKEY in probes/py/randrkey_probe.py: one bare far call,
    no argument setup, no check):

        call far Randomize core

    The helper is matched by fingerprint (see helpers.py), not by
    offset, since System offsets move per program. A bare far
    call carries a relocated segment word (the loader rewrites
    it), so the call itself may be relocated; there is no setup
    to demand plain.
    """
    if index >= len(insns):
        return None
    ins = insns[index]
    if ins.id != X86_INS_LCALL or ins.far_call is None:
        return None
    found = helpers.get(ins.far_call[1])
    if found is None or found.name != "randomize":
        return None
    return len(ins.raw)


def upcase_assign(insns: List[Insn], index: int,
                  helpers: Dict[int, HelperShape]
                  ) -> Optional[Tuple[str, int, int]]:
    """(operand kind, operand, byte length) for `X := UpCase(X)`.

    Item 4 statement catalog. Compiler intrinsic. The shape TPC
    gives a char, a string index or a cast byte alike (probe
    probes/py/upcase_probe.py UC1..UC5):

        mov al, X ; push ax ; call far UpCase ; mov X, al

    X is a global byte (`[imm16]`, kind "mem", operand the data
    offset) or a frame byte (`[bp-N]`, kind "frame", operand N).
    Load and store must name the same byte; the helper matches by
    fingerprint. Any relocated instruction but the call declines.
    """
    if index + 4 > len(insns):
        return None
    load, push, call, store = insns[index:index + 4]
    if push.raw != b"\x50" or push.reloc or load.reloc or store.reloc:
        return None
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "upcase":
        return None
    if load.raw[:1] == b"\xa0" and len(load.raw) == 3 \
            and store.raw[:1] == b"\xa2" and store.raw[1:] == load.raw[1:]:
        kind, operand = "mem", int.from_bytes(load.raw[1:3], "little")
    elif load.raw[:1] == b"\x8a" and store.raw[:1] == b"\x88" \
            and len(load.raw) in (3, 4) and load.raw[1:] == store.raw[1:] \
            and load.raw[1] in (0x46, 0x86) \
            and len(load.raw) == (3 if load.raw[1] == 0x46 else 4):
        disp = int.from_bytes(load.raw[2:], "little", signed=True)
        if disp >= 0:
            return None
        kind, operand = "frame", -disp
    else:
        return None
    return kind, operand, sum(len(i.raw) for i in (load, push, call, store))


def upcase_indexed_assign(insns: List[Insn], index: int,
                          helpers: Dict[int, HelperShape]
                          ) -> Optional[Tuple[str, int, int, int]]:
    """(index kind, index, string base, byte length) for `S[I] := UpCase(S[I])`.

    Item 4 statement catalog. The variable-index twin of
    upcase_assign (probes UC6/UC7 in probes/py/upcase_probe.py):
    TPC evaluates the index twice and stashes the call result
    in dl across the recompute:

        mov al, I ; xor ah, ah ; mov di, ax ; mov al, [di + S] ;
        push ax ; call far UpCase ; mov dl, al ;
        mov al, I ; xor ah, ah ; mov di, ax ; mov [di + S], dl

    I is a global byte (`mov al, [imm16]`, kind "mem", the
    data offset) or a frame byte (`mov al, [bp-N]`, kind
    "frame", N); both setup copies must be byte-identical and
    the two [di + S] displacements equal. The helper matches
    by fingerprint. Any relocated instruction but the call
    declines.
    """
    if index + 11 > len(insns):
        return None
    head = insns[index:index + 3]
    load, push, call, saved = insns[index + 3:index + 7]
    repeat = insns[index + 7:index + 10]
    store = insns[index + 10]
    if push.raw != b"\x50" or saved.raw != b"\x8a\xd0":
        return None
    if head[1].raw != b"\x30\xe4" or head[2].raw != b"\x8b\xf8":
        return None
    if any(i.reloc for i in head + [load, push, saved]
           + repeat + [store]):
        return None
    if [i.raw for i in repeat] != [i.raw for i in head]:
        return None
    first = head[0]
    if first.raw[:1] == b"\xa0" and len(first.raw) == 3:
        kind = "mem"
        operand = int.from_bytes(first.raw[1:3], "little")
    elif first.raw[:2] == b"\x8a\x46" and len(first.raw) == 3:
        disp = int.from_bytes(first.raw[2:3], "little", signed=True)
        if disp >= 0:
            return None
        kind, operand = "frame", -disp
    else:
        return None
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "upcase":
        return None
    if len(load.raw) != 4 or load.raw[:2] != b"\x8a\x85":
        return None
    if len(store.raw) != 4 or store.raw[:2] != b"\x88\x95":
        return None
    if store.raw[2:] != load.raw[2:]:
        return None
    base = int.from_bytes(load.raw[2:4], "little")
    window = head + [load, push, call, saved] + repeat + [store]
    return kind, operand, base, sum(len(i.raw) for i in window)


def assign_call(insns: List[Insn], index: int,
                helpers: Dict[int, HelperShape]
                ) -> Optional[Tuple[int, int, int]]:
    """(file offset, name offset, byte length) for Assign, else None.

    Item 4 statement catalog. Compiler intrinsic (see the module docstring listing). `insns` is decoded instructions in
    address order and `index` a position in it; the shape is the
    argument sequence an `Assign(f, name)` call compiles to
    (probe FILEIO in probes/py/fileio_probe.py):

        mov di, file ; push ds ; push di
        mov di, name ; push cs ; push di
        call far Assign core

    The helper is matched by fingerprint (see helpers.py), not by
    offset, since System offsets move per program; the text and
    untyped/typed Assign cores share this shape (probe U1 in
    probes/py/ufio_probe.py pins the untyped core). The `name`
    pointer aims into the code segment (hence `push cs`, unlike
    the `push ds` string setup of ReadLn); the two immediates
    are returned raw: `file` a data-segment file variable,
    `name` a code-segment short-string record the caller must
    recover. Unlike Reset/Rewrite/Close, no I/O check follows
    (probe agrees). The far call carries a relocated
    segment word, but the argument setup is plain code, so a
    relocated instruction there means the bytes are not this
    shape.
    """
    want = ((X86_INS_MOV, b"\xbf", 3), (X86_INS_PUSH, b"\x1e", 1),
            (X86_INS_PUSH, b"\x57", 1),
            (X86_INS_MOV, b"\xbf", 3), (X86_INS_PUSH, b"\x0e", 1),
            (X86_INS_PUSH, b"\x57", 1))
    if index + len(want) + 1 > len(insns):
        return None
    window = insns[index:index + len(want)]
    for ins, (want_id, opcode, size) in zip(window, want):
        if ins.id != want_id or ins.reloc \
                or not ins.raw.startswith(opcode) or len(ins.raw) != size:
            return None
    call = insns[index + len(want)]
    if call.far_call is None or call.id != X86_INS_LCALL:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name not in ("file_assign",
                                           "file_assign_untyped"):
        return None
    file_off = int.from_bytes(window[0].raw[1:3], "little")
    name_off = int.from_bytes(window[3].raw[1:3], "little")
    return file_off, name_off, sum(len(ins.raw) for ins in window) \
        + len(call.raw)


def string_ptr_arm(insns: List[Insn], index: int
                   ) -> Optional[Tuple[str, int, int]]:
    """(space, value, instruction count) for a short-string pointer.

    Three spellings feed a string by address in TPC's call
    setups (probes FILEIO/FILELOCAL):

        mov di, OFF ; push cs ; push di   literal record in code
        mov di, OFF ; push ds ; push di   data-segment string
        lea di, [bp-N] ; push ss ; push di frame string

    `value` is the data/code offset for the first two and the
    positive frame depth for the last.
    """
    if index + 3 > len(insns):
        return None
    first, push_seg, push_di = insns[index:index + 3]
    if first.reloc or push_seg.reloc or push_di.reloc \
            or push_di.raw != b"\x57":
        return None
    if first.id == X86_INS_MOV and first.raw[:1] == b"\xbf" \
            and len(first.raw) == 3:
        if push_seg.raw == b"\x0e":
            return "cs", int.from_bytes(first.raw[1:3], "little"), 3
        if push_seg.raw == b"\x1e":
            return "ds", int.from_bytes(first.raw[1:3], "little"), 3
        return None
    if first.id == X86_INS_LEA \
            and first.raw[:2] in (b"\x8d\xbe", b"\x8d\x7e") \
            and len(first.raw) in (4, 3) and push_seg.raw == b"\x16":
        disp = int.from_bytes(first.raw[2:], "little", signed=True)
        if disp < 0:
            return "ss", -disp, 3
    return None


def assign_variable_call(insns: List[Insn], index: int,
                         helpers: Dict[int, HelperShape]
                         ) -> Optional[Tuple[int, str, int, int]]:
    """(file, name space, name value, length) for Assign.

    The `Assign(f, name)` shape with the name as a literal
    record or as a string variable in either segment (probes
    FILEIO and FILELOCAL): a file arm (global or frame-local),
    a string pointer arm, and the far Assign core. The text
    and untyped/typed Assign cores share this shape (probe
    U1 in probes/py/ufio_probe.py pins the untyped core).
    The file arm may be frame-local (negative depth); the
    name value is a code/data offset or a frame depth
    according to `space`.
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, skip = file_arm
    name_arm = string_ptr_arm(insns, index + skip)
    if name_arm is None:
        return None
    space, value, name_skip = name_arm
    call_pos = index + skip + name_skip
    if call_pos >= len(insns):
        return None
    call = insns[call_pos]
    if call.far_call is None or call.id != X86_INS_LCALL:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name not in ("file_assign",
                                           "file_assign_untyped"):
        return None
    length = sum(len(ins.raw) for ins in insns[index:call_pos + 1])
    return file_off, space, value, length


def assign_local_call(insns: List[Insn], index: int,
                      helpers: Dict[int, HelperShape]
                      ) -> Optional[Tuple[int, int, int]]:
    """(file depth, name offset, byte length) for Assign(f, local).

    Item 4 statement catalog. The `Assign(Text, name)` shape
    with a frame-local file variable: a
    `lea` file arm (address registers only, frame slots -
    parameters decline like everywhere), the same
    code-segment name arm, and the far Assign core. The
    depth resolves at the row through the frame-locals map,
    never the variable table.
    """
    if index + 7 > len(insns):
        return None
    setup = insns[index:index + 3]
    lea, push_ss, push_di = setup
    if lea.id != X86_INS_LEA or lea.reloc \
            or len(lea.raw) not in (3, 4) \
            or lea.raw[:1] != b"\x8d":
        return None
    modrm = lea.raw[1]
    if modrm & 0xC7 not in (0x46, 0x86):
        return None
    reg = (modrm >> 3) & 7
    if reg not in (3, 6, 7) or push_ss.raw != b"\x16" \
            or push_ss.reloc or push_di.raw != bytes((0x50 + reg,)) \
            or push_di.reloc:
        return None
    depth = -int.from_bytes(lea.raw[2:], "little", signed=True)
    if depth <= 0:
        return None
    window = insns[index + 3:index + 6]
    for ins, (want_id, opcode, size) in zip(
            window, ((X86_INS_MOV, b"\xbf", 3), (X86_INS_PUSH, b"\x0e", 1),
                     (X86_INS_PUSH, b"\x57", 1))):
        if ins.id != want_id or ins.reloc \
                or not ins.raw.startswith(opcode) or len(ins.raw) != size:
            return None
    call = insns[index + 6]
    if call.far_call is None or call.id != X86_INS_LCALL:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "file_assign":
        return None
    name_off = int.from_bytes(window[0].raw[1:3], "little")
    return depth, name_off, sum(len(ins.raw) for ins in
                                insns[index:index + 7])


def assign_file_depth(insns: List[Insn], index: int,
                      helpers: Dict[int, HelperShape]
                      ) -> Optional[int]:
    """Frame file depth of any `Assign(f, name)` shape.

    The frame arm alone evidences a Text local; the name arm
    may be a literal or another frame/global string, so this
    deliberately does not require assign_local_call's
    literal-name tail. Used by the frame-file sweep so a
    dynamic `Assign(f, s)` can type its file local.
    """
    if index + 7 > len(insns):
        return None
    lea, push_ss, push_reg = insns[index:index + 3]
    if lea.id != X86_INS_LEA or lea.reloc \
            or len(lea.raw) not in (3, 4) or lea.raw[:1] != b"\x8d":
        return None
    modrm = lea.raw[1]
    if modrm & 0xC7 not in (0x46, 0x86):
        return None
    reg = (modrm >> 3) & 7
    if reg not in (3, 6, 7) or push_ss.raw != b"\x16" \
            or push_ss.reloc or push_reg.raw != bytes((0x50 + reg,)) \
            or push_reg.reloc:
        return None
    call = insns[index + 6]
    if call.id != X86_INS_LCALL or call.far_call is None:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "file_assign":
        return None
    depth = -int.from_bytes(lea.raw[2:], "little", signed=True)
    return depth if depth > 0 else None


def reset_rewrite_call(insns: List[Insn], index: int,
                       helpers: Dict[int, HelperShape]
                       ) -> Optional[Tuple[int, bool, int]]:
    """(file offset, is Rewrite, byte length) for Reset/Rewrite, else None.

    Item 4 statement catalog. Compiler intrinsic (see the module docstring listing). `insns` is decoded instructions in
    address order and `index` a position in it; the shape is the
    argument sequence a `Reset(f)` or `Rewrite(f)` call
    compiles to (probe FILEIO in probes/py/fileio_probe.py):

        mov di, file ; push ds ; push di
        call far open core ; call far IOResult

    The helpers are matched by fingerprint (see helpers.py), not
    by offset, since System offsets move per program; the text
    and untyped/typed open cores share this unsized shape.
    The open core's entry decides the statement: the Reset and
    Rewrite entries fingerprint differently (probe pins which
    is which), unlike the single-entry Close core (see
    close_call). The far calls carry relocated segment
    words, but the argument setup is plain code, so a
    relocated instruction there means the bytes are not this
    shape.
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, skip = file_arm
    if index + skip + 2 > len(insns):
        return None
    open_call, check = insns[index + skip:index + skip + 2]
    if open_call.far_call is None or open_call.id != X86_INS_LCALL:
        return None
    found = helpers.get(open_call.far_call[1])
    if found is None or found.name not in ("file_open_reset",
                                           "file_open_rewrite",
                                           "file_open_reset_untyped",
                                           "file_open_rewrite_untyped"):
        return None
    is_rewrite = found.name in ("file_open_rewrite",
                                 "file_open_rewrite_untyped")
    if check.far_call is None or check.id != X86_INS_LCALL:
        return None
    found = helpers.get(check.far_call[1])
    if found is None or found.name != "io_check":
        return None
    length = sum(len(ins.raw) for ins in insns[index:index + skip + 2])
    return file_off, is_rewrite, length


def reset_rewrite_unchecked(insns: List[Insn], index: int,
                            helpers: Dict[int, HelperShape]
                            ) -> Optional[Tuple[int, bool, int]]:
    """(file offset, is Rewrite, byte length) for unchecked opens.

    Item 6 statement catalog. The `{$I-}` spelling of
    Reset/Rewrite (probe J1 in probes/py/iominus_probe.py,
    the analyzed Crt init; probe J2 for the frame-local
    file arm): the argument setup matches
    reset_rewrite_call but no io_check call follows -

        mov di, file ; push ds ; push di
        call far open core

    The open core's entry decides, by fingerprint like the
    checked shape.
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, skip = file_arm
    if index + skip + 1 > len(insns):
        return None
    open_call = insns[index + skip]
    if open_call.far_call is None or open_call.id != X86_INS_LCALL:
        return None
    found = helpers.get(open_call.far_call[1])
    if found is None or found.name not in ("file_open_reset",
                                           "file_open_rewrite"):
        return None
    is_rewrite = found.name == "file_open_rewrite"
    length = sum(len(ins.raw) for ins in insns[index:index + skip + 1])
    return file_off, is_rewrite, length


def reset_rewrite_sized_call(insns: List[Insn], index: int,
                             helpers: Dict[int, HelperShape]
                             ) -> Optional[Tuple[int, bool, int, int]]:
    """(file offset, is Rewrite, size, byte length) for sized opens.

    Item 4 statement catalog. Compiler intrinsic (see the module docstring listing). `insns` is decoded instructions in
    address order and `index` a position in it; the shape is the
    argument sequence a `Reset(f, size)` or `Rewrite(f, size)`
    call compiles to under `{$I-}` (probes U1/U2/U5/U6 in
    probes/py/ufio_probe.py: the record size rides between
    the file arm and the open call, and no check follows -
    an explicit `IOResult` test, when present, converts as
    its own statement):

        mov di, file ; push ds ; push di
        push size
        call far untyped open core

    The size push spells `mov ax, imm16 ; push ax` under G-
    and a bare push-immediate under G+ (imm8/imm16 alike).
    The file arm may be frame-local (`lea di, [bp-N] ;
    push ss ; push di`), returned as a negative depth. Only
    the untyped/typed open cores take a size (their callee
    pops file plus size; the text cores pop the file
    alone), so only their names match. The `{$I+}` checked
    spelling stays unbuilt (unobserved). The far call
    carries a relocated segment word, but the argument
    setup is plain code, so a relocated instruction there
    means the bytes are not this shape.
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, skip = file_arm
    if index + skip + 2 > len(insns):
        return None
    first = insns[index + skip]
    if first.reloc:
        return None
    if first.id == X86_INS_PUSH and first.raw[:1] == b"\x6a" \
            and len(first.raw) == 2:
        size = first.raw[1]
        call_pos = index + skip + 1
    elif first.id == X86_INS_PUSH and first.raw[:1] == b"\x68" \
            and len(first.raw) == 3:
        size = int.from_bytes(first.raw[1:3], "little")
        call_pos = index + skip + 1
    elif first.id == X86_INS_MOV and first.raw[:1] == b"\xb8" \
            and len(first.raw) == 3:
        if index + skip + 2 >= len(insns):
            return None
        second = insns[index + skip + 1]
        if second.reloc or second.id != X86_INS_PUSH \
                or second.raw != b"\x50":
            return None
        size = int.from_bytes(first.raw[1:3], "little")
        call_pos = index + skip + 2
    else:
        return None
    if call_pos >= len(insns):
        return None
    open_call = insns[call_pos]
    if open_call.far_call is None or open_call.id != X86_INS_LCALL:
        return None
    found = helpers.get(open_call.far_call[1])
    if found is None or found.name not in ("file_open_reset_untyped",
                                           "file_open_rewrite_untyped"):
        return None
    is_rewrite = found.name == "file_open_rewrite_untyped"
    length = sum(len(ins.raw) for ins in insns[index:call_pos + 1])
    return file_off, is_rewrite, size, length


def seek_const_call(insns: List[Insn], index: int,
                    helpers: Dict[int, HelperShape]
                    ) -> Optional[Tuple[int, int, int]]:
    """(file offset, position, byte length) for `Seek(f, N)`, else None.

    Item 4 statement catalog. Compiler intrinsic (see the module docstring listing). `insns` is decoded instructions in
    address order and `index` a position in it; the shape is the
    argument sequence a `Seek(f, N)` call with a constant
    position compiles to under `{$I-}` (probes U1/U6/U7 in
    probes/py/ufio_probe.py: the file arm, the long
    position high word first, and the far Seek core with
    no trailing check - an explicit `IOResult` test, when
    present, converts as its own statement):

        mov di, file ; push ds ; push di
        push hi ; push lo
        call far Seek core

    Each word rides push-immediate under G+ (imm8/imm16
    alike) or a staged push-ax/push-dx under G- (`mov
    ax/dx, imm16`, `xor ax/dx, ax/dx`, interleaved
    freely). Seek rejects Text files at compile time, so
    only the untyped/typed Seek core matches. Variable
    and computed positions stay unbuilt (their sites stay
    BASM); the `{$I+}` checked spelling stays unbuilt
    (unobserved). The far call
    carries a relocated segment word, but the argument
    setup is plain code, so a relocated instruction there
    means the bytes are not this shape.
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, skip = file_arm
    regs: Dict[int, int] = {}
    words: List[int] = []
    pos = index + skip
    for _ in range(2):
        while pos < len(insns):
            stage = insns[pos]
            if stage.reloc:
                return None
            if stage.raw[:1] in (b"\xb8", b"\xba") \
                    and len(stage.raw) == 3:
                regs[stage.raw[0]] = int.from_bytes(
                    stage.raw[1:3], "little")
                pos += 1
            elif stage.raw in (b"\x31\xc0", b"\x33\xc0"):
                regs[0xB8] = 0
                pos += 1
            elif stage.raw in (b"\x31\xd2", b"\x33\xd2"):
                regs[0xBA] = 0
                pos += 1
            else:
                break
        if pos >= len(insns):
            return None
        push = insns[pos]
        if push.reloc:
            return None
        if push.id == X86_INS_PUSH and push.raw[:1] == b"\x6a" \
                and len(push.raw) == 2:
            words.append(push.raw[1])
            pos += 1
        elif push.id == X86_INS_PUSH and push.raw[:1] == b"\x68" \
                and len(push.raw) == 3:
            words.append(int.from_bytes(push.raw[1:3], "little"))
            pos += 1
        elif push.raw == b"\x50" and 0xB8 in regs:
            words.append(regs[0xB8])
            pos += 1
        elif push.raw == b"\x52" and 0xBA in regs:
            words.append(regs[0xBA])
            pos += 1
        else:
            return None
    if pos >= len(insns):
        return None
    call = insns[pos]
    if call.far_call is None or call.id != X86_INS_LCALL:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "file_seek":
        return None
    hi, lo = words
    length = sum(len(ins.raw) for ins in insns[index:pos + 1])
    return file_off, (hi << 16) | lo, length


def _block_far_ptr(insns: List[Insn], pos: int
                   ) -> Optional[Tuple[str, int, int]]:
    """(kind, target, skip) for a pushed far pointer, else None.

    Accepts the global (`mov di, imm ; push ds`), frame
    (`lea di, [bp-N] ; push ss`), les-global and les-frame
    (`les di, [imm]/[bp-N] ; push es`) spellings; the
    absolute (`mov di, off ; mov ax, seg ; push ax`) and
    Mem-dance spellings have their own decoders below. Any
    relocation declines.
    """
    arm = text_file_arm(insns, pos)
    if arm is not None:
        off, skip = arm
        if off >= 0:
            return ("global", off, skip)
        return ("frame", off, skip)
    if pos + 3 > len(insns):
        return None
    first, push_es, push_di = insns[pos:pos + 3]
    if first.reloc or push_es.reloc or push_di.reloc:
        return None
    if first.id != X86_INS_LES or push_es.raw != b"\x06" \
            or push_di.id != X86_INS_PUSH or push_di.raw != b"\x57":
        return None
    raw = first.raw
    if raw[:1] != b"\xc4":
        return None
    if raw[1] == 0x3E and len(raw) == 4:
        return ("gles", int.from_bytes(raw[2:4], "little"), 3)
    if raw[1] == 0x7E and len(raw) == 3:
        disp = int.from_bytes(raw[2:3], "little", signed=True)
        if disp < 0:
            return ("fles", disp, 3)
        return None
    if raw[1] == 0xBE and len(raw) == 4:
        disp = int.from_bytes(raw[2:4], "little", signed=True)
        if disp < 0:
            return ("fles", disp, 3)
        return None
    return None


def _block_abs_ptr(insns: List[Insn], pos: int
                   ) -> Optional[Tuple[int, int, int]]:
    """(seg, off, skip) for a Ptr(seg, off) buffer push, else None."""
    if pos + 4 > len(insns):
        return None
    off_ins, seg_ins, push_seg, push_off = insns[pos:pos + 4]
    for ins in (off_ins, seg_ins, push_seg, push_off):
        if ins.reloc:
            return None
    if off_ins.raw[:1] != b"\xbf" or len(off_ins.raw) != 3:
        return None
    if seg_ins.raw[:1] != b"\xb8" or len(seg_ins.raw) != 3:
        return None
    if push_seg.raw != b"\x50" or push_off.raw != b"\x57":
        return None
    return (int.from_bytes(seg_ins.raw[1:3], "little"),
            int.from_bytes(off_ins.raw[1:3], "little"), 4)


def _block_mem_ptr(insns: List[Insn], pos: int
                   ) -> Optional[Tuple[int, int, int]]:
    """(seg, off, skip) for a Mem[seg:off] buffer push, else None.

    TPC cannot push es directly, so a Mem buffer rides a
    scratch dance: push the segment word, set di, pop es,
    push es:di.
    """
    if pos + 6 > len(insns):
        return None
    window = insns[pos:pos + 6]
    for ins in window:
        if ins.reloc:
            return None
    seg, push_seg, off, pop_es, push_es, push_di = window
    if seg.raw[:1] != b"\xb8" or len(seg.raw) != 3:
        return None
    if push_seg.raw != b"\x50":
        return None
    if off.raw in (b"\x31\xff", b"\x33\xff"):
        target = 0
    elif off.raw[:1] == b"\xbf" and len(off.raw) == 3:
        target = int.from_bytes(off.raw[1:3], "little")
    else:
        return None
    if pop_es.raw != b"\x07" or push_es.raw != b"\x06" \
            or push_di.raw != b"\x57":
        return None
    return (int.from_bytes(seg.raw[1:3], "little"), target, 6)


def block_transfer_call(insns: List[Insn], index: int,
                        helpers: Dict[int, HelperShape]
                        ) -> Optional[Tuple[int, bool, str,
                                            Union[int, Tuple[int, int]],
                                            int, Optional[str],
                                            Optional[int], int]]:
    """(file, write, buf kind/target, count, result, length) for BlockRead/BlockWrite.

    Item 4 statement catalog. Compiler intrinsic (see the module docstring listing). `insns` is decoded instructions in
    address order and `index` a position in it; the shape is the
    argument sequence a `BlockRead(f, buf, count[, got])` or
    `BlockWrite(f, buf, count[, wrote])` call compiles to
    under `{$I-}` (probes B1..B10 in
    probes/py/blockbuf_probe.py: the file arm, the buffer
    far pointer, one count word, the nil or far result
    pointer, and the far block core with no trailing check
    - an explicit `IOResult` test, when present, converts
    as its own statement):

        mov di, file ; push ds ; push di
        <buf far pointer>
        push count
        xor ax, ax ; push ax ; push ax | <result far pointer>
        call far BlockRead/BlockWrite core

    The buffer rides the global, frame, les-global,
    les-frame, absolute-Ptr, or Mem-dance spelling; the
    count is one constant word (`mov ax, imm16 ; push ax`
    under G-, push-immediate under G+); the result is the
    3-form nil pair or a global/frame far pointer (les and
    absolute results stay unbuilt - unprobed). Variable
    and computed counts stay unbuilt (their sites stay
    BASM); the `{$I+}` checked spelling stays unbuilt
    (unobserved). The far call carries a relocated segment
    word, but the argument setup is plain code, so a
    relocated instruction there means the bytes are not
    this shape.
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, skip = file_arm
    pos = index + skip
    buf = _block_far_ptr(insns, pos)
    if buf is None:
        absolute = _block_abs_ptr(insns, pos)
        if absolute is not None:
            seg, off, skip = absolute
            buf = ("abs", (seg, off), skip)
        else:
            mem = _block_mem_ptr(insns, pos)
            if mem is None:
                return None
            seg, off, skip = mem
            buf = ("mem", (seg, off), skip)
    buf_kind, buf_target, buf_skip = buf
    pos += buf_skip
    if pos >= len(insns):
        return None
    first = insns[pos]
    if first.reloc:
        return None
    if first.id == X86_INS_PUSH and first.raw[:1] == b"\x6a" \
            and len(first.raw) == 2:
        count = first.raw[1]
        pos += 1
    elif first.id == X86_INS_PUSH and first.raw[:1] == b"\x68" \
            and len(first.raw) == 3:
        count = int.from_bytes(first.raw[1:3], "little")
        pos += 1
    elif first.id == X86_INS_MOV and first.raw[:1] == b"\xb8" \
            and len(first.raw) == 3 and pos + 1 < len(insns):
        second = insns[pos + 1]
        if second.reloc or second.raw != b"\x50":
            return None
        count = int.from_bytes(first.raw[1:3], "little")
        pos += 2
    else:
        return None
    if pos + 3 > len(insns):
        return None
    res_kind: Optional[str] = None
    res_target: Optional[int] = None
    zero, push_seg, push_off = insns[pos:pos + 3]
    if not zero.reloc and not push_seg.reloc and not push_off.reloc \
            and zero.raw in (b"\x31\xc0", b"\x33\xc0") \
            and push_seg.raw == b"\x50" and push_off.raw == b"\x50":
        pos += 3
    else:
        res = _block_far_ptr(insns, pos)
        if res is None or res[0] not in ("global", "frame"):
            return None
        res_kind, res_target, res_skip = res
        pos += res_skip
    if pos >= len(insns):
        return None
    call = insns[pos]
    if call.far_call is None or call.id != X86_INS_LCALL:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name not in ("file_block_read",
                                           "file_block_write"):
        return None
    length = sum(len(ins.raw) for ins in insns[index:pos + 1])
    return (file_off, found.name == "file_block_write",
            buf_kind, buf_target, count,
            res_kind, res_target, length)


def _move_buf_ptr(insns: List[Insn], pos: int
                  ) -> Optional[Tuple[str, Union[int, Tuple[int, int]],
                                      int]]:
    """(kind, target, skip) for a Move/FillChar buffer push, else None.

    Accepts the global, frame, les-global, les-frame,
    and absolute-Ptr spellings (see _block_far_ptr,
    _block_abs_ptr); the Mem-dance spelling stays
    unbuilt (unprobed for these intrinsics). Any
    relocation declines.
    """
    got = _block_far_ptr(insns, pos)
    if got is not None:
        return got
    absolute = _block_abs_ptr(insns, pos)
    if absolute is None:
        return None
    seg, off, skip = absolute
    return ("abs", (seg, off), skip)


def _move_count_word(insns: List[Insn], pos: int
                     ) -> Optional[Tuple[int, int]]:
    """(value, next position) for one pushed Move/FillChar count.

    A constant count rides push-immediate under G+
    (imm8/imm16 alike) or `mov ax, imm16 ; push ax`
    under G-; any relocation declines.
    """
    if pos >= len(insns):
        return None
    first = insns[pos]
    if first.reloc:
        return None
    if first.id == X86_INS_PUSH and first.raw[:1] == b"\x6a" \
            and len(first.raw) == 2:
        return (first.raw[1], pos + 1)
    if first.id == X86_INS_PUSH and first.raw[:1] == b"\x68" \
            and len(first.raw) == 3:
        return (int.from_bytes(first.raw[1:3], "little"), pos + 1)
    if first.id == X86_INS_MOV and first.raw[:1] == b"\xb8" \
            and len(first.raw) == 3 and pos + 1 < len(insns):
        second = insns[pos + 1]
        if second.reloc or second.raw != b"\x50":
            return None
        return (int.from_bytes(first.raw[1:3], "little"), pos + 2)
    return None


def _fill_value_word(insns: List[Insn], pos: int
                     ) -> Optional[Tuple[int, int]]:
    """(value, next position) for one pushed FillChar value.

    The core reads AL only, so a constant value rides
    push-immediate-byte under G+ or `mov al, imm8 ; push
    ax` (AH stale) under G-; wide spellings stay
    unbuilt (a byte constant never needs them). Any
    relocation declines.
    """
    if pos >= len(insns):
        return None
    first = insns[pos]
    if first.reloc:
        return None
    if first.id == X86_INS_PUSH and first.raw[:1] == b"\x6a" \
            and len(first.raw) == 2:
        return (first.raw[1], pos + 1)
    if first.id == X86_INS_MOV and first.raw[:1] == b"\xb0" \
            and len(first.raw) == 2 and pos + 1 < len(insns):
        second = insns[pos + 1]
        if second.reloc or second.raw != b"\x50":
            return None
        return (first.raw[1], pos + 2)
    return None


def move_call(insns: List[Insn], index: int,
              helpers: Dict[int, HelperShape]
              ) -> Optional[Tuple[str, Union[int, Tuple[int, int]],
                                  str, Union[int, Tuple[int, int]],
                                  int, int]]:
    """(src, dst, count, length) for `Move(src, dst, count)`, else None.

    Item 4 statement catalog. Compiler intrinsic (see the module docstring listing). `insns` is decoded instructions in
    address order and `index` a position in it; the shape is the
    argument sequence a `Move` call with a constant count
    compiles to (probes M1..M4 in
    probes/py/movefill_probe.py: the source far pointer,
    the destination far pointer, one count word, and the
    far Move core):

        <src far pointer>
        <dst far pointer>
        push count
        call far Move core

    Buffers ride the global, frame, les-global,
    les-frame, or absolute-Ptr spelling; the count is one
    constant word (`mov ax, imm16 ; push ax` under G-,
    push-immediate under G+). Computed buffers and
    variable counts stay unbuilt (their sites stay BASM).
    The far call carries a relocated segment word, but
    the argument setup is plain code, so a relocated
    instruction there means the bytes are not this shape.
    """
    src = _move_buf_ptr(insns, index)
    if src is None:
        return None
    src_kind, src_target, src_skip = src
    dst = _move_buf_ptr(insns, index + src_skip)
    if dst is None:
        return None
    dst_kind, dst_target, dst_skip = dst
    count = _move_count_word(insns, index + src_skip + dst_skip)
    if count is None:
        return None
    value, call_pos = count
    if call_pos >= len(insns):
        return None
    call = insns[call_pos]
    if call.far_call is None or call.id != X86_INS_LCALL:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "move":
        return None
    length = sum(len(ins.raw) for ins in insns[index:call_pos + 1])
    return (src_kind, src_target, dst_kind, dst_target, value,
            length)


def fillchar_call(insns: List[Insn], index: int,
                  helpers: Dict[int, HelperShape]
                  ) -> Optional[Tuple[str, Union[int, Tuple[int, int]],
                                      int, int, int]]:
    """(dst, count, value, length) for `FillChar(dst,count,value)`.

    Item 4 statement catalog. Compiler intrinsic (see the module docstring listing). `insns` is decoded instructions in
    address order and `index` a position in it; the shape is the
    argument sequence a `FillChar` call with constant
    count and value compiles to (probes F1..F5 in
    probes/py/movefill_probe.py: the destination far
    pointer, one count word, one value word, and the far
    FillChar core):

        <dst far pointer>
        push count
        push value
        call far FillChar core

    The destination rides the global, frame, les-global,
    les-frame, or absolute-Ptr spelling; the count is one
    constant word and the value one constant byte
    (push-immediate-byte under G+, `mov al, imm8 ; push
    ax` under G-). Computed destinations and variable
    counts/values stay unbuilt (their sites stay BASM).
    The far call carries a relocated segment word, but
    the argument setup is plain code, so a relocated
    instruction there means the bytes are not this shape.
    """
    dst = _move_buf_ptr(insns, index)
    if dst is None:
        return None
    dst_kind, dst_target, dst_skip = dst
    count = _move_count_word(insns, index + dst_skip)
    if count is None:
        return None
    number, value_pos = count
    value = _fill_value_word(insns, value_pos)
    if value is None:
        return None
    fill, call_pos = value
    if call_pos >= len(insns):
        return None
    call = insns[call_pos]
    if call.far_call is None or call.id != X86_INS_LCALL:
        return None
    found = helpers.get(call.far_call[1])
    if found is None or found.name != "fill_char":
        return None
    length = sum(len(ins.raw) for ins in insns[index:call_pos + 1])
    return (dst_kind, dst_target, number, fill, length)


def long_div_assign(insns: List[Insn], index: int,
                    helpers: Dict[int, HelperShape]
                    ) -> Optional[Tuple[int, int, int]]:
    """(destination offset, source offset, byte length) for a LongInt
    `L := L div M`, else None.

    Operator support (not a call intrinsic): `insns` is decoded
    instructions in address order and `index` a position in it;
    the shape is what TPC compiles the assignment to (probe
    RDPLAIN in probes/py/readplain_probe.py, template identical
    to the one observed pre-entry site):

        mov ax, src ; cdq ; mov cx, ax ; mov bx, dx
        mov ax, dst ; mov dx, dst + 2
        call far LongInt-divide core
        mov dst, ax ; mov dst + 2, dx

    The source is a 16-bit Integer sign-extended into the cx:bx
    divisor; the destination LongInt loads as the dx:ax dividend
    and stores the quotient back. The core is matched by
    fingerprint (see helpers.py), not by offset. The far call
    carries a relocated segment word, but the loads and stores
    are plain code, so a relocated instruction there means the
    bytes are not this shape.
    """
    if index + 9 > len(insns):
        return None
    window = insns[index:index + 9]
    if window[0].raw[:1] != b"\xa1" or window[0].reloc \
            or len(window[0].raw) != 3:
        return None
    if window[1].raw != b"\x99" or window[2].raw != b"\x8b\xc8" \
            or window[3].raw != b"\x8b\xda":
        return None
    if window[4].raw[:1] != b"\xa1" or window[4].reloc \
            or len(window[4].raw) != 3:
        return None
    if window[5].raw[:2] != b"\x8b\x16" or window[5].reloc \
            or len(window[5].raw) != 4:
        return None
    if window[6].far_call is None or window[6].id != X86_INS_LCALL:
        return None
    found = helpers.get(window[6].far_call[1])
    if found is None or found.name != "long_div":
        return None
    if window[7].raw[:1] != b"\xa3" or window[7].reloc \
            or len(window[7].raw) != 3:
        return None
    if window[8].raw[:2] != b"\x89\x16" or window[8].reloc \
            or len(window[8].raw) != 4:
        return None
    src = int.from_bytes(window[0].raw[1:3], "little")
    dst_lo = int.from_bytes(window[4].raw[1:3], "little")
    dst_hi = int.from_bytes(window[5].raw[2:4], "little")
    store_lo = int.from_bytes(window[7].raw[1:3], "little")
    store_hi = int.from_bytes(window[8].raw[2:4], "little")
    if dst_lo + 2 != dst_hi or dst_lo != store_lo or dst_hi != store_hi:
        return None
    return dst_lo, src, sum(len(ins.raw) for ins in window)


def readln_call(insns: List[Insn], index: int,
                helpers: Dict[int, HelperShape]
                ) -> Optional[Tuple[int, int, int, int]]:
    """(file offset, string offset, maxlen, byte length) for ReadLn, else None.

    Item 4 statement catalog. Compiler intrinsic (see the module docstring listing). `insns` is decoded instructions in
    address order and `index` a position in it; the shape is the
    29-byte argument sequence a `ReadLn(Text, s)` call compiles to
    (probes RD/RD1 in probes/py/read_probe.py):

        mov di, file ; push ds ; push di
        mov di, str  ; push ds ; push di
        mov ax, max  ; push ax
        call far Read-Str arm ; call far ReadLn terminator
        call far IOResult

    The helpers are matched by fingerprint (see helpers.py), not by
    offset, since System offsets move per program. `max` is the
    destination's declared size (0xFF for `string`); the two `mov
    di` immediates are returned raw: `file` a data-segment Text
    variable, `str` a data-segment string variable. A `ReadLn(s)`
    without a file compiles identically (TPC passes Input
    explicitly), so emission always names the file. The file arm
    may also be frame-local (`lea di, [bp-N] ; push ss ; push
    di`), in which case the negative depth is returned and
    resolved against the declared local. The far calls
    carry relocated segment words (the loader rewrites them), but
    the argument setup is plain code, so a relocated instruction
    there means the bytes are not this shape. Plain `Read(f, s)`
    ends with the Write closer instead of the terminator and is
    deliberately not matched.
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, skip = file_arm
    want = ((X86_INS_MOV, b"\xbf", 3), (X86_INS_PUSH, b"\x1e", 1),
            (X86_INS_PUSH, b"\x57", 1),
            (X86_INS_MOV, b"\xb8", 3), (X86_INS_PUSH, b"\x50", 1))
    names = ("text_read_str", "text_readln", "io_check")
    if index + skip + len(want) + len(names) > len(insns):
        return None
    window = insns[index + skip:index + skip + len(want)]
    for ins, (want_id, opcode, size) in zip(window, want):
        if ins.id != want_id or ins.reloc \
                or not ins.raw.startswith(opcode) or len(ins.raw) != size:
            return None
    calls = insns[index + skip + len(want):
                  index + skip + len(want) + len(names)]
    for ins, name in zip(calls, names):
        if ins.far_call is None or ins.id != X86_INS_LCALL:
            return None
        found = helpers.get(ins.far_call[1])
        if found is None or found.name != name:
            return None
    str_off = int.from_bytes(window[0].raw[1:3], "little")
    maxlen = int.from_bytes(window[3].raw[1:3], "little")
    length = sum(len(ins.raw) for ins in
                 insns[index:index + skip + len(want) + len(names)])
    return file_off, str_off, maxlen, length

def read_str_call(insns: List[Insn], index: int,
                  helpers: Dict[int, HelperShape]
                  ) -> Optional[Tuple[int, int, int, int]]:
    """(file offset, string offset, maxlen, byte length) for Read, else None.

    Item 4 statement catalog. The `Read(Text, s)` shape:
    the readln_call skeleton with the Write closer
    instead of the ReadLn terminator (probe RDBARE in
    probes/py/rdbare_probe.py banks both): same file and
    string arms, same maxlen, then read-str, closer,
    IOResult. Helpers match by fingerprint, not offset; the file
    arm may be frame-local like readln_call (negative depth).
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, skip = file_arm
    want = ((X86_INS_MOV, b"\xbf", 3), (X86_INS_PUSH, b"\x1e", 1),
            (X86_INS_PUSH, b"\x57", 1),
            (X86_INS_MOV, b"\xb8", 3), (X86_INS_PUSH, b"\x50", 1))
    names = ("text_read_str", "text_write_close", "io_check")
    if index + skip + len(want) + len(names) > len(insns):
        return None
    window = insns[index + skip:index + skip + len(want)]
    for ins, (want_id, opcode, size) in zip(window, want):
        if ins.id != want_id or ins.reloc \
                or not ins.raw.startswith(opcode) or len(ins.raw) != size:
            return None
    calls = insns[index + skip + len(want):
                  index + skip + len(want) + len(names)]
    for ins, name in zip(calls, names):
        if ins.far_call is None or ins.id != X86_INS_LCALL:
            return None
        found = helpers.get(ins.far_call[1])
        if found is None or found.name != name:
            return None
    str_off = int.from_bytes(window[0].raw[1:3], "little")
    maxlen = int.from_bytes(window[3].raw[1:3], "little")
    length = sum(len(ins.raw) for ins in
                 insns[index:index + skip + len(want) + len(names)])
    return file_off, str_off, maxlen, length


def read_bare_call(insns: List[Insn], index: int,
                   helpers: Dict[int, HelperShape]
                   ) -> Optional[Tuple[int, int]]:
    """(file offset, byte length) for bare ReadLn(file), else None.

    Item 4 statement catalog. The file-only `ReadLn(Text)`
    shape (probe RDBARE in probes/py/rdbare_probe.py): the
    file setup, then the ReadLn terminator and IOResult
    with no string arm. Helpers match by fingerprint; the file
    arm may be frame-local like readln_call (negative depth).
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, skip = file_arm
    names = ("text_readln", "io_check")
    if index + skip + len(names) > len(insns):
        return None
    calls = insns[index + skip:index + skip + len(names)]
    for ins, name in zip(calls, names):
        if ins.far_call is None or ins.id != X86_INS_LCALL:
            return None
        found = helpers.get(ins.far_call[1])
        if found is None or found.name != name:
            return None
    length = sum(len(ins.raw) for ins in
                 insns[index:index + skip + len(names)])
    return file_off, length


def frame_array_arm(insns: List[Insn], index: int
                    ) -> Optional[Tuple[int, int, Tuple, int]]:
    """(folded displacement, stride, index, insn count) for `A[i]`.

    A scaled frame string-array element address (probe
    probes/py/framearray_probe.py): an index load (byte with
    `xor ah, ah`, or word), the stride constant, the multiply,
    `mov di, ax` and the folded `lea di, [bp + di - D]`. `D` is
    the declared base plus `lo * stride` because TPC folds the
    source lower bound into the displacement; the index stays the
    source index. Returns the index descriptor ("local", depth) or
    ("global", offset) so the caller can name the counter.
    """
    if index >= len(insns):
        return None
    load = insns[index]
    if load.reloc or load.id != X86_INS_MOV:
        return None
    raw = load.raw
    byte = False
    counter: Optional[Tuple[str, int]] = None
    if raw[:2] == b"\x8a\x46" and len(raw) == 3:
        disp = int.from_bytes(raw[2:3], "little", signed=True)
        if disp < 0:
            counter, byte = ("local", -disp), True
    elif raw[:2] == b"\x8a\x86" and len(raw) == 4:
        disp = int.from_bytes(raw[2:4], "little", signed=True)
        if disp < 0:
            counter, byte = ("local", -disp), True
    elif raw[:1] == b"\xa0" and len(raw) == 3:
        counter, byte = ("global", int.from_bytes(raw[1:3], "little")), True
    elif raw[:2] == b"\x8b\x46" and len(raw) == 3:
        disp = int.from_bytes(raw[2:3], "little", signed=True)
        if disp < 0:
            counter = ("local", -disp)
    elif raw[:2] == b"\x8b\x86" and len(raw) == 4:
        disp = int.from_bytes(raw[2:4], "little", signed=True)
        if disp < 0:
            counter = ("local", -disp)
    elif raw[:1] == b"\xa1" and len(raw) == 3:
        counter = ("global", int.from_bytes(raw[1:3], "little"))
    if counter is None:
        return None
    pos = index + 1
    if byte:
        widen = insns[pos] if pos < len(insns) else None
        if widen is None or widen.reloc or widen.raw != b"\x30\xe4":
            return None
        pos += 1
    if pos + 4 > len(insns):
        return None
    stride_at, mul, mov_di, lea = insns[pos:pos + 4]
    if stride_at.reloc or len(stride_at.raw) != 3 \
            or stride_at.raw[:1] not in (b"\xba", b"\xb9"):
        return None
    mul_op = b"\xf7\xe2" if stride_at.raw[0] == 0xBA else b"\xf7\xe1"
    if mul.reloc or mul.raw != mul_op:
        return None
    if mov_di.reloc or mov_di.raw != b"\x8b\xf8":
        return None
    if lea.reloc or lea.id != X86_INS_LEA or len(lea.raw) != 4 \
            or lea.raw[:1] != b"\x8d" or lea.raw[1] != 0xBB:
        return None
    folded = -int.from_bytes(lea.raw[2:4], "little", signed=True)
    if folded <= 0:
        return None
    stride = int.from_bytes(stride_at.raw[1:3], "little")
    if stride < 3:
        return None
    return folded, stride, counter, pos + 4 - index


def _read_frame_array_call(insns: List[Insn], index: int,
                           helpers: Dict[int, HelperShape],
                           names: Tuple[str, ...]
                           ) -> Optional[Tuple[int, int, int, Tuple, int, int]]:
    """(file, displacement, stride, index, maxlen, length) for a read.

    The shared matcher behind the frame-array ReadLn/Read rows (probe
    framearray_probe.py): a file arm, the scaled element address, the
    frame far arm, the maxlen word and the helper calls named by
    `names`. `maxlen` is the element capacity the source declared.
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, skip = file_arm
    arm = frame_array_arm(insns, index + skip)
    if arm is None:
        return None
    folded, stride, counter, arm_len = arm
    pos = index + skip + arm_len
    if pos + 4 + len(names) > len(insns):
        return None
    push_ss, push_di, mov_ax, push_ax = insns[pos:pos + 4]
    if push_ss.reloc or push_ss.raw != b"\x16" \
            or push_di.reloc or push_di.raw != b"\x57" \
            or mov_ax.reloc or mov_ax.raw[:1] != b"\xb8" \
            or len(mov_ax.raw) != 3 \
            or push_ax.reloc or push_ax.raw != b"\x50":
        return None
    calls = insns[pos + 4:pos + 4 + len(names)]
    for ins, name in zip(calls, names):
        if ins.far_call is None or ins.id != X86_INS_LCALL:
            return None
        found = helpers.get(ins.far_call[1])
        if found is None or found.name != name:
            return None
    maxlen = int.from_bytes(mov_ax.raw[1:3], "little")
    length = sum(len(ins.raw) for ins in
                 insns[index:pos + 4 + len(names)])
    return file_off, folded, stride, counter, maxlen, length


def readln_frame_array_call(insns: List[Insn], index: int,
                            helpers: Dict[int, HelperShape]
                            ) -> Optional[Tuple[int, int, int, Tuple, int, int]]:
    """ReadLn(f, A[i]) into a frame string-array element."""
    return _read_frame_array_call(
        insns, index, helpers,
        ("text_read_str", "text_readln", "io_check"))


def read_frame_array_call(insns: List[Insn], index: int,
                          helpers: Dict[int, HelperShape]
                          ) -> Optional[Tuple[int, int, int, Tuple, int, int]]:
    """Read(f, A[i]) into a frame string-array element."""
    return _read_frame_array_call(
        insns, index, helpers,
        ("text_read_str", "text_write_close", "io_check"))


def _read_local_call(insns: List[Insn], index: int,
                     helpers: Dict[int, HelperShape],
                     names: Tuple[str, ...]
                     ) -> Optional[Tuple[int, int, int, int]]:
    """(file offset, depth, maxlen, byte length) for a local-dest read.

    The shared matcher behind readln_local_call and
    read_str_local_call: a file setup (global or frame-local; a
    negative file offset names the local), a `lea` dest arm, a
    maxlen (0xFF open, the capacity for `string[N]`), and the
    three helper calls named by `names`.
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, skip = file_arm
    if index + skip + 5 + len(names) > len(insns):
        return None
    arm = insns[index + skip:index + skip + 3]
    lea, push_ss, push_di = arm
    if lea.id != X86_INS_LEA or lea.reloc or len(lea.raw) not in (3, 4) \
            or lea.raw[:1] != b"\x8d":
        return None
    modrm = lea.raw[1]
    if modrm & 0xC7 not in (0x46, 0x86):
        return None
    reg = (modrm >> 3) & 7
    if reg not in (3, 6, 7) or push_ss.raw != b"\x16" \
            or push_ss.reloc or push_di.raw != bytes((0x50 + reg,)) \
            or push_di.reloc:
        return None
    depth = -int.from_bytes(lea.raw[2:], "little", signed=True)
    if depth <= 0:
        return None
    rest = insns[index + skip + 3:index + skip + 5]
    mov_ax, push_ax = rest
    if mov_ax.raw[:1] != b"\xb8" or len(mov_ax.raw) != 3 \
            or mov_ax.reloc or push_ax.raw != b"\x50" \
            or push_ax.reloc:
        return None
    calls = insns[index + skip + 5:index + skip + 5 + len(names)]
    for ins, name in zip(calls, names):
        if ins.far_call is None or ins.id != X86_INS_LCALL:
            return None
        found = helpers.get(ins.far_call[1])
        if found is None or found.name != name:
            return None
    maxlen = int.from_bytes(mov_ax.raw[1:3], "little")
    length = sum(len(ins.raw) for ins in
                 insns[index:index + skip + 5 + len(names)])
    return file_off, depth, maxlen, length


def readln_local_call(insns: List[Insn], index: int,
                      helpers: Dict[int, HelperShape]
                      ) -> Optional[Tuple[int, int, int, int]]:
    """(file offset, depth, maxlen, byte length) for ReadLn(f, local).

    Item 4 statement catalog. The `ReadLn(Text, s)` shape
    with a frame-local destination (probes RL1/RL2 in
    probes/py/readlocal_probe.py): a file setup, a `lea` dest
    arm, a maxlen (0xFF open, the capacity for `string[N]`),
    and the read triple. The lea depth resolves at the row;
    positive displacements (parameters) decline like
    everywhere.
    """
    return _read_local_call(
        insns, index, helpers,
        ("text_read_str", "text_readln", "io_check"))


def read_str_local_call(insns: List[Insn], index: int,
                        helpers: Dict[int, HelperShape]
                        ) -> Optional[Tuple[int, int, int, int]]:
    """(file offset, depth, maxlen, byte length) for Read(f, local).

    The closer-form twin of readln_local_call (probe RDBARE
    banks the global-dest pair; the local-dest arm is the same
    `lea` shape with the Write closer instead of the ReadLn
    terminator).
    """
    return _read_local_call(
        insns, index, helpers,
        ("text_read_str", "text_write_close", "io_check"))


def read_str_tablecell_call(insns: List[Insn], index: int,
                            helpers: Dict[int, HelperShape]
                            ) -> Optional[Tuple[int, Tuple, int, bool,
                                                int]]:
    """(file offset, cell part, maxlen, terminator, byte length).

    A `Read`/`ReadLn` of one string into a scaled record
    string cell (probe T464 in probes/py/idxscale_probe.py):

        <file arm>
        <scaled index>                  (see _ifield_scaled)
        add di, D
        push ds ; push di
        mov ax, maxlen ; push ax
        call far text_read_str
        call far ReadLn terminator or Write closer
        call far io_check

    The part is ("table", space, ident, adjust, factor,
    base) like str_table_arm; a nested counter declines
    (no site). Layouts and capacities resolve at the row.
    Any relocated instruction stays bytes.
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, setup_len = file_arm
    total = len(insns)
    try:
        scaled = _ifield_scaled(insns, index + setup_len, total)
    except Exception:
        scaled = None
    if scaled is None:
        return None
    (counter, factor), end = scaled
    if end + 6 > total:
        return None
    add, push_ds, push_di, mov_ax, push_ax = insns[end:end + 5]
    if add.id != X86_INS_ADD or add.reloc \
            or add.raw[:2] not in (b"\x81\xc7", b"\x83\xc7") \
            or len(add.raw) not in (3, 4):
        return None
    if len(add.raw) == 4 and add.raw[:2] != b"\x81\xc7":
        return None
    if len(add.raw) == 3 and add.raw[:2] != b"\x83\xc7":
        return None
    if push_ds.raw != b"\x1e" or push_ds.reloc \
            or push_di.raw != b"\x57" or push_di.reloc \
            or mov_ax.raw[:1] != b"\xb8" or len(mov_ax.raw) != 3 \
            or mov_ax.reloc or push_ax.raw != b"\x50" \
            or push_ax.reloc:
        return None
    base = int.from_bytes(add.raw[2:], "little")
    maxlen = int.from_bytes(mov_ax.raw[1:3], "little")
    calls = insns[end + 5:end + 8]
    if len(calls) != 3:
        return None
    read, closer, check = calls
    if read.far_call is None or read.id != X86_INS_LCALL:
        return None
    shape = helpers.get(read.far_call[1])
    if shape is None or shape.name != "text_read_str":
        return None
    if closer.far_call is None or closer.id != X86_INS_LCALL \
            or check.far_call is None or check.id != X86_INS_LCALL:
        return None
    middle = helpers.get(closer.far_call[1])
    last = helpers.get(check.far_call[1])
    if middle is None or last is None or last.name != "io_check":
        return None
    if middle.name == "text_write_close":
        terminator = False
    elif middle.name == "text_readln":
        terminator = True
    else:
        return None
    if counter[0] != "counter":
        return None
    _, space, ident, adjust = counter
    part = ("table", space, ident, adjust, factor, base)
    length = sum(len(ins.raw) for ins in insns[index:end + 8])
    return file_off, part, maxlen, terminator, length


def _far_field_dest(insns: List[Insn], pos: int, total: int
                    ) -> Optional[Tuple[Tuple, int]]:
    """((counterpart, factor, base, field), endpos) or None.

    The shared scaled far-field destination behind the
    far-field text rows (probe FARFLD in
    probes/py/farfield_probe.py): a scaled index (see
    _ifield_scaled) feeds `les di, [di + base]` plus an
    optional `add di, field` (TPC spells even small adds
    long, `81 C7`). The counterpart is ("counter", space,
    ident, adjust) or a nested ("ifield", ...) part.
    """
    try:
        scaled = _ifield_scaled(insns, pos, total)
    except Exception:
        scaled = None
    if scaled is None:
        return None
    (counter, factor), end = scaled
    if end >= total:
        return None
    les = insns[end]
    if les.id != X86_INS_LES or les.reloc \
            or les.raw[:2] not in (b"\xc4\xbd", b"\xc4\x7d") \
            or len(les.raw) not in (3, 4):
        return None
    if len(les.raw) == 4 and les.raw[:2] != b"\xc4\xbd":
        return None
    if len(les.raw) == 3 and les.raw[:2] != b"\xc4\x7d":
        return None
    base = int.from_bytes(les.raw[2:], "little")
    field = 0
    end += 1
    if end < total:
        add = insns[end]
        if not add.reloc and add.id == X86_INS_ADD \
                and add.raw[:2] in (b"\x81\xc7", b"\x83\xc7") \
                and len(add.raw) in (3, 4):
            if len(add.raw) == 4 and add.raw[:2] == b"\x81\xc7":
                field = int.from_bytes(add.raw[2:], "little")
                end += 1
            elif len(add.raw) == 3 and add.raw[:2] == b"\x83\xc7":
                field = int.from_bytes(add.raw[2:], "little")
                end += 1
    return (counter, factor, base, field), end


def read_str_farfield_call(insns: List[Insn], index: int,
                           helpers: Dict[int, HelperShape]
                           ) -> Optional[Tuple[int, Tuple, int, bool,
                                               int]]:
    """(file offset, ptable part, maxlen, terminator, byte length).

    A `Read`/`ReadLn` of one string into a scaled far-pointer
    table's string field (probe FARFLD in
    probes/py/farfield_probe.py):

        <file arm>
        <scaled index>                  (see _far_field_dest)
        les di, [di + base]
        [add di, field]
        push es ; push di
        mov ax, maxlen ; push ax
        call far text_read_str
        call far ReadLn terminator or Write closer
        call far io_check

    The part is ("ptable", space, ident, adjust, factor,
    base, field); a nested counter declines (no site).
    Layouts and capacities resolve at the row. Any relocated
    instruction stays bytes.
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, setup_len = file_arm
    total = len(insns)
    dest = _far_field_dest(insns, index + setup_len, total)
    if dest is None:
        return None
    (counter, factor, base, field), end = dest
    if counter[0] != "counter":
        return None
    if end + 7 > total:
        return None
    push_es, push_di, mov_ax, push_ax = insns[end:end + 4]
    if push_es.raw != b"\x06" or push_es.reloc \
            or push_di.raw != b"\x57" or push_di.reloc \
            or mov_ax.raw[:1] != b"\xb8" or len(mov_ax.raw) != 3 \
            or mov_ax.reloc or push_ax.raw != b"\x50" \
            or push_ax.reloc:
        return None
    maxlen = int.from_bytes(mov_ax.raw[1:3], "little")
    calls = insns[end + 4:end + 7]
    if len(calls) != 3:
        return None
    read, closer, check = calls
    if read.far_call is None or read.id != X86_INS_LCALL:
        return None
    shape = helpers.get(read.far_call[1])
    if shape is None or shape.name != "text_read_str":
        return None
    if closer.far_call is None or closer.id != X86_INS_LCALL \
            or check.far_call is None or check.id != X86_INS_LCALL:
        return None
    middle = helpers.get(closer.far_call[1])
    last = helpers.get(check.far_call[1])
    if middle is None or last is None or last.name != "io_check":
        return None
    if middle.name == "text_write_close":
        terminator = False
    elif middle.name == "text_readln":
        terminator = True
    else:
        return None
    _, space, ident, adjust = counter
    part = ("ptable", space, ident, adjust, factor, base, field)
    length = sum(len(ins.raw) for ins in insns[index:end + 7])
    return file_off, part, maxlen, terminator, length


def readln_farparam_call(insns: List[Insn], index: int,
                         helpers: Dict[int, HelperShape]
                         ) -> Optional[Tuple[int, int, int, int]]:
    """(file offset, depth, maxlen, byte length) for ReadLn(f, var).

    Item 4 statement catalog. The `ReadLn(Text, s)` shape
    with a far `var string` parameter destination (probe R1
    in probes/py/readfar_probe.py): a file setup, a `les`
    dest arm (`les di, [bp+N] ; push es ; push di`), a
    maxlen (0xFF open), and the read triple. The positive
    depth resolves at the row, which requires a var string
    slot (a value string reads into its frame copy
    instead).
    """
    file_arm = text_file_arm(insns, index)
    if file_arm is None:
        return None
    file_off, skip = file_arm
    if index + skip + 5 + 3 > len(insns):
        return None
    arm = insns[index + skip:index + skip + 3]
    les, push_es, push_di = arm
    if les.id != X86_INS_LES or les.reloc or len(les.raw) not in (3, 4) \
            or les.raw[:1] != b"\xc4":
        return None
    modrm = les.raw[1]
    if modrm & 0xC7 not in (0x46, 0x86):
        return None
    reg = (modrm >> 3) & 7
    if reg not in (3, 6, 7) or push_es.raw != b"\x06" \
            or push_es.reloc or push_di.raw != bytes((0x50 + reg,)) \
            or push_di.reloc:
        return None
    depth = int.from_bytes(les.raw[2:], "little", signed=True)
    if depth <= 0:
        return None
    rest = insns[index + skip + 3:index + skip + 5]
    mov_ax, push_ax = rest
    if mov_ax.raw[:1] != b"\xb8" or len(mov_ax.raw) != 3 \
            or mov_ax.reloc or push_ax.raw != b"\x50" \
            or push_ax.reloc:
        return None
    names = ("text_read_str", "text_readln", "io_check")
    calls = insns[index + skip + 5:index + skip + 5 + len(names)]
    for ins, name in zip(calls, names):
        if ins.far_call is None or ins.id != X86_INS_LCALL:
            return None
        found = helpers.get(ins.far_call[1])
        if found is None or found.name != name:
            return None
    maxlen = int.from_bytes(mov_ax.raw[1:3], "little")
    length = sum(len(ins.raw) for ins in
                 insns[index:index + skip + 5 + len(names)])
    return file_off, depth, maxlen, length


def _width_at(insns: List[Insn], pos: int, total: int
              ) -> Optional[Tuple[int, int]]:
    """(field width, next position) for a Write value group, else None.

    Item 4 statement catalog. An omitted width compiles to the
    default zero word (`xor ax, ax ; push ax`); an explicit
    width to `mov ax, imm16 ; push ax` (probe WWIDE in
    probes/py/wwide_probe.py: `Write(f, I:10)`). The immediate
    is returned raw; every instruction must be reloc-free.
    """
    if pos + 2 > total:
        return None
    first, second = insns[pos], insns[pos + 1]
    if second.id != X86_INS_PUSH or second.raw != b"\x50" \
            or second.reloc:
        return None
    if (first.id == X86_INS_XOR and not _has_pfx(first.raw, b"\xf0")) and first.raw == b"\x31\xc0" \
            and not first.reloc:
        return 0, pos + 2
    if first.id == X86_INS_MOV and first.raw[:1] == b"\xb8" \
            and len(first.raw) == 3 and not first.reloc:
        return int.from_bytes(first.raw[1:3], "little"), pos + 2
    return None


def _real_const_triple(insns: List[Insn], index: int
                       ) -> Optional[Tuple[bytes, int]]:
    if _enabled():
        return _rust.real_const_triple(insns, index)
    return _real_const_triple_py(insns, index)


def _real_const_triple_py(insns: List[Insn], index: int
                       ) -> Optional[Tuple[bytes, int]]:
    """(six Real bytes, next position) for one cx/si/di constant.

    TPC loads a Real right-hand operand into cx:si:di as three
    word moves (or xor-zeroing) - six bytes little-endian with the
    exponent first (probe probes/py/realarith_probe.py, and the
    same triple in the game's write groups). Returns None when the
    window is not exactly that shape.
    """
    words: List[int] = []
    pos = index
    loaders = ((b"\xb9", b"\x31\xc9"), (b"\xbe", b"\x31\xf6"),
               (b"\xbf", b"\x31\xff"))
    for mov, zero in loaders:
        if pos >= len(insns):
            return None
        ins = insns[pos]
        if ins.reloc:
            return None
        raw = ins.raw
        if raw[:1] == mov and len(raw) == 3:
            words.append(int.from_bytes(raw[1:3], "little"))
            pos += 1
        elif raw == zero:
            words.append(0)
            pos += 1
        else:
            return None
    packed = bytes((words[0] & 0xFF, words[0] >> 8,
                    words[1] & 0xFF, words[1] >> 8,
                    words[2] & 0xFF, words[2] >> 8))
    return packed, pos


def real_trunc_group(insns: List[Insn], index: int,
                     helpers: Dict[int, HelperShape]
                     ) -> Optional[Tuple[Tuple, int]]:
    """("realtrunc", source, op, real, width) and its byte length.

    A written `Trunc(<integer> / <real constant>)` group (probe
    probes/py/realwrite_probe.py, identical in both TPL builds and
    the game link):

        mov ax, [V] [; mov dx, [V+2] | cdq]
        call int_to_real
        mov cx, R ; mov/xor si, R ; mov/xor di, R
        call real_div | real_mul
        call real_trunc
        push dx ; push ax ; <width> ; call text_write_long

    The source descriptor names the integer operand ("int" for a
    sign-extended word, "long" for a LongInt pair) at a data
    offset, or ("frame", displacement) for a stack slot. The
    constant stays as its six raw bytes; the renderer spells it
    through _real_literal.
    """
    if index >= len(insns):
        return None
    first = insns[index]
    if first.reloc or first.id != X86_INS_MOV:
        return None
    raw = first.raw
    pos = index
    source: Optional[Tuple] = None
    if raw[:1] == b"\xa1" and len(raw) == 3:
        off = int.from_bytes(raw[1:3], "little")
        second = insns[pos + 1] if pos + 1 < len(insns) else None
        if second is not None and not second.reloc:
            if second.raw == b"\x99":
                source, pos = ("int", off), pos + 2
            elif second.raw[:2] == b"\x8b\x16" \
                    and len(second.raw) == 4 \
                    and int.from_bytes(second.raw[2:4], "little") == off + 2:
                source, pos = ("long", off), pos + 2
    elif raw[0] == 0x8B and len(raw) in (3, 4) \
            and (raw[1] & 0xC7) == 0x46 \
            and (raw[1] >> 3) & 7 == 0:
        size = 3 if (raw[1] & 0xC0) == 0x40 else 4
        if len(raw) == size:
            disp = int.from_bytes(raw[2:size], "little", signed=True)
            second = insns[pos + 1] if pos + 1 < len(insns) else None
            if second is not None and not second.reloc:
                if second.raw == b"\x99":
                    source, pos = ("frame", disp), pos + 2
                elif second.raw[0] == 0x8B and len(second.raw) in (3, 4) \
                        and (second.raw[1] & 0xC7) == 0x46 \
                        and (second.raw[1] >> 3) & 7 == 2:
                    size2 = 3 if (second.raw[1] & 0xC0) == 0x40 else 4
                    if len(second.raw) == size2:
                        high = int.from_bytes(second.raw[2:size2], "little",
                                              signed=True)
                        if high == disp + 2:
                            source, pos = ("framelong", disp), pos + 2
    if source is None:
        return None
    if pos >= len(insns):
        return None
    to_real = insns[pos]
    found = helpers.get(to_real.far_call[1]) \
        if to_real.id == X86_INS_LCALL and to_real.far_call is not None \
        else None
    if found is None or found.name != "int_to_real":
        return None
    pos += 1
    const = _real_const_triple(insns, pos)
    if const is None:
        return None
    literal, pos = const
    if pos >= len(insns):
        return None
    op = insns[pos]
    shape = helpers.get(op.far_call[1]) \
        if op.id == X86_INS_LCALL and op.far_call is not None else None
    if shape is None or shape.name not in ("real_div", "real_mul"):
        return None
    operator = "/" if shape.name == "real_div" else "*"
    pos += 1
    if pos >= len(insns):
        return None
    trunc = insns[pos]
    shape = helpers.get(trunc.far_call[1]) \
        if trunc.id == X86_INS_LCALL and trunc.far_call is not None else None
    if shape is None or shape.name != "real_trunc":
        return None
    pos += 1
    if pos + 2 > len(insns) or insns[pos].raw != b"\x52" \
            or insns[pos].reloc or insns[pos + 1].raw != b"\x50" \
            or insns[pos + 1].reloc:
        return None
    width_at = _width_at(insns, pos + 2, len(insns))
    if width_at is None:
        return None
    width, call_pos = width_at
    call = insns[call_pos]
    found = helpers.get(call.far_call[1]) \
        if call.far_call is not None else None
    if call.id != X86_INS_LCALL or found is None \
            or found.name != "text_write_long":
        return None
    length = sum(len(ins.raw) for ins in insns[index:call_pos + 1])
    return ("realtrunc", source, operator, literal, width), length


def _value_operand(raw: bytes) -> Optional[Tuple[str, int]]:
    """("mem", offset) or ("imm", value) for a mov-ax load, else None."""
    if len(raw) == 3 and raw[:1] in (b"\xa1", b"\xb8"):
        return (("mem" if raw[:1] == b"\xa1" else "imm"),
                int.from_bytes(raw[1:3], "little"))
    return None


def _arith_operand(raw: bytes, op: str) -> Optional[Tuple[str, int]]:
    if _enabled():
        return _rust.arith_operand(raw, op)
    return _arith_operand_py(raw, op)


def _arith_operand_py(raw: bytes, op: str) -> Optional[Tuple[str, int]]:
    """("mem", offset) or ("imm", value) for an add/sub operand.

    Item 4 statement catalog. `op` selects the polarity:
    direct-memory operands plus immediates whose encoding TPC
    would itself emit: ax-register adds/subs always take the
    imm16 forms (`05` / `2D`) on both toolchains (probes
    ADDENC in probes/py/addenc_probe.py and the WWIDE2
    rerun - even `+12`/`-24` come out imm16, so the older
    imm8-only reading was a misrecording). The imm8 arms
    below stay for other positions. Imm8 values return
    signed; imm16 return raw (the renderer signed-formats).
    """
    mem, imm16, imm8 = {"add": (b"\x03\x06", b"\x05", b"\x83\xc0"),
                        "sub": (b"\x2b\x06", b"\x2d", b"\x83\xe8")}[op]
    if len(raw) == 4 and raw[:2] == mem:
        return ("mem", int.from_bytes(raw[2:4], "little"))
    if len(raw) == 3 and raw[:2] == imm8:
        byte = raw[2]
        return ("imm", byte - 0x100 if byte >= 0x80 else byte)
    if len(raw) == 3 and raw[:1] == imm16:
        val = int.from_bytes(raw[1:3], "little")
        if val < 0xFF80:
            return ("imm", val)
    return None


def _computed_value(expr: List[Insn]) -> Optional[Tuple]:
    """Structured long value for Integer arithmetic, else None.

    Item 4 statement catalog. Straight-line shapes the WWIDE
    probes (probes/py/wwide_probe.py, wwide2_probe.py) prove
    byte-identical: `A - B` and `A + B` (mov, plus the
    operator), `(A - B) * N` (plus `mov dx, imm16 ;
    mul dx`, quirk included: TPC keeps the `cdq` tail after
    the multiply), `(A + B) * 4` (plus two `shl ax, 1`),
    `A * 2` and `A * 4` (one and two shifts), `A + 2` (two
    `inc ax`), `M div I` (mem over cx-fed imm divide
    with the cwd pair, probe DIVW), `(I * M) div 1` (the
    div-1 fold leaves the product plus a vestigial `cwd`,
    probe MULHUNT), and `(I - M) +
    ShortInt(B)` (byte widened and stashed in dx with the
    set-bit direction forms, probes DXDIR/DXSHL - the
    doubled form adds `shl ax, 1` after the widen). The mov
    side is mem-or-imm for sub, mem-only
    for add (imm-left addition is unprobed); operator
    immediates must use TPC's own encoding (see
    _arith_operand). Operands return as ("mem", offset) or
    ("imm", value). Every instruction must be reloc-, call-
    and branch-free; anything else falls back to the opaque
    long* form at the call site.
    """
    for ins in expr:
        if ins.reloc or ins.far_call is not None \
                or ins.branch_target is not None:
            return None
    raws = [ins.raw for ins in expr]
    if len(raws) == 2:
        first, second = raws
        if first[:1] == b"\xa1" and len(first) == 3:
            if second == b"\xd1\xe0":
                return ("shl", int.from_bytes(first[1:3], "little"))
        left = _value_operand(first)
        if left is not None:
            right = _arith_operand(second, "sub")
            if right is not None:
                return ("sub", left, right)
            right = _arith_operand(second, "add")
            if right is not None and left[0] == "mem":
                return ("add", left, right)
            if len(second) == 4 and second[:2] == b"\xf7\x26":
                # `(I * M) div 1` (probe MULHUNT in
                # probes/py/mulhunt_probe.py): the div-1 fold
                # leaves the product plus a vestigial `cwd`
                # (which the caller parsed as the long tail,
                # so plain products never reach this arm).
                return ("div1", left,
                        ("mem", int.from_bytes(second[2:4], "little")))
        return None
    if len(raws) == 3:
        first, second, third = raws
        if first[:1] == b"\xa1" and len(first) == 3:
            if second == b"\xd1\xe0" and third == b"\xd1\xe0":
                return ("shl4", int.from_bytes(first[1:3], "little"))
            if second == b"\x40" and third == b"\x40":
                return ("inc2", int.from_bytes(first[1:3], "little"))
        if first[:1] == b"\xa0" and len(first) == 3 \
                and second == b"\x98":
            # Signed-byte memorand (probe BYTEAR in
            # probes/py/bytear_probe.py): `mov al, [mem8] ;
            # cbw` widens like the cbw group, then plain
            # add/sub immediates (imm16 on both toolchains).
            left = ("byte", int.from_bytes(first[1:3], "little"))
            right = _arith_operand(third, "sub")
            if right is not None:
                return ("sub", left, right)
            right = _arith_operand(third, "add")
            if right is not None:
                return ("add", left, right)
        return None
    if len(raws) == 4:
        first, second, third, fourth = raws
        left = _value_operand(first)
        if left is not None and len(second) == 4 \
                and second[:2] == b"\x2b\x06" \
                and third[:1] == b"\xba" and len(third) == 3 \
                and fourth == b"\xf7\xe2":
            return ("mul", left,
                    ("mem", int.from_bytes(second[2:4], "little")),
                    int.from_bytes(third[1:3], "little"))
        if first[:1] == b"\xa1" and len(first) == 3 \
                and third == b"\xd1\xe0" and fourth == b"\xd1\xe0":
            middle = _arith_operand(second, "add")
            if middle is not None:
                return ("add4", ("mem", int.from_bytes(first[1:3],
                                                       "little")),
                        middle)
        if first[:1] == b"\xa1" and len(first) == 3 \
                and second == b"\x99" and len(second) == 1 \
                and third[:1] == b"\xb9" and len(third) == 3 \
                and fourth == b"\xf7\xf9":
            # `M div I` (probe DIVW in probes/py/divw_probe.py):
            # the cwd pair around a cx-fed signed divide.
            return ("div", ("mem", int.from_bytes(first[1:3], "little")),
                    ("imm", int.from_bytes(third[1:3], "little")))
    if len(raws) == 6:
        first, second, third, fourth, fifth, sixth = raws
        if first[:1] == b"\xa0" and len(first) == 3 \
                and second == b"\x98" \
                and third == b"\x8b\xd0" \
                and fourth[:1] == b"\xb8" and len(fourth) == 3 \
                and len(fifth) == 4 and fifth[:2] == b"\x2b\x06" \
                and sixth == b"\x03\xc2":
            # `(I - M) + ShortInt(B)` (probes DXDIR/DXSHL in
            # build/tmp/): the byte widened and stashed in dx
            # with the set-bit direction forms, then the
            # imm-minus-mem plus the stash.
            return ("dxsub",
                    ("byte", int.from_bytes(first[1:3], "little")),
                    ("imm", int.from_bytes(fourth[1:3], "little")),
                    ("mem", int.from_bytes(fifth[2:4], "little")))
    if len(raws) == 7:
        parts = raws
        if parts[0][:1] == b"\xa0" and len(parts[0]) == 3 \
                and parts[1] == b"\x98" \
                and parts[2] == b"\xd1\xe0" \
                and parts[3] == b"\x8b\xd0" \
                and parts[4][:1] == b"\xb8" and len(parts[4]) == 3 \
                and len(parts[5]) == 4 and parts[5][:2] == b"\x2b\x06" \
                and parts[6] == b"\x03\xc2":
            # Doubled form with `shl ax, 1` after the widen.
            return ("dxshl",
                    ("byte", int.from_bytes(parts[0][1:3], "little")),
                    ("imm", int.from_bytes(parts[4][1:3], "little")),
                    ("mem", int.from_bytes(parts[5][2:4], "little")))
    return None


def write_stmt(insns: List[Insn], index: int,
               helpers: Dict[int, HelperShape],
               call_spans: Optional[Set[int]] = None,
               call_rets: Optional[Dict[int, int]] = None,
               paragraph: Optional[int] = None,
               cross_bytes: Optional[Dict[int, int]] = None
               ) -> Optional[Tuple[int, Tuple[Tuple, ...], bool, int]]:
    """(file offset, groups, is-writeln, byte length) for Write/WriteLn.

    Item 4 statement catalog, compositional over argument lists of
    any length (up to 12 arguments observed). Grammar:

        FileSetup Group+ Tail
        FileSetup := mov di, F ; push ds ; push di
        StrGroup  := mov di, L ; push cs|ds ; push di ; xor ax, ax ;
                     push ax ; call WriteStr
        LongGroup := <value> ; cdq ; push dx ; push ax ; <width> ;
                     call WriteLong, where <value> is one
                     `mov ax, [w]` (variable) or straight-line
                     arithmetic with no calls, branches, relocations,
                     or file-setup opcodes (computed), and <width> is
                     `xor ax, ax ; push ax` (default zero) or
                     `mov ax, imm16 ; push ax` (explicit field width,
                     probe WWIDE). A carved LongInt pushes high word
                     then low word with no `cdq` (probe W1). A
                     signed byte widens through `mov al, [mem8] ;
                     cbw ; cwd` (probe CBWCAST). An Integer times
                     a LongInt calls long_mul (probe LONGMUL).
        CharGroup := mov al, c ; push ax ; xor ax, ax ; push ax ;
                     call WriteChar
        CharAt    := <str_char_operand> ; xor ax, ax ; push ax ;
                     call WriteChar (probe CS8)
        RecField  := <scaled index> ; mov ax, [di+D] | mov ax, K ;
                     mul [di+D] ; cdq|xor dx,dx ; push dx ; push ax ;
                     <width> ; call WriteLong (probes T464/T465)
        WordLong := mov ax, [w] ; xor dx, dx ; push dx ;
                     push ax ; <width> ; call WriteLong
        WordCallGroup := <call args> [push cs] ; call F ;
                     xor dx, dx ; push dx ; push ax ; <width> ;
                     call WriteLong
        Tail      := call WriteClose ; call IOResult            (Write)
                   | call WriteLnTerm ; call IOResult           (WriteLn)

    A length-1 literal is a Char (`mov al, imm8`), never a string
    (probe W0). A bare terminator (no groups) is the file setup
    followed directly by the tail; `WriteLn(T)` and the implicit
    `WriteLn;` compile identically (probe WB in
    probes/py/writebare_probe.py). Groups return as ("str", seg,
    off) with seg in
    {"cs", "ds"}, ("long", off, width), ("long*", expr-raws),
    ("charat", space, ident, adjust),
    ("farstr", space, ident, adjust, factor, base, field, width),
    ("recfield", signed, part, mult, width),
    ("wordlong", off, width), ("wordlocal", depth, width),
    ("bytelong", space, off, width),
    ("cbw", off, width),
    ("sub", left, right), ("add", left, right), ("mul", left,
    right, factor), ("add4", left, right), ("shl", off),
    ("shl4", off), ("inc2", off), ("div", left, right),
    ("div1", left, right), ("incmulsub", mem, mult, long, width),
    ("lmul", intoff, longoff, width),
    ("dxsub", byteoff, imm, memoff, width),
    ("dxshl", byteoff, imm, memoff, width),
    ("randsub", memoff, const, width),
    ("char", byte),
    ("wordcall", target, args, width): the word-call arm
    is enabled only with call_spans/call_rets/paragraph
    (unit spans); cross-unit callees additionally need
    cross_bytes (targets encode seg << 16 | off); args are
    call_with_args shapes. Computed
    subgroups carry ("mem", offset) or ("imm", value)
    operands, and widths are 0 for default. Helpers match by fingerprint, not offset; the three far
    calls carry relocated segment words but every setup
    instruction must be reloc-free. Every probe covers its group
    kind (W5 long/char, W678 bare-long, true string pair, string
    variable, WWIDE/WWIDE2 sub/add/mul/shl/inc/width, CBWCAST
    cbw); multi-group combinations reuse the same codegen
    additively. Unrecognized computed longs keep the opaque
    long* form, which identifies but does not convert.
    """
    if index < len(insns) \
            and insns[index].raw[:1] not in (b"\xbf", b"\x8d"):
        return None
    if index + 3 > len(insns):
        return None
    setup = insns[index:index + 3]
    first, push_seg, push_di = setup
    file_off: Optional[int] = None
    if not first.reloc and not push_seg.reloc and not push_di.reloc \
            and push_di.id == X86_INS_PUSH \
            and push_di.raw == b"\x57":
        if first.id == X86_INS_MOV and first.raw[:1] == b"\xbf" \
                and len(first.raw) == 3 \
                and push_seg.raw == b"\x1e":
            file_off = int.from_bytes(first.raw[1:3], "little")
        elif first.id == X86_INS_LEA \
                and first.raw[:2] in (b"\x8d\xbe", b"\x8d\x7e") \
                and len(first.raw) in (4, 3) \
                and push_seg.raw == b"\x16":
            # A frame-local Text: `lea di, [bp-N] ; push ss ;
            # push di`. The negative offset tells the renderer
            # to name the declared local (see _render_write).
            disp = int.from_bytes(first.raw[2:], "little",
                                  signed=True)
            if disp < 0:
                file_off = disp
    if file_off is None:
        return None
    groups: List[Tuple] = []
    used = [setup[0], setup[1], setup[2]]
    pos = index + 3
    total = len(insns)
    while pos < total:
        # Word-valued user function: the call's AX result is
        # zero-extended into dx:ax and written through the
        # long core. The call argument row
        # supplies names; a width must stay default in units.
        if call_spans is not None and call_rets is not None:
            try:
                hit = call_with_args(insns, pos, call_spans,
                                     call_rets, paragraph,
                                     cross_bytes=cross_bytes)
            except Exception:
                hit = None
            if hit is not None:
                target, args, byte_length = hit
                stop = pos
                got = 0
                while stop < total and got < byte_length:
                    got += len(insns[stop].raw)
                    stop += 1
                ext = insns[stop:stop + 3] \
                    if got == byte_length else []
                if len(ext) == 3 \
                        and ext[0].raw == b"\x31\xd2" \
                        and not ext[0].reloc \
                        and ext[1].raw == b"\x52" \
                        and not ext[1].reloc \
                        and ext[2].raw == b"\x50" \
                        and not ext[2].reloc:
                    width_at = _width_at(insns, stop + 3, total)
                    if width_at is not None:
                        width, call_pos = width_at
                        call = insns[call_pos]
                        found = helpers.get(call.far_call[1]) \
                            if call.far_call is not None else None
                        if call.id == X86_INS_LCALL \
                                and found is not None \
                                and found.name == "text_write_long" \
                                and width == 0:
                            groups.append(("wordcall", target,
                                           tuple(args), width))
                            used.extend(insns[pos:call_pos + 1])
                            pos = call_pos + 1
                            continue
        # Far var parameter written as a zero-extended LongInt
        # (a Byte slot loaded through `les`).
        try:
            far = far_slot_write_group(insns, pos, helpers)
        except Exception:
            far = None
        if far is not None:
            depth, width, byte_length = far
            if width == 0:
                groups.append(("farparam", depth))
                stop = pos
                got = 0
                while stop < total and got < byte_length:
                    got += len(insns[stop].raw)
                    stop += 1
                used.extend(insns[pos:stop])
                pos = stop
                continue
        # Scaled record/table string field (see str_table_arm):
        # the arm already carries the DS push of the far pointer,
        # so the WriteStr tail follows directly.
        if pos + 3 <= total:
            try:
                table = str_table_arm(insns, pos)
            except Exception:
                table = None
            if table is not None:
                part, arm_len = table
                stop = pos + arm_len
                tail = insns[stop:stop + 3]
                if len(tail) == 3 \
                        and tail[0].raw == b"\x31\xc0" \
                        and not tail[0].reloc \
                        and tail[1].raw == b"\x50" \
                        and not tail[1].reloc \
                        and tail[2].id == X86_INS_LCALL \
                        and tail[2].far_call is not None:
                    found = helpers.get(tail[2].far_call[1])
                    if found is not None \
                            and found.name == "text_write_str":
                        groups.append(part)
                        used.extend(insns[pos:stop + 3])
                        pos = stop + 3
                        continue
        # Real-valued group: `Trunc(<integer> / <real>)` written
        # through the long core (probe realwrite_probe.py).
        real = real_trunc_group(insns, pos, helpers)
        if real is not None:
            group, byte_length = real
            stop = pos
            got = 0
            while stop < total and got < byte_length:
                got += len(insns[stop].raw)
                stop += 1
            if got == byte_length:
                groups.append(group)
                used.extend(insns[pos:stop])
                pos = stop
                continue
        # String group: literal (cs), string variable (ds),
        # or frame string (ss: a compiler-copied temp or a
        # named local, see attempt_param_copy).
        if pos + 6 <= total:
            window = insns[pos:pos + 6]
            if window[1].raw in (b"\x0e", b"\x1e", b"\x16") \
                    and window[1].id == X86_INS_PUSH \
                    and not window[1].reloc \
                    and len(window[1].raw) == 1:
                if window[1].raw == b"\x16":
                    first = window[0]
                    first_ok = first.id == X86_INS_LEA \
                        and not first.reloc \
                        and len(first.raw) in (3, 4) \
                        and first.raw[:1] == b"\x8d" \
                        and first.raw[1] & 0xC7 in (0x46, 0x86) \
                        and (first.raw[1] >> 3) & 7 in (3, 6, 7) \
                        and window[2].raw == bytes(
                            (0x50 + ((first.raw[1] >> 3) & 7),)) \
                        and not window[2].reloc
                    depth = int.from_bytes(first.raw[2:], "little",
                                           signed=True) \
                        if first_ok else 0
                    addr_ok = first_ok and depth < 0
                else:
                    first = window[0]
                    addr_ok = first.id == X86_INS_MOV \
                        and not first.reloc \
                        and first.raw.startswith(b"\xbf") \
                        and len(first.raw) == 3
                    depth = int.from_bytes(first.raw[1:3], "little") \
                        if addr_ok else 0
                if window[1].raw == b"\x16":
                    tail, operand = (window[3], window[4]), -depth
                else:
                    tail, operand = (window[2], window[3], window[4]), \
                        int.from_bytes(window[0].raw[1:3], "little")
                shapes = ((X86_INS_PUSH, b"\x57", 1),
                          (X86_INS_XOR, b"\x31\xc0", 2),
                          (X86_INS_PUSH, b"\x50", 1)) \
                    if window[1].raw != b"\x16" else (
                          (X86_INS_XOR, b"\x31\xc0", 2),
                          (X86_INS_PUSH, b"\x50", 1))
                if addr_ok and all(
                        ins.id == want and not ins.reloc
                        and ins.raw.startswith(opcode)
                        and len(ins.raw) == size
                        for ins, (want, opcode, size)
                        in zip(tail, shapes)):
                    call = insns[pos + 5]
                    found = helpers.get(call.far_call[1]) \
                        if call.far_call is not None else None
                    if call.id == X86_INS_LCALL and found is not None \
                            and found.name == "text_write_str":
                        seg = "cs" if window[1].raw == b"\x0e" else \
                            "ds" if window[1].raw == b"\x1e" else "ss"
                        groups.append(("str", seg, operand))
                        used.extend(window[:5])
                        used.append(call)
                        pos += 6
                        continue
        # Far-field string group (`Write(F, T[I]^.S)`, probe
        # FARFLD in probes/py/farfield_probe.py): the scaled
        # index loads the far pointer, the field offset adds
        # explicitly, and the far pointer pushes for the write.
        try:
            fardest = _far_field_dest(insns, pos, total)
        except Exception:
            fardest = None
        if fardest is not None:
            (fcounter, ffactor, fbase, ffield), fend = fardest
            if fcounter[0] == "counter" and fend + 5 <= total:
                push_es, push_di = insns[fend:fend + 2]
                if push_es.raw == b"\x06" and not push_es.reloc \
                        and push_di.raw == b"\x57" \
                        and not push_di.reloc:
                    width_at = _width_at(insns, fend + 2, total)
                    if width_at is not None:
                        wide, call_pos = width_at
                        call = insns[call_pos]
                        found = helpers.get(call.far_call[1]) \
                            if call.far_call is not None else None
                        if call.id == X86_INS_LCALL \
                                and found is not None \
                                and found.name == "text_write_str":
                            _, fspace, fident, fadjust = fcounter
                            groups.append((
                                "farstr", fspace, fident, fadjust,
                                ffactor, fbase, ffield, wide))
                            used.extend(insns[pos:call_pos + 1])
                            pos = call_pos + 1
                            continue
        # Scaled record-field byte/word written as a number:
        # `index chain ; mov al, [di + FIELD] ; xor ah, ah ;
        # xor dx, dx ; push dx ; push ax ; <width> ; WriteLong`.
        if pos + 12 <= total and insns[pos].id == X86_INS_MOV \
                and not insns[pos].reloc:
            load = insns[pos]
            space = None
            ident = 0
            size = 1
            if load.raw[:2] == b"\x8a\x46" and len(load.raw) == 3:
                disp = int.from_bytes(load.raw[2:3], "little",
                                      signed=True)
                if disp < 0:
                    space, ident = "local", -disp
            elif load.raw[:2] == b"\x8a\x86" and len(load.raw) == 4:
                disp = int.from_bytes(load.raw[2:4], "little",
                                      signed=True)
                if disp < 0:
                    space, ident = "local", -disp
            elif load.raw[:1] == b"\xa0" and len(load.raw) == 3:
                space = "global"
                ident = int.from_bytes(load.raw[1:3], "little")
            if space is not None:
                p2 = pos + 1
                if size == 1:
                    if p2 >= total or insns[p2].raw != b"\x30\xe4" \
                            or insns[p2].reloc:
                        space = None
                    else:
                        p2 += 1
                adjust = 0
                if space is not None and p2 < total \
                        and insns[p2].raw[:1] == b"\x2d" \
                        and len(insns[p2].raw) == 3 \
                        and not insns[p2].reloc:
                    adjust = -int.from_bytes(insns[p2].raw[1:3],
                                             "little")
                    p2 += 1
                if space is not None and p2 + 4 < total:
                    mov_dx, mul, mov_di = insns[p2:p2 + 3]
                    if mov_dx.raw[:1] == b"\xba" \
                            and len(mov_dx.raw) == 3 \
                            and not mov_dx.reloc \
                            and mul.raw == b"\xf7\xe2" and not mul.reloc \
                            and mov_di.raw == b"\x8b\xf8" \
                            and not mov_di.reloc:
                        factor = int.from_bytes(mov_dx.raw[1:3],
                                                "little")
                        p3 = p2 + 3
                        addbase = None
                        if insns[p3].raw[:2] == b"\x81\xc7" \
                                and len(insns[p3].raw) == 4 \
                                and not insns[p3].reloc:
                            addbase = int.from_bytes(
                                insns[p3].raw[2:4], "little")
                            p3 += 1
                        field = insns[p3] if p3 < total else None
                        width = 0
                        fd = 0
                        if field is not None and not field.reloc:
                            if field.raw[:2] == b"\x8a\x85" \
                                    and len(field.raw) == 4:
                                width = 1
                                fd = int.from_bytes(field.raw[2:4],
                                                    "little")
                            elif field.raw[:2] == b"\x8b\x85" \
                                    and len(field.raw) == 4:
                                width = 2
                                fd = int.from_bytes(field.raw[2:4],
                                                    "little")
                        if width:
                            p4 = p3 + 1
                            if width == 1 and p4 < total \
                                    and insns[p4].raw == b"\x30\xe4" \
                                    and not insns[p4].reloc:
                                p4 += 1
                            if p4 + 4 <= total:
                                ext = insns[p4:p4 + 4]
                                if ext[0].raw == b"\x31\xd2" \
                                        and not ext[0].reloc \
                                        and ext[1].raw == b"\x52" \
                                        and not ext[1].reloc \
                                        and ext[2].raw == b"\x50" \
                                        and not ext[2].reloc:
                                    width_at = _width_at(insns, p4 + 3,
                                                         total)
                                    if width_at is not None:
                                        explicit, call_pos = width_at
                                        call = insns[call_pos]
                                        found = helpers.get(
                                            call.far_call[1]) \
                                            if call.far_call is not None \
                                            else None
                                        if call.id == X86_INS_LCALL \
                                                and found is not None \
                                                and found.name == \
                                                "text_write_long":
                                            groups.append((
                                                "tablefield", space,
                                                ident, adjust, factor,
                                                addbase, fd, width,
                                                explicit))
                                            used.extend(insns[
                                                pos:call_pos + 1])
                                            pos = call_pos + 1
                                            continue
        # A scaled record-field value (probe T464 in
        # probes/py/idxscale_probe.py): the shared scaled
        # index feeds a folded field load or a const-first
        # multiply (probe T465), widened and pushed like a
        # long. The counter may nest (the 15-stride table
        # keyed by the stride-4 table's field).
        try:
            mul_hit = scaled_word_mul(insns, pos)
        except Exception:
            mul_hit = None
        try:
            field_hit = None if mul_hit is not None \
                else scaled_word_field(insns, pos)
        except Exception:
            field_hit = None
        hit = mul_hit if mul_hit is not None else field_hit
        if hit is not None:
            if mul_hit is not None:
                part, mult, used_count = hit
                width = 2
            else:
                part, used_count = hit
                mult = 1
                width = part[4]
            after = pos + used_count
            signed = None
            if width == 2 and after + 3 <= total:
                conv, push_dx, push_ax = insns[after:after + 3]
                if conv.raw == b"\x99" and not conv.reloc:
                    signed = True
                elif conv.raw == b"\x31\xd2" and not conv.reloc:
                    signed = False
                if signed is not None \
                        and push_dx.raw == b"\x52" \
                        and not push_dx.reloc \
                        and push_ax.raw == b"\x50" \
                        and not push_ax.reloc:
                    width_at = _width_at(insns, after + 3, total)
                    if width_at is None:
                        signed = None
                    else:
                        wide, call_pos = width_at
                        call = insns[call_pos]
                        found = helpers.get(call.far_call[1]) \
                            if call.far_call is not None else None
                        if call.id != X86_INS_LCALL \
                                or found is None \
                                or found.name != "text_write_long":
                            signed = None
                        else:
                            groups.append(("recfield", signed, part,
                                           mult, wide))
                            used.extend(insns[pos:call_pos + 1])
                            pos = call_pos + 1
                            continue
            elif width == 1 and after + 5 <= total:
                zero, conv, push_dx, push_ax = \
                    insns[after:after + 4]
                if zero.raw == b"\x30\xe4" and not zero.reloc \
                        and conv.raw == b"\x31\xd2" \
                        and not conv.reloc \
                        and push_dx.raw == b"\x52" \
                        and not push_dx.reloc \
                        and push_ax.raw == b"\x50" \
                        and not push_ax.reloc:
                    width_at = _width_at(insns, after + 4, total)
                    if width_at is not None:
                        wide, call_pos = width_at
                        call = insns[call_pos]
                        found = helpers.get(call.far_call[1]) \
                            if call.far_call is not None else None
                        if call.id == X86_INS_LCALL \
                                and found is not None \
                                and found.name == "text_write_long":
                            groups.append(("recfield", False, part,
                                           1, wide))
                            used.extend(insns[pos:call_pos + 1])
                            pos = call_pos + 1
                            continue
        # Indexed char group (`Write(F, S[I])`, probe CS8
        # in probes/py/charassign_probe.py): the char operand
        # pushes, then the default width.
        try:
            chit = str_char_operand(insns, pos)
        except Exception:
            chit = None
        if chit is not None:
            (space, ident, adjust), chused = chit
            if pos + chused + 3 <= total:
                zero, push_w, call = insns[pos + chused:
                                           pos + chused + 3]
                found = helpers.get(call.far_call[1]) \
                    if call.far_call is not None else None
                if zero.raw == b"\x31\xc0" and not zero.reloc \
                        and push_w.raw == b"\x50" \
                        and not push_w.reloc \
                        and call.id == X86_INS_LCALL \
                        and found is not None \
                        and found.name == "text_write_char":
                    groups.append(("charat", space, ident, adjust))
                    used.extend(insns[pos:pos + chused + 3])
                    pos += chused + 3
                    continue
        # Char group: always an immediate in observed inputs.
        if pos + 5 <= total:
            window = insns[pos:pos + 5]
            if all(ins.id == want and not ins.reloc
                   and ins.raw.startswith(opcode) and len(ins.raw) == size
                   for ins, (want, opcode, size) in zip(
                       window, ((X86_INS_MOV, b"\xb0", 2),
                                (X86_INS_PUSH, b"\x50", 1),
                                (X86_INS_XOR, b"\x31\xc0", 2),
                                (X86_INS_PUSH, b"\x50", 1)))):
                call = insns[pos + 4]
                found = helpers.get(call.far_call[1]) \
                    if call.far_call is not None else None
                if call.id == X86_INS_LCALL and found is not None \
                        and found.name == "text_write_char":
                    groups.append(("char", window[0].raw[1]))
                    used.extend(window[:4])
                    used.append(call)
                    pos += 5
                    continue
        # Long group: simple variable first, computed scan after.
        # The value may carry a default or explicit field width
        # (see _width_at); strings and chars keep default widths.
        if pos + 7 <= total:
            window = insns[pos:pos + 5]
            if all(ins.id == want and not ins.reloc
                   and ins.raw.startswith(opcode) and len(ins.raw) == size
                   for ins, (want, opcode, size) in zip(
                       window, ((X86_INS_MOV, b"\xa1", 3),
                                (X86_INS_CDQ, b"\x99", 1),
                                (X86_INS_PUSH, b"\x52", 1),
                                (X86_INS_PUSH, b"\x50", 1)))):
                width_at = _width_at(insns, pos + 4, total)
                if width_at is not None:
                    width, _ = width_at
                    call = insns[pos + 6]
                    found = helpers.get(call.far_call[1]) \
                        if call.far_call is not None else None
                    if call.id == X86_INS_LCALL and found is not None \
                            and found.name == "text_write_long":
                        groups.append(("long", int.from_bytes(
                            window[0].raw[1:3], "little"), width))
                        used.extend(window[:4])
                        used.extend(insns[pos + 4:pos + 6])
                        used.append(call)
                        pos += 7
                        continue
        # Word group: an unsigned word zero-extends with
        # `xor dx, dx` instead of the signed `cdq` (probe W9 in
        # probes/py/writebare_probe.py).
        if pos + 7 <= total:
            window = insns[pos:pos + 5]
            if all(ins.id == want and not ins.reloc
                   and ins.raw.startswith(opcode) and len(ins.raw) == size
                   for ins, (want, opcode, size) in zip(
                       window, ((X86_INS_MOV, b"\xa1", 3),
                                (X86_INS_XOR, b"\x31\xd2", 2),
                                (X86_INS_PUSH, b"\x52", 1),
                                (X86_INS_PUSH, b"\x50", 1)))):
                width_at = _width_at(insns, pos + 4, total)
                if width_at is not None:
                    width, _ = width_at
                    call = insns[pos + 6]
                    found = helpers.get(call.far_call[1]) \
                        if call.far_call is not None else None
                    if call.id == X86_INS_LCALL and found is not None \
                            and found.name == "text_write_long":
                        groups.append(("wordlong", int.from_bytes(
                            window[0].raw[1:3], "little"), width))
                        used.extend(window[:4])
                        used.extend(insns[pos + 4:pos + 6])
                        used.append(call)
                        pos += 7
                        continue
        # Byte group: an unsigned byte zero-extends into the
        # long core (probe WB in probes/py/writebare_probe.py):
        # `mov al, [B] ; xor ah, ah ; xor dx, dx ; push dx ;
        # push ax ; <width> ; WriteLong`.
        if pos + 8 <= total:
            load = insns[pos]
            space = None
            ident = 0
            if load.id == X86_INS_MOV and not load.reloc:
                if load.raw[:1] == b"\xa0" and len(load.raw) == 3:
                    space, ident = "global", int.from_bytes(
                        load.raw[1:3], "little")
                elif load.raw[:2] == b"\x8a\x46" and len(load.raw) == 3:
                    disp = int.from_bytes(load.raw[2:3], "little",
                                          signed=True)
                    if disp < 0:
                        space, ident = "local", -disp
                elif load.raw[:2] == b"\x8a\x86" and len(load.raw) == 4:
                    disp = int.from_bytes(load.raw[2:4], "little",
                                          signed=True)
                    if disp < 0:
                        space, ident = "local", -disp
            if space is not None:
                window = insns[pos:pos + 5]
                if window[1].raw == b"\x30\xe4" and not window[1].reloc \
                        and window[2].raw == b"\x31\xd2" \
                        and not window[2].reloc \
                        and window[3].raw == b"\x52" \
                        and not window[3].reloc \
                        and window[4].raw == b"\x50" \
                        and not window[4].reloc:
                    width_at = _width_at(insns, pos + 5, total)
                    if width_at is not None:
                        width, _ = width_at
                        call = insns[pos + 7]
                        found = helpers.get(call.far_call[1]) \
                            if call.far_call is not None else None
                        if call.id == X86_INS_LCALL and found is not None \
                                and found.name == "text_write_long":
                            groups.append(("bytelong", space, ident,
                                           width))
                            used.extend(insns[pos:pos + 7])
                            used.append(call)
                            pos += 8
                            continue
        # LongInt-pair group: a carved LongInt pushed high word
        # first, then low word (probe W1 in
        # probes/py/writelongint_probe.py) -
        # no `cdq`, the pair carries both halves.
        if pos + 5 <= total:
            window = insns[pos:pos + 5]
            if all(ins.id == X86_INS_PUSH and not ins.reloc
                   and ins.raw[:2] == b"\xff\x36"
                   and len(ins.raw) == 4
                   for ins in window[:2]):
                hi = int.from_bytes(window[0].raw[2:4], "little")
                lo = int.from_bytes(window[1].raw[2:4], "little")
                if hi == lo + 2:
                    width_at = _width_at(insns, pos + 2, total)
                    if width_at is not None:
                        width, _ = width_at
                        call = insns[pos + 4]
                        found = helpers.get(call.far_call[1]) \
                            if call.far_call is not None \
                            else None
                        if call.id == X86_INS_LCALL \
                                and found is not None \
                                and found.name == "text_write_long":
                            groups.append(("long", lo, width))
                            used.extend(window[:2])
                            used.extend(insns[pos + 2:pos + 4])
                            used.append(call)
                            pos += 5
                            continue
        # Byte-cast group: `mov al, [mem8] ; cbw ; cwd ;
        # push dx ; push ax` (probe CBWCAST in
        # probes/py/cbwcast_probe.py: `Write(F,
        # ShortInt(BA[i]))` on both toolchains) - a signed
        # byte widened to long, spelled with ShortInt.
        if pos + 8 <= total:
            window = insns[pos:pos + 6]
            first = window[0]
            rest = window[1:5]
            # Capstone names 0x98 `cwde` (the 32-bit name for the
            # bare byte, like `cdq` for 0x99); the printer says
            # `cbw`, so both spellings match.
            wants = ((X86_INS_CWDE,), (X86_INS_CDQ,),
                     (X86_INS_PUSH,), (X86_INS_PUSH,))
            # Dead spellings ("cbw"/"cwd" never render) stay
            # matchable for fixtures probing the fallback.
            dead = ({"cbw"}, {"cwd"}, set(), set())
            opcodes = (b"\x98", b"\x99", b"\x52", b"\x50")
            if first.id == X86_INS_MOV and not first.reloc \
                    and len(first.raw) == 3 \
                    and first.raw[:1] == b"\xa0" \
                    and all((ins.id in want
                             or ins.mnemonic in dw)
                            and not ins.reloc
                            and ins.raw == opcode
                            for ins, want, dw, opcode in zip(
                                rest, wants, dead, opcodes)):
                width_at = _width_at(insns, pos + 5, total)
                if width_at is not None:
                    width, _ = width_at
                    call = insns[pos + 7]
                    found = helpers.get(call.far_call[1]) \
                        if call.far_call is not None else None
                    if call.id == X86_INS_LCALL and found is not None \
                            and found.name == "text_write_long":
                        groups.append(("cbw", int.from_bytes(
                            first.raw[1:3], "little"), width))
                        used.extend(window[:5])
                        used.extend(insns[pos + 5:pos + 7])
                        used.append(call)
                        pos += 8
                        continue
        # Long-mul group: `mov ax, [I] ; cwd ; mov cx, [L] ;
        # mov bx, [L+2] ; call long_mul` (probe LONGMUL in
        # probes/py/longmul_probe.py: `I * L` in both orders
        # canonicalizes to this shape) - an Integer times a
        # carved LongInt, pushed dx:ax. Operator-special by
        # proof (probe SIGMUL in probes/py/sigmul_probe.py:
        # user LongInt functions take stack args, the core
        # takes registers), so the helper gate stands.
        if pos + 10 <= total:
            window = insns[pos:pos + 8]
            first, second, third, fourth = \
                window[0], window[1], window[2], window[3]
            if first.id == X86_INS_MOV and not first.reloc \
                    and len(first.raw) == 3 \
                    and first.raw[:1] == b"\xa1" \
                    and second.raw == b"\x99" \
                    and second.id == X86_INS_CDQ \
                    and not second.reloc \
                    and third.id == X86_INS_MOV and not third.reloc \
                    and len(third.raw) == 4 \
                    and third.raw[:2] == b"\x8b\x0e" \
                    and fourth.id == X86_INS_MOV and not fourth.reloc \
                    and len(fourth.raw) == 4 \
                    and fourth.raw[:2] == b"\x8b\x1e" \
                    and int.from_bytes(fourth.raw[2:4], "little") \
                    == int.from_bytes(third.raw[2:4], "little") + 2 \
                    and window[4].id == X86_INS_LCALL \
                    and window[4].far_call is not None \
                    and window[5].raw == b"\x52" \
                    and window[5].id == X86_INS_PUSH \
                    and window[6].raw == b"\x50" \
                    and window[6].id == X86_INS_PUSH \
                    and not window[5].reloc and not window[6].reloc:
                width_at = _width_at(insns, pos + 7, total)
                if width_at is not None:
                    width, _ = width_at
                    call = insns[pos + 9]
                    found = helpers.get(call.far_call[1]) \
                        if call.far_call is not None else None
                    if call.id == X86_INS_LCALL and found is not None \
                            and found.name == "text_write_long":
                        mfound = helpers.get(window[4].far_call[1])
                        if mfound is not None \
                                and mfound.name == "long_mul":
                            groups.append((
                                "lmul", int.from_bytes(
                                    first.raw[1:3], "little"),
                                int.from_bytes(
                                    third.raw[2:4], "little"),
                                width))
                            used.extend(window[:5])
                            used.extend(window[5:7])
                            used.extend(insns[pos + 7:pos + 9])
                            used.append(call)
                            pos += 10
                            continue
        # Random-minus group: `mov ax, [G] ; shl ax, 1 ;
        # push ax ; call Random ; xor dx, dx ; mov cx, ax ;
        # mov bx, dx ; mov ax, N ; mul [G] ; cwd ;
        # sub ax, cx ; sbb dx, bx` (probe MONSTR in
        # probes/py/monstr_probe.py: `N * G - Random(G * 2)`
        # evaluates the call first and threads the set-bit
        # forms) - a const product minus a Random product.
        if pos + 17 <= total:
            window = insns[pos:pos + 14]
            first = window[0]
            mem = int.from_bytes(first.raw[1:3], "little") \
                if first.id == X86_INS_MOV and not first.reloc \
                and len(first.raw) == 3 and first.raw[:1] == b"\xa1" \
                else None
            rest = (
                (1, X86_INS_SHL, b"\xd1\xe0"),
                (2, X86_INS_PUSH, b"\x50"),
                (4, X86_INS_XOR, b"\x31\xd2"),
                (5, X86_INS_MOV, b"\x8b\xc8"),
                (6, X86_INS_MOV, b"\x8b\xda"),
                (9, X86_INS_CDQ, b"\x99"),
                (10, X86_INS_SUB, b"\x2b\xc1"),
                (11, X86_INS_SBB, b"\x1b\xd3"))
            if mem is not None and all(
                    window[k].id == want
                    and not window[k].reloc
                    and window[k].raw == opcode
                    for k, want, opcode in rest) \
                    and window[3].id == X86_INS_LCALL \
                    and window[3].far_call is not None \
                    and window[7].id == X86_INS_MOV \
                    and not window[7].reloc \
                    and len(window[7].raw) == 3 \
                    and window[7].raw[:1] == b"\xb8" \
                    and window[8].id == X86_INS_MUL \
                    and not window[8].reloc \
                    and len(window[8].raw) == 4 \
                    and window[8].raw[:2] == b"\xf7\x26" \
                    and int.from_bytes(window[8].raw[2:4],
                                       "little") == mem:
                rcall = window[3]
                rfound = helpers.get(rcall.far_call[1]) \
                    if rcall.far_call is not None else None
                if rfound is not None \
                        and rfound.name == "random_limit":
                    width_at = _width_at(insns, pos + 14, total)
                    if width_at is not None:
                        width, _ = width_at
                        call = insns[pos + 16]
                        found = helpers.get(call.far_call[1]) \
                            if call.far_call is not None \
                            else None
                        if call.id == X86_INS_LCALL \
                                and found is not None \
                                and found.name == "text_write_long":
                            groups.append((
                                "randsub", mem, int.from_bytes(
                                    window[7].raw[1:3], "little"),
                                width))
                            used.extend(window[:12])
                            used.extend(window[12:14])
                            used.extend(insns[pos + 14:pos + 16])
                            used.append(call)
                            pos += 17
                            continue
        # Frame-long group: `mov ax, [bp-N]` plus the same
        # `cdq` tail (probe W9 in
        # probes/py/writelong_probe.py) - only an Integer
        # regenerates it, like W5 globally.
        if pos + 7 <= total:
            window = insns[pos:pos + 5]
            first = window[0]
            depth = None
            if first.id == X86_INS_MOV and not first.reloc \
                    and len(first.raw) in (3, 4) \
                    and first.raw[:1] == b"\x8b":
                modrm = first.raw[1]
                if modrm & 0xC7 in (0x46, 0x86) \
                        and (modrm >> 3) & 7 == 0:
                    size = 3 if (modrm & 0xC0) == 0x40 else 4
                    if len(first.raw) == size:
                        disp = int.from_bytes(first.raw[2:size],
                                              "little", signed=True)
                        if disp < 0:
                            depth = -disp
            rest_ok = all(
                ins.id == want and not ins.reloc
                and ins.raw.startswith(opcode) and len(ins.raw) == size
                for ins, (want, opcode, size) in zip(
                    window[1:], ((X86_INS_CDQ, b"\x99", 1),
                                 (X86_INS_PUSH, b"\x52", 1),
                                 (X86_INS_PUSH, b"\x50", 1))))
            if depth is not None and rest_ok:
                width_at = _width_at(insns, pos + 4, total)
                if width_at is not None:
                    width, _ = width_at
                    call = insns[pos + 6]
                    found = helpers.get(call.far_call[1]) \
                        if call.far_call is not None else None
                    if call.id == X86_INS_LCALL and found is not None \
                            and found.name == "text_write_long":
                        groups.append(("llocal", depth, width))
                        used.extend(window[:4])
                        used.extend(insns[pos + 4:pos + 6])
                        used.append(call)
                        pos += 7
                        continue
        # Frame word group: `mov ax, [bp-N]` with the
        # zero-extending `xor dx, dx` tail (probe W9 in
        # probes/py/writebare_probe.py) - a Word local.
        if pos + 7 <= total:
            window = insns[pos:pos + 5]
            first = window[0]
            depth = None
            if first.id == X86_INS_MOV and not first.reloc \
                    and len(first.raw) in (3, 4) \
                    and first.raw[:1] == b"\x8b":
                modrm = first.raw[1]
                if modrm & 0xC7 in (0x46, 0x86) \
                        and (modrm >> 3) & 7 == 0:
                    size = 3 if (modrm & 0xC0) == 0x40 else 4
                    if len(first.raw) == size:
                        disp = int.from_bytes(first.raw[2:size],
                                              "little", signed=True)
                        if disp < 0:
                            depth = -disp
            rest_ok = all(
                ins.id == want and not ins.reloc
                and ins.raw.startswith(opcode) and len(ins.raw) == size
                for ins, (want, opcode, size) in zip(
                    window[1:], ((X86_INS_XOR, b"\x31\xd2", 2),
                                 (X86_INS_PUSH, b"\x52", 1),
                                 (X86_INS_PUSH, b"\x50", 1))))
            if depth is not None and rest_ok:
                width_at = _width_at(insns, pos + 4, total)
                if width_at is not None:
                    width, _ = width_at
                    call = insns[pos + 6]
                    found = helpers.get(call.far_call[1]) \
                        if call.far_call is not None else None
                    if call.id == X86_INS_LCALL and found is not None \
                            and found.name == "text_write_long":
                        groups.append(("wordlocal", depth, width))
                        used.extend(window[:4])
                        used.extend(insns[pos + 4:pos + 6])
                        used.append(call)
                        pos += 7
                        continue
        # `(mem + 1) * K - long` (probe WMULSUB in
        # probes/py/wwidemulsub_probe.py): the incremented
        # word multiplies 16-bit, widens, and subtracts the
        # LongInt pair.
        if pos + 12 <= total:
            window = insns[pos:pos + 9]
            first = window[0]
            mem = int.from_bytes(first.raw[1:3], "little") \
                if first.id == X86_INS_MOV and not first.reloc \
                and len(first.raw) == 3 and first.raw[:1] == b"\xa1" \
                else None
            rest = ((X86_INS_INC, b"\x40"), (X86_INS_MOV, b"\xba"),
                    (X86_INS_MUL, b"\xf7\xe2"), (X86_INS_CDQ, b"\x99"))
            ok = mem is not None and all(
                window[k].id == want and not window[k].reloc
                and window[k].raw.startswith(opcode)
                for k, (want, opcode) in enumerate(rest, 1))
            ok = ok and len(window[2].raw) == 3 \
                and len(window[3].raw) == 2 \
                and len(window[4].raw) == 1
            sub, sbb = window[5], window[6]
            ok = ok and (sub.id == X86_INS_SUB and not _has_pfx(sub.raw, b"\xf0")) and not sub.reloc \
                and len(sub.raw) == 4 and sub.raw[:2] == b"\x2b\x06" \
                and (sbb.id == X86_INS_SBB and not _has_pfx(sbb.raw, b"\xf0")) and not sbb.reloc \
                and len(sbb.raw) == 4 and sbb.raw[:2] == b"\x1b\x16"
            push_dx, push_ax = window[7], window[8]
            ok = ok and push_dx.raw == b"\x52" \
                and not push_dx.reloc and push_ax.raw == b"\x50" \
                and not push_ax.reloc
            if ok:
                long = int.from_bytes(sub.raw[2:4], "little")
                ok = int.from_bytes(sbb.raw[2:4], "little") == long + 2
            if ok:
                width_at = _width_at(insns, pos + 9, total)
                if width_at is not None:
                    width, call_pos = width_at
                    call = insns[call_pos]
                    found = helpers.get(call.far_call[1]) \
                        if call.far_call is not None else None
                    if call.id == X86_INS_LCALL \
                            and found is not None \
                            and found.name == "text_write_long":
                        groups.append((
                            "incmulsub", mem,
                            int.from_bytes(window[2].raw[1:3],
                                           "little"),
                            long, width))
                        used.extend(insns[pos:call_pos + 1])
                        pos = call_pos + 1
                        continue
        matched = False
        for stop in range(pos, min(pos + 10, total - 5)):
            ins = insns[stop]
            if ins.reloc or ins.far_call is not None \
                    or ins.branch_target is not None \
                    or (ins.raw[:1] == b"\xbf" and len(ins.raw) == 3):
                break
            tail = insns[stop:stop + 4]
            if all(part.id == want and not part.reloc
                   and part.raw.startswith(opcode) and len(part.raw) == size
                   for part, (want, opcode, size) in zip(
                       tail, ((X86_INS_CDQ, b"\x99", 1),
                              (X86_INS_PUSH, b"\x52", 1),
                              (X86_INS_PUSH, b"\x50", 1)))):
                width_at = _width_at(insns, stop + 3, total)
                if width_at is None:
                    continue
                width, _ = width_at
                call = insns[stop + 5]
                found = helpers.get(call.far_call[1]) \
                    if call.far_call is not None else None
                if call.id == X86_INS_LCALL and found is not None \
                        and found.name == "text_write_long":
                    value = _computed_value(insns[pos:stop])
                    if value is None:
                        value = ("long*", tuple(
                            part.raw.hex() for part in insns[pos:stop]))
                        groups.append(value)
                    else:
                        groups.append(value + (width,))
                    used.extend(insns[pos:stop])
                    used.extend(insns[stop:stop + 5])
                    used.append(call)
                    pos = stop + 6
                    matched = True
                    break
        if matched:
            continue
        # Complex-Real group: `Trunc(<real expression>)` over an
        # arbitrary Real expression (a pushed divisor, indexed
        # leaves - probe RW5 in probes/py/realwrite_probe.py and
        # game OTCHLAN .3345). The precise real_trunc_group above
        # claims the simple source/const shapes; this scan finds
        # the trunc tail and delimits the expression for the
        # renderer, which parses it with _real_parses. Helper
        # calls inside the range are expression operators; a near
        # call or branch, a relocated non-call, or a string-arm
        # `mov di, lit ; push seg ; push di` opener ends the scan
        # (call-fed leaves in writes stay bytes: unobserved). A
        # bare `mov di, imm16` is the const triple's last word,
        # always followed by the operator call - only the push
        # pair marks a literal. The 48-instruction bound fits the
        # observed 35 with headroom; the renderer declines
        # anything that is not a full Real parse, so an over-long
        # swallow never misnames.
        rmatched = False
        for stop in range(pos, min(pos + 48, total - 5)):
            ins = insns[stop]
            if stop > pos and ins.id == X86_INS_LCALL \
                    and ins.far_call is not None:
                named = helpers.get(ins.far_call[1])
                if getattr(named, "name", None) == "real_trunc":
                    rest = insns[stop + 1:stop + 6]
                    if len(rest) == 5 \
                            and rest[0].raw == b"\x52" \
                            and not rest[0].reloc \
                            and rest[1].raw == b"\x50" \
                            and not rest[1].reloc:
                        width_at = _width_at(insns, stop + 3,
                                             total)
                        if width_at is not None:
                            width, _ = width_at
                            call = insns[stop + 5]
                            made = helpers.get(
                                call.far_call[1]) \
                                if call.far_call is not None \
                                else None
                            if call.id == X86_INS_LCALL \
                                    and made is not None \
                                    and made.name == \
                                    "text_write_long":
                                groups.append(("realtruncx", pos,
                                               stop, width))
                                used.extend(insns[pos:stop + 6])
                                pos = stop + 6
                                rmatched = True
                                break
            if ins.branch_target is not None:
                break
            if ins.raw[:1] == b"\xbf" and len(ins.raw) == 3 \
                    and stop + 2 < total \
                    and insns[stop + 1].raw in (
                        b"\x0e", b"\x16", b"\x1e") \
                    and not insns[stop + 1].reloc \
                    and insns[stop + 2].raw == b"\x57" \
                    and not insns[stop + 2].reloc:
                break
            if ins.far_call is not None:
                named = helpers.get(ins.far_call[1])
                if getattr(named, "name", None) not in (
                        "int_to_real", "real_add", "real_sub",
                        "real_mul", "real_div", "real_random",
                        "real_trunc"):
                    break
                continue
            if ins.reloc:
                break
        if rmatched:
            continue
        break
    tail = insns[pos:pos + 2]
    if len(tail) == 2 and all(ins.id == X86_INS_LCALL
                              and ins.far_call is not None for ins in tail):
        names = [helpers.get(ins.far_call[1]) for ins in tail]
        if all(found is not None for found in names):
            kinds = [found.name for found in names]
            if kinds == ["text_write_close", "io_check"]:
                used.extend(tail)
                return (file_off, tuple(groups), False,
                        sum(len(ins.raw) for ins in used))
            if kinds == ["text_writeln", "io_check"]:
                used.extend(tail)
                return (file_off, tuple(groups), True,
                        sum(len(ins.raw) for ins in used))
    return None


def shortenable_jump(ins: Insn) -> bool:
    """Whether TPC would shorten this near jump, changing its bytes.

    TPC shortens an E9/0F8x jump whose label fits in a byte, so the
    rebuilt bytes would not match the original's. Uniform layout
    shifts preserve jump distances, so only jumps near the byte
    boundary matter; the margin covers local non-uniformity from
    untrimmed chunk ends and wrapper frames (see _chunk_bounds).
    """
    if ins.branch_target is None:
        return False
    raw = ins.raw
    if not (raw[:1] == b"\xE9" or (len(raw) >= 2 and raw[0] == 0x0F
                                   and 0x80 <= raw[1] <= 0x8F)):
        return False
    disp = (ins.branch_target - ins.end) & 0xFFFF
    if disp >= 0x8000:
        disp -= 0x10000
    return abs(disp) <= 127 + 16


def _label_decl(labels: Dict[int, str]) -> List[str]:
    if _enabled():
        return _rust.label_decl(labels)
    return _label_decl_py(labels)


def _label_decl_py(labels: Dict[int, str]) -> List[str]:
    """A `label` declaration wrapped under TPC's 127-char line limit.

    Shared by the unit emitter and the main program: every converted
    cross-block jump needs its target declared procedure-wide.
    """
    names = [labels[addr] for addr in sorted(labels)]
    lines = ["label"]
    for pos, name in enumerate(names):
        piece = name + (";" if pos == len(names) - 1 else ",")
        if len(lines[-1]) + 1 + len(piece) > 100:
            lines.append("  " + piece)
        else:
            lines[-1] += " " + piece
    return lines


def db_note(ins: Insn, labels: Dict[int, str],
            system_seg: Optional[int] = None,
            far_names: Optional[Dict[int, str]] = None) -> Optional[str]:
    """Comment reason to emit `ins` as db data rather than an instruction line.

    None means the instruction assembles as written. Callers must check this
    before basm(); undecodable single bytes (mnemonic `db`) are handled by the
    callers themselves and stay silent. `far_names` maps System segment
    offsets to routine names for the far-transfer note.
    """
    if ins.far_call is not None and system_seg is not None \
            and far_names and ins.far_call[0] == system_seg \
            and ins.far_call[1] in far_names:
        return f"far transfer to System.{far_names[ins.far_call[1]]}, emitted as data"
    if ins.reloc:
        return "segment reloc, emitted as data"
    if ins.far_call is not None:
        return "far transfer, emitted as data"
    if shortenable_jump(ins):
        return "TPC shortens near jumps, emitted as data"
    reason = _form_db_reason(ins)
    if reason is not None:
        return reason
    if ins.branch_target is not None and ins.branch_target not in labels:
        return "no label at target, emitted as data"
    return None


def basm(ins: Insn, labels: Dict[int, str], system_seg: Optional[int],
         code_units: Optional[Dict[int, Tuple[str, str]]] = None,
         far_names: Optional[Dict[int, str]] = None,
         unit_entries: Optional[Dict[int, Dict[int, str]]] = None,
         data_syms: Optional[Dict[int, int]] = None,
         data_names: Optional[Dict[int, str]] = None) -> str:
    """Render one instruction as a BASM line (label rewriting, hex style, reloc notes).

    `far_names` maps System segment offsets to routine names; a bundled
    linkable call to a named offset carries the name as a comment.
    `unit_entries` maps observed far-call entry offsets to public names.
    `data_syms` maps code offsets of relocatable data words to data
    offsets (TPU ground truth); with `data_names` those words render
    symbolically so TPC regenerates the fixup. Only `mov` spellings
    substitute (probes OFFIMM/MEMREF pin `offset`/memref forms);
    anything else stays raw. A NOP carries a `no known lifting
    exists` note: TPC is not known to emit one (hand patches
    only), so asm is the best any NOP gets.
    """
    if ins.far_call is not None:
        seg, off = ins.far_call
        if code_units and seg in code_units:
            # The target segment is bundled as its own unit: bind the
            # transfer to a verified far-entry public when one is known,
            # otherwise use the unit's segment-base public plus its offset.
            _, symbol = code_units[seg]
            entry = (unit_entries or {}).get(seg, {}).get(off)
            target = entry or symbol
            suffix = f" + {off:04X}h" if off and entry is None else ""
            mnemonic = ins.mnemonic.replace("lcall", "call").replace("ljmp", "jmp")
            text = f"{mnemonic} {target}{suffix}"
            if seg == system_seg and far_names and off in far_names:
                text += f"  {{ System.{far_names[off]} }}"
            return text
        target = "System" if seg == system_seg else f"Seg{seg:04X}"
        return f"{ins.mnemonic.replace('lcall', 'call').replace('ljmp', 'jmp')} far {target}_{off:04X}h" \
               f" {{ far reloc: not assemblable as-is }}"
    if ins.branch_target is not None and ins.branch_target in labels:
        return f"{ins.mnemonic} {labels[ins.branch_target]}"
    text = _HEX.sub(_pas_hex, _pas_text(ins))
    if data_syms and data_names and ins.id == X86_INS_MOV:
        text = _data_symbol_text(ins, text, data_syms, data_names)
    if ins.reloc:
        text += " { segment reloc }"
    elif ins.branch_target is not None:
        text += " { target outside reconstructed block }"
    if ins.id == X86_INS_NOP:
        text += " { no known lifting exists }"
    return text


def _data_symbol_text(ins: Insn, text: str, syms: Dict[int, int],
                      names: Dict[int, str]) -> str:
    """Symbolic spelling for a relocatable data word, else `text`.

    Double-keyed: the fixup site must be ground truth (in `syms`)
    and the rendered word must equal the mapped offset (read from
    the raw bytes, never trusted from the text). `mov reg, imm`
    takes the `offset` form, a plain `[disp]` memref the `[name]`
    form; anything else (based brackets, non-mov) stays raw.
    """
    cands = [ins.addr + len(ins.raw) - 2]
    if ins.raw[:1] == b"\xc7":
        cands.append(ins.addr + len(ins.raw) - 4)
    for site in cands:
        off = syms.get(site)
        if off is None:
            continue
        name = names.get(off)
        if name is None:
            continue
        at = site - ins.addr
        if int.from_bytes(ins.raw[at:at + 2], "little") != off:
            continue
        if site == ins.addr + len(ins.raw) - 2:
            if len(ins.raw) == 3 and 0xB8 <= ins.raw[0] <= 0xBF:
                return re.sub(r",\s*[0-9A-Fa-f]+h?\s*$",
                              f", offset {name}", text)
            if ins.raw[:1] == b"\xc7" and len(ins.raw) == 6:
                # mov mem, imm with the fixup on the value:
                # the bracket is the unrelocated disp, and no
                # `offset` spelling is proven outside mov-reg.
                continue
        found = re.search(r"\[([0-9A-Fa-f]+)h?\]", text)
        if found and int(found.group(1), 16) == off:
            return text[:found.start()] + f"[{name}]" \
                + text[found.end():]
    return text
