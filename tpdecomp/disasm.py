"""16-bit x86 disassembly (Capstone) with relocation awareness and BASM-style output."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Set

from capstone import CS_ARCH_X86, CS_GRP_BRANCH_RELATIVE, CS_GRP_CALL, CS_GRP_JUMP, CS_MODE_16, Cs
from capstone.x86 import X86_OP_IMM


@dataclass
class Insn:
    addr: int                 # offset within the code segment
    raw: bytes
    mnemonic: str
    op_str: str
    reloc: bool = False       # a relocated (segment) word lies inside this instruction
    branch_target: Optional[int] = None   # near jump/call/loop target, if any
    far_call: Optional[tuple] = None      # (segment, offset) for `call far seg:off`

    @property
    def text(self) -> str:
        return f"{self.mnemonic} {self.op_str}".strip()

    @property
    def end(self) -> int:
        return self.addr + len(self.raw)


def disassemble(code: bytes, base: int, reloc_offsets: Set[int]) -> List[Insn]:
    """Linear sweep of `code`; `base` is the segment offset of code[0].

    `reloc_offsets` holds segment offsets of relocated words, used to flag
    instructions whose operands are fixed up by the DOS loader.
    """
    md = Cs(CS_ARCH_X86, CS_MODE_16)
    md.detail = True
    out: List[Insn] = []
    pos = 0
    while pos < len(code):
        got = list(md.disasm(code[pos:], base + pos, count=1))
        if not got:  # undecodable byte: keep it as data so output stays total
            out.append(Insn(base + pos, code[pos:pos + 1], "db", f"{code[pos]:02X}h"))
            pos += 1
            continue
        i = got[0]
        raw = bytes(i.bytes)
        ins = Insn(i.address, raw, i.mnemonic, i.op_str)
        ins.reloc = any((i.address + k) in reloc_offsets for k in range(len(raw) - 1))
        # LOOP/JCXZ are relative branches that Capstone does not put in the JUMP group
        is_branch = i.group(CS_GRP_JUMP) or i.group(CS_GRP_CALL) or i.group(CS_GRP_BRANCH_RELATIVE)
        if is_branch and raw[0] in (0x9A, 0xEA):          # far call / far jmp
            off, seg = int.from_bytes(raw[1:3], "little"), int.from_bytes(raw[3:5], "little")
            ins.far_call = (seg, off)
        elif is_branch and i.operands and i.operands[0].type == X86_OP_IMM:
            ins.branch_target = i.operands[0].imm
        out.append(ins)
        pos += len(raw)
    return out


def sweep_until(code: bytes, base: int, is_match) -> Optional[int]:
    """Linear sweep that stops at the first undecodable byte or on a match.

    `base` is the address of code[0]. For each decoded instruction,
    `is_match(prev_text, ins)` is consulted (`prev_text` is the previous
    instruction's full text - mnemonic plus operands - and None for the first
    instruction); when it returns True, the sweep ends and the end address of
    the matching instruction is returned. Returns None if decoding fails (or
    the buffer runs out) before a match.
    """
    md = Cs(CS_ARCH_X86, CS_MODE_16)
    view = memoryview(code)
    pos = 0
    prev = None
    while pos < len(view):
        got = list(md.disasm(view[pos:], base + pos, count=1))
        if not got:
            return None
        ins = got[0]
        if is_match(prev, ins):
            return ins.address + len(ins.bytes)
        prev = f"{ins.mnemonic} {ins.op_str}".strip()
        pos += len(ins.bytes)
    return None


_HEX = re.compile(r"0x([0-9a-fA-F]+)")


def _pas_hex(m: "re.Match[str]") -> str:
    v = m.group(1).upper()
    return ("0" + v if v[0] in "ABCDEF" else v) + "h" if int(v, 16) > 9 else str(int(v, 16))


def basm(ins: Insn, labels: Dict[int, str], system_seg: Optional[int]) -> str:
    """Render one instruction as a BASM line (label rewriting, hex style, reloc notes)."""
    if ins.far_call is not None:
        seg, off = ins.far_call
        target = "System" if seg == system_seg else f"Seg{seg:04X}"
        return f"{ins.mnemonic.replace('lcall', 'call').replace('ljmp', 'jmp')} far {target}_{off:04X}h" \
               f"  {{ far reloc: not assemblable as-is }}"
    if ins.branch_target is not None and ins.branch_target in labels:
        return f"{ins.mnemonic} {labels[ins.branch_target]}"
    text = _HEX.sub(_pas_hex, ins.text)
    if ins.reloc:
        text += "  { segment reloc }"
    elif ins.branch_target is not None:
        text += "  { target outside reconstructed block }"
    return text
