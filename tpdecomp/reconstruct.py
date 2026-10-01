"""EXE -> reconstructed PAS whose main block is an `asm ... end` section.

TP 7.0 has built-in assembler (`asm`); TP 5.5 does not, so for 5.5 the same code is
emitted as `inline($xx/$yy/...)` byte lists with the disassembly in comments.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .detect import Artifact, detect
from .disasm import Insn, basm, disassemble
from .mz import main_segment, parse_mz


@dataclass(frozen=True)
class Profile:
    """Compiler-specific facts about the generated main block (all VERIFIED on real output).

    7.0: call far Init / push bp / mov bp,sp / [xor ax,ax / call far StackCheck]
         ... user code ... [mov sp,bp] / pop bp / xor ax,ax / call far Halt
    5.5: same shape, but no stack-check pair in the main block and `mov sp,bp` always
         precedes `pop bp`; also no `asm` keyword (inline bytes only).
    """
    version: str
    dialect: str          # "asm" | "inline"
    stack_check: bool     # main block may contain the xor/call StackCheck pair


PROFILES = {
    "7.0": Profile("7.0", "asm", True),
    "5.5": Profile("5.5", "inline", False),
}


@dataclass
class Split:
    prologue: List[Insn]
    body: List[Insn]
    epilogue: List[Insn]
    matched: bool
    pre_entry: bytes = b""


def _is_far_reloc_call(i: Insn) -> bool:
    return i.far_call is not None and i.mnemonic == "lcall" and i.reloc


def split_main(insns: List[Insn], profile: Profile) -> Split:
    """Peel the synthetic prologue/epilogue off a swept main block."""
    n = len(insns)
    ok = n >= 3 and _is_far_reloc_call(insns[0]) and insns[1].text == "push bp" and insns[2].text == "mov bp, sp"
    p = 3 if ok else 0
    if ok and profile.stack_check and n >= p + 2 and insns[p].text == "xor ax, ax" and _is_far_reloc_call(insns[p + 1]):
        p += 2
    e = n
    if ok and n - p >= 3 and _is_far_reloc_call(insns[-1]) and insns[-2].text == "xor ax, ax" \
            and insns[-3].text == "pop bp":
        e = n - 3
        if e - 1 >= p and insns[e - 1].text == "mov sp, bp":
            e -= 1
    else:
        ok = False
    if not ok:
        return Split([], insns, [], False)
    return Split(insns[:p], insns[p:e], insns[e:], True)


def _pascal_ident(name: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9_]", "_", os.path.splitext(os.path.basename(name))[0]) or "Prog"
    if stem[0].isdigit():
        stem = "P" + stem
    return stem[:1].upper() + stem[1:].lower()


def analyse(data: bytes) -> Tuple[Artifact, Split, Optional[int], Dict[int, str]]:
    art = detect(data)
    if art.kind != "exe":
        raise NotImplementedError("use reconstruct() for TPU files")
    if art.version not in PROFILES:
        raise ValueError(f"unsupported/unknown Turbo Pascal version: {art.detail}")
    mz = parse_mz(data)
    seg_lo, seg_hi = main_segment(mz)
    seg = mz.image[seg_lo:seg_hi]
    relocs = {l - seg_lo for l in mz.reloc_linear() if seg_lo <= l < seg_hi}
    # Drop zero padding up to the paragraph boundary, but never cut a relocated word
    # (a segment value like 0002h ends in a real zero byte).
    used = max(len(seg.rstrip(b"\x00")), max((r + 2 for r in relocs), default=0))
    insns = disassemble(bytes(seg[mz.ip:used]), mz.ip, relocs)
    split = split_main(insns, PROFILES[art.version])
    split.pre_entry = bytes(seg[:mz.ip])
    system_seg = insns[0].far_call[0] if insns and insns[0].far_call else None
    addrs = {b.addr for b in split.body}
    labels = {i.branch_target: f"@L{i.branch_target:04X}" for i in split.body
              if i.branch_target in addrs}
    return art, split, system_seg, labels


def normalized_body(data: bytes) -> List[str]:
    """Body instructions as `mnemonic operands` text, for equivalence checks in tests."""
    return [i.text for i in analyse(data)[1].body]


def body_bytes(data: bytes) -> bytes:
    return b"".join(i.raw for i in analyse(data)[1].body)


def render_inline(insns: List[Insn], indent: str = "    ") -> List[str]:
    """`inline($xx/$yy/...)` form used where the compiler has no assembler (TP 5.5)."""
    lines: List[str] = []
    real = [i for i in insns if not i.reloc]
    last_real = real[-1] if real else None
    for i in insns:
        note = i.text if not i.reloc else f"{i.text}  -- segment reloc, NOT encodable in inline()"
        if i.reloc:
            lines.append(f"{indent}  {{ {note} }}")
            continue
        bs = "/".join(f"${b:02X}" for b in i.raw)
        sep = "" if i is last_real else "/"
        lines.append(f"{indent}  {bs}{sep}  {{ {i.text} }}")
    if not real:
        return lines
    return [f"{indent}inline("] + lines + [f"{indent});"]


def reconstruct(data: bytes, name: str = "PROG.EXE") -> str:
    art = detect(data)
    if art.kind == "tpu":
        from .tpu import reconstruct_unit
        return reconstruct_unit(data, name)
    art, split, system_seg, labels = analyse(data)
    prof = PROFILES[art.version]
    out: List[str] = [f"{{ tpdecomp: reconstructed from {os.path.basename(name)} (Turbo Pascal {art.version}) }}"]
    if split.matched:
        out.append("{ dropped synthetic code: System init call, main frame (push/pop bp), "
                   "stack check, Halt epilogue }")
    else:
        out.append("{ WARNING: compiler glue pattern not recognised; whole block kept }")
    if split.pre_entry:
        out.append("{ code-segment data before entry (string/typed constants): "
                   + " ".join(f"{b:02X}" for b in split.pre_entry) + " }")
    out.append(f"program {_pascal_ident(name)};")
    out.append("begin")
    if split.body:
        if prof.dialect == "asm":
            out.append("  asm")
            for i in split.body:
                if i.addr in labels:
                    out.append(f"  {labels[i.addr]}:")
                out.append("    " + basm(i, labels, system_seg))
            out.append("  end;")
        else:
            out.extend(render_inline(split.body, "  "))
    out.append("end.")
    return "\n".join(out) + "\n"
