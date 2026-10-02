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
    ok = n >= 4 and _is_far_reloc_call(insns[0])
    p = 1 if ok else 0
    unit_init = None
    if ok and p + 2 < n and _is_far_reloc_call(insns[p]) \
            and insns[p + 1].text == "push bp" and insns[p + 2].text == "mov bp, sp":
        unit_init = insns[p]
        p += 1
    ok = ok and p + 1 < n and insns[p].text == "push bp" and insns[p + 1].text == "mov bp, sp"
    p += 2 if ok else 0
    if ok and profile.stack_check and n >= p + 2 and insns[p].text == "xor ax, ax" and _is_far_reloc_call(insns[p + 1]):
        p += 2
    # Some TP 7.0 programs have an extended unit-startup sequence around the
    # frame: far System call, near helper call, then a far call back into the
    # unit whose initializer ran before the frame was established.
    if ok and unit_init and p + 2 < n and _is_far_reloc_call(insns[p]) \
            and insns[p + 1].mnemonic == "call" and insns[p + 1].branch_target is not None \
            and _is_far_reloc_call(insns[p + 2]) \
            and insns[p + 2].far_call[0] == unit_init.far_call[0]:
        p += 3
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


def analyse(data: bytes) -> Tuple[Artifact, Split, Optional[int], Dict[int, str], Set[int]]:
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
    # Relocation offsets that fall in the pre-entry area (segment-relative)
    pre_entry_relocs = {r for r in relocs if r < mz.ip}
    return art, split, system_seg, labels, pre_entry_relocs


def normalized_body(data: bytes) -> List[str]:
    """Body instructions as `mnemonic operands` text, for equivalence checks in tests."""
    return [i.text for i in analyse(data)[1].body]


def body_bytes(data: bytes) -> bytes:
    return b"".join(i.raw for i in analyse(data)[1].body)


def _pascal_string_runs(data: bytes, code_offsets: Optional[Set[int]] = None) -> List[Tuple[int, List[Tuple[int, bytes]]]]:
    """Find likely tables of adjacent Pascal short strings in an opaque data range.

    A string table needs at least two length-prefixed, non-NUL strings and 20
    bytes of total data. Also retain longer isolated strings and a short string
    at offset zero. Candidates overlapping known code offsets (relocations,
    branch targets, instruction starts) are discarded.
    """
    if code_offsets is None:
        code_offsets = set()
    size = len(data)
    next_record = [-1] * size
    for start, length in enumerate(data):
        end = start + length + 1
        if not length or end > size:
            continue
        text = data[start + 1:end]
        if 0 not in text:
            # reject if any byte of the record (length + payload) hits a code offset
            if any((start + k) in code_offsets for k in range(end - start)):
                continue
            next_record[start] = end

    chain_count = [0] * size
    chain_end = [0] * size
    for start in range(size - 1, -1, -1):
        end = next_record[start]
        if end < 0:
            continue
        chain_count[start] = 1
        chain_end[start] = end
        if end < size and next_record[end] >= 0:
            chain_count[start] += chain_count[end]
            chain_end[start] = chain_end[end]

    candidates = []
    for start, count in enumerate(chain_count):
        if not count:
            continue
        end = chain_end[start]
        length = data[start]
        is_chain = count >= 2 and end - start >= 20
        is_standalone = count == 1 and (
            length >= 12 or (start == 0 and (length >= 4 or end == size)))
        if is_chain or is_standalone:
            candidates.append((start, end, count))

    # Prefer the strongest complete chains, and ignore candidate starts which
    # fall inside a selected Pascal string's payload.
    candidates.sort(key=lambda item: (-item[2], -(item[1] - item[0]), item[0]))
    selected = []
    for candidate in candidates:
        start, end, count = candidate
        if not any(start < other_end and other_start < end
                   for other_start, other_end, _ in selected):
            selected.append((start, end, count))
    selected.sort(key=lambda item: item[0])
    runs = []
    for start, end, _ in selected:
        strings = []
        pos = start
        while pos < end:
            string_end = pos + data[pos] + 1
            strings.append((pos, data[pos + 1:string_end]))
            pos = string_end
        runs.append((start, strings))
    return runs


def _data_byte(byte: int) -> str:
    digits = f"{byte:02X}"
    if digits[0] in "ABCDEF":
        digits = "0" + digits
    return digits + "h"


def _db_string_items(text: bytes, max_literal: int = 64) -> List[str]:
    """Render printable ASCII (0x20-0x7E) as literals; controls and high bytes as numeric."""
    items = []
    pos = 0
    while pos < len(text):
        byte = text[pos]
        if 0x20 <= byte <= 0x7E:
            end = pos + 1
            while end < len(text) and 0x20 <= text[end] <= 0x7E:
                end += 1
            span = text[pos:end].decode("ascii")
            literal = ""
            for char in span:
                escaped = char.replace("'", "''")
                if literal and len(literal) + len(escaped) > max_literal - 2:
                    items.append(f"'{literal}'")
                    literal = ""
                literal += escaped
            if literal:
                items.append(f"'{literal}'")
            pos = end
        else:
            items.append(_data_byte(text[pos]))
            pos += 1
    return items


_FLOW_MNEMONICS = frozenset({
    "jmp", "ljmp", "jnz", "jz", "je", "jne", "ja", "jb", "jae", "jbe", "jg", "jl",
    "jge", "jle", "call", "lcall", "ret", "retn", "retf", "loop", "loopz", "loopnz",
    "jcxz",
})


def _looks_like_code(region: bytes) -> bool:
    """Linear-sweep evidence that an opaque range is machine code.

    Requirements:
    - >= 32 bytes;
    - 100% of bytes decode as 16-bit instructions, except undecodable bytes
      within 8 bytes of either edge: gaps are delimited by string-record
      adjacency, not instruction boundaries, so the first/last few bytes can
      be padding or an orphaned prefix byte - real code never fails to decode
      in its middle (verified on all BOMBKI/OTCHLAN gaps);
    - either a TP procedure prologue (`push bp; mov bp,sp`) somewhere in the
      region, or >= 12% of decoded instructions being control flow
      (branches, calls, returns). The prologue alone only covers ~20-30% of
      code gaps (most start mid-procedure), so it is OR-ed with the flow
      ratio, which was calibrated on known unit code vs string payloads.
    """
    if len(region) < 32:
        return False
    insns = disassemble(region, 0, set())
    n = len(region)
    edge = 8
    for k, i in enumerate(insns):
        if i.mnemonic != "db":
            continue
        start = sum(len(x.raw) for x in insns[:k])
        if start >= edge and start + len(i.raw) <= n - edge:
            return False
    real = [i for i in insns if i.mnemonic != "db"]
    if not real:
        return False
    has_prologue = any(a.raw == b"\x55" and b.raw == b"\x89\xe5"
                       for a, b in zip(real, real[1:]))
    if has_prologue:
        return True
    flow = sum(1 for i in real if i.mnemonic.split()[0] in _FLOW_MNEMONICS)
    return flow / len(real) >= 0.12


def _pre_entry_listing(data: bytes, indent: str = "    ", max_line: int = 100,
                       code_offsets: Optional[Set[int]] = None) -> List[str]:
    """Format pre-entry bytes as compilable BASM DB directives within max_line."""
    if not data:
        return []
    lines: list[str] = []
    pos = 0

    def emit_db(items: List[str]) -> None:
        line = indent + "db"
        for item in items:
            addition = (" " if line.endswith("db") else ", ") + item
            if len(line) + len(addition) > max_line:
                lines.append(line)
                line = indent + "db " + item
            else:
                line += addition
        if not line.endswith("db"):
            lines.append(line)

    def _classify_region(data: bytes, start: int, end: int, reloc_offsets: Optional[Set[int]]) -> str:
        """Heuristic classification of a pre-entry byte range."""
        if start >= end:
            return "empty"
        if reloc_offsets is None:
            reloc_offsets = set()
        region = data[start:end]
        # Relocation fixup density
        reloc_count = sum(1 for off in reloc_offsets if start <= off < end - 1)
        if reloc_count * 2 >= (end - start):
            return "relocation fixups"
        if _looks_like_code(region):
            return "code"
        # Remaining regions are gaps between records the string detector
        # already rejected: nothing here qualifies as likely strings.
        return "unclassified"

    def emit_hex(end: int) -> None:
        nonlocal pos
        if pos < end:
            kind = _classify_region(data, pos, end, code_offsets)
            lines.append(f"{{ {kind} at {pos:04X}h..{end:04X}h }}")
        emit_db([_data_byte(byte) for byte in data[pos:end]])
        pos = end

    for start, strings in _pascal_string_runs(data, code_offsets):
        emit_hex(start)
        for string_start, text in strings:
            lines.append(f"{{ Pascal short string at {string_start:04X}h }}")
            emit_db([_data_byte(len(text)), *_db_string_items(text)])
            pos = string_start + len(text) + 1
    emit_hex(len(data))
    return lines


def render_data_inline(data: bytes, indent: str = "  ", bytes_per_line: int = 16) -> List[str]:
    """Emit raw data bytes using TP 5.5's INLINE directive (which has no BASM DB)."""
    if not data:
        return []
    lines = [f"{indent}inline("]
    for start in range(0, len(data), bytes_per_line):
        chunk = data[start:start + bytes_per_line]
        suffix = "/" if start + len(chunk) < len(data) else ""
        lines.append(f"{indent}  " + "/".join(f"${byte:02X}" for byte in chunk) + suffix)
    lines.append(f"{indent});")
    return lines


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
    art, split, system_seg, labels, pre_entry_relocs = analyse(data)
    prof = PROFILES[art.version]
    out: List[str] = [f"{{ tpdecomp: reconstructed from {os.path.basename(name)} (Turbo Pascal {art.version}) }}"]
    if split.matched:
        out.append("{ dropped synthetic code: System init call, main frame (push/pop bp), "
                   "stack check, Halt epilogue }")
    else:
        out.append("{ WARNING: compiler glue pattern not recognised; whole block kept }")
    if split.pre_entry:
        out.append("{ pre-entry code-segment bytes are emitted at the start of the main block }")
    out.append(f"program {_pascal_ident(name)};")
    out.append("begin")
    if split.pre_entry:
        if prof.dialect == "asm":
            out.append("  asm")
            out.extend(_pre_entry_listing(split.pre_entry, code_offsets=pre_entry_relocs))
            out.append("  end;")
        else:
            out.extend(render_data_inline(split.pre_entry, "  "))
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
