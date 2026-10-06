"""Conservative source emission for selected linked-unit procedures.

The initial emitter is deliberately narrow: a unit must contain one
far-framed procedure whose complete preceding literal run is regenerated
by native WriteLn statements. Unsupported unit layouts are left to the
bundle's binary OMF path, so uncertain bytes are never guessed.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .data_layout import gap_filler_type, gap_filler_types
from .disasm import Insn, basm, crt_call, db_note, disassemble, shortenable_jump, word_const_assign, writeln_call
from .helpers import shape_offsets
from .mz import parse_mz
from .reconstruct import _file_argument
from .segments import UnitAnalysis, analyse_unit, unit_strings


@dataclass(frozen=True)
class UnitSource:
    """A source-emitted unit and the exact input entries it defines."""
    source: str
    entry: int
    procedure: str
    writes: Tuple[int, ...]
    global_size: int


def _global_record(items: Sequence[Tuple[str, int, int]], base: int = 0x52
                   ) -> Optional[Tuple[List[str], Dict[int, Tuple[str, str]], int]]:
    """Packed-record spelling of the main program's observed data layout."""
    fields: List[str] = []
    names: Dict[int, Tuple[str, str]] = {}
    common_types = gap_filler_types(items)
    cursor = base
    for kind, offset, size in items:
        if kind == "pad" and offset == 0x50 and base == 0x52:
            continue
        if offset < base:
            continue
        if offset < cursor or size <= 0:
            return None
        if offset > cursor:
            size = offset - cursor
            type_name = common_types.get(size) or gap_filler_type(size)
            if type_name is None:
                type_name = f"array[0..{size - 1}] of Byte"
            fields.append(f"  F{cursor:04X}: {type_name};")
        if kind in ("word", "integer", "longint", "string", "text"):
            name = f"G{offset:04X}"
            type_name = {
                "word": "Word", "integer": "Integer", "longint": "LongInt",
                "string": "string", "text": "Text",
            }[kind]
            names[offset] = (name, kind)
        else:
            name = f"B{offset:04X}" if kind != "filler" else f"F{offset:04X}"
            type_name = (common_types.get(size) or gap_filler_type(size)) \
                if kind == "filler" else None
            if type_name is None:
                type_name = f"array[0..{size - 1}] of Byte"
        fields.append(f"  {name}: {type_name};")
        cursor = offset + size
    if cursor == base or not fields:
        return None
    return fields, names, cursor - base


def _raw_db(ins: Insn) -> str:
    return "db " + ", ".join(f"${byte:02X}" for byte in ins.raw)


def _asm_block(insns: Sequence[Insn], code_units: Dict[int, Tuple[str, str]],
               unit_entries: Dict[int, Dict[int, str]], system_seg: Optional[int],
               pascal_labels: Optional[Dict[int, str]] = None
               ) -> List[str]:
    """One BASM statement; crossing branches stay raw to keep labels local.

    `pascal_labels` names jump targets that live outside this run on
    native Pascal statement lines (see reconstruct_linked_unit): jumps
    render against them, while label emission stays local-only so no
    dangling or duplicate label is ever produced.
    """
    if not insns:
        return []
    pascal_labels = pascal_labels or {}
    starts = {ins.addr for ins in insns}
    end = insns[-1].end
    branch_targets = {ins.branch_target for ins in insns
                      if ins.branch_target is not None}
    local_targets = {target for target in branch_targets
                     if (target in starts or target == end)
                     and target not in pascal_labels}
    labels = {target: f"@L{target:04X}" for target in local_targets}
    rendered = dict(labels)
    rendered.update(pascal_labels)
    lines = ["  asm"]
    for ins in insns:
        if ins.addr in labels:
            lines.append(f"    {labels[ins.addr]}:")
        if ins.mnemonic == "db" or (ins.branch_target is not None
                                     and ins.branch_target not in rendered):
            lines.append(f"    {_raw_db(ins)}")
            continue
        note = db_note(ins, rendered, system_seg)
        if note is not None and ins.far_call is None:
            lines.append(f"    {_raw_db(ins)}")
            continue
        lines.append("    " + basm(ins, rendered, system_seg, code_units,
                                    unit_entries=unit_entries))
    if end in labels:
        lines.append(f"    {labels[end]}:")
    lines.append("  end;")
    return lines


def reconstruct_linked_unit(
        data: bytes, paragraph: int, unit_name: str,
        dependencies: Sequence[str],
        code_units: Dict[int, Tuple[str, str]],
        unit_entries: Dict[int, Dict[int, str]],
        global_items: Sequence[Tuple[str, int, int]],
       ) -> Optional[UnitSource]:
    """Emit a conservative Pascal unit for one fully literal-backed entry.

    The current pilot accepts a single framed far procedure, a contiguous
    Pascal-string prefix used in first-use order by WriteLn(Text, literal),
    and a zero-only segment tail. Its frame and far epilogue are regenerated
    by TPC; the other instructions remain BASM. Returns None unless every
    byte outside the proven native statements is safely expressible.
    """
    from .reconstruct import _pas_string_literal, analyse

    mz = parse_mz(data)
    analysis: UnitAnalysis = analyse_unit(data, paragraph)
    if len(analysis.spans) != 1:
        return None
    start, end = analysis.spans[0]
    procedure = unit_entries.get(paragraph, {}).get(start)
    if procedure is None or set(unit_entries.get(paragraph, {})) != {start}:
        return None

    base = paragraph * 16
    segment = mz.image[base:base + analysis.size]
    if segment[start:start + 3] != b"\x55\x89\xE5" \
            or segment[end - 2:end] != b"\x5D\xCB" \
            or any(segment[end:]):
        return None

    # The prefix is accepted only when string records cover it byte-for-byte.
    records = unit_strings(data, paragraph)
    cursor = 0
    for record in records:
        if record.offset != cursor:
            return None
        cursor += len(record.text) + 1
    if cursor != start or not records:
        return None
    record_text = {record.offset: record.text for record in records}

    art, _, system_seg, _, _ = analyse(data)
    if art.version != "7.0" or system_seg is None:
        return None
    bounds = dict(mz.relocation_segment_ranges())
    if system_seg not in bounds:
        return None
    helper_map = shape_offsets(mz.image[system_seg * 16:bounds[system_seg] * 16])
    relocs: Set[int] = {offset for seg, offset in mz.relocs if seg == paragraph}
    # The plain far Pascal procedure regenerates this exact frame/epilogue;
    # only emit the original body between them.
    body_start, body_end = start + 3, end - 2
    instructions = disassemble(segment[body_start:body_end], body_start, relocs)
    if not instructions or instructions[0].addr != body_start \
            or instructions[-1].end != body_end:
        return None
    if any(left.end != right.addr for left, right in zip(instructions, instructions[1:])):
        return None

    global_record = _global_record(global_items)
    if global_record is None:
        return None
    fields, variables, global_size = global_record

    # Find every native WriteLn shape and verify that it regenerates the
    # complete record prefix in first-use order using known Text variables.
    writes: Dict[int, Tuple[int, int, int, str]] = {}
    literal_order: List[int] = []
    consumed: Set[int] = set()
    index = 0
    while index < len(instructions):
        found = writeln_call(instructions, index, helper_map)
        if found is None:
            index += 1
            continue
        file_offset, literal_offset, byte_length = found
        variable = variables.get(file_offset)
        literal = record_text.get(literal_offset)
        if variable is None or variable[1] != "text" or literal is None:
            return None
        source_line = (f"  WriteLn({_file_argument('Globals.' + variable[0], file_offset)}"
                       f"{_pas_string_literal(literal)});")
        if len(source_line) > 120:
            return None
        first = instructions[index]
        last_index = index + 11
        if last_index > len(instructions):
            return None
        end_address = first.addr + byte_length
        if instructions[last_index - 1].end != end_address:
            return None
        if any(n in consumed for n in range(index, last_index)):
            return None
        consumed.update(range(index, last_index))
        writes[first.addr] = (end_address, literal_offset, byte_length, source_line)
        if literal_offset not in literal_order:
            literal_order.append(literal_offset)
        index = last_index
    if literal_order != [record.offset for record in records]:
        return None

    # Word constant stores are the only additional statement family in this
    # pilot. Other instructions remain assembled without changing their bytes.
    assignments: Dict[int, Tuple[int, str]] = {}
    for index, ins in enumerate(instructions):
        if index in consumed:
            continue
        hit = word_const_assign(ins)
        if hit is None:
            continue
        offset, value = hit
        variable = variables.get(offset)
        if variable is None or variable[1] not in ("word", "integer"):
            continue
        if variable[1] == "integer" and value >= 0x8000:
            value -= 0x10000
        assignments[ins.addr] = (ins.end, f"  Globals.{variable[0]} := {value};")

    # Crt routine calls (Delay/Sound/TextColor/TextBackground plus the
    # armless ClrScr/NoSound) become native call statements: the
    # callee lives in the preserved Crt segment, so converted calls
    # rebuild byte-exactly with no substitution. KeyPressed/ReadKey
    # return values and never match.
    calls: Dict[int, Tuple[int, str]] = {}
    for index in range(len(instructions)):
        if index in consumed:
            continue
        hit = crt_call(instructions, index, unit_entries)
        if hit is None:
            continue
        name, args, _ = hit
        if not args:
            text = f"  {name};"
        elif args[0][0] == "imm":
            text = f"  {name}({args[0][1]});"
        else:
            variable = variables.get(args[0][1])
            if variable is None or variable[1] not in ("word", "integer"):
                continue
            text = f"  {name}(Globals.{variable[0]});"
        first = instructions[index]
        stop = first.addr + hit[2]
        last = index
        while last + 1 < len(instructions) \
                and instructions[last + 1].addr < stop:
            last += 1
        if any(pos in consumed for pos in range(index, last + 1)):
            continue
        consumed.update(range(index, last + 1))
        calls[first.addr] = (stop, text)

    # A far relocation must remain an assembler instruction to preserve its
    # segment fixup. Reject any target the current bundle cannot name safely.
    own_entries = unit_entries
    for ins in instructions:
        if ins.reloc and ins.far_call is None:
            return None
        if ins.far_call is not None:
            target_segment, target_offset = ins.far_call
            if target_segment not in code_units:
                return None
            if target_segment == paragraph \
                    and target_offset not in own_entries.get(paragraph, {}):
                return None

    # Turn the span into native statements and contiguous BASM statements.
    # A jump whose target is a native statement start in another run
    # assembles against a Pascal label there (see build/tmp/label_probe.py:
    # BASM accepts `jmp Lxxxx` to a declared label with exact bytes, as
    # long as TPC would not shorten it - shortenable jumps stay data).
    # Targets inside other BASM runs keep the current db form.
    converted_starts = set(writes) | set(assignments) | set(calls)
    pascal_labels = {}
    for ins in instructions:
        target = ins.branch_target
        if target is None or ins.mnemonic in ("call", "lcall") \
                or target not in converted_starts \
                or target in pascal_labels or shortenable_jump(ins):
            continue
        pascal_labels[target] = f"L{target:04X}"
    source_lines: List[str] = []
    index = 0
    asm_run: List[Insn] = []
    while index < len(instructions):
        ins = instructions[index]
        if ins.addr in writes:
            if asm_run:
                source_lines.extend(_asm_block(asm_run, code_units,
                                               own_entries, system_seg,
                                               pascal_labels))
                asm_run = []
            stop, _, byte_length, statement = writes[ins.addr]
            if any(other.branch_target is not None
                   and ins.addr < other.branch_target < stop
                   for other in instructions):
                return None
            if ins.addr in pascal_labels:
                source_lines.append(f"  {pascal_labels[ins.addr]}:")
            source_lines.append(statement)
            while index < len(instructions) and instructions[index].addr < stop:
                index += 1
            continue
        if ins.addr in assignments:
            if asm_run:
                source_lines.extend(_asm_block(asm_run, code_units,
                                               own_entries, system_seg,
                                               pascal_labels))
                asm_run = []
            stop, statement = assignments[ins.addr]
            if any(other.branch_target is not None
                   and ins.addr < other.branch_target < stop
                   for other in instructions):
                return None
            if ins.addr in pascal_labels:
                source_lines.append(f"  {pascal_labels[ins.addr]}:")
            source_lines.append(statement)
            index += 1
            continue
        if ins.addr in calls:
            if asm_run:
                source_lines.extend(_asm_block(asm_run, code_units,
                                               own_entries, system_seg,
                                               pascal_labels))
                asm_run = []
            stop, statement = calls[ins.addr]
            if any(other.branch_target is not None
                   and ins.addr < other.branch_target < stop
                   for other in instructions):
                return None
            if ins.addr in pascal_labels:
                source_lines.append(f"  {pascal_labels[ins.addr]}:")
            source_lines.append(statement)
            while index < len(instructions) and instructions[index].addr < stop:
                index += 1
            continue
        asm_run.append(ins)
        index += 1
    if asm_run:
        source_lines.extend(_asm_block(asm_run, code_units,
                                       own_entries, system_seg,
                                       pascal_labels))

    source = (
        f"unit {unit_name};\n"
        "interface\n"
        "type TGlobalData = packed record\n"
        + "\n".join(fields) + "\n"
        "end;\n"
        "var Globals: TGlobalData;\n"
        f"procedure {procedure}; far;\n"
        "implementation\n"
        + ("uses " + ", ".join(dependencies) + ";\n" if dependencies else "")
        + "{$S-}\n"
        f"procedure {procedure};\n"
        + ("label " + ", ".join(pascal_labels[addr] for addr in sorted(pascal_labels))
           + ";\n" if pascal_labels else "")
        + "begin\n"
        + "\n".join(source_lines) + "\n"
        "end;\n"
        "{$S+}\n"
        "end.\n"
    )
    return UnitSource(source, start, procedure,
                      tuple(sorted(writes)), global_size)
