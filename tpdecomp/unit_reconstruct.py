"""Conservative source emission for selected linked-unit procedures.

Each located span is emitted as one far procedure preceded by its
literal run: native statements regenerate the run's records in
first-use order (which is what TPC hoists), frames and far
epilogues regenerate, and every other instruction stays BASM.
Unsupported layouts - a span the statement families cannot cover,
an unaligned literal, an unnameable transfer - leave the whole
segment to the bundle's binary OMF path, so uncertain bytes are
never guessed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .data_layout import gap_filler_type, gap_filler_types
from .disasm import (Insn, basm, crt_call, db_note, disassemble,
                      random_call, readln_call, shortenable_jump, str_const_assign,
                      str_eq_cmp, word_const_assign, word_copy, write_stmt)
from .helpers import shape_offsets
from .mz import parse_mz
from .reconstruct import _file_argument
from .segments import UnitAnalysis, analyse_unit, unit_strings


@dataclass(frozen=True)
class UnitSource:
    """A source-emitted unit and the exact input entries it defines."""
    source: str
    entries: Tuple[int, ...]
    procedures: Tuple[str, ...]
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


@dataclass
class _SpanCtx:
    """Everything one span's conversion needs beyond its instructions."""
    helpers: dict
    variables: Dict[int, Tuple[str, str]]
    prefix: str                      # "Globals." on the host, "THOST.Globals." on guests
    record_text: Dict[int, bytes]    # this span's run records only
    run_order: Tuple[int, ...]        # this span's run record offsets in order
    run_ranges: Tuple[Tuple[int, int], ...]  # every inter-span run of the unit
    entries: Dict[int, Dict[int, str]]
    own_entries: Dict[int, Dict[int, str]]
    code_units: Dict[int, Tuple[str, str]]
    system_seg: Optional[int]
    paragraph: int
    body_start: int
    body_end: int


@dataclass
class _SpanShapes:
    """Converted statements of one span body, keyed by start address."""
    flats: Dict[int, Tuple[int, str]] = field(default_factory=dict)
    conds: Dict[int, Tuple[int, str, int]] = field(default_factory=dict)
    order: List[int] = field(default_factory=list)


def _walk_stop(instructions: Sequence[Insn], pos: int,
               byte_length: int) -> Optional[int]:
    """Index just past the instructions covering byte_length from pos.

    None when the bytes do not land on an instruction boundary, so a
    shape never consumes a partial instruction.
    """
    total = 0
    while pos < len(instructions) and total < byte_length:
        total += len(instructions[pos].raw)
        pos += 1
    return pos if total == byte_length else None


def _render_write(ctx: _SpanCtx, file_off: int, groups: Tuple[Tuple, ...],
                  is_writeln: bool) -> Optional[str]:
    """Pascal text for a compositional Write/WriteLn statement."""
    from .reconstruct import _pas_string_literal

    variable = ctx.variables.get(file_off)
    if variable is None or variable[1] != "text":
        return None
    args: List[str] = []
    for group in groups:
        kind = group[0]
        if kind == "str" and group[1] == "cs":
            literal = ctx.record_text.get(group[2])
            if literal is None:
                return None
            args.append(_pas_string_literal(literal))
        elif kind == "str":
            var = ctx.variables.get(group[2])
            if var is None or var[1] != "string":
                return None
            args.append(ctx.prefix + var[0])
        elif kind == "long":
            var = ctx.variables.get(group[1])
            # `cdq` promotes signed: only an Integer regenerates it
            # (a Word takes `xor dx, dx`).
            if var is None or var[1] != "integer":
                return None
            args.append(ctx.prefix + var[0])
        elif kind == "long*":
            # Computed longs live only in body/pre-entry code; units
            # carry none, and there is no rendering for them yet.
            return None
        elif kind == "char":
            args.append(_pas_string_literal(bytes([group[1]])))
        else:
            return None
    name = "WriteLn" if is_writeln else "Write"
    return (f"  {name}({_file_argument(ctx.prefix + variable[0], file_off)}"
            f"{', '.join(args)});")


def _span_shapes(instructions: Sequence[Insn], ctx: _SpanCtx
                 ) -> Optional[_SpanShapes]:
    """Find every convertible statement of one span body, in order.

    Shapes resolve in address order with a consumed set, the same way
    the emitter consumes them, so an overlap fails the span instead
    of double-emitting. None means the span keeps the OMF path.
    """
    from .reconstruct import _pas_string_literal

    found = _SpanShapes()
    consumed: Set[int] = set()
    by_addr = {ins.addr: pos for pos, ins in enumerate(instructions)}

    def take(pos: int, byte_length: int) -> Optional[int]:
        """End position past byte_length bytes, unconsumed, or None."""
        stop = _walk_stop(instructions, pos, byte_length)
        if stop is None or any(n in consumed for n in range(pos, stop)):
            return None
        return stop

    def note_literal(offset: int) -> bool:
        if offset not in ctx.record_text:
            return False
        if offset not in found.order:
            found.order.append(offset)
        return True

    pos = 0
    while pos < len(instructions):
        if pos in consumed:
            pos += 1
            continue
        first = instructions[pos]
        hit = write_stmt(instructions, pos, ctx.helpers)
        if hit is not None:
            file_off, groups, is_writeln, byte_length = hit
            stop = take(pos, byte_length)
            statement = _render_write(ctx, file_off, groups, is_writeln) \
                if stop is not None else None
            if statement is None or len(statement) > 120:
                return None
            for group in groups:
                if group[0] == "str" and group[1] == "cs" \
                        and not note_literal(group[2]):
                    return None
            consumed.update(range(pos, stop))
            found.flats[first.addr] = (instructions[stop - 1].end, statement)
            pos = stop
            continue
        try:
            cond = str_eq_cmp(instructions, pos, ctx.helpers)
        except Exception:
            cond = None
        if cond is not None:
            var_off, literal, target, byte_length, text = cond
            stop = take(pos, byte_length)
            variable = ctx.variables.get(var_off)
            if stop is None or variable is None or variable[1] != "string" \
                    or not note_literal(literal):
                return None
            header_stop = instructions[stop - 1].end
            # The body runs forward to an instruction start (or the
            # epilogue for a trailing condition); anything else -
            # including an empty body - stays unconverted.
            if target <= header_stop \
                    or (target != ctx.body_end and target not in by_addr):
                return None
            statement = (f"  if {ctx.prefix}{variable[0]} {text} "
                         f"{_pas_string_literal(ctx.record_text[literal])} then")
            if len(statement) > 120:
                return None
            consumed.update(range(pos, stop))
            found.conds[first.addr] = (target, statement, header_stop)
            pos = stop
            continue
        try:
            assign = str_const_assign(instructions, pos, ctx.helpers)
        except Exception:
            assign = None
        if assign is not None:
            var_off, literal, byte_length = assign
            stop = take(pos, byte_length)
            variable = ctx.variables.get(var_off)
            # Only plain strings assign with the 0xFF maxlen shape.
            if stop is None or variable is None or variable[1] != "string" \
                    or not note_literal(literal):
                return None
            statement = (f"  {ctx.prefix}{variable[0]} := "
                         f"{_pas_string_literal(ctx.record_text[literal])};")
            if len(statement) > 120:
                return None
            consumed.update(range(pos, stop))
            found.flats[first.addr] = (instructions[stop - 1].end, statement)
            pos = stop
            continue
        hit = random_call(instructions, pos, ctx.helpers)
        if hit is not None:
            var_off, limit, is_var, inc, byte_length = hit
            stop = take(pos, byte_length)
            entry = ctx.variables.get(var_off)
            if stop is None or entry is None \
                    or entry[1] not in ("word", "integer"):
                return None
            if is_var:
                lentry = ctx.variables.get(limit)
                if lentry is None or lentry[1] not in ("word", "integer"):
                    return None
                limit_text = ctx.prefix + lentry[0]
            else:
                limit_text = str(limit)
            plus = " + 1" if inc else ""
            statement = f"  {ctx.prefix}{entry[0]} := Random({limit_text}){plus};"
            consumed.update(range(pos, stop))
            found.flats[first.addr] = (instructions[stop - 1].end, statement)
            pos = stop
            continue
        hit = readln_call(instructions, pos, ctx.helpers)
        if hit is not None:
            file_off, str_off, maxlen, byte_length = hit
            stop = take(pos, byte_length)
            variable = ctx.variables.get(file_off)
            target = ctx.variables.get(str_off)
            if stop is None or maxlen != 0xFF or variable is None \
                    or variable[1] != "text" or target is None \
                    or target[1] != "string":
                return None
            statement = (f"  ReadLn({_file_argument(ctx.prefix + variable[0], file_off)}"
                         f"{ctx.prefix}{target[0]});")
            consumed.update(range(pos, stop))
            found.flats[first.addr] = (instructions[stop - 1].end, statement)
            pos = stop
            continue
        hit = crt_call(instructions, pos, ctx.entries)
        if hit is not None:
            name, args, byte_length = hit
            stop = take(pos, byte_length)
            if stop is None:
                return None
            if not args:
                text = f"  {name};"
            elif args[0][0] == "imm":
                text = f"  {name}({args[0][1]});"
            else:
                variable = ctx.variables.get(args[0][1])
                if variable is None or variable[1] not in ("word", "integer"):
                    return None
                text = f"  {name}({ctx.prefix}{variable[0]});"
            consumed.update(range(pos, stop))
            found.flats[first.addr] = (instructions[stop - 1].end, text)
            pos = stop
            continue
        hit = word_const_assign(first)
        if hit is not None:
            offset, value = hit
            variable = ctx.variables.get(offset)
            if variable is None or variable[1] not in ("word", "integer"):
                return None
            if variable[1] == "integer" and value >= 0x8000:
                value -= 0x10000
            found.flats[first.addr] = (
                first.end, f"  {ctx.prefix}{variable[0]} := {value};")
            consumed.add(pos)
            pos += 1
            continue
        hit = word_copy(instructions, pos)
        if hit is not None:
            dst, src, _ = hit
            dst_var = ctx.variables.get(dst)
            src_var = ctx.variables.get(src)
            if dst_var is None or dst_var[1] not in ("word", "integer") \
                    or src_var is None \
                    or src_var[1] not in ("word", "integer"):
                return None
            found.flats[first.addr] = (
                instructions[pos + 1].end,
                f"  {ctx.prefix}{dst_var[0]} := {ctx.prefix}{src_var[0]};")
            consumed.update((pos, pos + 1))
            pos += 2
            continue
        pos += 1
    if found.order != list(ctx.run_order):
        return None
    # Every code-segment literal reference in the body must sit
    # inside a converted statement: TPC hoists only named literals,
    # so a stray numeric reference would point at nothing.
    for n, ins in enumerate(instructions):
        if ins.mnemonic == "mov" and ins.raw[:1] == b"\xbf" \
                and len(ins.raw) == 3 and n + 2 < len(instructions) \
                and instructions[n + 1].raw == b"\x0e" \
                and instructions[n + 2].raw == b"\x57":
            literal = int.from_bytes(ins.raw[1:3], "little")
            if any(lo <= literal < hi for lo, hi in ctx.run_ranges) \
                    and n not in consumed:
                return None
    # No branch may land inside a converted statement: its middle
    # has no source position to label.
    converted = [(addr, stop) for addr, (stop, _) in found.flats.items()]
    converted += [(addr, stop) for addr, (_, _, stop) in found.conds.items()]
    for ins in instructions:
        target = ins.branch_target
        if target is not None and any(
                start < target < stop for start, stop in converted):
            return None
    return found


def _emit_span(instructions: Sequence[Insn], shapes: _SpanShapes,
               ctx: _SpanCtx) -> Optional[Tuple[List[str], Dict[int, str]]]:
    """Source lines for one converted span body, plus its labels."""
    converted_starts = set(shapes.flats) | set(shapes.conds)
    pascal_labels: Dict[int, str] = {}
    for ins in instructions:
        target = ins.branch_target
        if target is None or ins.mnemonic in ("call", "lcall") \
                or target not in converted_starts \
                or target in pascal_labels or shortenable_jump(ins):
            continue
        pascal_labels[target] = f"L{target:04X}"
    by_addr = {ins.addr: pos for pos, ins in enumerate(instructions)}
    source_lines: List[str] = []
    asm_run: List[Insn] = []

    def flush() -> None:
        if asm_run:
            source_lines.extend(_asm_block(asm_run, ctx.code_units,
                                           ctx.own_entries, ctx.system_seg,
                                           pascal_labels))
            asm_run.clear()

    def emit_range(lo: int, hi: int) -> bool:
        """Convert [lo, hi); False when the range splits a statement."""
        pos = by_addr.get(lo)
        while pos is not None and pos < len(instructions) \
                and instructions[pos].addr < hi:
            ins = instructions[pos]
            if ins.addr in shapes.flats:
                stop, statement = shapes.flats[ins.addr]
                if stop > hi:
                    return False
                flush()
                if ins.addr in pascal_labels:
                    source_lines.append(f"  {pascal_labels[ins.addr]}:")
                source_lines.append(statement)
                pos = by_addr.get(stop, len(instructions))
                continue
            if ins.addr in shapes.conds:
                target, statement, header_stop = shapes.conds[ins.addr]
                if target > hi:
                    return False
                flush()
                if ins.addr in pascal_labels:
                    source_lines.append(f"  {pascal_labels[ins.addr]}:")
                source_lines.append(statement)
                source_lines.append("  begin")
                if not emit_range(header_stop, target):
                    return False
                source_lines.append("  end;")
                pos = by_addr.get(target, len(instructions))
                continue
            asm_run.append(ins)
            pos += 1
        # The trailing run belongs to this range: a condition body
        # must close inside its own begin/end block.
        flush()
        return True

    if not emit_range(ctx.body_start, ctx.body_end):
        return None
    flush()
    return source_lines, pascal_labels


def _label_decl(labels: Dict[int, str]) -> List[str]:
    """A `label` declaration wrapped under TPC's 127-char line limit."""
    names = [labels[addr] for addr in sorted(labels)]
    lines = ["label"]
    for pos, name in enumerate(names):
        piece = name + (";" if pos == len(names) - 1 else ",")
        if len(lines[-1]) + 1 + len(piece) > 100:
            lines.append("  " + piece)
        else:
            lines[-1] += (" " if lines[-1] != "label" else " ") + piece
    return lines


def _previous_span_end(start: int,
                       spans: Sequence[Tuple[int, int]]) -> int:
    """End offset of the span preceding the one starting at `start`."""
    previous = 0
    for span_start, span_end in spans:
        if span_start >= start:
            break
        previous = span_end
    return previous


def reconstruct_linked_unit(
        data: bytes, paragraph: int, unit_name: str,
        dependencies: Sequence[str],
        code_units: Dict[int, Tuple[str, str]],
        unit_entries: Dict[int, Dict[int, str]],
        global_items: Sequence[Tuple[str, int, int]],
        globals_host: Optional[str] = None,
        ) -> Optional[UnitSource]:
    """Emit a conservative Pascal unit for fully literal-backed spans.

    Every located span becomes one far procedure preceded by its
    literal run: native statements regenerate each run's records in
    first-use order, frames and far epilogues regenerate, and the
    remaining instructions stay BASM. `globals_host` names the unit
    hosting the shared synthetic data record; None hosts it here
    (the pilot shape). Returns None unless every span, run, and the
    zero tail converts - otherwise the segment keeps its OMF bytes.
    """
    from .reconstruct import analyse, frame_of

    mz = parse_mz(data)
    analysis: UnitAnalysis = analyse_unit(data, paragraph)
    if not analysis.spans:
        return None
    starts = [start for start, _ in analysis.spans]
    if starts != sorted(starts):
        return None
    entries = unit_entries.get(paragraph, {})
    if not entries or any(off not in starts for off in entries):
        return None
    host = globals_host or unit_name
    prefix = "Globals." if host == unit_name else f"{host}.Globals."

    base = paragraph * 16
    segment = mz.image[base:base + analysis.size]
    art, _, system_seg, _, _ = analyse(data)
    if art.version != "7.0" or system_seg is None:
        return None
    bounds = dict(mz.relocation_segment_ranges())
    if system_seg not in bounds:
        return None
    helper_map = shape_offsets(mz.image[system_seg * 16:bounds[system_seg] * 16])
    relocs: Set[int] = {offset for seg, offset in mz.relocs if seg == paragraph}

    records = unit_strings(data, paragraph)
    record_text = {record.offset: record.text for record in records}
    # The runs tile the segment when records cover every inter-span
    # gap byte-for-byte; anything else (frameless code, stray data)
    # keeps the OMF path.
    run_ranges = []
    previous = 0
    for start, end in analysis.spans:
        run_ranges.append((previous, start))
        previous = end
    run_ranges = tuple(run_ranges)
    for lo, hi in run_ranges:
        cursor = lo
        for record in records:
            if not lo <= record.offset < hi:
                continue
            if record.offset != cursor:
                return None
            cursor += len(record.text) + 1
        if cursor != hi:
            return None

    global_record = _global_record(global_items)
    if global_record is None:
        return None
    fields, variables, global_size = global_record

    procedures: List[str] = []
    bodies: List[Tuple[List[str], Dict[int, str]]] = []
    for start, end in analysis.spans:
        procedure = entries.get(start, f"P{start:04X}")
        if segment[start:start + 3] != b"\x55\x89\xE5" \
                or segment[end - 2:end] != b"\x5D\xCB":
            return None
        body_start, body_end = start + 3, end - 2
        instructions = disassemble(segment[body_start:body_end], body_start,
                                   {o for o in relocs
                                    if body_start <= o < body_end})
        if not instructions or instructions[0].addr != body_start \
                or instructions[-1].end != body_end:
            return None
        if any(left.end != right.addr
               for left, right in zip(instructions, instructions[1:])):
            return None
        frame = frame_of(instructions)
        if frame.params or frame.param_bytes:
            return None
        run = tuple(record.offset for record in records
                    if _previous_span_end(start, analysis.spans)
                    <= record.offset < start)
        ctx = _SpanCtx(helper_map, variables, prefix,
                       {off: record_text[off] for off in run}, run,
                       run_ranges, unit_entries,
                       unit_entries, code_units, system_seg, paragraph,
                       body_start, body_end)
        shapes = _span_shapes(instructions, ctx)
        if shapes is None:
            return None
        # A far relocation must remain an assembler instruction to
        # preserve its segment fixup. Reject any target the current
        # bundle cannot name safely.
        for ins in instructions:
            if ins.reloc and ins.far_call is None:
                return None
            if ins.far_call is not None:
                target_segment, target_offset = ins.far_call
                if target_segment not in code_units:
                    return None
                if target_segment == paragraph \
                        and target_offset not in entries:
                    return None
        emitted = _emit_span(instructions, shapes, ctx)
        if emitted is None:
            return None
        source_lines, pascal_labels = emitted
        procedures.append(procedure)
        bodies.append((source_lines, pascal_labels))

    if any(segment[analysis.spans[-1][1]:]):
        return None

    lines: List[str] = []
    lines.append(f"unit {unit_name};")
    lines.append("interface")
    if host == unit_name:
        lines.append("type TGlobalData = packed record")
        lines.extend(fields)
        lines.append("end;")
        lines.append("var Globals: TGlobalData;")
    for procedure in procedures:
        lines.append(f"procedure {procedure}; far;")
    lines.append("implementation")
    if dependencies:
        lines.append("uses " + ", ".join(dependencies) + ";")
    lines.append("{$S-}")
    for procedure, (source_lines, pascal_labels) in zip(procedures, bodies):
        lines.append(f"procedure {procedure};")
        if pascal_labels:
            lines.extend(_label_decl(pascal_labels))
        lines.append("begin")
        lines.extend(source_lines)
        lines.append("end;")
    lines.append("{$S+}")
    lines.append("end.")
    return UnitSource("\n".join(lines) + "\n",
                      tuple(start for start, _ in analysis.spans),
                      tuple(procedures), global_size)
