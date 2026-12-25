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

import math
import re
from dataclasses import dataclass, field, replace
from fractions import Fraction
from typing import Callable, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple, TYPE_CHECKING, Union

from ._accel import _enabled, _rust
from .data_layout import (gap_filler_type, gap_filler_types,
                          padding_filler_offsets)
from .disasm import (Insn, JCC_SKIP, JCC_SKIP_ID, JCC_TAKEN, _adv_chain, _byte_counter_load, _byte_counter_load_adjust, _has_pfx, _label_decl, _random_head,
                      and_chain, arith_cond_text,
                      arith_test, assign_call, assign_file_depth, assign_local_call,
                      assign_variable_call, basm, block_transfer_call,
                      boolean_call,
                      byte_add_word, byte_const_assign, byte_self_arith,
                      frame_byte_const, frame_word_const,
                      far_slot_ptr_load, far_slot_random, far_slot_store,
                      far_slot_write_group,
                      bytefed_cond, call_with_args, case_chain,
                      check_then_body,
                      close_call, close_call_unchecked, delete_call,
                      trivial_call,
                      db_note, disassemble, goto_cond, if_cond_text,
                      len_cond, les_ptr_load, lea_str_arm, lea_str_assign,
                      local_cmp_cond, long_arith_assign, long_cond,
                      near_call_pair, num_cond, num_or_chain, or_chain,
                      or_rung_text,
                      param_copy_prologue, param_copy_sequence,
                      ptr_byte_store, ptr_str_assign,
                      ptr_str_source, ptr_table_arm, ptr_table_byte_store,
                      ptr_table_empty_cmp, ptr_table_field_arm,
                      ptr_table_push_arm,
                      random_add_call,
                      random_call, random_cond_cmp,
                      random_seed_store,
                      random_divmod, random_feed_trunc,
                      random_pushed_trunc_long,
                      random_frame_call, random_index_use,
                      random_rev_sub, random_sub_call,
                      random_byte_self_op, random_int_self_op,
                      random_two_call, random_word_sink,
                      random_arith_tail, random_call_push,
                      randomize_call, move_call, fillchar_call,
                      read_int_call, read_int_tablecell_call,
                      read_int_wordcell_call, read_int_plaintable_call,
                      write_int_plaintable_call, read_char_call,
                      readln_call, readln_local_call, reset_rewrite_call,
                      reset_rewrite_unchecked,
                      reset_rewrite_sized_call, seek_const_call,
                      readln_frame_array_call, readln_farparam_call,
                      read_bare_call,
                      read_str_call, read_str_local_call,
                      read_str_tablecell_call, read_str_farfield_call,
                      long_div_assign,
                      read_frame_array_call,
                      or_ands_chain,
                      long_sub_call_assign, long_expr_chain,
                      _long_fold_side,
                      upcase_assign, upcase_indexed_assign,
                      repeat_bool_far_end,
                      repeat_cond_end, repeat_cond_near_end,
                      repeat_cond_or_end,
                      repeat_exit_text,
                      shortenable_jump,
                      str_chain_arm, str_const_assign, indexed_str_assign,
                      _scaled_index, _ifield_scaled,
                      _index_counter_load,
                      str_table_arm, str_table_eq_cmp,
                      str_eq_cmp, str_expr_append, str_expr_calldef,
                      str_expr_chain, str_expr_threaded_append,
                      str_expr_def, str_expr_append_calldef, str_expr_tail,
                      str_chain_arg_call, str_mixed_arg_call,
                      str_num_call, str_pair_cmp, str_callres_cmp,
                      str_charelem_cmp, str_idx_char_cmp,
                      word_table_idx_cmp, sweep_byte_uses,
                      scaled_word_field,
                      scaled_word_mul,
                      frame_array_arm,
                      sweep_table_bounds, sweep_table_uses,
                      val_call,
                      word_arith_assign, word_const_assign, long_const_assign,
                      word_copy, byte_copy, dword_copy, word_div_assign,
                      word_mod_assign, word_shr_div_assign,
                      word_zero_assign, write_stmt,
                      text_file_arm)
from .helpers import UNTYPED_FILE_HELPERS, shape_offsets
from .mnemonic_ids import MNEMONIC_TO_ID
from .mz import parse_mz
from .reconstruct import STANDARD_FILES, _array_element, _bp_offset, _bp_operands, _byte_arrays, _byte_cell_names, _call_push_total, _chain_push_total, _comment_line, _drive_scan, _file_argument, _fuse_and_strings, _goto_peephole, _pre_entry_segments, _procedure_spans, _then_begin_merged, _trailing_note, _verified_code, _Line, comments_enabled, frame_of, frame_temp_bytes, param_decl_text, param_slot_name, recover_params, recover_pre_entry_params, source_context, upcase_text, ParamSlot
from .reindent import plan as reindent_plan
from .parallel import run_jobs
from .segments import UnitAnalysis, analyse_unit, unit_strings
from .tpulines import ProcLines, reflow_body
from capstone.x86_const import (X86_INS_ADD, X86_INS_CALL, X86_INS_CMP, X86_INS_DEC, X86_INS_DIV, X86_INS_ENTER, X86_INS_IDIV, X86_INS_IMUL, X86_INS_INC, X86_INS_INT, X86_INS_INT3, X86_INS_IRET, X86_INS_JA, X86_INS_JAE, X86_INS_JB, X86_INS_JBE, X86_INS_JE, X86_INS_JG, X86_INS_JGE, X86_INS_JL, X86_INS_JLE, X86_INS_JMP, X86_INS_JNE, X86_INS_LCALL, X86_INS_LDS, X86_INS_LEA, X86_INS_LES, X86_INS_MOV, X86_INS_MUL, X86_INS_PUSH, X86_INS_RET, X86_INS_RETF, X86_INS_XOR)

if TYPE_CHECKING:
    from .extract_signatures_from_tpus import Signature


def _deep_scaled_index(instructions: Sequence[Insn], pos: int,
                       scope: object
                       ) -> Optional[Tuple[Tuple[object, str, int],
                                           int, int]]:
    """`_scaled_index` plus the disp16 word index load.

    TPC spells `mov di, word ptr [bp - N]` with the disp8 form
    while N fits; deeper frames use `8Bh 0BEh disp16` (the byte
    loader already reads both). The shared loader stays disp8
    only: its output feeds the table sweeps, where a disp16
    chain can pair with a table LES by coincidence and inflate
    the inferred element count. Only the statement row that
    consumes the whole chain reads the wide form.
    """
    got = _scaled_index(instructions, pos, scope)
    if got is not None:
        return got
    if pos >= len(instructions):
        return None
    first = instructions[pos]
    if first.reloc or first.id != X86_INS_MOV or len(first.raw) != 4 \
            or first.raw[:2] != b"\x8b\xbe":
        return None
    disp = int.from_bytes(first.raw[2:4], "little", signed=True)
    if disp >= 0 or scope == "main":
        return None
    cursor = pos + 1
    factor = 1
    while cursor < len(instructions) \
            and not instructions[cursor].reloc \
            and instructions[cursor].raw == b"\xd1\xe7":
        factor *= 2
        cursor += 1
    if factor == 1:
        return None
    return (scope, "local", -disp), factor, cursor



@dataclass(frozen=True)
class UnitSource:
    """A source-emitted unit and the exact input entries it defines."""
    source: str
    entries: Tuple[int, ...]
    procedures: Tuple[str, ...]
    global_size: int
    signatures: Tuple[Tuple[int, str, str, Optional[str], int, tuple],
                      ...] = ()
    """Recovered interfaces: (offset, name, params text, result or
    None, argument words, recovered slots) per span, for interface
    synthesis and cross-unit callers. Params text and result come
    from the same headers/functs the unit itself emits; argument
    words sum the value slots (a far-pointer slot counts two);
    the slots re-spell caller arguments for cross-unit calls."""
    cross_calls: Tuple[Tuple[int, int], ...] = ()
    """Cross-unit callees the param-call row committed against
    (see _SpanShapes.crossed): the bundle spells their externals
    with the recovered params only for units whose statements
    compile (decoded emissions), never audit-only partials."""
    byte_unsafe: bool = False
    """True when the source spells an absolute data view whose
    linked code would not be byte-identical (see
    sweep_absolute_tables): the unit stays OBJ-backed while the
    converted source rides an audit comment."""
    votes: Tuple[Tuple, ...] = ()
    """Var-parameter kind votes (see _SpanCtx.vsink): tagged
    `("var", ...)`/`("slot", ...)` tuples the span rows
    proved against `var` slots. The bundle re-carves
    firing votes and renders once more; audit-only
    partials never vote."""
    span_cache: Tuple = ()
    """Span-cache payloads this call stored (see
    convert_span): ((start, allow_temps), payload) pairs the
    bundle carries into its re-carve retry, where spans
    whose observable inputs no flip touched rent them
    instead of converting again."""


@dataclass(frozen=True)
class PreEntrySpan:
    """One native-statement candidate in a main segment's pre-entry code.

    A main code segment is not a physical TP unit: its procedures return
    near, and its direct near calls are the entry evidence.  The statement
    scanner and renderer are nevertheless the unit backend's, so this
    record only adapts the surrounding code layout.  `run_start` through
    `start` is a fully owned literal run which the native source statements
    regenerate in first-use order.  `sized_frame` marks a checked frame
    with `sub sp, N` after the check: the splice keeps the prologue
    middle and epilogue explicit under `$S-` (TPC regenerates only the
    bare frame and `pop bp; ret`, probes P1/P2/P3 in
    probes/py/epilogue_probe.py), dropping the raw frame and final
    pop instead of the `$S+` check-pair drop - so no check-offset
    agreement is needed and locals stay undeclared.  `has_params`
    marks `[bp+N]` accesses the zero-parameter wrapper could not
    feed (a caller-side multi-argument near-call row is future
    work); the splice declines such spans outright.
    """
    start: int
    end: int
    run_start: int
    records: Tuple[int, ...]
    lines: Tuple[_Line, ...]
    labels: Tuple[Tuple[int, str], ...]
    sized_frame: bool = False
    has_params: bool = False
    params: Tuple = ()          # recovered ParamSlot tuple (see
                                # reconstruct.recover_pre_entry_params);
                                # kept untyped here (frozen record) so
                                # this module needs no runtime import
    # Whole-shell conversion (see scan_pre_entry_spans): TPC rebuilds
    # the frame from the header and the declared locals, so `lines`
    # hold the body only. (needs StackCheck, header text, var
    # decls, result type or None). A scalar function shell
    # regenerates its teardown reload from the header alone
    # (probe F1 in probes/py/funcshell_probe.py); result stores
    # pool as BASM until a result row names them.
    shell: Optional[Tuple[bool, str, Tuple[Tuple[str, str, int], ...],
                           Optional[str]]] = None
    needs_vrelax: bool = False
    # a converted statement passes a sized actual to an open
    # `var string` slot: the file needs `{$V-}` to compile
    # (see _SpanCtx.vrelax).
    votes: Tuple[Tuple, ...] = ()
    # var-parameter kind votes the span conversion proved
    # (see _SpanCtx.vsink); only spliced spans report them.


@dataclass(frozen=True)
class PreEntryScan:
    """Pseudo-unit scan result for one main pre-entry region.

    `entries` is deliberately evidence rather than a guessed list: only a
    direct near call whose target is a recovered frame start supplies one.
    `rejected` keeps a small structural reason for every remaining span, so
    callers and probes can distinguish an absent entry, an unowned literal
    pool, and a scanner/rendering decline.
    """
    entries: Tuple[int, ...]
    spans: Tuple[PreEntrySpan, ...]
    rejected: Tuple[Tuple[int, str], ...]


def _global_record(items: Sequence[Tuple[str, int, int]], base: int = 0x52,
                   skip: FrozenSet[int] = frozenset(),
                   pointer_layouts: Optional[
                       Dict[int, Dict[int, Tuple[str, Optional[int]]]]] = None,
                   table_layouts: Optional[
                       Dict[int, Tuple[int, int, str,
                                       Optional[int]]]] = None,
                   record_layouts: Optional[
                       Dict[int, Tuple[int, int, Tuple[Tuple[int, str, Optional[int]], ...]]]] = None
                   ) -> Optional[Tuple[List[str], Dict[int, Tuple[str, str]], int]]:
    """Render variable declarations and their DS name map."""
    if (_enabled() and hasattr(_rust, "linked_global_record")
            and type(items) in (list, tuple) and type(base) is int
            and type(skip) in (set, frozenset)
            and all(layouts is None or type(layouts) is dict
                    for layouts in (pointer_layouts, table_layouts, record_layouts))):
        try:
            return _rust.linked_global_record(
                items, base, skip, pointer_layouts or {}, table_layouts or {},
                record_layouts or {},
                {offset: _layout_lo(layout) for offset, layout in (record_layouts or {}).items()},
                {offset for offset, layout in (table_layouts or {}).items()
                 if isinstance(layout, OverlayLayout)},
                comments_enabled())
        except (TypeError, OverflowError):
            pass  # The Python API also accepts unbounded ints and custom cells.
    return _global_record_py(items, base, skip, pointer_layouts,
                             table_layouts, record_layouts)


def _global_record_py(items, base=0x52, skip=frozenset(), pointer_layouts=None,
                      table_layouts=None, record_layouts=None):
    """Plain-`var' spelling of the main program's observed data layout.

    Fields render as ordinary declarations (`G....: ...;`,
    gaps as `F....`) in offset order for a unit `var` block.
    Byte-identical layout to the packed spelling holds while
    no odd-start multi-byte item exists (TPC word-aligns those;
    none observed - probe VARLAYOUT in
    probes/py/varlayout_probe.py pins the equivalence shape,
    the bundle gate proves the bytes). Offsets in `skip` emit
    no field (standard files TPC links itself, foreign-unit
    filler the owner provides) but still advance the cursor and
    keep their names, so gaps around them stay exact and every
    statement keeps resolving (see _undeclared_data)."""
    fields: List[str] = []
    names: Dict[int, Tuple[str, str]] = {}
    common_types = gap_filler_types(items)
    possibly_padding = padding_filler_offsets(items, skip)
    cursor = base
    notes = comments_enabled()

    def note(text: str) -> str:
        return f" {text}" if notes else ""
    if not items:
        # A unit may own nothing (pure code, or every cell
        # foreign): an empty record declares nothing instead
        # of failing the block.
        return [], {}, base
    for kind, offset, size in items:
        if kind == "pad" and offset == 0x50 and base == 0x52:
            continue
        if offset < base:
            continue
        if offset < cursor or size <= 0:
            return None
        if offset > cursor:
            gap = offset - cursor
            if gap > 1 and cursor % 2:
                # TPC word-aligns every multi-byte declaration. An
                # odd-start gap opens with one scalar byte and keeps
                # the rest in a byte array at the next even offset;
                # both tile the gap exactly.
                fields.append(
                    f"  F{cursor:04X}: {gap_filler_type(1, items)};"
                    + note(f"{{ unreferenced gap at ds:{cursor:04X}h }}"))
                fields.append(f"  F{cursor + 1:04X}: "
                              f"array[0..{gap - 2}] of Byte;")
            else:
                type_name = common_types.get(gap) or gap_filler_type(gap)
                if type_name is None:
                    type_name = f"array[0..{gap - 1}] of Byte"
                fields.append(f"  F{cursor:04X}: {type_name};"
                              + note(f"{{ unreferenced gap at"
                                     f" ds:{cursor:04X}h }}"))
        if kind in ("word", "integer", "longint", "string", "text",
                    "file"):
            name = f"G{offset:04X}"
            # Compare- and capacity-evidenced short strings
            # declare their measured capacity like the main
            # path (see _emit_var_section); open strings keep
            # the plain spelling.
            if kind == "string" and size != 256:
                type_name = f"string[{size - 1}]"
            else:
                type_name = {
                    "word": "Word", "integer": "Integer",
                    "longint": "LongInt",
                    "string": "string", "text": "Text",
                    "file": "file",
                }[kind]
            names[offset] = (name, kind)
        elif kind == "table":
            # A carved data table renders through its layout
            # (see sweep_data_tables): rows decline without
            # one, so an untyped table never names an access.
            layout = (table_layouts or {}).get(offset)
            if layout is None:
                return None
            count, stride, elem, capacity = layout
            if elem == "string":
                if capacity is None or capacity + 1 != stride:
                    return None
                elem_text = f"string[{capacity}]"
            elif elem == "byte":
                elem_text = "Byte" if stride == 1 else \
                    f"array[0..{stride - 1}] of Byte"
            elif elem == "word":
                if stride != 2:
                    return None
                elem_text = "Word"
            elif elem == "integer":
                if stride != 2:
                    return None
                elem_text = "Integer"
            elif elem == "pointer":
                if stride != 4:
                    return None
                # A layout-backed pointer table uses the pointee
                # type its first pointer cell evidences (the
                # individual cells are superseded by the carve).
                pointer_layout = (pointer_layouts or {}).get(
                    offset + stride)
                if pointer_layout is not None:
                    got = pointer_type_decl(offset + stride,
                                            pointer_layout)
                    if got is None:
                        return None
                    elem_text = f"^{got[0]}"
                else:
                    elem_text = "Pointer"
            else:
                return None
            name = f"G{offset:04X}"
            names[offset] = (name, kind)
            type_name = f"array[0..{count - 1}] of {elem_text}"
        elif kind == "record":
            # A carved record-table cell renders through its
            # layout's type (see record_type_decl): rows
            # decline without one, so an untyped record never
            # names an access.
            layout = (record_layouts or {}).get(offset)
            if layout is None:
                return None
            count, _, rec_fields = layout
            got = record_type_decl(offset, rec_fields)
            if got is None:
                return None
            type_name, _ = got
            name = f"G{offset:04X}"
            names[offset] = (name, kind)
            lo = _layout_lo(layout)
            type_name = f"array[{lo}..{count - 1 + lo}] of {type_name}"
        elif kind == "pointer":
            # A carved far-pointer cell renders through its
            # layout's type when fields are evidenced (see
            # pointer_type_decl). With no layout it declares
            # as untyped `Pointer` - the same 4 even-aligned
            # bytes (probes/py/ptrplain_probe.py, and the
            # table fallback above) - and rows needing
            # pointee fields decline for lack of a layout as
            # before. Mere far-pointer evidence (refine) must
            # not strand the whole block.
            layout = (pointer_layouts or {}).get(offset)
            name = f"G{offset:04X}"
            names[offset] = (name, kind)
            if layout is None:
                type_name = "Pointer"
            else:
                got = pointer_type_decl(offset, layout)
                if got is None:
                    return None
                type_name, _ = got
                type_name = f"^{type_name}"
        elif kind == "pad":
            # The ds:0050h base pad (see reconstruct's
            # _emit_var_section twin): storage only, never
            # named, so no statement can resolve through it.
            name = f"P{offset:04X}"
            type_name = "Word"
        else:
            name = f"B{offset:04X}" if kind != "filler" else f"F{offset:04X}"
            if kind in ("byte", "shortint"):
                # Per-cell scalar byte (see _SCALAR_RUN_MAX): the
                # original's independent variables, not array cells.
                type_name = "ShortInt" if kind == "shortint" else "Byte"
            elif kind == "shbytes":
                # Signed byte runs keep their ShortInt reading as
                # arrays too (the main's var section mirrors this).
                type_name = f"array[0..{size - 1}] of ShortInt"
            else:
                type_name = (common_types.get(size)
                             or gap_filler_type(size)) \
                    if kind == "filler" else None
                if type_name is None:
                    type_name = f"array[0..{size - 1}] of Byte"
        dropped = (kind == "text" and offset in skip) \
            or (kind == "filler" and all(
                o in skip for o in range(offset, offset + size)))
        if not dropped:
            if kind != "filler" and size > 1 and offset % 2:
                # A real multi-byte cell at an odd offset cannot be
                # declared directly: TPC word-aligns it. Reserve the
                # exact byte range with storage-only declarations,
                # then overlay the recovered type by name. Absolute
                # aliases allocate no bytes, so every later offset
                # stays at its measured value.
                fields.append(
                    f"  F{offset:04X}: {gap_filler_type(1, items)};")
                fields.append(f"  F{offset + 1:04X}: "
                              f"array[0..{size - 2}] of Byte;")
                fields.append(f"  {name}: {type_name} "
                              f"absolute F{offset:04X};")
            elif kind == "filler":
                suffix = ("; possibly padding"
                          if offset in possibly_padding else "")
                if size > 1 and offset % 2:
                    # Same odd-start rule as the gap branch above:
                    # scalar first, then the even-aligned byte run.
                    fields.append(
                        f"  {name}: {gap_filler_type(1, items)};"
                        + note(f"{{ unreferenced gap at"
                               f" ds:{offset:04X}h{suffix} }}"))
                    fields.append(f"  F{offset + 1:04X}: "
                                  f"array[0..{size - 2}] of Byte;")
                else:
                    fields.append(f"  {name}: {type_name};"
                                  + note(f"{{ unreferenced gap at"
                                         f" ds:{offset:04X}h{suffix} }}"))
            elif kind == "pad":
                fields.append(f"  {name}: {type_name};"
                              + note("{ pads TPC's ds:0050h base to"
                                     " ds:0052h when no transfer"
                                     " is visible }"))
            else:
                fields.append(f"  {name}: {type_name};"
                              + note(f"{{ ds:{offset:04X}h }}"))
        cursor = offset + size
    for obase, layout in sorted((table_layouts or {}).items()):
        # An overlay table (see sweep_overlay_tables,
        # sweep_byte_overlays) owns no item: its span
        # aliases a record tail or live scalars, so it
        # declares absolute over the anchor filler the
        # split left at its base instead. Only flagged
        # layouts with exactly a filler at their base
        # render; anything else stays undeclared and its
        # rows decline (never silently spell a carve
        # that lost its item).
        if not isinstance(layout, OverlayLayout):
            continue
        count, stride, elem = layout[0], layout[1], layout[2]
        if (stride, elem) not in ((2, "word"), (2, "integer"),
                                  (1, "byte")):
            continue
        if obase in names:
            continue
        kinds = {kind for kind, off, _ in items if off == obase}
        if kinds != {"filler"}:
            continue
        elem_text = {"integer": "Integer", "word": "Word",
                     "byte": "Byte"}[elem]
        name = f"G{obase:04X}"
        names[obase] = (name, "table")
        fields.append(f"  {name}: array[0..{count - 1}] of "
                      f"{elem_text} absolute F{obase:04X};")
    if cursor == base or not fields:
        if cursor > base and not fields and all(
                kind == "text" and off in skip
                for kind, off, _ in items):
            # A block owning only standard-file Texts declares
            # nothing: TPC links those (see _undeclared_data),
            # so empty fields are correct here, not a failure
            # (1A2A's lone C92A Text emptied its block and
            # forced a host-lump retry). Names stay intact for
            # implicit-file resolution; every other empty shape
            # still fails closed.
            return [], names, cursor - base
        return None
    return fields, names, cursor - base


def _var_text(ctx, offset: int, entry: Tuple[str, str]) -> str:
    """Pascal text for a named variable.

    Unit-local absolute aliases (see sweep_absolute_vars) stay
    bare: they are declared by this unit, not by the host.
    """
    return entry[0] if offset in ctx.local_names \
        else f"{ctx.prefix}{entry[0]}"


def _text_file_name(ctx, file_off: int) -> Optional[str]:
    """Pascal name for a Text file arm, global or frame-local.

    A negative offset is the frame depth from write_stmt's
    `lea di, [bp-N] ; push ss ; push di` setup and names the
    declared local; a non-negative offset is a data-segment
    Text variable.
    """
    if file_off < 0:
        entry = ctx.frame_locals.get(-file_off)
        if entry is None or entry[1] != "text":
            return None
        return entry[0]
    variable = ctx.variables.get(file_off)
    if variable is None or variable[1] != "text":
        return None
    return ctx.prefix + variable[0]


def _untyped_file_name(ctx, file_off: int) -> Optional[str]:
    """Pascal name for an untyped/typed file arm, global or frame-local.

    Mirrors _text_file_name for kind "file" (128-byte
    records evidenced by the untyped family cores, see
    sweep_untyped_offsets): a negative offset names the
    declared frame local, a non-negative one the
    data-segment variable.
    """
    if file_off < 0:
        entry = ctx.frame_locals.get(-file_off)
        if entry is None or entry[1] != "file":
            return None
        return entry[0]
    variable = ctx.variables.get(file_off)
    if variable is None or variable[1] != "file":
        return None
    return ctx.prefix + variable[0]


def _move_buf_text(ctx, buf_kind: str, buf_target: object
                   ) -> Optional[str]:
    """Pascal text for a Move/FillChar buffer arm.

    Global buffers name their byte array, frame buffers
    their declared local, les buffers dereference their
    Pointer, and absolute buffers spell `Ptr(seg, off)^`;
    anything undeclared declines.
    """
    if buf_kind == "global" and isinstance(buf_target, int):
        entry = ctx.arrays.get(buf_target)
        if entry is not None:
            return entry[0]
    elif buf_kind == "frame" and isinstance(buf_target, int):
        entry = ctx.frame_locals.get(-buf_target)
        if entry is not None and entry[1] == "buf":
            return entry[0]
    elif buf_kind == "gles" and isinstance(buf_target, int):
        variable = ctx.variables.get(buf_target)
        if variable is not None and variable[1] == "pointer":
            return f"{ctx.prefix}{variable[0]}^"
    elif buf_kind == "fles" and isinstance(buf_target, int):
        entry = ctx.frame_locals.get(-buf_target)
        if entry is not None and entry[1] == "pointer":
            return f"{entry[0]}^"
    elif buf_kind == "abs" and isinstance(buf_target, tuple):
        seg, off = buf_target
        return f"Ptr(${seg:X}, {off})^"
    return None


def _frame_array_element(ctx, folded: int, stride: int,
                         counter: Tuple[str, int]) -> Optional[str]:
    """Pascal text for a frame string-array element `A[i]`.

    The array declaration is keyed by its base depth in
    `frame_locals` with an `array:<folded>:<stride>:<lo>` kind
    (see _carve_frame_arrays); the index is the counter the arm
    loaded, resolved like any scalar local/global.
    """
    if counter[0] == "local":
        entry = ctx.frame_locals.get(counter[1])
        if entry is None or entry[1] not in ("byte", "shortint",
                                             "word", "integer"):
            return None
        index_text = entry[0]
    else:
        var = ctx.variables.get(counter[1])
        if var is None or var[1] not in ("byte", "shortint",
                                         "word", "integer"):
            return None
        index_text = _var_text(ctx, counter[1], var)
    for _, (name, kind) in ctx.frame_locals.items():
        if not kind.startswith("array:"):
            continue
        parts = kind.split(":")
        if len(parts) != 4:
            continue
        if int(parts[1]) == folded and int(parts[2]) == stride:
            return f"{name}[{index_text}]"
    return None


def _byte_target(ctx, offset: int) -> Optional[str]:
    """Pascal name for a byte destination: scalar cell or array member."""
    entry = ctx.variables.get(offset)
    if entry is not None and entry[1] in ("byte", "shortint"):
        return _var_text(ctx, offset, entry)
    element = _array_element(ctx.arrays, offset)
    if element is None:
        return None
    return f"{element[0]}[{element[1]}]"


def _raw_db(ins: Insn) -> str:
    if _enabled():
        return _rust.raw_db(ins)
    return _raw_db_py(ins)


def _raw_db_py(ins: Insn) -> str:
    return "db " + ", ".join(f"${byte:02X}" for byte in ins.raw)


def _asm_block(insns: Sequence[Insn], code_units: Dict[int, Tuple[str, str]],
               unit_entries: Dict[int, Dict[int, str]], system_seg: Optional[int],
               pascal_labels: Optional[Dict[int, str]] = None,
               proc_starts: Optional[FrozenSet[int]] = None,
               own_para: Optional[int] = None,
               data_syms: Optional[Dict[int, int]] = None,
               data_names: Optional[Dict[int, str]] = None
               ) -> List[_Line]:
    """One BASM statement as identity-bearing lines.

    `pascal_labels` names jump targets that live outside this run
    on native Pascal statement lines (see reconstruct_linked_unit):
    jumps render against them, while label emission stays local-only
    so no dangling or duplicate label is ever produced. Every line
    rides `stmt` so the surrounding wrapper emits the block's own
    `asm`/`end;` delimiters verbatim (see `_asm_block` in
    reconstruct); the instruction and `db` lines carry their byte
    counts, spans, and branch targets so the Error 124 statement
    metric meters them at the instruction/`db` rates (probes
    COSTASM/COSTDB) instead of the bare-statement floor.

    `proc_starts` lists this unit's located span starts: a near
    call to one of them renders as `call near ptr Pxxxx` instead
    of `db` bytes. The qualifier keeps the instruction a 3-byte
    `E8 rel16` (an unqualified call to a far-declared procedure
    assembles as a 5-byte `9A`; probe CALSP in
    `probes/py/farcall_probe.py`), and the reference keeps the
    callee through the link (probe DROP: an unreferenced unit
    procedure is dropped). A call inside this run, or to a named
    Pascal label, keeps the existing label rendering.

    An INT instruction line carries a trailing verdict: no pure
    Pascal statement emits an interrupt at its site (Intr and
    MsDos are library calls whose INT lives in Dos's own asm;
    inline is injected assembly, not a lift), so the line can
    never rise above `asm`. The verdict rides the instruction's
    own line, keeping line numbering still for the line_count
    record and $D+ tables; a verdict past 120 chars stays
    silent.
    """
    if (_enabled() and hasattr(_rust, "linked_assembler_lines")
            and type(insns) in (list, tuple) and all(type(ins) is Insn for ins in insns)
            and all(value is None or type(value) is dict for value in
                    (code_units, unit_entries, pascal_labels, data_syms, data_names))
            and (proc_starts is None or type(proc_starts) in (set, frozenset))):
        try:
            lines = _rust.linked_assembler_lines(
                insns, code_units or {}, unit_entries or {}, system_seg, pascal_labels or {},
                proc_starts or frozenset(), own_para, data_syms or {}, data_names or {},
                comments_enabled())
        except (TypeError, OverflowError):
            pass
        else:
            return [_Line(text, stmt=True, nbytes=nbytes,
                          insn=None if index is None else insns[index],
                          span=None if index is None else (insns[index].addr, insns[index].end),
                          refs=() if target is None else (target,))
                    for text, nbytes, index, target in lines]
    return _asm_block_py(insns, code_units, unit_entries, system_seg, pascal_labels,
                         proc_starts, own_para, data_syms, data_names)


def _asm_block_py(insns, code_units, unit_entries, system_seg, pascal_labels=None,
                  proc_starts=None, own_para=None, data_syms=None, data_names=None):
    if not insns:
        return []
    pascal_labels = pascal_labels or {}
    proc_starts = proc_starts or frozenset()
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
    lines: List[_Line] = [_Line("  asm", stmt=True)]

    def proc_call(ins: Insn) -> Optional[str]:
        """BASM spelling for a near call to a same-unit procedure.

        `near ptr` is required: an unqualified `call Pxxxx` to a
        procedure declared far assembles as a 5-byte `9A` far
        call, while the manual-far idiom carries a 3-byte `E8`
        (`push cs; call rel16`). Probe CALSP in
        probes/py/farcall_probe.py measures both spellings; the
        near form keeps the byte count and still references the
        callee.
        """
        if (ins.id != X86_INS_CALL or _has_pfx(ins.raw, b"\xf2")) or len(ins.raw) != 3 or ins.reloc:
            return None
        target = ins.branch_target
        if target is None or target not in proc_starts \
                or target in rendered:
            return None
        name = unit_entries.get(own_para, {}).get(
            target, f"P{target:04X}") if own_para is not None \
            else f"P{target:04X}"
        return f"call near ptr {name}"

    def rendered_line(ins: Insn) -> _Line:
        return _Line("    " + basm(ins, rendered, system_seg,
                                        code_units,
                                        unit_entries=unit_entries,
                                        data_syms=data_syms,
                                        data_names=data_names),
                     stmt=True, nbytes=len(ins.raw), insn=ins,
                     span=(ins.addr, ins.end),
                     refs=((ins.branch_target,)
                           if ins.branch_target in rendered else ()))

    for ins in insns:
        if ins.addr in labels:
            lines.append(_Line(f"    {labels[ins.addr]}:", stmt=True))
        proc = proc_call(ins)
        if proc is not None:
            lines.append(_Line(f"    {proc}", stmt=True,
                               nbytes=len(ins.raw), insn=ins,
                               span=(ins.addr, ins.end)))
            continue
        if ins.id == 0 or (ins.branch_target is not None
                                     and ins.branch_target not in rendered):
            db_line = _Line(f"    {_raw_db(ins)}", stmt=True,
                            nbytes=len(ins.raw))
            if ins.id != 0 and comments_enabled():
                # Undecodable bytes stay silent (see db_note);
                # a branch out of label range keeps its reason.
                out_reason = db_note(ins, rendered, system_seg)
                if out_reason is not None:
                    trailed = _trailing_note(db_line.text, ins.text,
                                             out_reason, 120)
                    if trailed is not None:
                        db_line = replace(db_line, text=trailed)
            lines.append(db_line)
            continue
        # A shortener jump to a resolved label renders as a
        # plain jmp - but only when the original displacement
        # never fit a byte: trial link proved TPC 7.01 emits EB
        # where the input has E9 at |disp| <= 127 (two analyzed
        # sites sit at disp +125/+126), shifting every later
        # byte. The bundle gate verifies the encoding each link.
        if ins.branch_target is not None and shortenable_jump(ins) \
                and ins.branch_target in rendered:
            disp = (ins.branch_target - ins.end) & 0xFFFF
            if disp >= 0x8000:
                disp -= 0x10000
            if abs(disp) > 127:
                lines.append(rendered_line(ins))
                continue
        db_reason = db_note(ins, rendered, system_seg)
        if db_reason is not None and ins.far_call is None:
            db_line = _Line(f"    {_raw_db(ins)}", stmt=True,
                            nbytes=len(ins.raw))
            if comments_enabled():
                trailed = _trailing_note(db_line.text, ins.text,
                                         db_reason, 120)
                if trailed is not None:
                    db_line = replace(db_line, text=trailed)
            lines.append(db_line)
            continue
        line = rendered_line(ins)
        if ins.id in (X86_INS_INT, X86_INS_INT3) and comments_enabled():
            verdict = (f"{line.text} "
                       "{ non-liftable, no pure Pascal spelling }")
            if len(verdict) <= 120:
                line = replace(line, text=verdict)
        lines.append(line)
    if end in labels:
        lines.append(_Line(f"    {labels[end]}:", stmt=True))
    lines.append(_Line("  end;", stmt=True))
    return lines


@dataclass
class _SpanCtx:
    """Everything one span's conversion needs beyond its instructions."""
    helpers: dict
    variables: Dict[int, Tuple[str, str]]
    prefix: str                      # "" on the host, "THOST." on guests
    record_text: Dict[int, bytes]    # this span's run records only
    run_order: Tuple[int, ...]        # this span's run record offsets in order
    run_ranges: Tuple[Tuple[int, int], ...]  # every inter-span run of the unit
    spans: Tuple[int, ...]  # located span starts: manual-far-call targets
    entries: Dict[int, Dict[int, str]]
    own_entries: Dict[int, Dict[int, str]]
    code_units: Dict[int, Tuple[str, str]]
    system_seg: Optional[int]
    paragraph: int
    body_start: int
    body_end: int
    sigs: Dict[int, Dict[int, "Signature"]] = field(default_factory=dict)
    arrays: Dict[int, Tuple[str, int]] = field(default_factory=dict)
    params: Dict[int, Tuple] = field(default_factory=dict)
    # span start -> recovered ParamSlot tuple: shapes render
    # `[bp+N]` through these names (see param_slot_name).
    slots: Tuple = ()
    # this span's own recovered ParamSlot tuple (empty for
    # plain spans): param-aware shapes stay dormant without it.
    frame_locals: Dict[int, Tuple[str, str]] = field(default_factory=dict)
    # depth -> (name, kind) for named frame locals (see
    # _partition_frame_locals): local-aware shapes stay
    # dormant without it.
    frame_caps: Dict[int, int] = field(default_factory=dict)
    # depth -> declared string capacity for sized frame
    # strings (see _partition_frame_locals): sized local
    # destinations convert only on capacity agreement.
    table_layouts: Dict[int, Tuple[int, int, str, Optional[int]]] = field(
        default_factory=dict)
    # data offset -> (count, stride, elem kind, capacity)
    # for carved data tables (see sweep_data_tables):
    # indexed shapes stay dormant without a layout.
    local_tables: FrozenSet[int] = frozenset()
    # table bases that name unit-local absolute aliases (see
    # sweep_absolute_tables): their text never takes the host
    # prefix.
    local_names: FrozenSet[int] = frozenset()
    # counter offsets that name unit-local absolute aliases
    # (see sweep_absolute_vars): same prefix rule as above.
    record_layouts: Dict[int, Tuple[int, int, Tuple[Tuple[int, str, Optional[int]], ...]]] = field(
        default_factory=dict)
    # data offset -> (count, stride, fields) for carved
    # record tables (see sweep_record_tables): indexed
    # field shapes stay dormant without a layout.
    pointer_layouts: Dict[int, Dict[int, Tuple[str, Optional[int]]]] = field(
        default_factory=dict)
    # data offset -> field layouts for carved pointer cells
    # (see sweep_pointer_fields): through-pointer shapes stay
    # dormant without a layout for their pointer.
    string_caps: Dict[int, int] = field(default_factory=dict)
    # data offset -> declared string capacity for carved
    # sized strings (see sweep_string_capacities): sized
    # destinations convert only on capacity agreement.
    param_temps: Dict[int, str] = field(default_factory=dict)
    # temp-base depth -> value-string parameter name for
    # compiler-copied params (see attempt_param_copy): temp
    # references render as the parameter.
    far_arity: Optional[Dict[Tuple[int, int], int]] = None
    far_funcs: Dict[Tuple[int, int], str] = field(default_factory=dict)
    data_syms: Dict[int, int] = field(default_factory=dict)
    # code offset -> data offset for relocatable data words
    # (TPU path ground truth from the unit's own relocs): BASM
    # renders these symbolically so TPC regenerates the fixup.
    # (seg, off) -> name of a recovered one-word Word function in
    # another unit (main procedures; reconstruct._unit_callee_name's
    # rule): `W := F(N) + C` and `L := L - F(N)` call it.
    # (seg, off) -> argument words of each signature-less far
    # callee's active declaration (main procedures, see
    # scan_pre_entry_spans); None in physical units, whose
    # shapes convert unchecked and the bundle gate verifies.
    cross_bytes: Dict[int, int] = field(default_factory=dict)
    # (seg << 16 | off) -> callee-popped bytes for cross-unit
    # recovered callees (see reconstruct_linked_unit): the
    # param-call row's cross-paragraph lcall arm stays dormant
    # without an entry.
    cross_slots: Dict[Tuple[int, int], Tuple] = field(
        default_factory=dict)
    # (seg, off) -> recovered ParamSlot tuple of the cross-unit
    # callee: slot kinds re-spell arguments exactly like the
    # same-paragraph row.
    cross_names: Dict[Tuple[int, int], str] = field(
        default_factory=dict)
    # (seg, off) -> unit-qualified Pascal callee name the
    # wrapper's uses resolves.
    cross_results: Dict[Tuple[int, int], str] = field(
        default_factory=dict)
    # (seg, off) -> declared cross-unit function result;
    # callee-result rows read it like the same-unit map.
    results: Dict[int, str] = field(default_factory=dict)
    # span start -> declared same-unit function result
    # ("Word"/"string"); callee-result rows stay dormant
    # without one.
    allow_for: bool = True
    # the local-counter `for` row (see attempt_for_local); the
    # caller turns it off when its frame books do not balance.
    allow_temps: bool = True
    # string-expression chain rows that make TPC allocate a
    # frame workspace (see _string_chain_levels); the caller
    # turns it off when raw asm still reserves deeper levels,
    # so the compiler's workspace cannot land where the rows
    # recorded theirs.
    funct: Optional[str] = None
    # this span's own result kind ("Word"/"Boolean"/... or
    # None), computed by convert_span before the shapes run:
    # result-slot rows stay dormant without one.
    frame_ws: List[int] = field(default_factory=lambda: [0])
    chain_temps: List[Tuple[int, int]] = field(default_factory=list)
    # string-expression workspace levels the committed rows
    # need (see _string_chain_levels): TPC allocates one
    # 0x100-byte temp per level below the declared frame, so
    # the declared area shrinks by that many levels.
    sub_sp: int = 0
    # the span's own frame size (`sub sp, N` immediate): the
    # threaded-append row lands its operand temp relative to
    # it (probe C1 in probes/py/concatchain_probe.py).
    vrelax: List[bool] = field(default_factory=list)
    # var-string relaxation uses (see _param_arg_text): a
    # sized actual passed to an open `var string` slot only
    # compiles under `{$V-}` (probe varstrrelax_probe.py),
    # so the file emitter carries the directive when any
    # conversion recorded one.
    vsink: List[Tuple] = field(default_factory=list)
    # var-parameter kind votes: `("var", offset, kind)` from
    # _param_arg_text (a global passed to a `var` slot of a
    # mismatching scalar kind votes its offset to the slot's
    # kind - probe varsign_probe.py: TPC enforces exact type
    # identity, so the call site proves the cell's kind)
    # and `("slot", seg, target, slot_off, kind, var_off)`
    # from the direct call rows (the flippable direction:
    # an Integer actual against a default-Word slot votes
    # the slot). The bundle re-carves on firing votes and
    # renders once more.
    i_minus: List[bool] = field(default_factory=list)
    # unchecked file statements recorded (see attempt_open):
    # a unit whose conversions recorded any regenerates
    # their unchecked cores under a header `{$I-}` when no
    # checked I/O exists anywhere in it (see unit_checked);
    # mixed units wrap each unchecked statement instead
    # (ambient `{$I+}` regenerates the checked ones).
    io_bare: bool = False
    # caller switch: the unit carries no io_check call, so
    # unchecked file rows render bare under the header
    # directive instead of wrapping themselves.
    rtl_safe: bool = True
    # Pascal statements naming RTL routines (Assign, Copy,
    # string operators...) rebind to the toolchain's stock
    # System at link. That is byte-safe only when the
    # program's own System segment demotes to that stock
    # unit; a pinned verbatim System keeps its own helper
    # offsets, so helper-fingerprint
    # conversions must stay BASM there. The project drive
    # sets this from the demotion outcome.
    declined_calls: Dict[int, int] = field(default_factory=dict)
    # near-call address -> reloc target for relocs the forge
    # declined (target past the near range keeps its on-disk
    # zero displacement): the near-call row rescues these
    # under its span-start rule. Empty outside the TPU path,
    # where no reloc ground truth survives the link.
    expr_names_memo: Optional[Dict[int, Tuple[str, str]]] = None
    # (off -> (text, kind)) names for the expression rows,
    # precomputed once per unit (see make_span_ctx): the
    # content derives from unit-invariant inputs only, so
    # all spans of one unit share it. None builds per span
    # as before (main-file path, tests).
    span_set_memo: Optional[Set[int]] = None
    ret_of_memo: Optional[Dict[int, int]] = None
    # Lazily built caller-row maps (see _call_fed_leaf):
    # per-span memo of unit-invariant inputs, so helpers
    # probing every position do not rebuild them per call.

    def own_name(self, target: int) -> str:
        """Declared name of a same-unit span start.

        Link-unique entry renames (project._entry_renames)
        suffix colliding P-names per unit; the declaration
        and every same-unit call must spell the renamed
        form, or the call resolves to another unit's
        same-offset entry. Unrenamed/private spans keep
        the plain P-name the emitter declares.
        """
        return self.entries.get(self.paragraph, {}).get(
            target, f"P{target:04X}")


@dataclass
class _SpanShapes:
    """Converted statements of one span body, keyed by start address.

    `elses` maps a flipped guard's address to its else block
    (else_start, join, tail_start): the flip body ends with a
    then-tail jump over a straight-line single statement, so
    the single reads as the else - see else_tail_ok.
    """
    flats: Dict[int, Tuple[int, List[str]]] = field(default_factory=dict)
    conds: Dict[int, Tuple[int, str, int]] = field(default_factory=dict)
    elses: Dict[int, Tuple[int, int, int]] = field(default_factory=dict)
    ors: Dict[int, Tuple[int, int, List[str]]] = field(default_factory=dict)
    repeats: Dict[int, Tuple[int, int, str]] = field(default_factory=dict)
    gotos: Dict[int, Tuple[int, str, int]] = field(default_factory=dict)
    # local-counter `for` loops with a temp limit (see
    # attempt_for_local): head start -> (body start, tail start,
    # end, header text, counter depth, signed, limit depth)
    fors: Dict[int, Tuple[int, int, int, str, int, bool, int]] = field(
        default_factory=dict)
    # `case` dispatches (see attempt_case): selector start ->
    # (first test addr, end, header, arms, else addr or None);
    # each arm is (test addr, body addr, body end, exit jmp
    # addr or None, label text). Bodies convert through the
    # regular rows; tests and exit jmps are the shape's own.
    cases: Dict[int, Tuple[int, int, str,
                           Tuple[Tuple[int, int, int,
                                       Optional[int], str], ...],
                           Optional[int]]] = field(
        default_factory=dict)
    eof_targets: Set[int] = field(default_factory=set)
    # instruction positions a row dropped without emitting a
    # statement (the compiler's own value-string copy
    # prologue, see attempt_param_copy): the emitter skips
    # them so TPC regenerates them from the declaration.
    dropped: Set[int] = field(default_factory=set)
    order: List[int] = field(default_factory=list)
    # dead statements pooling the span's whole literal run ahead of
    # its statements, in run order (see _run_pool_lines); empty when
    # the live statements already name the run in order
    pool: List[str] = field(default_factory=list)
    crossed: Set[Tuple[int, int]] = field(default_factory=set)
    # (seg, off) callees the cross-unit param-call row committed:
    # the bundle layer spells their externals with the recovered
    # params exactly when this unit's statements compile (see
    # _extra_decl).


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


# Source lines in emitted units may run to TPC's own 127-column
# limit (probe LL in probes/py/linelen_probe.py: 127 compiles,
# 128 is Error 11). Data `db` lines keep the codebase's 120.
_STATEMENT_CAP = 127


def _fold_call(opener: str, items: List[str], closer: str = ");",
               trail: str = ",", limit: int = 100,
               single_cap: int = _STATEMENT_CAP) -> List[str]:
    """One call-like statement as source lines, folding past the cap.

    A single line stands while it fits the single cap (existing
    output is byte- and text-stable); longer lists fold after the
    trailing separator with indented continuations. Folding is
    byte-transparent (probes FLD in probes/py/fold_probe.py and the
    OR arm of probes/py/bool_probe.py), and every emitted line stays
    under the cap, so over-long single items still fail the caller.
    Callers whose listing wraps below TPC's limit pass a lower
    single cap (the reindent pass only ever adds indentation).
    """
    single = opener + (trail + " ").join(items) + closer
    if len(single) <= single_cap:
        return [single]
    lines: List[str] = []
    current = opener
    for pos, item in enumerate(items):
        tail = closer if pos == len(items) - 1 else trail
        piece = item + tail
        if current == opener:
            current += piece
        elif len(current) + 1 + len(piece) > limit:
            lines.append(current)
            current = "    " + piece
        else:
            current += " " + piece
    lines.append(current)
    return lines


def _record_name(ctx: "_SpanCtx", base: int) -> Optional[str]:
    """Pascal name of a carved record array, with its prefix applied.

    A unit's variable table names the array itself (`record` kind).
    The main's name map instead spells the first element's field at
    the array base (see reconstruct), so the field name's stem still
    names the declared array.
    """
    var = ctx.variables.get(base)
    if var is not None and var[1] == "record":
        return f"{ctx.prefix}{var[0]}"
    if var is not None:
        head = var[0].split("[", 1)[0]
        if head.endswith(f"G{base:04X}"):
            return head
    return None


def _record_field_at(ctx: _SpanCtx, addr: int
                     ) -> Optional[Tuple[str, str, Optional[int]]]:
    """(field text, kind, capacity) for a direct record-field address.

    The carved host declares the record table from its actual
    base; a direct field access therefore names element zero
    or its address-derived element. Folded scaled accesses go
    through _table_source_text instead.
    """
    for rec_base, layout in ctx.record_layouts.items():
        count, stride, fields = layout
        name = _record_name(ctx, rec_base)
        if name is None or not stride:
            continue
        rel = addr - rec_base
        if not 0 <= rel < count * stride:
            continue
        index, off = divmod(rel, stride)
        index += _layout_lo(layout)
        for field_off, kind, capacity in fields:
            if field_off != off:
                continue
            text = f"{name}[{index}].F{off:04X}"
            return text, kind, capacity
    return None


def _table_source_text(ctx: _SpanCtx, part: Tuple,
                       capacity: Optional[int] = None) -> Optional[str]:
    """Pascal text for one scaled string-table or record field.

    `str_table_arm` leaves the folded base: a 1-based record
    table folds one stride out of the address, so both the
    folded field base and the actual field base map to the
    same element. Without a carved host record or table the
    source stays unresolved. `capacity` asks for a destination
    element of exactly that string capacity.
    """
    _, space, ident, adjust, factor, base = part
    if space == "local":
        entry = ctx.frame_locals.get(ident)
        if entry is None or entry[1] not in ("byte", "word", "integer"):
            return None
        counter = entry[0]
    else:
        var = ctx.variables.get(ident)
        if var is None or var[1] not in ("byte", "word", "integer"):
            return None
        counter = var[0] if ident in ctx.local_names \
            else f"{ctx.prefix}{var[0]}"
    index_text = counter
    if adjust:
        index_text = (f"{index_text} - {-adjust}" if adjust < 0
                      else f"{index_text} + {adjust}")
    for rec_base, layout in ctx.record_layouts.items():
        _, stride, fields = layout
        if stride != factor:
            continue
        name = _record_name(ctx, rec_base)
        if name is None:
            continue
        for off, kind, cap in fields:
            if kind != "string":
                continue
            if capacity is not None and cap != capacity:
                continue
            if base == rec_base + off - stride:
                # A 1-based source array folds one stride out of
                # the code address: the host declares [1..count],
                # so the folded access reads `G[I]` as written.
                if _layout_lo(layout) == 1:
                    return f"{name}[{index_text}].F{off:04X}"
                folded = f"({index_text}) - 1" \
                    if any(c in index_text for c in " +-") \
                    else f"{index_text} - 1"
                return f"{name}[{folded}].F{off:04X}"
            if base == rec_base + off and _layout_lo(layout) == 0:
                return f"{name}[{index_text}].F{off:04X}"
    layout = ctx.table_layouts.get(base)
    var = ctx.variables.get(base)
    if layout is None or layout[1] != factor or layout[2] != "string" \
            or var is None or var[1] != "table":
        return None
    if capacity is not None and layout[3] != capacity:
        return None
    name = var[0] if base in ctx.local_tables else f"{ctx.prefix}{var[0]}"
    return f"{name}[{index_text}]"


def _word_table_text(ctx: _SpanCtx, part: Tuple
                     ) -> Optional[Tuple[str, str]]:
    """(element text, elem kind) for a plain word/integer table.

    Mirrors the table half of _table_source_text for the
    file-I/O rows: the counter resolves per space (frame
    locals and globals must read Byte, value params must
    declare it), and the folded base resolves through a
    stride-2 word/integer layout with a table name. The
    row applies the signed/unsigned reading (an Integer
    element reads bare, a signed Word through
    Integer(); see the recfield renderer).
    """
    _, space, ident, adjust, factor, base = part
    if factor != 2 or adjust:
        return None
    if space == "local":
        entry = ctx.frame_locals.get(ident)
        if entry is None or entry[1] != "byte":
            return None
        counter = entry[0]
    elif space == "param":
        got_param = _value_param(ctx, ident)
        if got_param is None \
                or str(got_param[1].typename).lower() != "byte":
            return None
        counter = got_param[0]
    else:
        var = ctx.variables.get(ident)
        if var is None or var[1] != "byte":
            return None
        counter = var[0] if ident in ctx.local_names \
            else f"{ctx.prefix}{var[0]}"
    layout = ctx.table_layouts.get(base)
    var = ctx.variables.get(base)
    if layout is None or layout[1] != 2 \
            or layout[2] not in ("word", "integer") \
            or var is None or var[1] != "table":
        return None
    name = var[0] if base in ctx.local_tables else f"{ctx.prefix}{var[0]}"
    return f"{name}[{counter}]", layout[2]


def _ptr_table_field(ctx: _SpanCtx, part: Tuple
                     ) -> Optional[Tuple[str, str, Optional[int]]]:
    """(field text, kind, capacity) for a pointer table field.

    A `ptable` part carries (space, counter, adjust, stride,
    base, field); the carved host declares `G....[0..N-1]` of
    pointers, and the pointee layout comes from the individual
    pointer cells the table superseded.
    """
    if len(part) < 7:
        return None
    _, space, ident, adjust, factor, base, field = part[:7]
    if space == "local":
        entry = ctx.frame_locals.get(ident)
        if entry is None or entry[1] not in ("byte", "word", "integer"):
            return None
        counter = entry[0]
    else:
        var = ctx.variables.get(ident)
        if var is None or var[1] not in ("byte", "word", "integer"):
            return None
        counter = _var_text(ctx, ident, var)
    if adjust:
        counter = (f"{counter} - {-adjust}" if adjust < 0
                   else f"{counter} + {adjust}")
    layout = ctx.table_layouts.get(base)
    var = ctx.variables.get(base)
    if layout is None or var is None or var[1] != "table" \
            or layout[1] != factor or layout[2] != "pointer":
        return None
    count, stride = layout[0], layout[1]
    if field < 0 or field >= count * stride:
        return None
    fields = None
    for probe in range(base, base + count * stride, stride):
        got = ctx.pointer_layouts.get(probe)
        if got is not None:
            fields = got
            break
    if fields is None or field not in fields:
        return None
    kind, capacity = fields[field]
    name = var[0] if base in ctx.local_tables \
        else f"{ctx.prefix}{var[0]}"
    element = f"{name}[{counter}]"
    if field == 0 and set(fields) == {0} and kind == "string":
        return f"{element}^", kind, capacity
    return f"{element}^.F{field:04X}", kind, capacity


def _ptr_table_text(ctx: _SpanCtx, part: Tuple,
                    capacity: Optional[int] = None) -> Optional[str]:
    """Pascal string text for a pointer table field."""
    got = _ptr_table_field(ctx, part)
    if got is None:
        return None
    text, kind, cap = got
    if kind != "string":
        return None
    if capacity is not None and cap != capacity:
        return None
    return text


def _record_field_ref(ctx: _SpanCtx, counter: str, factor: int,
                      field_addr: int, width: int) -> Optional[str]:
    """`Name[idx].Fxxxx` for one scaled record field, else None.

    Shared by the Write tablefield arm and the scaled
    word-field parts (see scaled_word_field): the counter
    text is already resolved, so this only matches the
    (stride, address) against the carved record layouts,
    folded or direct, 0- or 1-based.
    """
    for rec_base, layout in ctx.record_layouts.items():
        _, stride, fields = layout
        if stride != factor:
            continue
        name = _record_name(ctx, rec_base)
        if name is None:
            continue
        lo = _layout_lo(layout)
        for off, kind, _ in fields:
            if (width == 1 and kind != "byte") \
                    or (width == 2
                        and kind not in ("word", "integer")):
                continue
            if field_addr == rec_base + off - stride:
                if lo == 1:
                    index = counter
                else:
                    index = f"({counter}) - 1" \
                        if any(c in counter for c in " +-") \
                        else f"{counter} - 1"
            elif field_addr == rec_base + off and lo == 0:
                index = counter
            else:
                continue
            return f"{name}[{index}].F{off:04X}"
    return None


def _table_field_text(ctx: _SpanCtx, group: Tuple) -> Optional[str]:
    """Pascal text for a scaled record byte/word used as Write value."""
    _, space, ident, adjust, factor, addbase, fd, width, explicit = group
    if explicit:
        return None
    if space == "local":
        entry = ctx.frame_locals.get(ident)
        if entry is None or entry[1] not in ("byte", "word", "integer"):
            return None
        counter = entry[0]
    else:
        var = ctx.variables.get(ident)
        if var is None or var[1] not in ("byte", "word", "integer"):
            return None
        counter = _var_text(ctx, ident, var)
    if adjust:
        counter = (f"{counter} - {-adjust}" if adjust < 0
                   else f"{counter} + {adjust}")
    return _record_field_ref(ctx, counter, factor,
                             fd + (addbase or 0), width)


def _counter_kind(ctx: _SpanCtx, counter: Tuple) -> Optional[str]:
    """Lowercase kind of a flat ("counter", ...) tuple, else None.

    Mirrors _ifield_counter_text's cell lookup (frame
    local, value-param slot, global); var/link/result
    slots decline, since a plain bp-relative read cannot
    feed from them.
    """
    if counter[0] != "counter":
        return None
    _, space, ident, _ = counter
    if space == "local":
        entry = (ctx.frame_locals or {}).get(ident)
        if entry is None:
            return None
        return entry[1]
    if space == "param":
        for slot in ctx.slots:
            if slot.offset == ident and not slot.is_var \
                    and not slot.is_link and not slot.is_result:
                return str(slot.typename).lower()
        return None
    var = ctx.variables.get(ident)
    if var is None:
        return None
    return var[1]


def _ifield_counter_text(ctx: _SpanCtx, counter: Tuple) -> Optional[str]:
    """Pascal text for a scaled-field counter, else None.

    A flat counter names a frame local, global, or caller
    param slot; a nested part renders its own field text
    (the 15-stride table keyed by the stride-4 table's
    field).
    """
    if counter[0] == "counter":
        _, space, ident, adjust = counter
        if space == "local":
            entry = ctx.frame_locals.get(ident)
            if entry is None \
                    or entry[1] not in ("byte", "word", "integer"):
                return None
            text = entry[0]
        elif space == "param":
            text = None
            for index, slot in enumerate(ctx.slots):
                if slot.offset == ident and str(
                        slot.typename).lower() in (
                            "byte", "word", "integer"):
                    from .reconstruct import param_slot_name
                    text = param_slot_name(index)
                    break
            if text is None:
                return None
        else:
            var = ctx.variables.get(ident)
            if var is None \
                    or var[1] not in ("byte", "word", "integer"):
                return None
            text = _var_text(ctx, ident, var)
        if adjust:
            text = (f"{text} - {-adjust}" if adjust < 0
                    else f"{text} + {adjust}")
        return text
    if counter[0] == "ifield":
        return _indexed_field_text(ctx, counter)
    return None


def _indexed_field_text(ctx: _SpanCtx, part: Tuple) -> Optional[str]:
    """Pascal text for one scaled word-field part, else None."""
    _, counter, factor, disp, width = part
    text = _ifield_counter_text(ctx, counter)
    if text is None:
        return None
    return _record_field_ref(ctx, text, factor, disp, width)


def _ifield_kind(ctx: _SpanCtx, part: Tuple) -> Optional[str]:
    """Layout kind for one scaled word-field part, else None."""
    _, _, factor, disp, width = part
    for rec_base, layout in ctx.record_layouts.items():
        _, stride, fields = layout
        if stride != factor:
            continue
        if _record_name(ctx, rec_base) is None:
            continue
        lo = _layout_lo(layout)
        for off, kind, _ in fields:
            if (width == 1 and kind != "byte") \
                    or (width == 2
                        and kind not in ("word", "integer")):
                continue
            if disp == rec_base + off - stride \
                    or (disp == rec_base + off and lo == 0):
                return kind
    return None


def _far_param_name(ctx: _SpanCtx, depth: int) -> Optional[str]:
    """Parameter name for a far `var` slot at stack depth `depth`."""
    from .reconstruct import param_slot_name
    for index, slot in enumerate(ctx.slots):
        if slot.offset == depth and slot.is_var:
            return param_slot_name(index)
    return None


def _far_string_param(ctx: _SpanCtx, depth: int,
                      var_only: bool = False) -> Optional[str]:
    """String parameter name for a far pointer slot at `depth`.

    A `les di, [bp+N]` arm names the parameter whose four-byte
    far pointer sits at that caller stack slot: any string slot
    can be read through it (a value parameter is read through
    its caller pointer when it is not copied), while a write
    destination must be a `var string` slot - TPC copies a value
    string into a frame temp before assigning to it.
    """
    from .reconstruct import param_slot_name
    for index, slot in enumerate(ctx.slots):
        if slot.offset != depth or slot.typename != "string" \
                or getattr(slot, "is_link", False) \
                or getattr(slot, "is_result", False):
            continue
        if var_only and not slot.is_var:
            continue
        return param_slot_name(index)
    return None


def _value_param(ctx: _SpanCtx, depth: int) -> Optional[Tuple[str, object]]:
    """(source name, slot) for a value parameter at `[bp+depth]`."""
    from .reconstruct import param_slot_name
    for index, slot in enumerate(ctx.slots):
        if slot.offset == depth and not slot.is_var and not slot.is_link \
                and not slot.is_result:
            # A parameter is local to the unit: the host prefix
            # names the shared data only, never a parameter.
            return param_slot_name(index), slot
    return None


def _widen_operand(raw: bytes, is_load: bool, word_load: bool = False
                   ) -> Optional[Tuple[str, int]]:
    """(scope, key) of a plain byte/word cell move, else None.

    Scope is global (absolute address), local (frame depth)
    or param (positive bp displacement); indexed, far and
    prefixed forms decline. Load expects al (A0/8A), store
    expects ax (A3/89); word_load selects ax (A1/8B) loads
    for word copies.
    """
    if is_load:
        opc = 0xA1 if word_load else 0xA0
    else:
        opc = 0xA3
    if len(raw) == 3 and raw[:1] == bytes((opc,)):
        return ("global", int.from_bytes(raw[1:3], "little"))
    if is_load:
        opc = 0x8B if word_load else 0x8A
    else:
        opc = 0x89
    if len(raw) not in (3, 4) or raw[0] != opc:
        return None
    modrm = raw[1]
    if (modrm >> 3) & 7 != 0 or modrm & 0xC7 not in (0x46, 0x86):
        return None
    if modrm & 0xC0 == 0x40:
        if len(raw) != 3:
            return None
        disp = int.from_bytes(raw[2:3], "little", signed=True)
    else:
        if len(raw) != 4:
            return None
        disp = int.from_bytes(raw[2:4], "little", signed=True)
    if disp == 0:
        return None
    if disp > 0:
        return ("param", disp)
    return ("local", -disp)


def _widen_name(ctx: _SpanCtx, parsed: Tuple[str, int],
                kinds: Tuple[str, ...]) -> Optional[str]:
    """Pascal name for a widened cell of one of `kinds` (lower)."""
    scope, key = parsed
    if scope == "global":
        entry = ctx.variables.get(key)
        if entry is None or entry[1] not in kinds:
            return None
        return _var_text(ctx, key, entry)
    if scope == "local":
        entry = ctx.frame_locals.get(key)
        if entry is None or entry[1] not in kinds:
            return None
        return entry[0]
    got = _value_param(ctx, key)
    if got is None or got[1].typename.lower() not in kinds:
        return None
    return got[0]


# System block 34 wrapper offsets relative to real_mul (probe
# probes/py/realarith_probe.py reports the same five wrappers in
# the 7.0 and 7.01 TPLs; real_add/real_sub/real_compare have no
# standalone fingerprint because their five-byte skeleton is too
# generic, so the block-relative offset names them).
_REAL_WRAPPERS = {
    -0x12: "real_add",
    -0x0C: "real_sub",
    0x00: "real_mul",
    0x06: "real_div",
    0x10: "real_compare",
    0x14: "int_to_real",
    0x18: "real_trunc",
}
_REAL_BINARY = {"real_add": "+", "real_sub": "-",
                "real_mul": "*", "real_div": "/"}


def _real_helper(ctx: _SpanCtx, ins: Insn) -> Optional[str]:
    """Name of a System block-34 wrapper call, else None."""
    if ins.id != X86_INS_LCALL or ins.far_call is None \
            or ins.far_call[0] != ctx.system_seg:
        return None
    off = ins.far_call[1]
    name = getattr(ctx.helpers.get(off), "name", None)
    if name in _REAL_WRAPPERS.values():
        return name
    mul = next((at for at, shape in ctx.helpers.items()
                if getattr(shape, "name", None) == "real_mul"), None)
    if mul is None:
        return None
    return _REAL_WRAPPERS.get(off - mul)


def _reg_load(ins: Insn) -> Optional[Tuple[int, Tuple]]:
    """(register, ref) for a 16-bit register load, else None.

    `ref` is ("mem", offset), ("frame", signed displacement), or
    ("imm", value). Only the addressing forms TPC uses for scalar
    leaves are accepted.
    """
    if ins.reloc or ins.id != X86_INS_MOV:
        return None
    raw = ins.raw
    if len(raw) == 3 and raw[0] == 0xA1:
        return (0, ("mem", int.from_bytes(raw[1:3], "little")))
    if len(raw) == 3 and 0xB8 <= raw[0] <= 0xBF:
        return (raw[0] - 0xB8,
                ("imm", int.from_bytes(raw[1:3], "little")))
    if raw[:1] == b"\x8b" and len(raw) >= 3:
        modrm = raw[1]
        reg = (modrm >> 3) & 7
        mod = modrm >> 6
        rm = modrm & 7
        if rm == 6 and mod == 0 and len(raw) == 4:
            return (reg, ("mem", int.from_bytes(raw[2:4], "little")))
        if rm == 6 and mod == 1 and len(raw) == 3:
            return (reg, ("frame",
                          int.from_bytes(raw[2:3], "little", signed=True)))
        if rm == 6 and mod == 2 and len(raw) == 4:
            return (reg, ("frame",
                          int.from_bytes(raw[2:4], "little", signed=True)))
    return None


def _reg_zero(ins: Insn) -> Optional[int]:
    """Register index of `xor r, r` / `sub r, r`, else None."""
    if ins.reloc or len(ins.raw) != 2 or ins.raw[0] not in (
            0x29, 0x2B, 0x31, 0x33):
        return None
    modrm = ins.raw[1]
    if modrm & 0xC0 != 0xC0:
        return None
    reg, rm = (modrm >> 3) & 7, modrm & 7
    return reg if reg == rm else None


def _real_literal(raw: bytes) -> str:
    """Pascal decimal literal for one six-byte Turbo Real value.

    The layout is the one probes/py/realarith_probe.py banks: byte
    0 is the exponent biased by 0x81, bytes 1..5 are the 39-bit
    mantissa fraction in little-endian order, and the mantissa's
    top bit is the sign. The shortest decimal that rounds back into
    this Real's interval is emitted, so TPC reads the same six
    bytes back (`0.01`, not the exact 0.010000000000005116 that the
    40-bit fraction spells).
    """
    exp = raw[0]
    mantissa = int.from_bytes(raw[1:6], "little")
    if exp == 0:
        # Turbo Real spells zero with a zero exponent byte; TPC
        # writes `xor` triples for it (probe P25 in
        # probes/py/realarith_probe.py).
        return "0.0"
    negative = bool(mantissa & (1 << 39))
    mantissa &= (1 << 39) - 1
    value = math.ldexp(1.0 + mantissa / float(1 << 39), exp - 0x81)
    if negative:
        value = -value
    target = Fraction(value)
    unit = Fraction(math.ldexp(1.0, exp - 0x81 - 39))
    best = None
    for digits in range(1, 15):
        for text in (format(value, f".{digits}f"),
                     format(value, f".{digits}g")):
            try:
                if abs(Fraction(text) - target) > unit / 2:
                    continue
            except (ValueError, ZeroDivisionError):
                continue
            if "e" in text or "E" in text:
                text = text.replace("e", "E")
            elif "." in text:
                text = text.rstrip("0")
                if text.endswith("."):
                    text += "0"
            else:
                text += ".0"
            key = ("E" in text, len(text), text)
            if best is None or key < best[0]:
                best = (key, text)
    if best is not None:
        return best[1]
    return repr(float(value)).replace("e", "E")


def _real_const(insns: Sequence[Insn], pos: int,
                regs: Tuple[int, int, int]) -> Optional[Tuple[str, int]]:
    """(literal, stop) for a Real constant loaded into `regs`."""
    words = []
    cursor = pos
    for reg in regs:
        if cursor >= len(insns):
            return None
        hit = _reg_load(insns[cursor])
        if hit is not None and hit[0] == reg and hit[1][0] == "imm":
            words.append(hit[1][1])
            cursor += 1
            continue
        if _reg_zero(insns[cursor]) == reg:
            words.append(0)
            cursor += 1
            continue
        return None
    raw = bytes([words[0] & 0xFF, (words[0] >> 8) & 0xFF,
                 words[1] & 0xFF, (words[1] >> 8) & 0xFF,
                 words[2] & 0xFF, (words[2] >> 8) & 0xFF])
    return (_real_literal(raw), cursor)


def _word_ref_entry(ctx: _SpanCtx, ref: Tuple
                    ) -> Optional[Tuple[str, str]]:
    """(Pascal name, declared kind) for a scalar word cell."""
    if ref[0] == "mem":
        entry = ctx.variables.get(ref[1])
        if entry is None:
            return None
        return (_var_text(ctx, ref[1], entry), entry[1])
    if ref[0] != "frame":
        return None
    disp = ref[1]
    if disp < 0:
        return ctx.frame_locals.get(-disp)
    got = _value_param(ctx, disp)
    if got is None:
        return None
    kind = {"Integer": "integer", "Word": "word", "Byte": "byte",
            "ShortInt": "shortint", "LongInt": "longint"}.get(
                got[1].typename)
    return None if kind is None else (got[0], kind)


def _word_ref_text(ctx: _SpanCtx, ref: Tuple,
                   kind: str) -> Optional[str]:
    """Pascal name for a scalar word leaf of the given kind, else None."""
    entry = _word_ref_entry(ctx, ref)
    if entry is None or entry[1] != kind:
        return None
    return entry[0]


def _word_signed_text(ctx: _SpanCtx, ref: Tuple,
                      kind: str) -> Optional[str]:
    """Name for a leaf widened as `kind`, casting a differing cell.

    TPC's signedness follows the *source* type: a Word cell read as
    a signed value spells `Integer(W)` (`cwd`/`cdq`), an Integer
    cell read unsigned spells `Word(I)` (`xor dx, dx`), probe RC6
    in build/tmp/reacomp6.py. Byte and ShortInt cells already carry
    their own widening.
    """
    entry = _word_ref_entry(ctx, ref)
    if entry is None:
        return None
    name, declared = entry
    if declared == kind:
        return name
    if kind == "integer" and declared in ("word",):
        return f"Integer({name})"
    if kind == "word" and declared in ("integer",):
        return f"Word({name})"
    if kind == "word" and declared == "byte":
        return name
    if kind == "byte" and declared == "byte":
        return name
    if kind == "shortint" and declared == "shortint":
        return name
    if kind == "longint" and declared == "longint":
        return name
    return None


def _byte_load(ins: Insn) -> Optional[Tuple]:
    """(ref) for `mov al, byte [..]`, else None."""
    if ins.reloc or ins.id != X86_INS_MOV:
        return None
    raw = ins.raw
    if len(raw) == 3 and raw[0] == 0xA0:
        return ("mem", int.from_bytes(raw[1:3], "little"))
    if raw[:1] == b"\x8a" and len(raw) >= 3:
        modrm = raw[1]
        reg = (modrm >> 3) & 7
        mod = modrm >> 6
        rm = modrm & 7
        if reg != 0:
            return None
        if rm == 6 and mod == 0 and len(raw) == 4:
            return ("mem", int.from_bytes(raw[2:4], "little"))
        if rm == 6 and mod == 1 and len(raw) == 3:
            return ("frame",
                    int.from_bytes(raw[2:3], "little", signed=True))
        if rm == 6 and mod == 2 and len(raw) == 4:
            return ("frame",
                    int.from_bytes(raw[2:4], "little", signed=True))
    return None


def _ctx_span_set(ctx: _SpanCtx) -> Set[int]:
    """This span's located-span set, memoized on the ctx.

    Contents derive from unit-invariant inputs, so all
    probes of one span share one build instead of
    rebuilding per call (see _call_fed_leaf).
    """
    got = ctx.span_set_memo
    if got is None:
        got = set(ctx.spans)
        ctx.span_set_memo = got
    return got


def _ctx_ret_of(ctx: _SpanCtx) -> Dict[int, int]:
    """This span's callee argwords map, memoized on the ctx.

    Same memo rule as _ctx_span_set (see _call_fed_leaf).
    """
    got = ctx.ret_of_memo
    if got is None:
        got = {t: sum(s.size for s in slots if not s.is_result)
               for t, slots in ctx.params.items()}
        ctx.ret_of_memo = got
    return got


def _call_fed_leaf(ctx: _SpanCtx, insns: Sequence[Insn],
                   pos: int) -> Optional[Tuple[str, str, int]]:
    """(text, kind, stop) for a call result widened into dx:ax.

    A Word/Integer function call whose result widens for a
    conversion or a long combine (probe T465 in
    probes/py/idxscale_probe.py): pushed args, the call,
    then `xor dx, dx` (Word) or `cwd` (Integer). Near,
    same-segment far, and cross-unit callees share the
    shape. Owned string literals among the args decline
    (their emission order belongs to the row); procedures
    and other result types decline too.
    """
    first = insns[pos]
    if not (first.id == X86_INS_PUSH or (first.id == X86_INS_CALL and not _has_pfx(first.raw, b"\xf2")) or first.id == X86_INS_LCALL or first.id == X86_INS_MOV or first.id == X86_INS_LEA or first.id == X86_INS_LES or first.id == X86_INS_LDS or (first.id == X86_INS_XOR and not _has_pfx(first.raw, b"\xf0"))):
        return None
    span_set = _ctx_span_set(ctx)
    ret_of = _ctx_ret_of(ctx)
    seq = insns if isinstance(insns, list) else list(insns)
    try:
        hit = call_with_args(seq, pos, span_set, ret_of,
                             ctx.paragraph,
                             cross_bytes=ctx.cross_bytes)
    except Exception:
        hit = None
    if hit is None:
        return None
    target, raw_args, byte_length = hit
    stop = _walk_stop(insns, pos, byte_length)
    if stop is None or stop >= len(insns):
        return None
    if target >= 1 << 16:
        seg, off = target >> 16, target & 0xFFFF
        slots = ctx.cross_slots.get((seg, off))
        callee = ctx.cross_names.get((seg, off))
        result = ctx.cross_results.get((seg, off))
    else:
        slots = ctx.params.get(target)
        callee = ctx.own_name(target)
        result = ctx.results.get(target)
    if slots is None or callee is None \
            or result not in ("Word", "Integer"):
        return None
    declarable = [s for s in slots
                  if not s.is_link and not s.is_result]
    probe_order: List[int] = []
    items = _call_args_text(ctx, insns, declarable, raw_args,
                            probe_order)
    if items is None or probe_order:
        return None
    wide = insns[stop]
    if result == "Word" and not wide.reloc \
            and wide.raw == b"\x31\xd2":
        return (f"{callee}({', '.join(items)})", "word", stop + 1)
    if result == "Integer" and not wide.reloc \
            and wide.raw == b"\x99":
        return (f"{callee}({', '.join(items)})", "integer",
                stop + 1)
    return None


def _int_leaf_load(ctx: _SpanCtx, insns: Sequence[Insn],
                   pos: int) -> Optional[Tuple[str, str, int]]:
    """(text, kind, stop) for a scalar integer widened into dx:ax.

    Handles the four widening families probes RC6 (build/tmp/
    reacomp6.py) and realarith_probe.py bank: Integer `cdq`, Word
    `xor dx, dx`, LongInt two words, Byte `xor ah, ah` +
    `xor dx, dx`, and ShortInt `cbw` + `cdq`. A scaled record
    field widens the same way (probes T464/T465 in
    probes/py/idxscale_probe.py): a sign-extended Word field
    reads Integer(...), an Integer field reads bare, and a
    zero-extended Integer field declines (no Word()-cast site
    banked yet). A const-first field multiply (probe T465)
    reads `K * field` through `cwd`. A call-fed value
    (probe T465 in probes/py/idxscale_probe.py) reads the
    callee's Word/Integer result widened the same way; owned
    string literals among the args decline (their emission
    order belongs to the row). The returned stop is just
    past the widening; the caller adds its own call if any.
    """
    if pos >= len(insns):
        return None
    fed = _call_fed_leaf(ctx, insns, pos)
    if fed is not None:
        return fed
    try:
        mul_hit = scaled_word_mul(insns, pos)
    except Exception:
        mul_hit = None
    if mul_hit is not None:
        part, mult, used = mul_hit
        text = _indexed_field_text(ctx, part)
        kind = _ifield_kind(ctx, part)
        after = pos + used
        if text is not None and kind == "integer" \
                and after < len(insns):
            wide = insns[after]
            if not wide.reloc and wide.raw == b"\x99":
                return (f"{mult} * {text}", "integer", after + 1)
    try:
        scaled = scaled_word_field(insns, pos)
    except Exception:
        scaled = None
    if scaled is not None:
        part, used = scaled
        text = _indexed_field_text(ctx, part)
        kind = _ifield_kind(ctx, part)
        if text is not None and kind is not None:
            width = part[4]
            after = pos + used
            if width == 2 and after < len(insns):
                wide = insns[after]
                if not wide.reloc and wide.raw == b"\x99" \
                        and kind == "integer":
                    return (text, "integer", after + 1)
                if not wide.reloc and wide.raw == b"\x99":
                    return (f"Integer({text})", "integer", after + 1)
                if not wide.reloc and wide.raw == b"\x31\xd2" \
                        and kind == "word":
                    return (text, "word", after + 1)
            elif width == 1 and after + 1 < len(insns):
                zero, widen = insns[after:after + 2]
                if not zero.reloc and zero.raw == b"\x30\xe4" \
                        and not widen.reloc \
                        and widen.raw == b"\x31\xd2" \
                        and kind == "byte":
                    return (text, "byte", after + 2)
    load = _reg_load(insns[pos])
    if load is not None and load[0] == 0 and load[1][0] != "imm":
        ref = load[1]
        cur = pos + 1
        if cur >= len(insns):
            return None
        if insns[cur].raw == b"\x99":
            text = _word_signed_text(ctx, ref, "integer")
            return None if text is None else (text, "integer", cur + 1)
        if _reg_zero(insns[cur]) == 2:
            text = _word_signed_text(ctx, ref, "word")
            return None if text is None else (text, "word", cur + 1)

        high = _reg_load(insns[cur])
        if high is not None and high[0] == 2 and high[1][0] == ref[0] \
                and high[1][1] == ref[1] + 2:
            text = _word_signed_text(ctx, ref, "longint")
            return None if text is None else (text, "longint", cur + 1)
        return None
    ref = _byte_load(insns[pos])
    if ref is None:
        return None
    cur = pos + 1
    if cur >= len(insns):
        return None
    if insns[cur].raw == b"\x30\xe4":
        cur += 1
        if cur < len(insns) and _reg_zero(insns[cur]) == 2:
            text = _word_signed_text(ctx, ref, "byte")
            return None if text is None else (text, "byte", cur + 1)
        return None
    if insns[cur].raw == b"\x98" and cur + 1 < len(insns) \
            and insns[cur + 1].raw == b"\x99":
        text = _word_signed_text(ctx, ref, "shortint")
        return None if text is None else (text, "shortint", cur + 2)
    return None


def _real_int_leaf(ctx: _SpanCtx, insns: Sequence[Insn],
                   pos: int) -> Optional[Tuple[str, int]]:
    """(text, stop) for an Integer/Word/LongInt promoted to Real."""
    got = _int_leaf_load(ctx, insns, pos)
    if got is None:
        return None
    text, _, stop = got
    if stop >= len(insns) \
            or _real_helper(ctx, insns[stop]) != "int_to_real":
        return None
    return (text, stop + 1)


def _leaf_prec(text: str) -> int:
    """Precedence of an integer leaf's text: 1 past a `*`/`/` arm.

    Integer leaves spell atoms or one `K * X` multiply; only a
    top-level `*` (or `/`) lifts the precedence, so a complex
    right side like `20 * X` parenthesizes under `/` while
    bracketed index math (`G[i - 200]`) stays atomic.
    """
    depth = 0
    for char in text:
        if char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
        elif depth == 0 and char in "*/":
            return 1
    return 0


def _fed_numer_text(ctx, limit, is_var, addend):
    """`Random(N)[ + C]` numerator text fed to Real (probes F1..F3/Q01).

    An immediate limit spells numerically, a variable limit names
    a global word; anything else declines.
    """
    if is_var:
        entry = ctx.variables.get(limit)
        if entry is None or entry[1] not in ("word", "integer"):
            return None
        base = f"Random({ctx.prefix}{entry[0]})"
    else:
        base = f"Random({limit})"
    if addend:
        base += f" + {addend}"
    return base


def _long_leaf(ctx: _SpanCtx, insns: Sequence[Insn], pos: int
               ) -> Optional[Tuple[str, str, int]]:
    """(text, kind, stop) for a 32-bit integer leaf in dx:ax.

    TPC widens a 16-bit leaf with `cdq` (Integer) or `xor dx, dx`
    (Word/Byte), loads a LongInt as two words, and reaches a far
    var parameter through `les di, [bp+N]` plus es-relative loads
    (probes RC4/RC5 in build/tmp/reacomp4.py and reacomp5.py).
    """
    if pos >= len(insns):
        return None
    ins = insns[pos]
    raw = ins.raw
    # A far var parameter: les di, [bp+N].
    if raw[:2] == b"\xc4\x7e" and len(raw) == 3:
        disp = int.from_bytes(raw[2:3], "little", signed=True)
        if pos + 1 >= len(insns) or insns[pos + 1].raw != b"\x26\x8b\x05":
            return None
        name = _far_param_name(ctx, disp)
        if name is None:
            return None
        kind = next((slot.typename for slot in ctx.slots
                     if slot.offset == disp and slot.is_var), None)
        if kind == "LongInt" and pos + 2 < len(insns) \
                and insns[pos + 2].raw == b"\x26\x8b\x55\x02":
            return (name, "longint", pos + 3)
        if kind == "Word" and pos + 2 < len(insns) \
                and _reg_zero(insns[pos + 2]) == 2:
            return (name, "word", pos + 3)
        if kind == "Integer" and pos + 2 < len(insns) \
                and insns[pos + 2].raw == b"\x99":
            return (name, "integer", pos + 3)
        return None
    return _int_leaf_load(ctx, insns, pos)


def _real_reg_leaf(ctx: _SpanCtx, insns: Sequence[Insn], pos: int,
                   regs: Tuple[int, int, int]) -> Optional[Tuple[str, int]]:
    """(text, stop) for a six-byte Real parameter loaded into `regs`."""
    loads = []
    cursor = pos
    for reg in regs:
        if cursor >= len(insns):
            return None
        hit = _reg_load(insns[cursor])
        if hit is None or hit[0] != reg or hit[1][0] == "imm":
            return None
        loads.append(hit[1])
        cursor += 1
    ref = loads[0]
    for step, other in enumerate(loads[1:], 1):
        if other[0] != ref[0] or other[1] != ref[1] + 2 * step:
            return None
    if ref[0] == "frame" and ref[1] > 0:
        got = _value_param(ctx, ref[1])
        if got is not None and got[1].typename == "Real":
            return (got[0], cursor)
    return None


def _real_second(ctx: _SpanCtx, insns: Sequence[Insn], pos: int
                 ) -> Optional[Tuple[str, int]]:
    """(text, stop) for a right-hand Real operand in cx:si:di."""
    got = _real_const(insns, pos, (1, 6, 7))
    if got is None:
        got = _real_reg_leaf(ctx, insns, pos, (1, 6, 7))
    return got


def _real_prec(ltext: str, lprec: int, op: str, rtext: str,
               rprec: int) -> Tuple[str, int]:
    """One binary Real expression, parenthesized to keep the tree.

    A right side at equal precedence always parenthesizes:
    `X + (A - B)` and `X * (A / B)` read back left-associative
    without them, which reorders floating-point evaluation and
    recompiles to different bytes (game OTCHLAN .3345).
    """
    prec = 1 if op in "*/" else 2
    if lprec and lprec > prec:
        ltext = f"({ltext})"
    if rprec and rprec >= prec:
        rtext = f"({rtext})"
    return (f"{ltext} {op} {rtext}", prec)


def _real_parses(ctx: _SpanCtx, insns: Sequence[Insn], pos: int,
                 depth: int = 0,
                 memo: Optional[Dict[int, List[Tuple]]] = None
                 ) -> List[Tuple[str, int, int]]:
    """Every (text, stop, precedence) parse of a Real expression at `pos`.

    TPC's Real codegen is a two-register stack: the accumulator is
    dx:bx:ax and the second operand cx:si:di. A right operand that
    is a leaf loads straight into cx:si:di after the left side; a
    complex right side is evaluated first and pushed, then the
    left side follows into the accumulator and the right
    reappears through the pops. A commutative operator may instead
    evaluate the complex side first and load the simple left side
    into cx:si:di. A truncated subexpression converts back with
    `call trunc ; call int_to_real` and reads `Trunc(...)`. The
    parser mirrors exactly those shapes to a fixpoint, so a parse
    only exists when the bytes spell it (probe
    probes/py/realarith_probe.py).
    """
    if memo is None:
        memo = {}
    if depth > 8 or pos >= len(insns):
        return []
    if pos in memo:
        return memo[pos]
    memo[pos] = []
    cands: List[Tuple[str, int, int]] = []
    leaf = _real_int_leaf(ctx, insns, pos)
    if leaf is not None:
        cands.append((leaf[0], leaf[1], _leaf_prec(leaf[0])))
    # A Random-fed numerator parses at the conversion, not at
    # the call (probe RNDAR Q01): the fed head opens a word
    # call, so only the tail past its zeroing can start a Real
    # expression. A stashed-combine spill beside the zeroing
    # (game 13ED `.1B23`: `mov cx, ax ; mov bx, dx` save the
    # caller's word beside the fed `xor dx, dx`) is not part
    # of the numerator: the fed region ends at the zeroing.
    try:
        fed = random_feed_trunc(insns, pos, ctx.helpers)
    except Exception:
        fed = None
    if fed is not None:
        end = pos
        seen = 0
        while seen < fed[3]:
            seen += len(insns[end].raw)
            end += 1
        if seen == fed[3] and end < len(insns) \
                and _real_helper(ctx, insns[end]) == "int_to_real":
            text = _fed_numer_text(ctx, fed[0], fed[1], fed[2])
            if text is not None:
                # A fed addend is an outer `+ C` (probe RNDAR
                # Q01): the numerator is a +-expression, not an
                # atom, so it parenthesizes as a divisor.
                cands.append((text, end + 1,
                              2 if fed[2] else 0))
    # Parameterless Random reads straight from its helper
    # (probe T7 in probes/py/pushop_probe.py): no conversion,
    # the Real result is already in dx:bx:ax.
    raw = insns[pos]
    if raw.id == X86_INS_LCALL and raw.far_call is not None \
            and raw.far_call[0] == ctx.system_seg \
            and getattr(ctx.helpers.get(raw.far_call[1]),
                        "name", None) == "real_random":
        cands.append(("Random", pos + 1, 0))
    reg = _real_reg_leaf(ctx, insns, pos, (0, 3, 2))
    if reg is not None:
        cands.append((reg[0], reg[1], 0))
    const = _real_const(insns, pos, (0, 3, 2))
    if const is not None:
        cands.append((const[0], const[1], 0))
    out = list(cands)
    if depth < 8:
        # Operator chains accumulate leftward in the
        # accumulator (`(A / B) * C` spells div, const,
        # mul), so combos iterate to a fixpoint; a
        # truncated subexpression converts back and
        # re-enters as a `Trunc(...)` leaf. The commutative
        # twins append last in one pass after the fixpoint:
        # a twin reorders evaluation, so it can only shadow
        # the evaluation-order combo of the same span when it
        # runs inside the loop (game OTCHLAN .3345) - and
        # every twin keeps its twin-free twin, which the
        # same bytes spell without reordering, so nothing
        # load-bearing is lost.
        for _ in range(4):
            grown = len(out)
            # A simple right operand: left in the accumulator.
            for ltext, mid, lprec in list(out):
                arg = _real_second(ctx, insns, mid)
                if arg is None or arg[1] >= len(insns):
                    continue
                op = _REAL_BINARY.get(_real_helper(ctx, insns[arg[1]]))
                if op is None:
                    continue
                text, prec = _real_prec(ltext, lprec, op, arg[0], 0)
                out.append((text, arg[1] + 1, prec))
            # A complex right operand, any operator.
            for rtext, mid, rprec in list(out):
                if not _push_acc(insns, mid):
                    continue
                for ltext, mid2, lprec in _real_parses(
                        ctx, insns, mid + 3, depth + 1, memo):
                    if not _pop_arg(insns, mid2) or mid2 >= len(insns):
                        continue
                    op = _REAL_BINARY.get(
                        _real_helper(ctx, insns[mid2 + 3])) \
                        if mid2 + 3 < len(insns) else None
                    if op is None:
                        continue
                    text, prec = _real_prec(ltext, lprec, op, rtext, rprec)
                    out.append((text, mid2 + 4, prec))
            # A truncated subexpression converted back to Real.
            for ttext, mid, _ in list(out):
                if mid + 1 >= len(insns):
                    continue
                if _real_helper(ctx, insns[mid]) != "real_trunc":
                    continue
                if _real_helper(ctx, insns[mid + 1]) != "int_to_real":
                    continue
                out.append((f"Trunc({ttext})", mid + 2, 0))
            if len(out) == grown:
                break
        # A complex right with a simple left (commutative only).
        for rtext, mid, rprec in list(out):
            arg = _real_second(ctx, insns, mid)
            if arg is None or arg[1] >= len(insns):
                continue
            op = _REAL_BINARY.get(_real_helper(ctx, insns[arg[1]]))
            if op not in ("+", "*"):
                continue
            text, prec = _real_prec(arg[0], 0, op, rtext, rprec)
            out.append((text, arg[1] + 1, prec))
    seen = set()
    unique = []
    for text, stop, prec in out:
        key = (text, stop)
        if key in seen:
            continue
        seen.add(key)
        unique.append((text, stop, prec))
    memo[pos] = unique[:64]
    return memo[pos]


def _push_acc(insns: Sequence[Insn], pos: int) -> bool:
    return pos + 3 <= len(insns) \
        and insns[pos].raw == b"\x52" \
        and insns[pos + 1].raw == b"\x53" \
        and insns[pos + 2].raw == b"\x50"


def _pop_arg(insns: Sequence[Insn], pos: int) -> bool:
    return pos + 3 <= len(insns) \
        and insns[pos].raw == b"\x59" \
        and insns[pos + 1].raw == b"\x5e" \
        and insns[pos + 2].raw == b"\x5f"


# jcc after a Real compare, read as "skip the then body": the body
# runs when the negated condition holds, so the relation is the
# complement of the jump's meaning (probe probes/py/realarith_probe.py
# P14..P18: jb is >=, jae is <, jbe is >, ja is <=, jne is =, je is <>).
_REAL_SKIP_JCC = {"jb": ">=", "jae": "<", "jbe": ">", "ja": "<=",
                  "jne": "=", "je": "<>"}
_REAL_SKIP_JCC_ID = {MNEMONIC_TO_ID[k]: v
                      for k, v in _REAL_SKIP_JCC.items()}


def _real_cmp_at(ctx: _SpanCtx, insns: Sequence[Insn], pos: int
                 ) -> Optional[Tuple[str, str, str, int, int]]:
    """(left, right, relation, stop, header_stop) for a Real compare."""
    for ltext, mid, _ in _real_parses(ctx, insns, pos):
        # Both sides simple: left into the accumulator, right into
        # cx:si:di.
        arg = _real_second(ctx, insns, mid)
        if arg is not None and arg[1] < len(insns) \
                and _real_helper(ctx, insns[arg[1]]) == "real_compare":
            j = arg[1] + 1
            if j < len(insns) and (insns[j].id in _REAL_SKIP_JCC_ID and not _has_pfx(insns[j].raw, b"\xf2")):
                return (ltext, arg[0], _REAL_SKIP_JCC_ID[insns[j].id],
                        j + 1, insns[j].end)
        # Complex right: the first parse is the right operand.
        if not _push_acc(insns, mid):
            continue
        for ltext2, mid2, _ in _real_parses(ctx, insns, mid + 3):
            if not _pop_arg(insns, mid2) or mid2 + 3 >= len(insns):
                continue
            if _real_helper(ctx, insns[mid2 + 3]) != "real_compare":
                continue
            j = mid2 + 4
            if j < len(insns) and (insns[j].id in _REAL_SKIP_JCC_ID and not _has_pfx(insns[j].raw, b"\xf2")):
                return (ltext2, ltext,
                        _REAL_SKIP_JCC_ID[insns[j].id],
                        j + 1, insns[j].end)
    return None


def _char_src_text(ctx: _SpanCtx, space: str, ident: int,
                   adjust: int = 0,
                   index: Optional[int] = None) -> Optional[str]:
    # Char-operand spelling shared by the str_of_char rows
    # and the Write char group (see str_char_operand): a byte
    # inside a string reads as its 1-based element
    # (`mov al, [bp-0FFh]` over A0's temp is `A0[1]`, probe
    # CS1; a global byte inside a global string likewise,
    # e.g. OTCHLAN 00DDh inside G00DC is `G00DC[1]`;
    # indexed `mov al, [bp+di-N]` over a frame index spells
    # `S[I]`, probes CS6/CS7/CS8), any other named byte as
    # `Chr(B)` (probe CS4: a bare Byte does not convert to
    # Char).
    if space == "indexed":
        base, idepth = ident, index
        if idepth is None:
            return None
        ientry = ctx.frame_locals.get(idepth)
        if ientry is None or ientry[1] not in ("byte", "shortint",
                                               "word", "integer"):
            return None
        for b, name in ctx.param_temps.items():
            if b == base:
                return f"{name}[{ientry[0]}]"
        for b, (name, kind) in ctx.frame_locals.items():
            if kind == "string" and b == base:
                return f"{name}[{ientry[0]}]"
        return None
    if space == "local":
        best = None
        for base, name in ctx.param_temps.items():
            k = base - ident
            if 1 <= k <= 255 and (best is None or k < best[0]):
                best = (k, f"{name}[{k}]")
        for base, (name, kind) in ctx.frame_locals.items():
            if kind != "string":
                continue
            cap = ctx.frame_caps.get(base, 0xFF)
            k = base - ident
            if 1 <= k <= cap and (best is None or k < best[0]):
                best = (k, f"{name}[{k}]")
        if best is not None:
            return best[1]
        entry = ctx.frame_locals.get(ident)
        if entry is not None and entry[1] in ("byte", "shortint"):
            return f"Chr({entry[0]})"
        return None
    best = None
    for base, (name, kind) in ctx.variables.items():
        if kind != "string":
            continue
        cap = ctx.string_caps.get(base, 0xFF)
        k = ident - base
        if 1 <= k <= cap and (best is None or k < best[0]):
            best = (k, f"{ctx.prefix}{name}[{k}]")
    if best is not None:
        return best[1]
    var = ctx.variables.get(ident)
    if var is None:
        return None
    if var[1] in ("byte", "shortint"):
        return f"Chr({ctx.prefix}{var[0]})"
    return None


def _call_args_text(ctx: _SpanCtx, instructions: Sequence[Insn],
                    declarable, raw_args, order: List[int]
                    ) -> Optional[List[str]]:
    """Pascal texts for call_with_args shapes over declarable slots.

    Shared by the Write word-call arm and the call-fed
    conversion leaf (see _int_leaf_load): word slots take
    single pushes, far slots double pushes, each spelled by
    _param_arg_text.
    """
    if len(declarable) != len(raw_args):
        return None
    items = []
    for slot, (arg_kind, pushes, start) in zip(declarable,
                                               raw_args):
        if (slot.size == 2
                and (arg_kind, pushes) != ("word", 1)) \
                or (slot.size in (4, 6)
                    and (arg_kind, pushes) not in
                    (("far", 2), ("frame", 2), ("table", 2),
                     ("long", 2))):
            return None
        text = _param_arg_text(
            instructions, start, slot, ctx.variables,
            ctx.record_text, ctx.prefix, order,
            ctx.frame_locals, ctx.slots, ctx.table_layouts,
            ctx.frame_caps, ctx.string_caps,
            sink=ctx.vrelax)
        if text is None:
            return None
        items.append(text)
    return items


def _realtruncx_text(ctx: _SpanCtx, instructions: Sequence[Insn],
                     start: int, end: int) -> Optional[str]:
    """`Trunc(...)` for a write_stmt-delimited Real expression.

    The complex-Real group scan delimits the expression bytes;
    the first full-consuming `_real_parses` candidate names
    them. First wins by construction: the combo loop grows
    true-order combos before commutative twins, so a later
    twin never steals a byte-faithful parse (probe RW5 in
    probes/py/realwrite_probe.py).
    """
    if not (0 <= start < end <= len(instructions)):
        return None
    blade = instructions[start:end]
    try:
        parses = _real_parses(ctx, blade, 0)
    except Exception:
        return None
    for text, stop, _ in parses:
        if stop == len(blade):
            return f"Trunc({text})"
    return None


def _trunccall_at(ctx: _SpanCtx, instructions: Sequence[Insn], mid: int,
                  text: str, span_set: Set[int],
                  ret_of: Dict[int, int]
                  ) -> Optional[Tuple[str, int, Optional[str]]]:
    """(call text, stop, result) for `F(Trunc(text))` at `mid`.

    `mid` is the real_trunc call of a `_real_parses` candidate;
    the truncated value pushes straight into a one-word-param
    call (probe T465 in probes/py/idxscale_probe.py). Near,
    same-segment far (`push cs` plus near), and cross-unit
    (`lcall`, relocated) callees share the shape; the result
    is the callee's declared result, None for procedures.
    Shared by the callarg row (which discards the result) and
    the pushleaf row (which widens and stashes it).
    """
    if mid >= len(instructions) or _real_helper(
            ctx, instructions[mid]) != "real_trunc":
        return None
    arg = mid + 1
    if arg >= len(instructions):
        return None
    push = instructions[arg]
    if push.reloc or push.raw != b"\x50":
        return None
    call_at = arg + 1
    if call_at + 1 < len(instructions) \
            and instructions[call_at].raw == b"\x0e" \
            and not instructions[call_at].reloc \
            and (instructions[call_at + 1].id == X86_INS_CALL and not _has_pfx(instructions[call_at + 1].raw, b"\xf2")):
        call_at += 1
    if call_at >= len(instructions):
        return None
    call = instructions[call_at]
    name = None
    slots = None
    result = None
    if (call.id == X86_INS_CALL and not _has_pfx(call.raw, b"\xf2")) and call.raw[:1] == b"\xe8" \
            and len(call.raw) == 3 and not call.reloc:
        target = call.branch_target
        if target is None or target not in span_set:
            return None
        if ret_of.get(target) != 2:
            return None
        observed = ctx.entries.get(ctx.paragraph, {})
        if target not in observed \
                and target >= ctx.body_start - 3:
            return None
        slots = ctx.params.get(target)
        name = ctx.own_name(target)
        result = ctx.results.get(target)
    elif call.id == X86_INS_LCALL and len(call.raw) == 5 \
            and call.far_call is not None:
        seg, off = call.far_call
        if seg == ctx.paragraph:
            if off not in span_set or ret_of.get(off) != 2:
                return None
            observed = ctx.entries.get(ctx.paragraph, {})
            if off not in observed \
                    and off >= ctx.body_start - 3:
                return None
            slots = ctx.params.get(off)
            name = ctx.own_name(off)
            result = ctx.results.get(off)
        else:
            if ctx.cross_bytes.get(seg << 16 | off) != 2:
                return None
            if off not in ctx.entries.get(seg, {}):
                return None
            slots = ctx.cross_slots.get((seg, off))
            name = ctx.cross_names.get((seg, off))
            result = ctx.cross_results.get((seg, off))
    else:
        return None
    if slots is None or name is None:
        return None
    declarable = [s for s in slots
                  if not s.is_link and not s.is_result]
    if len(declarable) != 1 or declarable[0].size != 2:
        return None
    return (f"{name}(Trunc({text}))", call_at + 1, result)


def _render_write(ctx: _SpanCtx, file_off: int, groups: Tuple[Tuple, ...],
                  is_writeln: bool, instructions: Sequence[Insn],
                  order: List[int]) -> Optional[List[str]]:
    """Pascal text for a compositional Write/WriteLn statement."""
    from .reconstruct import _pas_string_literal

    file_name = _text_file_name(ctx, file_off)
    if file_name is None:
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
            if group[1] == "ss":
                # A frame string: a compiler-copied temp
                # renders as its parameter, a named local as
                # itself (see attempt_param_copy).
                if group[2] in ctx.param_temps:
                    args.append(ctx.param_temps[group[2]])
                    continue
                var = ctx.frame_locals.get(group[2])
                if var is None or var[1] != "string":
                    return None
                args.append(var[0])
                continue
            var = ctx.variables.get(group[2])
            if var is None or var[1] != "string":
                return None
            args.append(ctx.prefix + var[0])
        elif kind == "farstr":
            # A far-pointer table's string field (probe FARFLD
            # in probes/py/farfield_probe.py).
            text = _ptr_table_text(ctx, ("ptable",) + group[1:7])
            if text is None:
                return None
            width = group[7]
            args.append(text + (f":{width}" if width else ""))
        elif kind == "long":
            var = ctx.variables.get(group[1])
            # `cdq` promotes signed: only an Integer regenerates it
            # (a Word takes `xor dx, dx`); a LongInt pushes its
            # pair (probe W1). Widths: probe WWIDE.
            if var is None or var[1] not in ("integer", "longint"):
                return None
            width = group[2] if len(group) > 2 else 0
            args.append(ctx.prefix + var[0]
                        + (f":{width}" if width else ""))
        elif kind == "realtrunc":
            # `Trunc(<integer> / <real>)` written through the long
            # core (probe probes/py/realwrite_probe.py).
            source, operator, raw_real, width = \
                group[1], group[2], group[3], group[4]
            if source[0] in ("long", "int"):
                entry = ctx.variables.get(source[1])
                wanted = "longint" if source[0] == "long" else "integer"
                if entry is None or entry[1] != wanted:
                    return None
                source_text = _var_text(ctx, source[1], entry)
            else:
                disp = source[1]
                longint = source[0] == "framelong"
                wanted = "LongInt" if longint else "Integer"
                if disp > 0:
                    got = _value_param(ctx, disp)
                    if got is None or got[1].typename != wanted:
                        return None
                    source_text = got[0]
                else:
                    entry = ctx.frame_locals.get(-disp)
                    if entry is None \
                            or entry[1] != wanted.lower():
                        return None
                    source_text = entry[0]
            rendered = (f"Trunc({source_text} {operator} "
                        f"{_real_literal(raw_real)})")
            args.append(rendered + (f":{width}" if width else ""))
        elif kind == "realtruncx":
            # `Trunc(<real expression>)` over a delimited
            # expression (see _realtruncx_text).
            start, end, width = group[1], group[2], group[3]
            rendered = _realtruncx_text(ctx, instructions,
                                        start, end)
            if rendered is None:
                return None
            args.append(rendered + (f":{width}" if width else ""))
        elif kind == "wordlong":
            # Unsigned word widened with `xor dx, dx` (probe W9
            # in probes/py/writebare_probe.py).
            var = ctx.variables.get(group[1])
            if var is None or var[1] != "word":
                return None
            width = group[2] if len(group) > 2 else 0
            args.append(ctx.prefix + var[0]
                        + (f":{width}" if width else ""))
        elif kind == "wordlocal":
            # A Word frame local zero-extended (probe W9 in
            # probes/py/writebare_probe.py).
            entry = ctx.frame_locals.get(group[1])
            if entry is None or entry[1] != "word":
                return None
            width = group[2] if len(group) > 2 else 0
            args.append(entry[0] + (f":{width}" if width else ""))
        elif kind == "bytelong":
            # An unsigned byte widened with `xor dx, dx` (probe
            # WB in probes/py/writebare_probe.py).
            space, ident = group[1], group[2]
            if space == "local":
                entry = ctx.frame_locals.get(ident)
                if entry is None or entry[1] != "byte":
                    return None
                name = entry[0]
            else:
                entry = ctx.variables.get(ident)
                if entry is None or entry[1] != "byte":
                    return None
                name = _var_text(ctx, ident, entry)
            width = group[3] if len(group) > 3 else 0
            args.append(name + (f":{width}" if width else ""))
        elif kind == "cbw":
            # Signed byte widened (probe CBWCAST in
            # probes/py/cbwcast_probe.py), as in the main rows.
            var = ctx.variables.get(group[1])
            if var is None or var[1] not in ("byte", "shortint"):
                return None
            width = group[2] if len(group) > 2 else 0
            name = ctx.prefix + var[0]
            source = name if var[1] == "shortint" \
                else f"ShortInt({name})"
            args.append(source + (f":{width}" if width else ""))
        elif kind == "llocal":
            if len(group) > 2 and group[2]:
                return None
            entry = ctx.frame_locals.get(group[1])
            if entry is None or entry[1] != "integer":
                return None
            args.append(entry[0])
        elif kind in ("sub", "mul", "shl", "add", "add4", "shl4", "inc2",
                      "div", "div1", "lmul", "dxsub", "dxshl",
                      "randsub", "incmulsub"):
            # Computed longs: the main rows' renderer
            # (_computed_text, probes WWIDE/WWIDE2), over this
            # span's names.
            from .reconstruct import _computed_text
            rendered = _computed_text(group, {
                off: (ctx.prefix + name, kind_)
                for off, (name, kind_) in ctx.variables.items()})
            if rendered is None:
                return None
            args.append(rendered[0])
        elif kind == "wordcall":
            target, raw_args, width = group[1], group[2], group[3]
            if width:
                return None
            if target >= 1 << 16:
                seg, off = target >> 16, target & 0xFFFF
                slots = ctx.cross_slots.get((seg, off))
                callee = ctx.cross_names.get((seg, off))
                if slots is None or callee is None \
                        or ctx.cross_results.get((seg, off)) != "Word":
                    return None
            else:
                if ctx.results.get(target) != "Word":
                    return None
                slots = ctx.params.get(target)
                if slots is None:
                    return None
                callee = ctx.own_name(target)
            declarable = [s for s in slots
                          if not s.is_link and not s.is_result]
            items = _call_args_text(ctx, instructions, declarable,
                                    raw_args, order)
            if items is None:
                return None
            args.append(f"{callee}({', '.join(items)})")
        elif kind == "table":
            text = _table_source_text(ctx, group)
            if text is None:
                return None
            args.append(text)
        elif kind == "farparam":
            name = _far_param_name(ctx, group[1])
            if name is None:
                return None
            args.append(name)
        elif kind == "tablefield":
            text = _table_field_text(ctx, group)
            if text is None:
                return None
            args.append(text)
        elif kind == "recfield":
            # A scaled record-field value (probes T464/T465
            # in probes/py/idxscale_probe.py): widened like
            # a long, so a sign-extended Word field reads
            # Integer(...) (inside the multiply when one
            # rides along), an Integer field reads bare, and
            # a zero-extended Integer field declines.
            _, signed, part, mult, width = group
            text = _indexed_field_text(ctx, part)
            fkind = _ifield_kind(ctx, part)
            if text is None or fkind is None:
                return None
            if part[4] == 1:
                if signed or fkind != "byte":
                    return None
            elif signed and fkind == "word":
                text = f"Integer({text})"
            elif signed and fkind != "integer":
                return None
            elif not signed and fkind != "word":
                return None
            if mult != 1:
                text = f"{mult} * {text}"
            args.append(text + (f":{width}" if width else ""))
        elif kind == "char":
            args.append(_pas_string_literal(bytes([group[1]])))
        elif kind == "charat":
            _, space, ident, adjust = group
            if space == "indexed":
                text = _char_src_text(ctx, space, ident,
                                      index=adjust)
            else:
                text = _char_src_text(ctx, space, ident)
            if text is None:
                return None
            args.append(text)
        else:
            return None
    name = "WriteLn" if is_writeln else "Write"
    # The file rides as a leading item exactly when _file_argument
    # would name it.
    items = list(args)
    if file_off not in STANDARD_FILES:
        items.insert(0, file_name)
    if not items:
        return [f"  {name};"]
    folded = _fold_call(f"  {name}(", items)
    if any(len(line) > _STATEMENT_CAP for line in folded):
        return None
    return folded


_SCALAR_WIDTHS = {"byte": 1, "shortint": 1, "word": 2,
                  "integer": 2}
# Widths of the sign-flippable scalar cell kinds (see the
# `push ds` vote in _param_arg_text): a vote only crosses
# the sign, never the width.


def _param_arg_text(instructions: Sequence[Insn], pos: int,
                    slot, variables: Dict[int, Tuple[str, str]],
                    record_text: Dict[int, bytes], prefix: str,
                    order: List[int],
                    frame_locals: Optional[Dict[int, Tuple[str, str]]] = None,
                    own_slots: Tuple = (),
                    table_layouts: Optional[Dict[int, Tuple]] = None,
                    frame_caps: Optional[Dict[int, int]] = None,
                    string_caps: Optional[Dict[int, int]] = None,
                    sink: Optional[List[bool]] = None,
                    vsink: Optional[List[Tuple]] = None,
                    param_temps: Optional[Dict[int, str]] = None
                    ) -> Optional[str]:
    """Pascal text for one call_with_args argument, else None.

    Word slots spell immediates, named globals, pushed
    memory words, and caller frame words (`push word
    [bp+N]` names a caller parameter through its slot,
    `[bp-N]` a word/integer/byte local - probe A1 in
    probes/py/wordarg_probe.py); a low-byte cell load
    (`mov al, byte ptr [...]`) spells a Byte slot only,
    casting word/integer cells down (probes PCA1/PCA1B/
    PCA1C in probes/py/piececall_probe.py); far slots spell global
    string/text pointers, owned string literals (noted
    into `order` like every other literal use), and caller
    frame locals: a `lea` destination through `push ss`
    names a frame-local string (see the caller-locals
    model - capacities never matter for an address, only
    the kind), or its value-string parameter when the
    depth is a recognized parameter temp (see
    attempt_param_copy), and a scaled string-table element names
    through its carved table layout (see str_table_arm).
    Other caller-frame values (computed addresses) and
    reals decline - the call site stays BASM.
    A sized actual for an open `var string` slot names
    too, but only compiles under `{$V-}` (probe
    varstrrelax_probe.py V1/V3; VS1 rejects it under V+):
    `sink`, when given, records the relaxation for the
    file emitter, and without one the site stays BASM.
    `vsink`, when given, records a kind vote on a `var`
    slot's scalar sign mismatch (see the `push ds` branch):
    the call site proves the cell's kind (probe
    varsign_probe.py), so the bundle re-carves and retries.
    Only the direct call rows collect votes into a
    provisional they commit when every failure voted (see
    attempt_param_call); embedded calls stay out, since
    their rows' other failure modes would cast doomed
    votes a flip cannot land.
    """
    from .reconstruct import _pas_string_literal, param_slot_name

    if slot.size == 2:
        setup = instructions[pos]
        if setup.id == X86_INS_PUSH:
            if setup.raw[:2] == b"\xff\x36" \
                    and len(setup.raw) == 4:
                entry = variables.get(int.from_bytes(setup.raw[2:4],
                                                      "little"))
                if entry is None or entry[1] not in (
                        "word", "integer", "byte"):
                    return None
                return f"{prefix}{entry[0]}"
            if len(setup.raw) not in (3, 4) \
                    or setup.raw[:1] != b"\xff" \
                    or (setup.raw[1] >> 3) & 7 != 6 \
                    or setup.raw[1] & 0xC7 not in (0x46, 0x86) \
                    or not (len(setup.raw) == 4
                            or (setup.raw[1] & 0xC0) == 0x40):
                return None
            size = 3 if (setup.raw[1] & 0xC0) == 0x40 else 4
            if len(setup.raw) != size:
                return None
            disp = int.from_bytes(setup.raw[2:size], "little",
                                  signed=True)
            if disp >= 0:
                slot_no = next(
                    (n for n, own in enumerate(own_slots)
                     if own.offset == disp and own.size == 2),
                    None)
                if slot_no is None:
                    return None
                return param_slot_name(slot_no)
            entry = (frame_locals or {}).get(-disp)
            if entry is None or entry[1] not in (
                    "word", "integer", "byte"):
                return None
            return entry[0]
        if setup.id != X86_INS_MOV or pos + 1 >= len(instructions):
            return None
        vec = re.match(r"^mov (al|bl|cl|dl), byte ptr "
                       r"(\[0x[0-9a-f]+\]|\[bp ([-+]) (0x[0-9a-f]+)\])$",
                       setup.text)
        if vec is not None:
            # A low-byte cell load feeds a Byte slot its low
            # byte (probes PCA1/PCA1B/PCA1C in
            # probes/py/piececall_probe.py pin `mov al,
            # [cell]; push ax` with no AH cleaning); any other
            # slot would read the garbage high byte, so only
            # Byte spells, casting wide cells down.
            if slot.typename != "Byte":
                return None
            if vec.group(3) is None:
                entry = variables.get(int(vec.group(2)[1:-1], 16))
                if entry is None:
                    return None
                name = f"{prefix}{entry[0]}"
            else:
                disp = int(vec.group(4), 16)
                if vec.group(3) == "-":
                    disp = -disp
                if disp >= 0:
                    return None
                entry = (frame_locals or {}).get(-disp)
                if entry is None:
                    return None
                name = entry[0]
            if entry[1] == "byte":
                return name
            if entry[1] in ("word", "integer"):
                return f"Byte({name})"
            return None
        match = re.match(r"^mov (ax|bx|cx|dx|si|di|al|bl|cl|dl|ah|bh|"
                         r"ch|dh), (0x[0-9a-f]+|\d+|\[0x[0-9a-f]+\])$",
                         setup.text)
        if match is None:
            return None
        src = match.group(2)
        if src.startswith("["):
            entry = variables.get(int(src[1:-1], 16))
            if entry is None or entry[1] not in ("word", "integer",
                                                 "byte"):
                return None
            return f"{prefix}{entry[0]}"
        value = int(src, 16) if src[:2] == "0x" else int(src)
        if slot.typename == "Boolean" and value in (0, 1):
            # Callers push 0/1 for FALSE/TRUE (TPC has no
            # Boolean literal setup); spelling the value
            # numerically would not compile against a
            # Boolean parameter.
            return "True" if value else "False"
        return str(value)
    if slot.size == 4:
        if slot.typename == "LongInt":
            if pos + 3 >= len(instructions):
                return None
            setup, ext, hi, lo = instructions[pos:pos + 4]
            if ext.raw != b"\x99" or hi.raw != b"\x52" \
                    or lo.raw != b"\x50":
                return None
            match = re.match(
                r"^mov ax, (?:word ptr )?"
                r"(0x[0-9a-f]+|\d+|\[0x[0-9a-f]+\])$",
                setup.text)
            if match is None:
                return None
            src = match.group(1)
            if src.startswith("["):
                entry = variables.get(int(src[1:-1], 16))
                if entry is None or entry[1] != "integer":
                    return None
                return f"{prefix}{entry[0]}"
            return str(int(src, 16) if src[:2] == "0x" else int(src))
        if slot.typename == "string":
            # A scaled frame string-array element (probe
            # framearray_probe.py) names `A[I]` like a frame
            # local, for value and `var` string slots alike.
            try:
                arm = frame_array_arm(instructions, pos)
            except Exception:
                arm = None
            if arm is not None:
                if getattr(slot, "is_var", False):
                    # `var S: string` takes an open string actual
                    # only (probe varstr_probe.py VS1); an array
                    # element always has a fixed capacity.
                    return None
                folded, stride, counter, _ = arm
                name = next((entry[0] for entry in
                             (frame_locals or {}).values()
                             if entry[1].startswith("array:")
                             and entry[1].split(":")[1:3]
                             == [str(folded), str(stride)]), None)
                if name is None:
                    return None
                if counter[0] == "local":
                    entry = (frame_locals or {}).get(counter[1])
                    if entry is None or entry[1] not in (
                            "byte", "word", "integer"):
                        return None
                    index_text = entry[0]
                else:
                    entry = variables.get(counter[1])
                    if entry is None or entry[1] not in (
                            "byte", "word", "integer"):
                        return None
                    index_text = f"{prefix}{entry[0]}"
                return f"{name}[{index_text}]"
        if not getattr(slot, "is_var", False) \
                and slot.typename == "string" and table_layouts is not None:
            table = str_table_arm(instructions, pos)
            if table is not None:
                part, _ = table
                _, space, ident, adjust, factor, base = part
                layout = table_layouts.get(base)
                entry = variables.get(base)
                if layout is None or layout[1] != factor \
                        or layout[2] != "string" \
                        or entry is None or entry[1] != "table":
                    return None
                if space == "local":
                    counter = (frame_locals or {}).get(ident)
                    if counter is None or counter[1] not in (
                            "byte", "word", "integer"):
                        return None
                    index_text = counter[0]
                else:
                    counter = variables.get(ident)
                    if counter is None or counter[1] not in (
                            "byte", "word", "integer"):
                        return None
                    index_text = f"{prefix}{counter[0]}"
                if adjust:
                    index_text = (f"{index_text} - {-adjust}"
                                  if adjust < 0
                                  else f"{index_text} + {adjust}")
                return f"{prefix}{entry[0]}[{index_text}]"
        if pos + 2 >= len(instructions):
            return None
        setup, seg, off = (instructions[pos], instructions[pos + 1],
                           instructions[pos + 2])
        match = re.match(r"^(mov|lea) (di|si|bx), (.+)$", setup.text)
        if match is None:
            return None
        _, reg, src = match.groups()
        if seg.text not in ("push ds", "push ss", "push cs", "push es") \
                or off.text != f"push {reg}":
            return None
        if setup.id == X86_INS_LEA or seg.text == "push ss":
            # A caller frame local names through frame_locals
            # (string kind only - the address carries no
            # capacity); anything else stays BASM.
            if setup.id != X86_INS_LEA or seg.text != "push ss" \
                    or off.text != f"push {reg}" or setup.reloc \
                    or len(setup.raw) not in (3, 4) \
                    or setup.raw[:1] != b"\x8d" \
                    or setup.raw[1] & 0xC7 not in (0x46, 0x86) \
                    or (setup.raw[1] >> 3) & 7 != {"bx": 3, "si": 6,
                                                   "di": 7}[reg]:
                return None
            disp = setup.raw[2:] if len(setup.raw) == 4 \
                else bytes([setup.raw[2]])
            depth = -int.from_bytes(disp, "little", signed=True)
            if depth <= 0:
                return None
            want = {"Byte": "byte", "Boolean": "byte",
                    "Word": "word", "Integer": "integer",
                    "Text": "text", "string": "string",
                    "Pointer": "pointer"}
            entry = (frame_locals or {}).get(depth)
            if entry is None:
                temp = (param_temps or {}).get(depth)
                if temp is None:
                    return None
                entry = (temp, "string")
            if getattr(slot, "is_var", False):
                if entry[1] != want.get(slot.typename):
                    return None
                if slot.typename == "string" \
                        and (frame_caps or {}).get(depth, 0xFF) != 0xFF:
                    # A sized local is a distinct type: it names,
                    # but only `{$V-}` compiles it (probe
                    # varstrrelax_probe.py; VS1 rejects it under
                    # V+), so the relaxation must be recorded.
                    if sink is None:
                        return None
                    sink.append(True)
            elif slot.typename != "Pointer" \
                    and (entry[1] != "string"
                         or slot.typename != "string"):
                return None
            if slot.typename == "Pointer" \
                    and not getattr(slot, "is_var", False):
                # A value Pointer takes the address of the
                # actual (`@X`); the same arm is a string
                # binding for a string slot.
                return f"@{entry[0]}"
            return entry[0]
        addr = re.fullmatch(r"(0x[0-9a-f]+|\d+)", src)
        if addr is None:
            return None
        value = int(addr.group(1), 16) \
            if addr.group(1)[:2] == "0x" else int(addr.group(1))
        if seg.text == "push ds":
            entry = variables.get(value)
            if entry is None:
                return None
            if getattr(slot, "is_var", False):
                want = {"Byte": "byte", "Boolean": "byte",
                        "Word": "word", "Integer": "integer",
                        "Text": "text", "string": "string",
                        "Pointer": "pointer"}
                need = want.get(slot.typename)
                if entry[1] != need:
                    if vsink is not None and need in (
                            "byte", "word", "integer") \
                            and entry[1] in (
                                "byte", "shortint",
                                "word", "integer") \
                            and _SCALAR_WIDTHS[entry[1]] == \
                            _SCALAR_WIDTHS[need]:
                        # A same-width sign mismatch votes the
                        # cell to the slot's kind: TPC rejects
                        # the crossing (probe varsign_probe.py
                        # S1..S4), so the call site proves the
                        # declaration. Width crossings and
                        # structural actuals vote nothing (an
                        # impossible source stays BASM).
                        vsink.append(("var", value, need))
                    return None
                if slot.typename == "string" \
                        and (string_caps or {}).get(value) != 0xFF:
                    # Type identity: only an open string actual
                    # compiles against `var S: string` (probe
                    # varstr_probe.py VS1). An unevidenced
                    # capacity stays out rather than guessing;
                    # an evidenced sized one names under `{$V-}`
                    # (probe varstrrelax_probe.py), recorded.
                    if (string_caps or {}).get(value) is None:
                        return None
                    if sink is None:
                        return None
                    sink.append(True)
            elif slot.typename != "Pointer" \
                    and entry[1] not in ("string", "text"):
                return None
            name = f"{prefix}{entry[0]}"
            if slot.typename == "Pointer" \
                    and not getattr(slot, "is_var", False):
                return f"@{name}"
            return name
        if seg.text == "push cs":
            if getattr(slot, "is_var", False) \
                    or slot.typename != "string":
                return None
            if value not in record_text:
                return None
            if value not in order:
                order.append(value)
            return _pas_string_literal(record_text[value])
        return None
    return None


def _record_slot_vote(provisional: List[Tuple],
                      variables: Dict[int, Tuple[str, str]],
                      ckey: Tuple[int, int], slot) -> None:
    """Record a slot-vote for the just-cast var-vote, if flippable.

    `provisional[-1]` is the `("var", offset, kind)` vote
    _param_arg_text just cast; when its direction is the
    supported slot flip (an Integer actual against a
    default-Word `var` slot), the slot votes too (see
    _SpanCtx.vsink). Selection keeps exactly one side: a
    default-only actual flips, while a measured one flips
    the slot instead (see _select_kind_votes).
    """
    last = provisional[-1]
    if len(last) != 3 or last[0] != "var" or last[2] != "word":
        return
    entry = variables.get(last[1])
    if entry is None or entry[1] != "integer":
        return
    if not getattr(slot, "is_var", False) \
            or getattr(slot, "typename", None) != "Word":
        return
    provisional.append(("slot", ckey[0], ckey[1], slot.offset,
                        "Integer", last[1]))


def _word_result_idiom(instructions: Sequence[Insn]) -> bool:
    """Scalar-result exit idiom at a body end, else False.

    A body ends by reloading AX from a frame local
    (`mov ax, [bp-N]` with a negative displacement) whose
    word was stored earlier (`mov [bp-N], ax`), with any
    loop or branch between them. Probe FUNCRES in
    probes/py/funcres_probe.py: TPC materializes scalar
    function results this way (Word and Integer alike),
    while procedures end with a bare store or computation
    and never reload-after-store; a function result stores
    and reloads after its loop. The span shell
    already guarantees the standard far epilogue after the
    body (nonstandard tails keep the OMF path), and
    frame-local addressing excludes frameless spans;
    relocated instructions never do.
    """
    if len(instructions) < 2:
        return False
    load = instructions[-1]
    if load.reloc or load.id != X86_INS_MOV:
        return False
    if load.raw[:2] == b"\x8b\x46" and len(load.raw) == 3:
        disp = load.raw[2:3]
    elif load.raw[:2] == b"\x8b\x86" and len(load.raw) == 4:
        disp = load.raw[2:4]
    else:
        return False
    # The result store may sit anywhere before the final
    # reload: a loop or branch between the assignment and
    # the exit keeps the same local (a result stores, runs
    # its loop, then reloads). A
    # procedure never ends on a bare reload of a stored
    # local (probe FUNCRES PR ends on a global store).
    for ins in instructions[:-1]:
        if ins.reloc or ins.id != X86_INS_MOV:
            continue
        if ins.raw[:2] == b"\x89\x46" and len(ins.raw) == 3 \
                and ins.raw[2:3] == disp:
            return True
        if ins.raw[:2] == b"\x89\x86" and len(ins.raw) == 4 \
                and ins.raw[2:4] == disp:
            return True
    return False


def _bool_result_idiom(instructions: Sequence[Insn]) -> bool:
    """Boolean-result exit idiom at a body end, else False.

    The last body instruction reloads AL from a frame local
    (`mov al, [bp-N]`), and the same local is stored earlier
    in the body: only 0/1 immediates (probe FB in
    probes/py/funcres_probe.py), or a computed byte kept
    through AL (a callee's AL result stored for the exit).
    A procedure never ends on a dead reload of a stored
    local. A one-sided body (`if C then F := True;`, only
    the 1 store) is a function too: TPC lays its result
    byte above the value-string copies exactly as for the
    two-sided one (probe FRBT in
    probes/py/funcreload_probe.py).
    Relocated instructions never match.
    """
    if len(instructions) < 3:
        return False
    load = instructions[-1]
    if load.reloc or load.id != X86_INS_MOV:
        return False
    if load.raw[:2] == b"\x8a\x46" and len(load.raw) == 3:
        disp = load.raw[2:3]
    elif load.raw[:2] == b"\x8a\x86" and len(load.raw) == 4:
        disp = load.raw[2:4]
    else:
        return False
    seen = set()
    kept = False
    for ins in instructions[:-1]:
        if ins.reloc or ins.id != X86_INS_MOV:
            continue
        if ins.raw[:2] == b"\xc6\x46" and len(ins.raw) == 4 \
                and ins.raw[2:3] == disp:
            seen.add(ins.raw[3])
        elif ins.raw[:2] == b"\xc6\x86" and len(ins.raw) == 5 \
                and ins.raw[2:4] == disp:
            seen.add(ins.raw[4])
        elif ins.raw[:2] == b"\x88\x46" and len(ins.raw) == 3 \
                and ins.raw[2:3] == disp:
            kept = True
        elif ins.raw[:2] == b"\x88\x86" and len(ins.raw) == 4 \
                and ins.raw[2:4] == disp:
            kept = True
    return kept or (bool(seen) and seen <= {0, 1})


def _result_decl_text(slots: Tuple, instructions: Sequence[Insn]
                      ) -> Optional[str]:
    """Return-type suffix for function callees, else None.

    A hidden string-result slot declares its procedure as
    a `function` returning string (probe R1 in
    probes/py/funcresult_probe.py); a scalar-result
    exit idiom (see _word_result_idiom, probe FUNCRES in
    probes/py/funcres_probe.py) declares
    `Word` - Word and Integer lower identically, and every
    observed idiom caller zero-extends, so an
    Integer-idiom function would need caller-cwd evidence
    none shows (the trial-link gate guards each converted
    caller, so a future misdeclaration breaks loudly,
    never silently). The 0/1 byte-reload idiom declares
    `Boolean` (see _bool_result_idiom); anything else stays
    a procedure.
    """
    for slot in slots:
        if getattr(slot, "is_result", False):
            return "string" if slot.typename == "string" else None
    if _word_result_idiom(instructions):
        return "Word"
    if _bool_result_idiom(instructions):
        return "Boolean"
    return None


def _result_temp_bytes(funct: Optional[str], slots: Tuple) -> Optional[int]:
    """Hidden result-slot bytes above the value-string temps.

    A Word result takes one word closest to bp; anything else
    without a scalar result takes none. A Boolean result
    takes one byte with no value-string temps, two bytes
    (result plus alignment pad) above open-string temps
    (which stack linearly below the prefix), and none
    above a lone string[8] temp (the result hides in the
    temp box slack). Any other Boolean plus string-temps
    shape is unprobed: None, and the caller declines the
    span. Probes R1..R5 in probes/py/restemp_probe.py.
    """
    if funct == "Word":
        return 2
    if funct != "Boolean":
        return 0
    caps = [slot.capacity for slot in slots
            if not slot.is_var and slot.typename == "string"
            and not slot.is_link and not slot.is_result]
    if not caps:
        return 1
    if all(cap is None for cap in caps):
        return 2
    if len(caps) == 1 and caps[0] == 8:
        return 0
    return None


def _soften_abort(attempt):
    """One shape row with vetoes demoted to fallthrough.

    Physical-unit BASM fallback only: a row's "abort" guards
    its Pascal spelling (an unnameable target, an over-long
    line), never the underlying bytes, so declining to BASM
    pooling is byte-exact where failing the span is not
    required. Single call - rows commit on first verdict, so
    no double-evaluation.
    """
    def attempt_soft(pos):
        got = attempt(pos)
        return "next" if got == "abort" else got
    return attempt_soft


def _chain_temps_land(ctx: "_SpanCtx", sub_sp: int) -> bool:
    """Whether TPC rebuilds the span's string-chain temps where they are.

    A chain at level 1 puts its temp at `declared + 256`, and the
    frame is `declared + 256 * ws` (probes CHAIN/COPY in
    probes/py/frm_probe.py), so a converted chain's recorded temp
    depth must be `sub_sp - 256 * (ws - 1)` (a 2-byte slack covers
    the result-slot variant). No workspace needs no check.
    """
    ws = ctx.frame_ws[0]
    return all(depth >= sub_sp - 256 * (ws - 1) - 2
               for depth, _ in ctx.chain_temps) if ws else True


def _frame_fors(shapes) -> List[Tuple]:
    """The committed `for` rows over frame-local counters.

    A global-counter loop (attempt_for_global) has no limit temp
    and no counter local, so it stays out of the frame books.
    """
    return [row for row in shapes.fors.values() if row[6] is not None]


def _run_pool_lines(ctx: _SpanCtx) -> Optional[List[str]]:
    """Dead statements pooling a span's whole literal run, else None.

    One `if False then Write('...');` per record in run order; a
    one-character record goes through a string variable (it is a
    Char in Write and pools nothing; probes/py/onechar_probe.py),
    the empty one through Write('') (probes/py/deadempty_probe.py).
    Shared with the main procedures' route (_pool_statement). None
    when a record has no spelling or repeats.
    """
    from .reconstruct import _pool_statement_lines
    string_var = next((f"{ctx.prefix}{name}" for off, (name, kind)
                       in sorted(ctx.variables.items())
                       if kind == "string" and "[" not in name), None)
    texts = [ctx.record_text.get(off) for off in ctx.run_order]
    if any(text is None for text in texts) or len(set(texts)) != len(texts):
        return None
    lines = []
    for text in texts:
        wrapped = _pool_statement_lines(text, string_var)
        if wrapped is None:
            return None
        lines.extend(wrapped)
    return lines


def _span_shapes(instructions: Sequence[Insn], ctx: _SpanCtx,
                 soft_abort: bool = False
                 ) -> Optional[_SpanShapes]:
    """Find every convertible statement of one span body, in order.

    Shapes resolve in address order with a consumed set, the same way
    the emitter consumes them, so an overlap fails the span instead
    of double-emitting. None means the span keeps the OMF path.
    With `soft_abort` (physical-unit BASM fallback only), row
    vetoes fall through to BASM pooling instead of failing the
    span: every veto guards Pascal naming, never bytes, while
    the order, stray-literal, and branch gates below still
    decide - so a vetoed shape renders verbatim where a named
    one would have guessed.
    """
    from .reconstruct import _pas_string_literal

    if not ctx.rtl_safe and ctx.helpers:
        # No RTL-naming conversion may fire (see _SpanCtx):
        # an empty fingerprint map declines every helper row
        # while slot/frame accounting elsewhere keeps the
        # full map.
        ctx = replace(ctx, helpers={})
    found = _SpanShapes()
    consumed: Set[int] = set()
    by_addr = {ins.addr: pos for pos, ins in enumerate(instructions)}
    jumpers: Dict[int, List[int]] = {}
    for ins2 in instructions:
        if ins2.branch_target is not None and (ins2.id != X86_INS_CALL or _has_pfx(ins2.raw, b"\xf2")):
            jumpers.setdefault(ins2.branch_target, []).append(ins2.addr)
    # Caller-row maps, hoisted: rebuilding per position
    # dominated profiles (ret_plus/ret_of/span_set on every
    # row attempt). Contents derive from ctx alone; the
    # memo shares one build with the helpers below.
    span_set = _ctx_span_set(ctx)
    ret_of = _ctx_ret_of(ctx)
    ret_plus = {t: ret + 4 for t, ret in ret_of.items()
                if any(s.is_result and s.typename == "string"
                       for s in ctx.params[t])}
    parses_cache: Dict[int, list] = {}

    def real_parses(pos: int):
        """_real_parses shared across rows within this scan.

        Every real/trunc row probes the same positions, and a
        parse depends only on (ctx, instructions, pos) - all
        fixed for the scan - so the first probe's result
        serves the rest. The parse tree only reads ctx (no
        sink records), and rows never mutate the lists.
        """
        hit = parses_cache.get(pos)
        if hit is None:
            hit = _real_parses(ctx, instructions, pos)
            parses_cache[pos] = hit
        return hit

    def take(pos: int, byte_length: int) -> Optional[int]:
        """End position past byte_length bytes, unconsumed, or None."""
        stop = _walk_stop(instructions, pos, byte_length)
        if stop is None or any(n in consumed for n in range(pos, stop)):
            return None
        return stop

    def commit_cond(got, pos: int,
                    cond_text: Optional[str] = None) -> Optional[int]:
        """Commit a then-block if for a recognized header.

        Shared by the numeric, byte-fed, and length headers:
        take, text through if_cond_text, the shared
        join/body/label rules, the statement cap, and the
        committed-range crossing check. Weak like each
        historical branch: None falls through to later
        shapes instead of failing the span. Returns the new
        stop on commit. `cond_text` spells the condition
        directly for parameter headers, whose `[bp+N]`
        operands no variable table names.
        """
        if got is None:
            return None
        if got[5].endswith("-over"):
            # Over-forms (a jcc-past fused with its transfer)
            # belong to the goto row: a then-if would strand
            # the transfer inside its body.
            return None
        form, a, b, is_imm, width, jcc, target, length = got
        first = instructions[pos]
        stop = take(pos, length)
        if cond_text is not None:
            cond = cond_text if stop is not None else None
        else:
            cond = if_cond_text(got, ctx.variables, ctx.prefix) \
                if stop is not None else None
        header_stop = instructions[stop - 1].end \
            if stop is not None else None
        ok = stop is not None and cond is not None
        if ok:
            scoped = check_then_body(instructions, pos, stop - pos,
                                     target, ctx.body_end, by_addr,
                                     jumpers, jumpers)
            ok = scoped is not None
        if ok:
            statement = f"  if {cond} then"
            if len(statement) > _STATEMENT_CAP:
                ok = False
        if ok:
            spans = [(addr, stop) for addr, (stop, _)
                     in found.flats.items()]
            spans += [(addr, t) for addr, (t, _, _)
                      in found.conds.items()]
            spans += [(addr, t) for addr, (_, t, _)
                      in found.ors.items()]
            spans += [(t2, s2) for _, (t2, s2, _)
                      in found.repeats.items()]
            for lo, hi in spans:
                if first.addr < lo < target < hi \
                        or lo < first.addr < hi < target:
                    ok = False
                    break
        if ok:
            consumed.update(range(pos, stop))
            found.conds[first.addr] = (target, statement, header_stop)
            return stop
        return None

    def far_then_body_ok(first_addr: int, body_start: int,
                         join: int) -> bool:
        """Straight-line far body for a guard-to-then flip, else False.

        Shared by the numeric and string goto rows: a lone
        `if C then goto` with an E9 transfer converts to a
        then-block only when the fall-through range reads as a
        body TPC would lower far - straight-line code (calls
        allowed, nothing else may jump, return, or land from
        outside the shape), a forward join past 122 (a nearer
        join recompiles transferless - probes G117/G122 vs
        G126/G131 in probes/py/gap_probe.py), and no
        committed range strictly crossing the new block
        (shared with loop_ok). Callers check the transfer
        encoding and the taken-meaning text themselves; weak
        like every if row, so failures keep today's goto.
        """
        if not body_start < join:
            return False
        if join != ctx.body_end and join not in by_addr:
            return False
        start_pos = by_addr.get(body_start)
        if start_pos is None:
            return False
        stop_pos = by_addr.get(join, len(instructions))
        for m in range(start_pos, stop_pos):
            if m >= len(instructions) \
                    or instructions[m].addr >= join:
                break
            ins = instructions[m]
            if ((ins.id == X86_INS_RET and not _has_pfx(ins.raw, b"\xf2\xf3"))
                    or (ins.id == X86_INS_RETF and not _has_pfx(ins.raw, b"\xf2"))
                    or ins.id == X86_INS_IRET):
                return False
            if ins.branch_target is not None \
                    and not ((ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")) or ins.id == X86_INS_LCALL) \
                    and not body_start <= ins.branch_target <= join \
                    and ins.branch_target != ctx.body_end \
                    and not (ins.branch_target > join
                             and ins.branch_target in by_addr):
                # Jumps must stay inside the new block, except
                # procedure-exit jumps (converted `Exit`s
                # regenerate their epilogue transfer
                # identically wherever they sit) and forward
                # escapes to real instructions (nested gotos and
                # transfers keep their own labels and targets,
                # so any breakage fails loudly at link time
                # instead of silently here).
                return False
            if ins.addr in jumpers:
                for origin in jumpers[ins.addr]:
                    if origin < first_addr or origin >= join:
                        return False
        # An or-chain rooted in the body with its head past
        # the join would strand the emitter (its body range
        # crosses ours, and `or` emission fails past its
        # target): void on any or match crossing join.
        # Observed: one string or-chain headed exactly at a
        # flipped join, whose emission dies. Other
        # shapes crossing join are unobserved; the existing
        # rows share that exposure, so only ors gate here.
        end_pos = by_addr.get(join, len(instructions))
        m = start_pos
        while m is not None and m < end_pos:
            if m >= len(instructions) \
                    or instructions[m].addr >= join:
                break
            try:
                ochain = or_chain(instructions, m, ctx.helpers)
            except Exception:
                ochain = None
            if ochain is None and (ctx.frame_locals or ctx.param_temps):
                try:
                    ochain = or_chain(instructions, m, ctx.helpers,
                                      local=True)
                except Exception:
                    pass
            if ochain is not None:
                _, ohead, otarget, _ = ochain
                if ohead > join or otarget > join:
                    return False
            try:
                nchain = num_or_chain(instructions, m)
            except Exception:
                nchain = None
            if nchain is not None:
                _, obody, ojoin, _ = nchain
                if obody > join or ojoin > join:
                    return False
            m += 1
        spans = [(addr, stop) for addr, (stop, _)
                 in found.flats.items()]
        spans += [(addr, t) for addr, (t, _, _)
                  in found.conds.items()]
        spans += [(addr, t) for addr, (_, t, _)
                  in found.ors.items()]
        spans += [(t2, s2) for _, (t2, s2, _)
                  in found.repeats.items()]
        for lo, hi in spans:
            if first_addr < lo < join < hi \
                    or lo < first_addr < hi < join:
                return False
        return True

    def else_tail_ok(first_addr: int, body_start: int,
                     else_start: int,
                     ) -> Optional[Tuple[int, int, int]]:
        """Then-tail plus single-statement else for a flipped guard.

        (else_start, join, tail_start) when the flip body ends
        with a jump over a straight-line single statement: the
        body then reads as a then-block and [else_start, join)
        as its else (probes NEST1-NEST4 in
        probes/py/nestfar_probe.py - a nested then-only at the
        end of a far then-block lowers its skip onto the
        then-tail, and the tail jumps over the else). The
        reading is byte- and meaning-identical to the plain
        flip (whose tail renders as a goto over a fall-through
        single), minus the goto - and minus any loop-test
        label the tail alone sustained. Anything failing keeps
        the plain flip below.
        """
        if else_start == ctx.body_end:
            return None
        tail_pos = by_addr.get(else_start)
        if tail_pos is None or tail_pos == 0:
            return None
        tail_pos -= 1
        tail = instructions[tail_pos]
        if tail.addr < body_start or (tail.id != X86_INS_JMP or _has_pfx(tail.raw, b"\xf2")) \
                or tail.reloc or tail.branch_target is None:
            return None
        join = tail.branch_target
        if join == else_start or join == ctx.body_end \
                or join not in by_addr:
            return None
        # The tail keeps its encoding (mirror rule in
        # attempt_bare_goto): short stays short only inside
        # a byte, far only past it.
        disp = join - tail.end
        if tail.raw[:1] == b"\xEB":
            if abs(disp) > 127:
                return None
        elif abs(disp) <= 127:
            return None
        if tail_pos in consumed or tail.addr in found.flats \
                or tail.addr in found.conds \
                or tail.addr in found.ors \
                or tail.addr in found.gotos \
                or tail.addr in found.repeats:
            return None
        # The else must be straight-line code nothing lands
        # inside of (TPC lowers a single statement with no
        # jumps; a landing would need a label the else cannot
        # carry) and nothing returns out of.
        epos = by_addr.get(else_start)
        jpos = by_addr.get(join, len(instructions))
        if epos is None or not epos < jpos:
            return None
        for m in range(epos, jpos):
            ins = instructions[m]
            if ((ins.id == X86_INS_RET and not _has_pfx(ins.raw, b"\xf2\xf3"))
                    or (ins.id == X86_INS_RETF and not _has_pfx(ins.raw, b"\xf2"))
                    or ins.id == X86_INS_IRET):
                return None
            if ins.branch_target is not None \
                    and not ((ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")) or ins.id == X86_INS_LCALL):
                return None
            if ins.addr != else_start and ins.addr in jumpers:
                return None
        return (else_start, join, tail.addr)

    def note_literal(offset: int) -> bool:
        if offset not in ctx.record_text:
            return False
        if offset not in found.order:
            found.order.append(offset)
        return True

    def loop_ok(top: int, test_pos: int, stop_addr: int) -> bool:
        """Top/body sanity shared by boolean and numeric repeats.

        The top must open an already-scanned statement or fresh
        code (never the middle of one); the body takes no jumps
        out but calls (its end included for the exit fallthrough)
        except procedure-exit jumps, which regenerate their
        epilogue transfer identically wherever they sit;
        labels join only from within, and consumed origins (whose
        statements vanished) stay invisible. Committed ranges
        that strictly cross the loop fail it too - the emitter
        cannot balance those blocks.
        """
        top_pos = by_addr.get(top)
        starts = set(found.flats) | set(found.conds) | set(found.ors)
        if top_pos is None or top_pos >= test_pos \
                or (top not in starts and top_pos in consumed):
            return False

        def _loop_exit_ok(target: int) -> bool:
            # A forward exit from the loop body (an analyzed
            # `jmp` past the until): the
            # goto rows own the transfer and the gates
            # arbitrate the join - the emitter balances a
            # trailing label the same way it does a stop
            # landing. Anything backward,
            # past the body, or landing mid-instruction
            # stays out.
            return target > stop_addr and target in by_addr
        for m in range(top_pos, test_pos):
            ins = instructions[m]
            if ins.branch_target is not None \
                    and (ins.id != X86_INS_CALL or _has_pfx(ins.raw, b"\xf2")) \
                    and not top <= ins.branch_target <= stop_addr \
                    and ins.branch_target != ctx.body_end \
                    and not _loop_exit_ok(ins.branch_target):
                return False
            if ins.addr in jumpers:
                for origin in jumpers[ins.addr]:
                    if origin < top or origin >= stop_addr:
                        if by_addr.get(origin) not in consumed:
                            return False
        spans = [(addr, stop) for addr, (stop, _)
                 in found.flats.items()]
        spans += [(addr, target) for addr, (target, _, _)
                  in found.conds.items()]
        spans += [(addr, target) for addr, (_, target, _)
                  in found.ors.items()]
        spans += [(top2, stop2) for _, (top2, stop2, _)
                  in found.repeats.items()]
        for lo, hi in spans:
            if top < lo < stop_addr < hi \
                    or lo < top < hi < stop_addr:
                return False
        return True

    def attempt_write(pos):
        first = instructions[pos]
        hit = write_stmt(instructions, pos, ctx.helpers, span_set,
                         ret_of, ctx.paragraph,
                         cross_bytes=ctx.cross_bytes)
        if hit is None:
            return "next"
        file_off, groups, is_writeln, byte_length = hit
        stop = take(pos, byte_length)
        statement = _render_write(ctx, file_off, groups, is_writeln,
                                  instructions, found.order) \
            if stop is not None else None
        if statement is None:
            return "abort"
        for group in groups:
            if group[0] == "str" and group[1] == "cs" \
                    and not note_literal(group[2]):
                return "abort"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, statement)
        return ("commit", stop)

    def attempt_or(pos):
        first = instructions[pos]
        for local in (False, True):
            if local and not ctx.frame_locals and not ctx.param_temps:
                return "next"
            try:
                chain = or_chain(instructions, pos, ctx.helpers,
                                 local=local)
            except Exception:
                chain = None
            if chain is None:
                continue
            disjuncts, head, target, byte_length = chain
            stop = take(pos, byte_length)
            if stop is None:
                return "abort"
            parts: List[str] = []
            for var_off, literal in disjuncts:
                if local:
                    variable = ctx.frame_locals.get(var_off)
                    if variable is None:
                        if var_off not in ctx.param_temps:
                            return "abort"
                        variable = (ctx.param_temps[var_off], "string")
                    name = variable[0]
                else:
                    variable = ctx.variables.get(var_off)
                    name = f"{ctx.prefix}{variable[0]}" \
                        if variable is not None else None
                if variable is None or variable[1] != "string" \
                        or not note_literal(literal):
                    return "abort"
                parts.append(f"({name} = "
                             f"{_pas_string_literal(ctx.record_text[literal])})")
            header = _fold_call("  if ", parts, " then", " or")
            if any(len(line) > _STATEMENT_CAP for line in header):
                return "abort"
            header_stop = instructions[stop - 1].end
            # The join runs forward to an instruction start (or the
            # epilogue for a trailing chain); anything else stays
            # unconverted.
            if target != ctx.body_end and target not in by_addr:
                return "abort"
            consumed.update(range(pos, stop))
            found.ors[first.addr] = (head, target, header)
            return ("commit", stop)
        return "next"

    def attempt_str_empty_or(pos):
        # `if (F = '') or (F = S) then` over a scaled
        # table/record string field (S2 in
        # probes/py/streqemptyor_probe.py): a mul-indexed
        # length-byte rung jumping taken (je) to the
        # then-part, a str_pair rung on the same field
        # jumping taken too, and a near transfer past the
        # then-part (far then-block; near blocks thread a
        # bare skip, unobserved). Only this threading
        # occurs; anything else stays bytes. Weak like the
        # other or rows; failures fall through.
        first = instructions[pos]
        if pos + 5 > len(instructions):
            return "next"
        mov, mul, todi, cmp, je = instructions[pos:pos + 5]
        if mov.reloc or mov.raw[:1] != b"\xb8" \
                or len(mov.raw) != 3:
            return "next"
        factor = int.from_bytes(mov.raw[1:3], "little")
        if factor == 0 or mul.reloc or mul.raw[:2] != b"\xf7\xa6" \
                or len(mul.raw) != 4:
            return "next"
        disp = int.from_bytes(mul.raw[2:4], "little", signed=True)
        if disp >= 0:
            return "next"
        if todi.reloc or todi.raw != b"\x8b\xf8":
            return "next"
        if cmp.reloc or cmp.raw[:2] != b"\x80\xbd" \
                or len(cmp.raw) != 5 or cmp.raw[4] != 0:
            return "next"
        base = int.from_bytes(cmp.raw[2:4], "little")
        if je.reloc or je.raw[:1] != b"\x74" \
                or len(je.raw) != 2 or je.branch_target is None \
                or je.branch_target <= first.addr:
            return "next"
        head = je.branch_target
        cur = pos + 5
        try:
            got = str_pair_cmp(instructions, cur, ctx.helpers)
        except Exception:
            got = None
        if got is None:
            return "next"
        (akind, aval), (bkind, bval), target, nbytes, text = got
        if text != "<>" or target != head:
            return "next"
        if akind != "table" \
                or aval != ("table", "local", -disp, 0,
                            factor, base):
            return "next"
        nstop = take(cur, nbytes)
        if nstop is None or nstop >= len(instructions):
            return "next"
        jmp = instructions[nstop]
        if jmp.reloc or (jmp.id != X86_INS_JMP or _has_pfx(jmp.raw, b"\xf2")) \
                or jmp.raw[:1] != b"\xe9" or len(jmp.raw) != 3 \
                or jmp.branch_target is None \
                or jmp.branch_target - jmp.end <= 127 \
                or jmp.end != head:
            return "next"
        join = jmp.branch_target
        field = _str_side_text(akind, aval)
        side = _str_side_text(bkind, bval)
        if field is None or side is None:
            return "next"
        parts = [f"({field} = '')", f"({field} = {side})"]
        header = _fold_call("  if ", parts, " then", " or")
        if any(len(line) > _STATEMENT_CAP for line in header):
            return "next"
        length = sum(len(instructions[k].raw)
                     for k in range(pos, nstop + 1))
        stop = take(pos, length)
        if stop is None:
            return "next"
        taken = [instructions[k].addr for k in range(pos, stop)]
        if any(addr in jumpers for addr in taken[1:]):
            return "next"
        if join != ctx.body_end and join not in by_addr:
            return "next"
        consumed.update(range(pos, stop))
        found.ors[first.addr] = (head, join, header)
        return ("commit", stop)

    def attempt_num_or(pos):
        first = instructions[pos]
        try:
            nchain = num_or_chain(instructions, pos)
        except Exception:
            nchain = None
        if nchain is None:
            return "next"
        disjuncts, body, join, byte_length = nchain
        stop = take(pos, byte_length)
        parts: List[str] = []
        if stop is not None:
            for num, got in enumerate(disjuncts):
                form, a, b, is_imm, width, jcc, target, length = got
                if num < len(disjuncts) - 1:
                    # A rung tests its disjunct into the body,
                    # keeping the jump's taken-meaning (a je-rung
                    # is equality, a ja-rung is greater - probe
                    # ORREL); the terminal renders through its
                    # own skip jump.
                    text = or_rung_text(got, ctx.variables,
                                        ctx.prefix)
                elif target == body:
                    # A far terminal jumps taken-meaning into
                    # the body (plus a transfer to the join),
                    # so it renders taken-meaning too.
                    text = or_rung_text(got, ctx.variables,
                                        ctx.prefix)
                else:
                    text = if_cond_text(got, ctx.variables,
                                        ctx.prefix)
                if text is None:
                    break
                parts.append(f"({text})")
        # A weak shape (each rung also matches a lone if):
        # anything failing the rules falls through to the
        # single-condition shapes below instead of failing
        # the span.
        ok = stop is not None and len(parts) == len(disjuncts)
        header_stop = instructions[stop - 1].end if ok else None
        if ok:
            if body < header_stop or join <= header_stop \
                    or body not in by_addr \
                    or (join != ctx.body_end and join not in by_addr):
                ok = False
        if ok:
            header = _fold_call("  if ", parts, " then", " or")
            if any(len(line) > _STATEMENT_CAP for line in header):
                ok = False
        if ok:
            ok = or_chain_ok(pos, stop, body, join, header_stop)
        if ok:
            consumed.update(range(pos, stop))
            found.ors[first.addr] = (body, join, header)
            return ("commit", stop)
        return "next"

    def or_chain_ok(pos, stop, body, join, header_stop):
        """Edge rules for a committed or-style header [pos, stop).

        Chain-internal edges stay invisible, so do consumed
        origins; nothing else may land past the first
        instruction, the body may only branch within itself
        (or to the join), and no committed range may cross it.
        """
        ok = True
        if ok:
            # Chain-internal edges (a far rung's skip into the
            # next head) stay invisible; consumed origins (whose
            # statements vanished) stay invisible like in
            # loop_ok; anything else landing past the first
            # instruction voids the chain.
            taken = [instructions[k].addr
                     for k in range(pos, stop)]
            for addr in taken[1:]:
                for origin in jumpers.get(addr, []):
                    opos = by_addr.get(origin)
                    if opos is not None and pos <= opos < stop:
                        continue
                    if opos in consumed:
                        continue
                    ok = False
                    break
                if not ok:
                    break
        if ok:
            for m in range(stop, by_addr.get(join, len(instructions))):
                if m >= len(instructions) \
                        or instructions[m].addr >= join:
                    break
                ins = instructions[m]
                if ins.branch_target is not None \
                        and (ins.id != X86_INS_CALL or _has_pfx(ins.raw, b"\xf2")) \
                        and not header_stop <= ins.branch_target \
                        <= join \
                        and not ((ins.id == X86_INS_JMP and not _has_pfx(ins.raw, b"\xf2")) and ins.end == join
                                 and ins.branch_target > join):
                    # (A body-final jump past the join is the then
                    # part's else-skip: the body keeps it as data, and
                    # the else side stays whatever it converts to.)
                    ok = False
                    break
                if ins.addr in jumpers:
                    for origin in jumpers[ins.addr]:
                        if origin < instructions[pos].addr or origin >= join:
                            ok = False
                            break
                    if not ok:
                        break
        if ok:
            # Committed ranges that strictly cross the new
            # chain fail it too (shared with loop_ok).
            spans = [(addr, stop) for addr, (stop, _)
                     in found.flats.items()]
            spans += [(addr, t) for addr, (t, _, _)
                      in found.conds.items()]
            spans += [(addr, t) for addr, (_, t, _)
                      in found.ors.items()]
            spans += [(t2, s2) for _, (t2, s2, _)
                      in found.repeats.items()]
            for lo, hi in spans:
                if instructions[pos].addr < lo < join < hi \
                        or lo < instructions[pos].addr < hi < join:
                    ok = False
                    break
        return ok

    def attempt_or_ands(pos):
        # Or-of-ands (probes OR1-OR4, MX1/MX2, SOA1/SOA2), shared
        # with the main rows through or_ands_chain/or_ands_text.
        from .reconstruct import or_ands_text
        first = instructions[pos]
        try:
            site = or_ands_chain(insn_list, pos, ctx.helpers)
        except Exception:
            site = None
        if site is None:
            return "next"
        disjuncts, body, join, byte_length = site
        if all(len(run) == 1 for run in disjuncts):
            # A plain `or` (attempt_or, attempt_num_or) or a lone
            # guard: their own rows.
            return "next"
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        for run in disjuncts:
            for kind, got, _, _ in run:
                if kind == "str" and not note_literal(got[1]):
                    return "next"
        lines = or_ands_text(site, ctx.variables, ctx.record_text,
                             ctx.prefix)
        if lines is None:
            return "next"
        header = ["  " + line for line in lines]
        if any(len(line) > _STATEMENT_CAP for line in header):
            return "next"
        header_stop = instructions[stop - 1].end
        if body < header_stop or join <= header_stop \
                or body not in by_addr \
                or (join != ctx.body_end and join not in by_addr):
            return "next"
        if not or_chain_ok(pos, stop, body, join, header_stop):
            return "next"
        consumed.update(range(pos, stop))
        found.ors[first.addr] = (body, join, header)
        return ("commit", stop)

    def attempt_far_and(pos):
        first = instructions[pos]
        try:
            achain = and_chain(instructions, pos)
        except Exception:
            achain = None
        if achain is None:
            return "next"
        disjuncts, body, join, byte_length = achain
        stop = take(pos, byte_length)
        parts: List[str] = []
        if stop is not None:
            for got in disjuncts:
                # Every disjunct - rungs and terminal alike -
                # jumps taken-meaning into the chain (probes
                # AFAR/AFAR125 in probes/py/andfar_probe.py),
                # so all render through or_rung_text.
                text = or_rung_text(got, ctx.variables,
                                    ctx.prefix)
                if text is None:
                    break
                parts.append(f"({text})")
        # A weak shape (each head also matches a lone goto):
        # anything failing the rules falls through to the
        # single-condition shapes below instead of failing
        # the span.
        ok = stop is not None and len(parts) == len(disjuncts)
        header_stop = instructions[stop - 1].end if ok else None
        if ok:
            if body < header_stop or join <= header_stop \
                    or body not in by_addr \
                    or (join != ctx.body_end and join not in by_addr):
                ok = False
        if ok:
            header = _fold_call("  if ", parts, " then", " and")
            if any(len(line) > _STATEMENT_CAP for line in header):
                ok = False
        if ok:
            # Chain-internal edges (each rung's jump into the
            # next head) stay invisible; consumed origins (whose
            # statements vanished) stay invisible like in
            # loop_ok; anything else landing past the first
            # instruction voids the chain.
            own = {instructions[k].addr
                   for k in range(pos + 1, stop, 3)}
            taken = [instructions[k].addr
                     for k in range(pos, stop)]
            for addr in taken[1:]:
                for origin in jumpers.get(addr, []):
                    if origin in own:
                        continue
                    if by_addr.get(origin) in consumed:
                        continue
                    ok = False
                    break
                if not ok:
                    break
        if ok:
            for m in range(stop, by_addr.get(join, len(instructions))):
                if m >= len(instructions) \
                        or instructions[m].addr >= join:
                    break
                ins = instructions[m]
                if ins.branch_target is not None \
                        and (ins.id != X86_INS_CALL or _has_pfx(ins.raw, b"\xf2")) \
                        and not header_stop <= ins.branch_target \
                        <= join:
                    ok = False
                    break
                if ins.addr in jumpers:
                    for origin in jumpers[ins.addr]:
                        if origin < first.addr or origin >= join:
                            ok = False
                            break
                    if not ok:
                        break
        if ok:
            # Committed ranges that strictly cross the new
            # chain fail it too (shared with loop_ok).
            spans = [(addr, stop) for addr, (stop, _)
                     in found.flats.items()]
            spans += [(addr, t) for addr, (t, _, _)
                      in found.conds.items()]
            spans += [(addr, t) for addr, (_, t, _)
                      in found.ors.items()]
            spans += [(t2, s2) for _, (t2, s2, _)
                      in found.repeats.items()]
            for lo, hi in spans:
                if first.addr < lo < join < hi \
                        or lo < first.addr < hi < join:
                    ok = False
                    break
        if ok:
            consumed.update(range(pos, stop))
            found.ors[first.addr] = (body, join, header)
            return ("commit", stop)
        return "next"

    def attempt_str_eq(pos):
        first = instructions[pos]
        try:
            cond = str_eq_cmp(instructions, pos, ctx.helpers)
        except Exception:
            cond = None
        if cond is None:
            return "next"
        var_off, literal, target, byte_length, text = cond
        stop = take(pos, byte_length)
        variable = ctx.variables.get(var_off)
        if stop is None or variable is None or variable[1] != "string" \
                or not note_literal(literal):
            return "abort"
        header_stop = instructions[stop - 1].end
        # The body runs forward to an instruction start (or the
        # epilogue for a trailing condition); anything else -
        # including an empty body - stays unconverted. A
        # loop-closing compare belongs to the repeat row below
        # (an analyzed site); fall through like the local
        # if/repeat split.
        if target <= header_stop:
            return "next"
        if target != ctx.body_end and target not in by_addr:
            return "abort"
        if stop < len(instructions):
            # A body that is a sole forward transfer reads as
            # `if <cond> then goto L`: commit the goto instead
            # of a then-header, whose body would strand the
            # transfer in BASM. Polarity rides the shape
            # (je-past jumps on `<>`, jne-past on `=`).
            jmp = instructions[stop]
            gtarget = jmp.branch_target \
                if (jmp.id == X86_INS_JMP and not _has_pfx(jmp.raw, b"\xf2")) and not jmp.reloc else None
            total = take(pos, byte_length + len(jmp.raw)) \
                if gtarget is not None else None
            gok = total is not None and (
                gtarget == ctx.body_end or gtarget in by_addr)
            if gok and gtarget is not None and gtarget <= first.addr:
                gok = False
            if total is not None and gtarget is not None \
                    and gtarget != ctx.body_end \
                    and gtarget in by_addr and gtarget > first.addr:
                # Guard-to-then flip first, like the numeric
                # goto row (probe STRFAR in
                # probes/py/thenfar_probe.py, gap probes
                # G117/G122/G126 in probes/py/gap_probe.py;
                # probe FARSTR in probes/py/strfar_probe.py
                # pins the `je +3 ; jmp` threading): a string
                # guard with an E9 transfer past 122 and a
                # straight-line block is the far-then it
                # regenerates. The goto disp rule below must
                # not gate it: at the short boundary (game
                # disps 125, 126) TPC still regenerates the
                # transfer for the structured form - only a
                # literal `goto` line would shorten.
                taken = [instructions[k].addr
                         for k in range(pos, total)]
                if not any(addr in jumpers for addr in taken[1:]):
                    jmp = instructions[total - 1]
                    taken_rel = "=" if text == "<>" else "<>"
                    header = (
                        f"  if {ctx.prefix}{variable[0]} "
                        f"{taken_rel} "
                        f"{_pas_string_literal(ctx.record_text[literal])} "
                        f"then")
                    if jmp.raw[:1] == b"\xe9" \
                            and gtarget - jmp.addr > 122 \
                            and len(header) <= _STATEMENT_CAP \
                            and far_then_body_ok(
                                first.addr, jmp.end, gtarget):
                        consumed.update(range(pos, total))
                        found.conds[first.addr] = (
                            gtarget, header, jmp.end)
                        return ("commit", total)
            if gok and gtarget is not None:
                disp = gtarget - jmp.end
                if jmp.raw[:1] == b"\xEB":
                    gok = abs(disp) <= 127
                else:
                    gok = abs(disp) > 127
            if gok and gtarget is not None:
                taken = [instructions[k].addr
                         for k in range(pos, total)]
                if any(addr in jumpers for addr in taken[1:]):
                    gok = False
            if gok and gtarget is not None:
                tail = "Exit;" if gtarget == ctx.body_end \
                    else f"goto L{gtarget:04X};"
                statement = (
                    f"  if {ctx.prefix}{variable[0]} {text} "
                    f"{_pas_string_literal(ctx.record_text[literal])} "
                    f"then {tail}")
                if len(statement) <= _STATEMENT_CAP:
                    consumed.update(range(pos, total))
                    found.gotos[first.addr] = (
                        gtarget, statement, jmp.end)
                    return ("commit", total)
        statement = (f"  if {ctx.prefix}{variable[0]} {text} "
                     f"{_pas_string_literal(ctx.record_text[literal])} then")
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.conds[first.addr] = (target, statement, header_stop)
        return ("commit", stop)

    def _str_side_text(kind: str, val) -> Optional[str]:
        # One side of a two-variable string compare. Near cells
        # resolve through the variable table or, failing that, a
        # direct carved record field; frame tiers through
        # _frame_string; far parameters through their slots;
        # scaled tables and pointer fields through their layouts.
        if kind == "mov":
            var = ctx.variables.get(val)
            if var is not None and var[1] == "string":
                return f"{ctx.prefix}{var[0]}"
            record = _record_field_at(ctx, val)
            if record is not None and record[1] == "string":
                return record[0]
            return None
        if kind == "ptr":
            return _far_string_param(ctx, val)
        if kind == "table":
            return _table_source_text(ctx, val)
        if kind == "ptable":
            return _ptr_table_text(ctx, val)
        if kind != "lea":
            return None
        resolved = _frame_string(val)
        return None if resolved is None else resolved[1]

    def attempt_str_pair(pos):
        # A two-variable string compare (`if A = B then`, `if A
        # = B then goto L`), see disasm.str_pair_cmp. The
        # literal rows above own every compare with a literal
        # side; this one resolves both sides through the same
        # models as the string rows. Weak: failures fall through.
        first = instructions[pos]
        try:
            got = str_pair_cmp(instructions, pos, ctx.helpers)
        except Exception:
            got = None
        if got is None:
            return "next"
        (akind, aval), (bkind, bval), target, byte_length, text = got
        left = _str_side_text(akind, aval)
        if left is None:
            return "next"
        right = _str_side_text(bkind, bval)
        if right is None:
            return "next"
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        header_stop = instructions[stop - 1].end
        if target <= header_stop:
            return "next"
        if target != ctx.body_end and target not in by_addr:
            return "next"
        # A body instruction jumping before the header closes an
        # enclosing loop or goto outside this then-block: the
        # compare is a rung of that structure, not an if (the
        # rendered `until` would sit inside a block its repeat
        # never opens and the emit gate would fail the span).
        end_pos = by_addr.get(target, len(instructions))
        if any(instructions[mid].branch_target is not None
               and (instructions[mid].id != X86_INS_CALL or _has_pfx(instructions[mid].raw, b"\xf2"))
               and instructions[mid].branch_target <= first.addr
               for mid in range(stop, end_pos)):
            return "next"
        if stop < len(instructions):
            jmp = instructions[stop]
            gtarget = jmp.branch_target \
                if (jmp.id == X86_INS_JMP and not _has_pfx(jmp.raw, b"\xf2")) and not jmp.reloc else None
            total = take(pos, byte_length + len(jmp.raw)) \
                if gtarget is not None else None
            gok = total is not None and (
                gtarget == ctx.body_end or gtarget in by_addr)
            if gok and gtarget is not None and gtarget <= first.addr:
                gok = False
            if gok and gtarget is not None:
                disp = gtarget - jmp.end
                if jmp.raw[:1] == b"\xEB":
                    gok = abs(disp) <= 127
                else:
                    gok = abs(disp) > 127
            if gok and gtarget is not None:
                taken = [instructions[k].addr
                         for k in range(pos, total)]
                if any(addr in jumpers for addr in taken[1:]):
                    gok = False
            if gok and gtarget is not None:
                tail = "Exit;" if gtarget == ctx.body_end \
                    else f"goto L{gtarget:04X};"
                statement = (
                    f"  if {left} {text} {right} then {tail}")
                if len(statement) <= _STATEMENT_CAP:
                    flipped = None
                    if gtarget != ctx.body_end:
                        # Guard-to-then flip, like the literal
                        # string row (probe STRFAR in
                        # probes/py/thenfar_probe.py, pair probe
                        # SF2/SF4 in
                        # probes/py/strpairfar_probe.py): a
                        # two-variable guard with an E9
                        # transfer past 122 and a
                        # straight-line block is the far-then
                        # it regenerates; the taken-to-body
                        # jump inverts the source polarity.
                        jmp = instructions[total - 1]
                        taken_rel = "=" if text == "<>" else "<>"
                        header = (f"  if {left} {taken_rel} "
                                  f"{right} then")
                        if jmp.raw[:1] == b"\xe9" \
                                and gtarget - jmp.addr > 122 \
                                and len(header) <= _STATEMENT_CAP \
                                and far_then_body_ok(
                                    first.addr, jmp.end, gtarget):
                            flipped = header
                    if flipped is not None:
                        consumed.update(range(pos, total))
                        found.conds[first.addr] = (
                            gtarget, flipped, jmp.end)
                        return ("commit", total)
                    consumed.update(range(pos, total))
                    found.gotos[first.addr] = (
                        gtarget, statement, jmp.end)
                    return ("commit", total)
        statement = f"  if {left} {text} {right} then"
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.conds[first.addr] = (target, statement, header_stop)
        return ("commit", stop)

    def attempt_str_callres(pos):
        # `if S = F(args) then` with the call result threaded
        # straight into the compare (see
        # disasm.str_callres_cmp; probes N1/K1 in
        # probes/py/callres_probe.py). The callee needs a
        # string result slot and its true arguments render
        # like _calldef_chain; the parked arm resolves like
        # the pair row. The hidden temp reports one workspace
        # level like a call chain. Plain block form only (no
        # goto tail): the game sites fall through to their
        # bodies. Weak: failures fall through.
        first = instructions[pos]
        if not ret_plus:
            return "next"
        try:
            got = str_callres_cmp(instructions, pos, span_set,
                                  ret_plus, ctx.helpers,
                                  ctx.paragraph)
        except Exception:
            got = None
        if got is None:
            return "next"
        (akind, aval), temp, target, args, call_pos, join, \
            byte_length, text = got
        left = _str_side_text(akind, aval)
        if left is None:
            return "next"
        slots = ctx.params.get(target)
        if slots is None:
            return "next"
        result = next((s for s in slots if s.is_result), None)
        if result is None or result.typename != "string":
            return "next"
        declarable = [s for s in slots
                      if not s.is_link and not s.is_result]
        if len(args) - 1 != len(declarable):
            return "next"
        texts = []
        cursor = call_pos + 3
        for slot, (kind, pushes, _) in zip(declarable, args[1:]):
            if (slot.size == 2 and (kind, pushes) != ("word", 1)) \
                    or (slot.size in (4, 6)
                        and (kind, pushes) not in (("far", 2),
                                                   ("long", 2))):
                return "next"
            arg = _param_arg_text(instructions, cursor, slot,
                                  ctx.variables, ctx.record_text,
                                  ctx.prefix, found.order,
                                  ctx.frame_locals, ctx.slots,
                                  ctx.table_layouts,
                                  ctx.frame_caps, ctx.string_caps,
                                  sink=ctx.vrelax)
            if arg is None:
                return "next"
            texts.append(arg)
            if kind == "word":
                cursor += 2 \
                    if instructions[cursor].id == X86_INS_MOV \
                    else 1
            else:
                cursor += 3
        right = f"{ctx.own_name(target)}({', '.join(texts)})"
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        header_stop = instructions[stop - 1].end
        if join <= header_stop:
            return "next"
        if join != ctx.body_end and join not in by_addr:
            return "next"
        end_pos = by_addr.get(join, len(instructions))
        if any(instructions[mid].branch_target is not None
               and (instructions[mid].id != X86_INS_CALL or _has_pfx(instructions[mid].raw, b"\xf2"))
               and instructions[mid].branch_target <= first.addr
               for mid in range(stop, end_pos)):
            return "next"
        if not _temp_scratch_free(temp, stop) \
                and not _temp_dead_slot(temp, pos, stop):
            return "next"
        if not ctx.allow_temps:
            return "next"
        statement = f"  if {left} {text} {right} then"
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        level = _string_chain_levels([("call", target,
                                       tuple(texts))])
        consumed.update(range(pos, stop))
        ctx.frame_ws[0] = max(ctx.frame_ws[0], level)
        ctx.chain_temps.append((temp, level))
        found.conds[first.addr] = (join, statement, header_stop)
        return ("commit", stop)

    def attempt_str_charelem(pos):
        # `if ELEM = S then` with a char operand threaded
        # through str_of_char into the compare (see
        # disasm.str_charelem_cmp; probes C2/C6 in
        # probes/py/charelem_probe.py). The element renders
        # like the chain rows, the parked arm like the pair
        # row. The operand temp reports one workspace level
        # so the trailing pad trims. Plain block form only.
        # Weak: failures fall through.
        first = instructions[pos]
        try:
            got = str_charelem_cmp(instructions, pos, ctx.helpers)
        except Exception:
            got = None
        if got is None:
            return "next"
        temp, (ckind, cbase, cidx), (akind, aval), join, \
            byte_length, text = got
        if ckind == "indexed":
            left = _char_src_text(ctx, ckind, cbase, index=cidx)
        else:
            left = _char_src_text(ctx, ckind, cbase)
        if left is None:
            return "next"
        right = _str_side_text(akind, aval)
        if right is None:
            return "next"
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        header_stop = instructions[stop - 1].end
        if join <= header_stop:
            return "next"
        if join != ctx.body_end and join not in by_addr:
            return "next"
        end_pos = by_addr.get(join, len(instructions))
        if any(instructions[mid].branch_target is not None
               and (instructions[mid].id != X86_INS_CALL or _has_pfx(instructions[mid].raw, b"\xf2"))
               and instructions[mid].branch_target <= first.addr
               for mid in range(stop, end_pos)):
            return "next"
        if not _temp_scratch_free(temp, stop) \
                and not _temp_dead_slot(temp, pos, stop):
            return "next"
        if not ctx.allow_temps:
            return "next"
        statement = f"  if {left} {text} {right} then"
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        level = _string_chain_levels([("char", ckind, cbase,
                                       cidx)])
        consumed.update(range(pos, stop))
        ctx.frame_ws[0] = max(ctx.frame_ws[0], level)
        ctx.chain_temps.append((temp, level))
        found.conds[first.addr] = (join, statement, header_stop)
        return ("commit", stop)

    def attempt_str_idx_cmp(pos):
        # `if S[idx] = 'c' then goto L` over a di-loaded
        # index (probes C1/C2/C3 in
        # probes/py/copyexpr_probe.py): the index is a
        # zero-extended byte or a Copy length (the
        # function-form core leaves its hidden result
        # pointer for the caller to pop, and the length
        # rides es:[di]), the element compares direct
        # against the immediate, and the jne/je-over-jmp
        # pair spells the if-then-goto (a Break-out of the
        # enclosing loop reads as its goto - same bytes).
        # Weak: failures fall through.
        from .reconstruct import _pas_string_literal
        first = instructions[pos]
        try:
            got = str_idx_char_cmp(instructions, pos,
                                   ctx.helpers)
        except Exception:
            got = None
        if got is None:
            return "next"
        temp, idxtype, idxval, basekind, baseval, imm, \
            target, cond, byte_length = got
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        if idxtype == "var":
            space, ident = idxval
            if space == "frame":
                entry = ctx.frame_locals.get(ident)
                if entry is None or entry[1] != "byte":
                    return "next"
                idx_text = entry[0]
            else:
                var = ctx.variables.get(ident)
                if var is None or var[1] != "byte":
                    return "next"
                idx_text = f"{ctx.prefix}{var[0]}"
        else:
            src, idx, cnt = idxval
            if src[0] == "table":
                src_text = _table_source_text(ctx, src)
            elif src[0] == "ptable":
                src_text = _ptr_table_text(ctx, src)
            else:
                src_text = _str_src_text(src[0], src[1])
            idx_text = _index_text(idx[0], idx[1],
                                   length_ok=True)
            cnt_text = _index_text(cnt[0], cnt[1],
                                   length_ok=True)
            if src_text is None or idx_text is None \
                    or cnt_text is None:
                return "next"
            idx_text = (f"Length(Copy({src_text}, {idx_text},"
                        f" {cnt_text}))")
        if basekind == "frame":
            resolved = _frame_string(baseval)
            if resolved is None:
                return "next"
            base_text = resolved[1]
        else:
            var = ctx.variables.get(baseval)
            if var is None or var[1] != "string":
                return "next"
            base_text = f"{ctx.prefix}{var[0]}"
        if target != ctx.body_end and target not in by_addr:
            return "next"
        if any(instructions[m].addr in jumpers
               for m in range(pos + 1, stop)):
            return "next"
        if temp is not None:
            if not _temp_scratch_free(temp, stop) \
                    and not _temp_dead_slot(temp, pos, stop):
                return "next"
            if not ctx.allow_temps:
                return "next"
        literal = _pas_string_literal(bytes([imm]))
        statement = (f"  if {base_text}[{idx_text}] {cond} "
                     f"{literal} then goto L{target:04X};")
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop))
        if temp is not None:
            level = _string_chain_levels([("copyfn",)])
            ctx.frame_ws[0] = max(ctx.frame_ws[0], level)
            ctx.chain_temps.append((temp, level))
        found.gotos[first.addr] = (
            target, statement, instructions[stop - 1].end)
        return ("commit", stop)

    def attempt_word_table_goto(pos):
        # `if G3732[W] = 0 then goto L` over a scaled frame
        # counter (probes IFBREAK1/GOTO1 in
        # probes/py/table3732_probe.py): the index is a
        # direct word or a widened byte, the element
        # compares against a sign-extended immediate, and
        # the jcc-over-jmp pair spells the if-then-goto (a
        # Break-out of the enclosing loop reads as its goto
        # - same bytes). The jump's signedness must match
        # the element kind. Weak: failures fall through.
        first = instructions[pos]
        try:
            got = word_table_idx_cmp(instructions, pos)
        except Exception:
            got = None
        if got is None:
            return "next"
        depth, widened, width, base, imm, target, cond, jcc, \
            byte_length = got
        if width != "word":
            return "next"
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        entry = (ctx.frame_locals or {}).get(depth)
        if entry is None \
                or entry[1] not in ("byte", "word", "integer"):
            return "next"
        if (entry[1] == "byte") != widened:
            return "next"
        layout = ctx.table_layouts.get(base)
        var = ctx.variables.get(base)
        if layout is None or layout[1] != 2 \
                or layout[2] not in ("word", "integer") \
                or var is None or var[1] != "table":
            return "next"
        if layout[2] == "integer":
            if jcc in ("jb", "jae", "jbe", "ja"):
                return "next"
        elif jcc in ("jl", "jge", "jle", "jg"):
            return "next"
        if target != ctx.body_end and target not in by_addr:
            return "next"
        if any(instructions[m].addr in jumpers
               for m in range(pos + 1, stop)):
            return "next"
        name = var[0] if base in ctx.local_tables \
            else f"{ctx.prefix}{var[0]}"
        statement = (f"  if {name}[{entry[0]}] {cond} {imm} "
                     f"then goto L{target:04X};")
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop))
        found.gotos[first.addr] = (
            target, statement, instructions[stop - 1].end)
        return ("commit", stop)

    def attempt_word_table_if(pos):
        # `if G3732[W] < 0 then` (probe WHILE1's exit shape
        # in probes/py/table3732_probe.py): word counter
        # direct or byte counter widened, `shl di, 1`,
        # `cmp [di+disp], imm`, jcc-direct-to-join - a
        # word/integer table element short-if through the
        # carved layout. The jump's signedness must match
        # the element kind. Weak: failures fall through.
        first = instructions[pos]
        try:
            scaled = _deep_scaled_index(instructions, pos,
                                        "unit")
        except Exception:
            scaled = None
        if scaled is None:
            return "next"
        counter, factor, loadpos = scaled
        if factor != 2 or counter[1] != "local":
            return "next"
        depth = counter[2]
        entry = (ctx.frame_locals or {}).get(depth)
        if entry is None \
                or entry[1] not in ("byte", "word", "integer"):
            return "next"
        if (entry[1] == "byte") != (loadpos - pos - 1 == 3):
            return "next"
        if loadpos + 1 >= len(instructions):
            return "next"
        cmp_ = instructions[loadpos]
        if cmp_.reloc or len(cmp_.raw) != 5 \
                or cmp_.raw[:2] != b"\x83\xbd":
            return "next"
        base = int.from_bytes(cmp_.raw[2:4], "little")
        jcc = instructions[loadpos + 1]
        cond = {"jne": "=", "je": "<>", "jl": ">=", "jge": "<",
                "jle": ">", "jg": "<=", "jb": ">=", "jae": "<",
                "jbe": ">", "ja": "<="}.get(jcc.mnemonic)
        if cond is None or len(jcc.raw) != 2 or jcc.reloc \
                or jcc.branch_target is None:
            return "next"
        layout = ctx.table_layouts.get(base)
        var = ctx.variables.get(base)
        if layout is None or layout[1] != 2 \
                or layout[2] not in ("word", "integer") \
                or var is None or var[1] != "table":
            return "next"
        if layout[2] == "integer":
            if ((jcc.id == X86_INS_JB and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JAE and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JBE and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JA and not _has_pfx(jcc.raw, b"\xf2"))):
                return "next"
        elif ((jcc.id == X86_INS_JL and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JGE and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JLE and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JG and not _has_pfx(jcc.raw, b"\xf2"))):
            return "next"
        name = var[0] if base in ctx.local_tables \
            else f"{ctx.prefix}{var[0]}"
        imm = cmp_.raw[4]
        if imm >= 0x80:
            imm -= 0x100
        cond_text = f"{name}[{entry[0]}] {cond} {imm}"
        length = sum(len(i.raw)
                     for i in instructions[pos:loadpos + 2])
        got = ("table", 0, 0, True, 2, jcc.mnemonic,
               jcc.branch_target, length)
        stop = commit_cond(got, pos, cond_text=cond_text)
        if stop is None:
            return "next"
        return ("commit", stop)

    def attempt_ifield_zero_store(pos):
        # `T[i].F := 0` over a scaled record word field
        # (probes T581/T582 in probes/py/idxscale_probe.py:
        # the shared index setup - byte counter widened,
        # word counter direct or imm-first, shl/mul scaled
        # through di - then `xor ax, ax` and the folded
        # `mov [di+D], ax`). The counter width must match
        # the setup (widened iff byte, like the table
        # rows); nested counters stay out. Weak: failures
        # fall through.
        first = instructions[pos]
        try:
            got = _ifield_scaled(instructions, pos,
                                 len(instructions))
        except Exception:
            got = None
        if got is None:
            return "next"
        (counter, factor), end = got
        if counter[0] != "counter":
            return "next"
        if end + 2 > len(instructions):
            return "next"
        zero, store = instructions[end:end + 2]
        if zero.reloc or zero.raw != b"\x31\xc0":
            return "next"
        if store.reloc or store.id != X86_INS_MOV \
                or store.raw[:2] != b"\x89\x85" \
                or len(store.raw) != 4:
            return "next"
        base = int.from_bytes(store.raw[2:4], "little")
        load = _index_counter_load(first)
        widened = load is not None and load[2] == 1
        kind = _counter_kind(ctx, counter)
        if kind not in ("byte", "word", "integer") \
                or (kind == "byte") != widened:
            return "next"
        text = _ifield_counter_text(ctx, counter)
        if text is None:
            return "next"
        ref = _record_field_ref(ctx, text, factor, base, 2)
        if ref is None:
            return "next"
        byte_length = sum(len(i.raw)
                          for i in instructions[pos:end + 2])
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        statement = f"  {ref} := 0;"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def _ifield_cmp_head(pos, width=2):
        # (ref, field kind, imm, jcc pos) for an ifield
        # compare head, else None: the shared index setup
        # (flat counter, width agreement, nested out) plus
        # `cmp [di+D], imm8` (word 83 BD, byte 80 BD)
        # against a carved record layout. The branch shape
        # is the caller's.
        first = instructions[pos]
        try:
            got = _ifield_scaled(instructions, pos,
                                 len(instructions))
        except Exception:
            got = None
        if got is None:
            return None
        (counter, factor), end = got
        if counter[0] != "counter":
            return None
        if end >= len(instructions):
            return None
        load = _index_counter_load(first)
        widened = load is not None and load[2] == 1
        kind = _counter_kind(ctx, counter)
        if kind not in ("byte", "word", "integer") \
                or (kind == "byte") != widened:
            return None
        want = b"\x83\xbd" if width == 2 else b"\x80\xbd"
        cmp_ = instructions[end]
        if cmp_.reloc or len(cmp_.raw) != 5 \
                or cmp_.raw[:2] != want:
            return None
        base = int.from_bytes(cmp_.raw[2:4], "little")
        text = _ifield_counter_text(ctx, counter)
        if text is None:
            return None
        ref = _record_field_ref(ctx, text, factor, base, width)
        if ref is None:
            return None
        fkind = _ifield_kind(
            ctx, ("ifield", counter, factor, base, width))
        if fkind is None:
            return None
        imm = cmp_.raw[4]
        if width == 2 and imm >= 0x80:
            imm -= 0x100
        return (ref, fkind, imm, end)

    def attempt_ifield_word_goto(pos):
        # `if T[i].F <op> K then goto L` (probes T581/T582
        # in probes/py/idxscale_probe.py pin the setup and
        # the compare; the branch twins word_table_idx_cmp):
        # index setup, `cmp word [di+D], imm8`, jcc-over,
        # jmp-out. The jump's signedness must match the
        # field kind. Weak: failures fall through.
        first = instructions[pos]
        try:
            head = _ifield_cmp_head(pos)
        except Exception:
            head = None
        if head is None:
            return "next"
        ref, fkind, imm, jcpos = head
        if jcpos + 2 >= len(instructions):
            return "next"
        jcc, jump = instructions[jcpos + 1:jcpos + 3]
        if jump.reloc or (jump.id != X86_INS_JMP or _has_pfx(jump.raw, b"\xf2")) \
                or len(jump.raw) not in (2, 3) \
                or jump.branch_target is None:
            return "next"
        cond = {"jne": "=", "je": "<>", "jl": ">=", "jge": "<",
                "jle": ">", "jg": "<=", "jb": ">=", "jae": "<",
                "jbe": ">", "ja": "<="}.get(jcc.mnemonic)
        if cond is None or len(jcc.raw) != 2 or jcc.reloc \
                or jcc.branch_target is None:
            return "next"
        if jcc.branch_target != jump.end \
                or jump.branch_target == jump.end:
            return "next"
        if fkind == "integer":
            if ((jcc.id == X86_INS_JB and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JAE and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JBE and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JA and not _has_pfx(jcc.raw, b"\xf2"))):
                return "next"
        elif ((jcc.id == X86_INS_JL and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JGE and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JLE and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JG and not _has_pfx(jcc.raw, b"\xf2"))):
            return "next"
        target = jump.branch_target
        byte_length = sum(len(i.raw)
                          for i in instructions[pos:jcpos + 3])
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        if target != ctx.body_end and target not in by_addr:
            return "next"
        if any(instructions[m].addr in jumpers
               for m in range(pos + 1, stop)):
            return "next"
        statement = (f"  if {ref} {cond} {imm} "
                     f"then goto L{target:04X};")
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop))
        found.gotos[first.addr] = (
            target, statement, instructions[stop - 1].end)
        return ("commit", stop)

    def attempt_ifield_word_if(pos):
        # `if T[i].F <op> K then` (probes T581/T582 in
        # probes/py/idxscale_probe.py): index setup, `cmp
        # word [di+D], imm8`, jcc-direct-to-join. The
        # jump's signedness must match the field kind.
        # Weak: failures fall through.
        first = instructions[pos]
        try:
            head = _ifield_cmp_head(pos)
        except Exception:
            head = None
        if head is None:
            return "next"
        ref, fkind, imm, jcpos = head
        if jcpos + 1 >= len(instructions):
            return "next"
        jcc = instructions[jcpos + 1]
        cond = {"jne": "=", "je": "<>", "jl": ">=", "jge": "<",
                "jle": ">", "jg": "<=", "jb": ">=", "jae": "<",
                "jbe": ">", "ja": "<="}.get(jcc.mnemonic)
        if cond is None or len(jcc.raw) != 2 or jcc.reloc \
                or jcc.branch_target is None:
            return "next"
        if fkind == "integer":
            if ((jcc.id == X86_INS_JB and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JAE and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JBE and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JA and not _has_pfx(jcc.raw, b"\xf2"))):
                return "next"
        elif ((jcc.id == X86_INS_JL and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JGE and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JLE and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JG and not _has_pfx(jcc.raw, b"\xf2"))):
            return "next"
        cond_text = f"{ref} {cond} {imm}"
        length = sum(len(i.raw)
                     for i in instructions[pos:jcpos + 2])
        got = ("table", 0, 0, True, 2, jcc.mnemonic,
               jcc.branch_target, length)
        stop = commit_cond(got, pos, cond_text=cond_text)
        if stop is None:
            return "next"
        return ("commit", stop)

    def attempt_ifield_word_read(pos):
        # `W := T[i].F` over a scaled record word field
        # (probes T581/T582 in probes/py/idxscale_probe.py:
        # the shared index setup, `mov ax, [di+D]`, a
        # plain word store into a frame local or global).
        # Raw copy at this width, so any word/integer mix
        # reads; param dests stay out (unprobed). Weak:
        # failures fall through.
        first = instructions[pos]
        try:
            got = _ifield_scaled(instructions, pos,
                                 len(instructions))
        except Exception:
            got = None
        if got is None:
            return "next"
        (counter, factor), end = got
        if counter[0] != "counter":
            return "next"
        if end + 2 > len(instructions):
            return "next"
        read, dest = instructions[end:end + 2]
        if read.reloc or read.id != X86_INS_MOV \
                or read.raw[:2] != b"\x8b\x85" \
                or len(read.raw) != 4:
            return "next"
        base = int.from_bytes(read.raw[2:4], "little")
        if dest.reloc or dest.id != X86_INS_MOV:
            return "next"
        dst = _widen_operand(dest.raw, False)
        if dst is None or dst[0] == "param":
            return "next"
        load = _index_counter_load(first)
        widened = load is not None and load[2] == 1
        kind = _counter_kind(ctx, counter)
        if kind not in ("byte", "word", "integer") \
                or (kind == "byte") != widened:
            return "next"
        text = _ifield_counter_text(ctx, counter)
        if text is None:
            return "next"
        ref = _record_field_ref(ctx, text, factor, base, 2)
        if ref is None:
            return "next"
        dname = _widen_name(ctx, dst, ("word", "integer"))
        if dname is None:
            return "next"
        byte_length = sum(len(i.raw)
                          for i in instructions[pos:end + 2])
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        statement = f"  {dname} := {ref};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_ifield_byte_goto(pos):
        # `if T[i].B <op> K then goto L` (probes T583/T584
        # in probes/py/idxscale_probe.py pin the setup and
        # the compare; the branch twins word_table_idx_cmp):
        # index setup, `cmp byte [di+D], imm8`, jcc-over,
        # jmp-out. The jump must be unsigned or equality
        # (a Byte field never takes a signed jump). Weak:
        # failures fall through.
        first = instructions[pos]
        try:
            head = _ifield_cmp_head(pos, 1)
        except Exception:
            head = None
        if head is None:
            return "next"
        ref, fkind, imm, jcpos = head
        if jcpos + 2 >= len(instructions):
            return "next"
        jcc, jump = instructions[jcpos + 1:jcpos + 3]
        if jump.reloc or (jump.id != X86_INS_JMP or _has_pfx(jump.raw, b"\xf2")) \
                or len(jump.raw) not in (2, 3) \
                or jump.branch_target is None:
            return "next"
        cond = {"jne": "=", "je": "<>", "jl": ">=", "jge": "<",
                "jle": ">", "jg": "<=", "jb": ">=", "jae": "<",
                "jbe": ">", "ja": "<="}.get(jcc.mnemonic)
        if cond is None or len(jcc.raw) != 2 or jcc.reloc \
                or jcc.branch_target is None:
            return "next"
        if jcc.branch_target != jump.end \
                or jump.branch_target == jump.end:
            return "next"
        if fkind != "byte" \
                or ((jcc.id == X86_INS_JL and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JGE and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JLE and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JG and not _has_pfx(jcc.raw, b"\xf2"))):
            return "next"
        target = jump.branch_target
        byte_length = sum(len(i.raw)
                          for i in instructions[pos:jcpos + 3])
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        if target != ctx.body_end and target not in by_addr:
            return "next"
        if any(instructions[m].addr in jumpers
               for m in range(pos + 1, stop)):
            return "next"
        statement = (f"  if {ref} {cond} {imm} "
                     f"then goto L{target:04X};")
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop))
        found.gotos[first.addr] = (
            target, statement, instructions[stop - 1].end)
        return ("commit", stop)

    def attempt_ifield_byte_if(pos):
        # `if T[i].B <op> K then` (probes T583/T584 in
        # probes/py/idxscale_probe.py): index setup, `cmp
        # byte [di+D], imm8`, jcc-direct-to-join. The
        # jump must be unsigned or equality. Weak:
        # failures fall through.
        first = instructions[pos]
        try:
            head = _ifield_cmp_head(pos, 1)
        except Exception:
            head = None
        if head is None:
            return "next"
        ref, fkind, imm, jcpos = head
        if jcpos + 1 >= len(instructions):
            return "next"
        jcc = instructions[jcpos + 1]
        cond = {"jne": "=", "je": "<>", "jb": ">=", "jae": "<",
                "jbe": ">", "ja": "<="}.get(jcc.mnemonic)
        if cond is None or len(jcc.raw) != 2 or jcc.reloc \
                or jcc.branch_target is None:
            return "next"
        if fkind != "byte":
            return "next"
        cond_text = f"{ref} {cond} {imm}"
        length = sum(len(i.raw)
                     for i in instructions[pos:jcpos + 2])
        got = ("table", 0, 0, True, 1, jcc.mnemonic,
               jcc.branch_target, length)
        stop = commit_cond(got, pos, cond_text=cond_text)
        if stop is None:
            return "next"
        return ("commit", stop)

    def attempt_ifield_byte_const(pos):
        # `T[i].B := K` over a scaled record byte field
        # (probes T583/T584 in probes/py/idxscale_probe.py:
        # the shared index setup, then `mov byte [di+D],
        # K` - const and zero alike spell C6). Weak:
        # failures fall through.
        first = instructions[pos]
        try:
            got = _ifield_scaled(instructions, pos,
                                 len(instructions))
        except Exception:
            got = None
        if got is None:
            return "next"
        (counter, factor), end = got
        if counter[0] != "counter":
            return "next"
        if end >= len(instructions):
            return "next"
        load = _index_counter_load(first)
        widened = load is not None and load[2] == 1
        kind = _counter_kind(ctx, counter)
        if kind not in ("byte", "word", "integer") \
                or (kind == "byte") != widened:
            return "next"
        store = instructions[end]
        if store.reloc or store.id != X86_INS_MOV \
                or store.raw[:2] != b"\xc6\x85" \
                or len(store.raw) != 5:
            return "next"
        base = int.from_bytes(store.raw[2:4], "little")
        text = _ifield_counter_text(ctx, counter)
        if text is None:
            return "next"
        ref = _record_field_ref(ctx, text, factor, base, 1)
        if ref is None:
            return "next"
        byte_length = sum(len(i.raw)
                          for i in instructions[pos:end + 1])
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        statement = f"  {ref} := {store.raw[4]};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_ptr_empty(pos):
        # `Tab[I]^.S = ''` on a pointer table field: the
        # compiler tests the length byte (see
        # ptr_table_empty_cmp; probe PT1 in
        # probes/py/ptrfield_probe.py).
        # A taken-first header may carry a far else transfer:
        # `je then ; jmp else`, normalized to a fall-through
        # then body with the else at the join.
        first = instructions[pos]
        try:
            cond = ptr_table_empty_cmp(instructions, pos)
        except Exception:
            cond = None
        if cond is None:
            return "next"
        part, field, value, byte_length = cond
        if value != 0:
            return "next"
        side = _ptr_table_field(
            ctx, ("ptable",) + part[1:] + (field,))
        if side is None or side[1] != "string":
            return "next"
        text = side[0]
        stop = take(pos, byte_length)
        if stop is None or stop >= len(instructions):
            return "next"
        jcc = instructions[stop]
        if jcc.reloc or not ((jcc.id == X86_INS_JE and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JNE and not _has_pfx(jcc.raw, b"\xf2"))) \
                or jcc.branch_target is None:
            return "next"
        then_start = jcc.end
        if stop + 1 < len(instructions) \
                and (instructions[stop + 1].id == X86_INS_JMP and not _has_pfx(instructions[stop + 1].raw, b"\xf2")) \
                and not instructions[stop + 1].reloc:
            jump = instructions[stop + 1]
            join = jump.branch_target
            if join is None or jcc.branch_target != jump.end \
                    or join <= jump.end:
                return "next"
            rel = "=" if (jcc.id == X86_INS_JE and not _has_pfx(jcc.raw, b"\xf2")) else "<>"
            header = f"  if {text} {rel} '' then"
            if len(header) > _STATEMENT_CAP \
                    or not far_then_body_ok(first.addr, jump.end, join):
                return "next"
            consumed.update(range(pos, stop + 2))
            found.conds[first.addr] = (join, header, jump.end)
            return ("commit", stop + 2)
        if (jcc.id != X86_INS_JNE or _has_pfx(jcc.raw, b"\xf2")):
            return "next"
        join = jcc.branch_target
        if join <= then_start or join != ctx.body_end \
                and join not in by_addr:
            return "next"
        header = f"  if {text} = '' then"
        if len(header) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop + 1))
        found.conds[first.addr] = (join, header, jcc.end)
        return ("commit", stop + 1)

    def attempt_str_eq_local_far(pos):
        # A caller-frame string compare with a far then block
        # (`je then ; jmp else`): same guard-to-then flip as
        # attempt_str_eq, with the variable resolved through
        # frame_locals or a copied value-string temp.
        if not ctx.frame_locals and not ctx.param_temps:
            return "next"
        first = instructions[pos]
        try:
            cond = str_eq_cmp(instructions, pos, ctx.helpers,
                              local=True)
        except Exception:
            cond = None
        if cond is None:
            return "next"
        depth, literal, target, byte_length, text = cond
        stop = take(pos, byte_length)
        variable = ctx.frame_locals.get(depth)
        if variable is None:
            if depth not in ctx.param_temps:
                return "next"
            variable = (ctx.param_temps[depth], "string")
        if variable is None or variable[1] != "string" \
                or stop is None or not note_literal(literal):
            return "next"
        if stop >= len(instructions):
            return "next"
        jmp = instructions[stop]
        if jmp.reloc or (jmp.id != X86_INS_JMP or _has_pfx(jmp.raw, b"\xf2")) \
                or jmp.branch_target is None:
            return "next"
        join = jmp.branch_target
        if target != jmp.end or join <= jmp.end:
            return "next"
        taken_rel = "=" if text == "<>" else "<>"
        header = (f"  if {variable[0]} {taken_rel} "
                  f"{_pas_string_literal(ctx.record_text[literal])} then")
        if len(header) > _STATEMENT_CAP \
                or not far_then_body_ok(first.addr, jmp.end, join):
            return "next"
        consumed.update(range(pos, stop + 1))
        found.conds[first.addr] = (join, header, jmp.end)
        return ("commit", stop + 1)

    def attempt_str_eq_local(pos):
        # A string compare against a caller-frame local: the
        # same shape with a `lea` variable side (see
        # disasm.str_eq_cmp), resolved through frame_locals
        # - or through the temp map for compiler-copied
        # value-string params (see attempt_param_copy) -
        # instead of the variable table. Dormant without a
        # locals map or temp entry (pre-entry and plain spans
        # keep today's behavior exactly).
        if not ctx.frame_locals and not ctx.param_temps:
            return "next"
        first = instructions[pos]
        try:
            cond = str_eq_cmp(instructions, pos, ctx.helpers,
                              local=True)
        except Exception:
            cond = None
        if cond is None:
            return "next"
        depth, literal, target, byte_length, text = cond
        stop = take(pos, byte_length)
        variable = ctx.frame_locals.get(depth)
        if variable is not None and variable[1] != "string":
            return "abort"
        if variable is None:
            # A compiler-copied temp renders as its parameter
            # (see attempt_param_copy): same string shape,
            # parameter name.
            if depth not in ctx.param_temps:
                return "abort"
            variable = (ctx.param_temps[depth], "string")
        if stop is None \
                or not note_literal(literal):
            return "abort"
        header_stop = instructions[stop - 1].end
        if target <= header_stop:
            # A loop-closing compare belongs to the repeat
            # row below (an analyzed site); fall through like
            # the numeric if/repeat split.
            return "next"
        if target != ctx.body_end and target not in by_addr:
            return "abort"
        statement = (f"  if {variable[0]} {text} "
                     f"{_pas_string_literal(ctx.record_text[literal])} then")
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.conds[first.addr] = (target, statement, header_stop)
        return ("commit", stop)

    def attempt_str_eq_table(pos):
        # A scaled table or record string field compared
        # against a code literal (see str_table_eq_cmp). The
        # side resolves through the same sweep layouts as
        # Write and expression rows; folded record fields
        # subtract one from the code counter. Simple
        # then-header shape only; goto/far variants stay for
        # later rows.
        first = instructions[pos]
        try:
            cond = str_table_eq_cmp(instructions, pos, ctx.helpers)
        except Exception:
            cond = None
        if cond is None:
            return "next"
        part, literal, target, byte_length, text = cond
        side = _table_source_text(ctx, part)
        if side is None:
            return "next"
        stop = take(pos, byte_length)
        if stop is None or not note_literal(literal):
            return "abort"
        header_stop = instructions[stop - 1].end
        if target <= header_stop:
            return "next"
        if target != ctx.body_end and target not in by_addr:
            return "abort"
        statement = (f"  if {side} {text} "
                     f"{_pas_string_literal(ctx.record_text[literal])} then")
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.conds[first.addr] = (target, statement, header_stop)
        return ("commit", stop)

    def attempt_arith_if(pos):
        first = instructions[pos]
        # A computed compare (`10 * V rel W`, `(A - N) rel B`)
        # with a skip to a near then-block (probes MULIF in
        # probes/py/arith_probe.py): then-only, like the
        # numeric ifs. A weak shape: failures fall through to
        # later shapes.
        try:
            got = arith_test(instructions, pos)
        except Exception:
            got = None
        if got is None:
            return "next"
        kind, a, b, c, jcc, target, length = got
        stop = take(pos, length)
        cond = arith_cond_text(got, ctx.variables, ctx.prefix) \
            if stop is not None else None
        header_stop = instructions[stop - 1].end \
            if stop is not None else None
        ok = stop is not None and cond is not None
        if ok:
            scoped = check_then_body(instructions, pos, stop - pos,
                                     target, ctx.body_end, by_addr,
                                     jumpers, jumpers)
            ok = scoped is not None
        if ok:
            statement = f"  if {cond} then"
            if len(statement) > _STATEMENT_CAP:
                ok = False
        if ok:
            spans = [(addr, stop) for addr, (stop, _)
                     in found.flats.items()]
            spans += [(addr, t) for addr, (t, _, _)
                      in found.conds.items()]
            spans += [(addr, t) for addr, (_, t, _)
                      in found.ors.items()]
            spans += [(t2, s2) for _, (t2, s2, _)
                      in found.repeats.items()]
            for lo, hi in spans:
                if first.addr < lo < target < hi \
                        or lo < first.addr < hi < target:
                    ok = False
                    break
        if ok:
            consumed.update(range(pos, stop))
            found.conds[first.addr] = (target, statement, header_stop)
            return ("commit", stop)
        return "next"

    def attempt_arith_far(pos):
        first = instructions[pos]
        # A computed compare with skip-past plus an E9
        # transfer (probe SUBFAR in probes/py/arith_probe.py):
        # taken-first far-then, like the guard-to-then flip,
        # with an optional then-tail plus single else (an
        # analyzed site). Anything failing keeps the bare
        # guard-goto below.
        try:
            got = arith_test(instructions, pos)
        except Exception:
            got = None
        if got is None:
            return "next"
        kind, a, b, c, jcc, target, length = got
        if pos + 4 >= len(instructions):
            return "next"
        tr = instructions[pos + 4]
        if tr.reloc or (tr.id != X86_INS_JMP or _has_pfx(tr.raw, b"\xf2")) \
                or tr.raw[:1] != b"\xe9" or len(tr.raw) != 3 \
                or tr.branch_target is None:
            return "next"
        if target != tr.end:
            return "next"
        join = tr.branch_target
        if join == tr.end or join <= first.addr:
            return "next"
        disp = join - tr.end
        if abs(disp) <= 127:
            return "next"
        taken_text = arith_cond_text(got, ctx.variables,
                                     ctx.prefix, taken=True)
        if taken_text is None:
            return "next"
        header = f"  if {taken_text} then"
        if len(header) > _STATEMENT_CAP:
            return "next"
        if not far_then_body_ok(first.addr, tr.end, join):
            # Bare guard-goto fallback (E9 transfer past
            # short range, like the numeric goto row).
            skip_text = arith_cond_text(got, ctx.variables,
                                        ctx.prefix)
            if skip_text is None:
                return "next"
            statement = f"  if {skip_text} then goto L{join:04X};"
            if len(statement) > _STATEMENT_CAP:
                return "next"
            if join != ctx.body_end and join not in by_addr:
                return "next"
            consumed.update(range(pos, pos + 5))
            found.gotos[first.addr] = (
                join, statement, instructions[pos + 4].end)
            return ("commit", pos + 5)
        tail = else_tail_ok(first.addr, tr.end, join)
        final = join
        if tail is not None:
            else_start, final, tail_start = tail
            tpos = by_addr.get(tail_start)
            if tpos is not None:
                consumed.add(tpos)
        consumed.update(range(pos, pos + 5))
        found.conds[first.addr] = (final, header, tr.end)
        if tail is not None:
            found.elses[first.addr] = tail
        return ("commit", pos + 5)

    def attempt_repeat_arith(pos):
        first = instructions[pos]
        # A computed compare with backward continue jumps
        # (probe MULREP in probes/py/arith_probe.py):
        # `repeat body until MUL/SUB-rel` with a near top,
        # like the near-form numeric exits. A weak shape:
        # failures fall through to later shapes.
        tests = []
        top = -1
        nbytes = 0
        p = pos
        while True:
            if p + 3 >= len(instructions):
                break
            try:
                got = arith_test(instructions, p)
            except Exception:
                got = None
            if got is None:
                break
            kind, a, b, c, jcc, target, length = got
            jins = instructions[p + 3]
            if len(jins.raw) != 2 or target >= jins.addr:
                break
            if top < 0:
                top = target
            elif target != top:
                break
            text = arith_cond_text(got, ctx.variables,
                                   ctx.prefix)
            if text is None:
                break
            tests.append(text)
            nbytes += length
            p += 4
        if not tests:
            return "next"
        stop = take(pos, nbytes)
        ok = stop is not None
        statement = ""
        if ok:
            if len(tests) == 1:
                statement = f"  until {tests[0]};"
            else:
                header = _fold_call("  until ",
                                    [f"({text})" for text in tests],
                                    ";", " and")
                if any(len(line) > _STATEMENT_CAP for line in header):
                    ok = False
                else:
                    statement = "\n".join(header)
        if ok and not loop_ok(top, pos, instructions[stop - 1].end):
            ok = False
        if ok:
            consumed.update(range(pos, stop))
            found.repeats[first.addr] = (
                top, instructions[stop - 1].end, statement)
            return ("commit", stop)
        return "next"

    def attempt_num_if(pos):
        first = instructions[pos]
        try:
            numif = num_cond(instructions, pos)
        except Exception:
            numif = None
        # A weak shape (a cmp/jcc also tests loops and
        # arithmetic idioms): failures fall through to later
        # shapes (a repeat exit below) instead of failing
        # the span.
        stop = commit_cond(numif, pos)
        if stop is None:
            return "next"
        return ("commit", stop)

    def attempt_local_if(pos):
        # A frame-local compare-and-skip (probe F1 in
        # probes/py/framelocal_probe.py): the tuple follows
        # num_cond conventions, so the condition renders
        # through if_cond_text against a depth-keyed view of
        # the locals map, and commits through the shared
        # then-if path. Weak like the numeric ifs; failures
        # fall through.
        try:
            got = local_cmp_cond(instructions, pos)
        except Exception:
            got = None
        if got is None:
            return "next"
        _, depth, _, _, _, _, _, _ = got
        entry = ctx.frame_locals.get(depth)
        if entry is None:
            return "next"
        cond = if_cond_text(got, {depth: entry}, "")
        stop = commit_cond(got, pos, cond)
        if stop is None:
            return "next"
        return ("commit", stop)

    def attempt_param_copy(pos):
        # A compiler-copied value-string parameter (probes
        # V1/V2 in probes/py/valstr_probe.py): the prologue
        # drops - TPC regenerates it from the parameter
        # declaration - and its temp depth records the
        # parameter for temp references below. Every copy must
        # name a recovered value-string slot and the temp depth
        # a whole temp unit within the slot count; collisions
        # decline instead of remapping. The prologue must open
        # the body, so dropping it leaves no hole in an asm
        # run; elsewhere the single copy is only claimed, so
        # the bytes stay. Weak like the other prologue shapes;
        # failures fall through.
        first = instructions[pos]
        strings = sum(1 for slot in ctx.slots
                      if not slot.is_var and slot.typename == "string"
                      and slot.capacity is None
                      and not slot.is_link and not slot.is_result)
        capped = sum(1 for slot in ctx.slots
                     if not slot.is_var and slot.typename == "string"
                     and slot.capacity is not None
                     and not slot.is_link and not slot.is_result)

        def slot_of(param: int) -> Optional[Tuple[str, Optional[int]]]:
            for n, slot in enumerate(ctx.slots):
                if slot.offset == param and not slot.is_var \
                        and slot.typename == "string" \
                        and not slot.is_link and not slot.is_result:
                    return param_slot_name(n), slot.capacity
            return None

        def want_depth(capacity: int) -> int:
            # A lone clamped temp plus the result word of a
            # Word function above it (see the result-slot
            # row): procedures, string functions and Boolean
            # functions (whose result hides in the temp box
            # slack) keep the bare temp depth.
            temp = (capacity + 2) // 2 * 2
            if ctx.funct == "Word":
                temp += 2
            return temp

        if first.addr == ctx.body_start:
            try:
                prologue = param_copy_prologue(instructions, pos)
            except Exception:
                prologue = None
            if prologue is not None:
                copies, byte_length = prologue
                # TPC copies every value-string parameter (probe
                # V2: even an unused one), so the prologue must
                # name exactly those slots. Open copies number
                # their temps by 256-byte units; a lone clamped
                # copy names its short temp by its byte depth,
                # which must top-align the temp and fit the
                # frame (probe STRCAP). Mixed or multiple
                # clamped layouts decline here.
                pure_open = capped == 0 and len(copies) == strings
                lone_capped = strings == 0 and capped == 1 \
                    and len(copies) == 1
                if pure_open or lone_capped:
                    stop = take(pos, byte_length)
                    names = []
                    for param, depth, clamp in copies:
                        hit = slot_of(param)
                        if hit is None:
                            names = []
                            break
                        name, capacity = hit
                        if capacity is None:
                            if clamp is not None \
                                    or depth // 0x100 < 1 \
                                    or depth // 0x100 > strings:
                                names = []
                                break
                        else:
                            if clamp != capacity:
                                names = []
                                break
                            want = want_depth(capacity)
                            if depth != want \
                                    or depth > ctx.sub_sp:
                                names = []
                                break
                        if depth in ctx.param_temps \
                                and ctx.param_temps[depth] != name:
                            names = []
                            break
                        names.append((depth, name))
                    if names and stop is not None:
                        consumed.update(range(pos, stop))
                        for depth, name in names:
                            ctx.param_temps[depth] = name
                        found.dropped.update(range(pos, stop))
                        return ("commit", stop)
        try:
            got = param_copy_sequence(instructions, pos)
        except Exception:
            got = None
        if got is None:
            return "next"
        param, depth, byte_length, _, clamp = got
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        hit = slot_of(param)
        if hit is None:
            return "next"
        name, capacity = hit
        if capacity is None:
            if clamp is not None or depth // 0x100 < 1 \
                    or depth // 0x100 > strings:
                return "next"
        else:
            if clamp != capacity:
                return "next"
            want = want_depth(capacity)
            if depth != want or depth > ctx.sub_sp:
                return "next"
        if depth in ctx.param_temps \
                and ctx.param_temps[depth] != name:
            return "next"
        consumed.update(range(pos, stop))
        ctx.param_temps[depth] = name
        return ("commit", stop)

    def _index_text(kind: str, val: int,
                    length_ok: bool = False) -> Optional[str]:
        # Copy index/count operand spelling: immediates
        # spell numerically, frame locals and globals
        # resolve through word/integer names. With
        # `length_ok`, a byte loaded at a named string's
        # base spells that string's Length (the Delete
        # family; a chain row must not use it, see the
        # workspace note). A combined imm-plus-steps
        # adjustment nests Succ/Pred around the imm form
        # (probe copycomputed_probe.py K1: each source
        # adjustment lowers separately), and a two-cell
        # difference spells minuend minus subtrahend
        # (same probe: the subtrahend stages into dx).
        if kind == "imm":
            return str(val)
        if kind == "adj2":
            space, ident, imm, steps, cell = val
            base = _index_text("adj", (space, ident, imm, cell),
                               length_ok=length_ok)
            if base is None:
                return None
            if steps > 0:
                return "Succ(" * steps + base + ")" * steps
            if steps < 0:
                return "Pred(" * -steps + base + ")" * -steps
            return base
        if kind == "sub2":
            minu, (sspace, sident) = val
            minuend = _index_text(minu[0], minu[1],
                                  length_ok=length_ok)
            subtrahend = _index_text(
                "adj", (sspace, sident, 0, "byte"),
                length_ok=length_ok)
            if minuend is None or subtrahend is None:
                return None
            return f"{minuend} - {subtrahend}"
        if kind == "sub2a":
            minu, (sspace, sident), adjust = val
            minuend = _index_text(minu[0], minu[1],
                                  length_ok=length_ok)
            subtrahend = _index_text(
                "adj", (sspace, sident, 0, "byte"),
                length_ok=length_ok)
            if minuend is None or subtrahend is None:
                return None
            return f"{minuend} - {subtrahend} + {adjust}"
        if kind == "local":
            entry = ctx.frame_locals.get(val)
            if entry is None or entry[1] not in ("word", "integer"):
                return None
            return entry[0]
        if kind == "adj":
            space, ident, adjust, cell = val
            if space == "farray":
                # An element length byte at a scaled frame-array
                # address spells that element's Length (probes
                # T3/T4 in probes/py/threadcopy_probe.py) - only
                # as a Copy count with length_ok, mirroring the
                # plain Length spelling below.
                if not length_ok or cell != "byte":
                    return None
                elem = _frame_array_element(ctx, *ident)
                if elem is None:
                    return None
                name = f"Length({elem})"
            elif space == "local":
                entry = ctx.frame_locals.get(ident)
                if entry is None or entry[1] != cell:
                    if not length_ok or cell != "byte":
                        return None
                    resolved = _frame_string(ident)
                    if resolved is None:
                        return None
                    name = f"Length({resolved[1]})"
                else:
                    name = entry[0]
            else:
                var = ctx.variables.get(ident)
                if var is None or var[1] != cell:
                    if not length_ok or var is None \
                            or var[1] != "string" or cell != "byte":
                        return None
                    name = f"Length({ctx.prefix}{var[0]})"
                else:
                    name = f"{ctx.prefix}{var[0]}"
            if adjust > 0:
                return f"{name} + {adjust}"
            if adjust < 0:
                return f"{name} - {-adjust}"
            return name
        var = ctx.variables.get(val)
        if var is None or var[1] not in ("word", "integer"):
            return None
        return f"{ctx.prefix}{var[0]}"

    def _temp_scratch_free(depth: int, stop: Optional[int] = None) -> bool:
        # A chain temp must be scratch: unnamed anywhere
        # (temps, named locals - including inside a named
        # string's extent - all claim otherwise), and, past
        # a given stop, never referenced later in the span
        # (a real local read back would make the chain a
        # plain copy, an unbanked reading).
        from .reconstruct import _bp_operands
        if depth in ctx.param_temps or depth in ctx.frame_locals:
            return False
        for base, (_, kind) in ctx.frame_locals.items():
            if kind == "string" and base - 255 <= depth <= base:
                return False
        if stop is None:
            return True
        for ins in instructions[stop:]:
            for off, _ in _bp_operands(ins):
                if off == -depth:
                    return False
        return True

    def _temp_slot_write(n: int, depth: int) -> bool:
        # A use that redefines the slot: another chain
        # definer or an assignback dest at this depth.
        # Anything else (loads, compares, address arms of
        # other shapes) observes the value instead.
        try:
            got = str_expr_def(instructions, n, ctx.helpers)
        except Exception:
            got = None
        if got is not None and got[1] == depth:
            return True
        try:
            call = str_expr_calldef(instructions, n, span_set, ret_plus,
                                    ctx.helpers, ctx.paragraph)
        except Exception:
            call = None
        if call is not None and call[0] == depth:
            return True
        # A Copy() result arm with a computed source still
        # writes its first-pushed temp, even though the source
        # row declines (computed pointer fields): count
        # that arm as a redefinition so sibling chains sharing
        # the scratch slot stay convertible.
        if n > 0 and instructions[n - 1].id != X86_INS_PUSH:
            try:
                arm = str_chain_arm(instructions, n)
            except Exception:
                arm = None
            if arm is not None and arm[0] == "lea" and arm[1] == depth:
                for nxt in instructions[n + 3:n + 16]:
                    if nxt.far_call is not None:
                        helper = ctx.helpers.get(nxt.far_call[1])
                        if helper is not None \
                                and helper.name == "str_copy_fn":
                            return True
                        break
                    if nxt.mnemonic.startswith("j") \
                            or ((nxt.id == X86_INS_CALL and not _has_pfx(nxt.raw, b"\xf2")) or (nxt.id == X86_INS_RETF and not _has_pfx(nxt.raw, b"\xf2"))):
                        break
        try:
            tail = str_expr_tail(instructions, n, ctx.helpers)
        except Exception:
            tail = None
        if tail is not None and tail[0] == "lea" \
                and tail[1] == depth:
            return True
        return False

    def _temp_dead_slot(depth: int, pos: int, stop: int) -> bool:
        # A slot doubling as chain scratch (an analyzed site
        # reuses the chain's own scratch): never a
        # param temp (live by definition) nor inside a
        # named string/Text extent (the definer would
        # corrupt it), and never read outside the chain -
        # earlier reads belong to a previous incarnation
        # the definer honestly destroys, later reads would
        # consume the accumulator as the variable's value.
        # Known redefinitions (see _temp_slot_write) stay
        # honest; anything else declines.
        if depth in ctx.param_temps:
            return False
        for base, (_, kind) in ctx.frame_locals.items():
            if kind in ("string", "text") and depth != base \
                    and base - 255 <= depth <= base:
                return False
        for n, ins in enumerate(instructions):
            if pos <= n < stop:
                continue
            if not any(off == -depth
                       for off, _ in _bp_operands(ins)):
                continue
            if _temp_slot_write(n, depth):
                continue
            return False
        return True

    def _calldef_chain(pos):
        # A chain opened by a string-function call (see
        # str_expr_calldef): the result-ptr temp, a callee
        # with a string result slot, true arguments rendered
        # like caller rows - then accumulator appends and
        # the assignback exactly like str_expr_chain.
        # Returns its tuple shape with a ("call", target,
        # texts) head part, else None. Weak like the plain
        # chain; failures fall through.
        if not ret_plus:
            return None
        try:
            hit = str_expr_calldef(
                instructions, pos, span_set, ret_plus,
                ctx.helpers, ctx.paragraph)
        except Exception:
            hit = None
        if hit is None:
            return None
        temp, target, args, deflen = hit
        slots = ctx.params.get(target)
        if slots is None:
            return None
        result = next((s for s in slots if s.is_result), None)
        if result is None or result.typename != "string":
            return None
        # P-names and forwards cover every span start (see
        # the interface/implementation forward blocks), so
        # no entries check: the recognizer already matched
        # a located span.
        declarable = [s for s in slots
                      if not s.is_link and not s.is_result]
        if len(args) - 1 != len(declarable):
            return None
        texts = []
        cursor = pos + 3
        for slot, (kind, pushes, _) in zip(declarable, args[1:]):
            if (slot.size == 2 and (kind, pushes) != ("word", 1)) \
                    or (slot.size in (4, 6)
                        and (kind, pushes) not in (("far", 2),
                                                   ("long", 2))):
                return None
            text = _param_arg_text(instructions, cursor, slot,
                                   ctx.variables, ctx.record_text,
                                   ctx.prefix, found.order,
                                   ctx.frame_locals, ctx.slots,
                                   ctx.table_layouts,
                                   ctx.frame_caps, ctx.string_caps,
                                   sink=ctx.vrelax)
            if text is None:
                return None
            texts.append(text)
            if kind == "word":
                cursor += 2 \
                    if instructions[cursor].id == X86_INS_MOV \
                    else 1
            else:
                cursor += 3
        parts = [("call", target, tuple(texts))]
        apos = _adv_chain(instructions, pos, deflen)
        if apos is None:
            return None
        while True:
            try:
                got = str_expr_append(instructions, apos, ctx.helpers)
            except Exception:
                got = None
            if got is None:
                break
            part, alen = got
            apos = _adv_chain(instructions, apos, alen)
            if apos is None:
                return None
            parts.append(part)
        try:
            got = str_expr_tail(instructions, apos, ctx.helpers)
        except Exception:
            return None
        if got is None:
            return None
        dst_kind, dst, maxlen, taillen = got
        stop = _adv_chain(instructions, apos, taillen)
        if stop is None:
            return None
        length = sum(len(ins.raw) for ins in instructions[pos:stop])
        return temp, parts, dst_kind, dst, maxlen, length

    def attempt_expr_call(pos):
        # A string-expression chain passed as a call argument
        # (`F('s' + L)` and `G(H(X), 1, 1, L)`): the accumulator
        # far pointer left on the stack supplies the first
        # string slot, then the remaining arguments and the
        # call follow. No str_insert tail exists.
        first = instructions[pos]
        parts: List[Tuple] = []
        try:
            defn = str_expr_def(instructions, pos, ctx.helpers)
        except Exception:
            defn = None
        if defn is not None:
            core, temp, inputs, deflen = defn
            cursor = _adv_chain(instructions, pos, deflen)
            if cursor is None:
                return "next"
            if core == "copyfn":
                src, idx, cnt = inputs
                parts = [("copyfn", src, idx, cnt)]
            elif core == "char":
                parts = [("char",) + inputs]
            elif inputs[0][0] in ("table", "ptable"):
                parts = [inputs[0]]
            else:
                parts = [("src",) + inputs[0]]
            while True:
                got = None
                try:
                    got = str_expr_append(instructions, cursor,
                                          ctx.helpers)
                except Exception:
                    got = None
                if got is not None:
                    part, alen = got
                    cursor = _adv_chain(instructions, cursor, alen)
                    if cursor is None:
                        return "next"
                    parts.append(part)
                    continue
                if not ret_plus:
                    break
                try:
                    cgot = str_expr_append_calldef(
                        instructions, cursor, span_set, ret_plus,
                        ctx.helpers, ctx.paragraph)
                except Exception:
                    cgot = None
                if cgot is None:
                    break
                (_, target, args), alen = cgot
                cursor = _adv_chain(instructions, cursor, alen)
                if cursor is None:
                    return "next"
                parts.append(("callsrc", target, args))
            call_pos = cursor
        else:
            if not ret_plus:
                return "next"
            try:
                cgot = str_expr_calldef(
                    instructions, pos, span_set, ret_plus,
                    ctx.helpers, ctx.paragraph)
            except Exception:
                cgot = None
            if cgot is None:
                return "next"
            temp, target, args, deflen = cgot
            parts = [("callsrc", target, args)]
            call_pos = _adv_chain(instructions, pos, deflen)
            if call_pos is None:
                return "next"
        try:
            hit = call_with_args(instructions, call_pos, span_set,
                                 ret_of, ctx.paragraph, pushed_bias=4)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        target, args, call_len = hit
        slots = ctx.params.get(target)
        if slots is None:
            return "next"
        declarable = [s for s in slots
                      if not getattr(s, "is_link", False)
                      and not getattr(s, "is_result", False)]
        if not declarable or declarable[0].size != 4 \
                or declarable[0].typename != "string" \
                or len(declarable) != len(args) + 1:
            return "next"
        rendered: List[str] = []
        for part in parts:
            if part[0] == "char":
                _, space, ident, adjust = part
                if space == "indexed":
                    text = _char_src_text(ctx, space, ident,
                                          index=adjust)
                else:
                    text = _char_src_text(ctx, space, ident)
                if text is None:
                    return "next"
                rendered.append(text)
            elif part[0] == "copyfn":
                _, src, idx, cnt = part
                if src[0] == "table":
                    src_text = _table_source_text(ctx, src)
                elif src[0] == "ptable":
                    src_text = _ptr_table_text(ctx, src)
                else:
                    src_text = _str_src_text(src[0], src[1])
                idx_text = _index_text(idx[0], idx[1], length_ok=True)
                cnt_text = _index_text(cnt[0], cnt[1], length_ok=True)
                if src_text is None or idx_text is None \
                        or cnt_text is None:
                    return "next"
                rendered.append(
                    f"Copy({src_text}, {idx_text}, {cnt_text})")
            elif part[0] == "callsrc":
                _, callee, cargs = part
                cslots = ctx.params.get(callee)
                if cslots is None:
                    return "next"
                cdecl = [s for s in cslots
                         if not getattr(s, "is_link", False)
                         and not getattr(s, "is_result", False)]
                if len(cdecl) != len(cargs) - 1:
                    return "next"
                texts: List[str] = []
                for slot, (kind, pushes, start) in zip(cdecl,
                                                       cargs[1:]):
                    if (slot.size == 2
                            and (kind, pushes) != ("word", 1)) \
                            or (slot.size in (4, 6)
                                and (kind, pushes) not in
                                (("far", 2), ("frame", 2), ("table", 2),
                                 ("long", 2))):
                        return "next"
                    text = _param_arg_text(
                        instructions, start, slot, ctx.variables,
                        ctx.record_text, ctx.prefix, found.order,
                        ctx.frame_locals, ctx.slots, ctx.table_layouts,
                        ctx.frame_caps, ctx.string_caps,
                        sink=ctx.vrelax)
                    if text is None:
                        return "next"
                    texts.append(text)
                rendered.append(
                    f"{ctx.own_name(callee)}({', '.join(texts)})")
            elif part[0] == "table":
                text = _table_source_text(ctx, part)
                if text is None:
                    return "next"
                rendered.append(text)
            elif part[0] == "ptable":
                text = _ptr_table_text(ctx, part)
                if text is None:
                    return "next"
                rendered.append(text)
            else:
                src_text = _str_src_text(part[1], part[2])
                if src_text is None:
                    return "next"
                rendered.append(src_text)
        expr = rendered[0]
        for part in rendered[1:]:
            expr += f" + {part}"
        texts = [expr]
        for slot, (kind, pushes, start) in zip(declarable[1:], args):
            if (slot.size == 2 and (kind, pushes) != ("word", 1)) \
                    or (slot.size in (4, 6)
                        and (kind, pushes) not in
                        (("far", 2), ("frame", 2), ("table", 2),
                         ("long", 2))):
                return "next"
            text = _param_arg_text(
                instructions, start, slot, ctx.variables,
                ctx.record_text, ctx.prefix, found.order,
                ctx.frame_locals, ctx.slots, ctx.table_layouts,
                ctx.frame_caps, ctx.string_caps,
                sink=ctx.vrelax)
            if text is None:
                return "next"
            texts.append(text)
        statement = f"  {ctx.own_name(target)}({', '.join(texts)});"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        stop_pos = _adv_chain(instructions, call_pos, call_len)
        if stop_pos is None:
            return "next"
        byte_length = instructions[stop_pos - 1].end - first.addr
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        for mid in range(pos, stop):
            for origin in jumpers.get(instructions[mid].addr, []):
                opos = by_addr.get(origin)
                if opos is None or (opos < pos and mid > pos):
                    return "next"
        if not _temp_scratch_free(temp, stop) \
                and not _temp_dead_slot(temp, pos, stop):
            return "next"
        if not ctx.allow_temps:
            return "next"
        consumed.update(range(pos, stop))
        ctx.frame_ws[0] = max(ctx.frame_ws[0],
                              _string_chain_levels(parts))
        ctx.chain_temps.append((temp, _string_chain_levels(parts)))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_chain_arg_call(pos):
        first = instructions[pos]
        # String expressions passed straight to a procedure (probe
        # strarg_probe.py SA1): a run of chain definers and
        # appends, then the call. TPC pushes arguments in
        # declaration order, so the first definer is the first
        # parameter; each argument banks the levels TPC reserves
        # for its own temp.
        try:
            hit = str_chain_arg_call(instructions, pos, span_set,
                                     ret_of, ctx.helpers,
                                     ctx.paragraph,
                                     cross_bytes=ctx.cross_bytes)
        except Exception:
            hit = None
        if hit is None:
            return attempt_mixed_chain_call(pos)
        target, args, byte_length = hit
        if target >= 1 << 16:
            seg, off = target >> 16, target & 0xFFFF
            slots = ctx.cross_slots.get((seg, off))
            callee = ctx.cross_names.get((seg, off))
        else:
            slots = ctx.params.get(target)
            callee = ctx.own_name(target)
        if slots is None or callee is None:
            return "next"
        declarable = [s for s in slots
                      if not getattr(s, "is_link", False)
                      and not getattr(s, "is_result", False)]
        if len(declarable) != len(args):
            return "next"
        if any(s.size != 4 or s.typename != "string"
               or getattr(s, "is_var", False) for s in declarable):
            return "next"
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        for mid in range(pos, stop):
            for origin in jumpers.get(instructions[mid].addr, []):
                opos = by_addr.get(origin)
                if opos is None or (opos < pos and mid > pos):
                    return "next"
        texts: List[str] = []
        level = 0
        for temp, parts in args:
            if not _temp_scratch_free(temp, stop) \
                    and not _temp_dead_slot(temp, pos, stop):
                return "next"
            rendered: List[str] = []
            for part in parts:
                if part[0] == "def":
                    core, inputs = part[1], part[2]
                    if core == "copy":
                        src = inputs[0]
                    elif core == "copyfn":
                        src, idx, cnt = inputs
                    elif core == "char":
                        space, ident, adjust = inputs
                        if space == "indexed":
                            ctext = _char_src_text(ctx, space, ident,
                                                   index=adjust)
                        else:
                            ctext = _char_src_text(ctx, space, ident)
                        if ctext is None:
                            return "next"
                        rendered.append(ctext)
                        continue
                    else:
                        return "next"
                    if src[0] == "table":
                        src_text = _table_source_text(ctx, src)
                    elif src[0] == "ptable":
                        src_text = _ptr_table_text(ctx, src)
                    else:
                        src_text = _str_src_text(src[0], src[1])
                    if src_text is None:
                        return "next"
                    if core == "copy":
                        rendered.append(src_text)
                    else:
                        idx_text = _index_text(idx[0], idx[1], length_ok=True)
                        cnt_text = _index_text(cnt[0], cnt[1], length_ok=True)
                        if idx_text is None or cnt_text is None:
                            return "next"
                        rendered.append(
                            f"Copy({src_text}, {idx_text}, {cnt_text})")
                elif part[0] == "src":
                    text = _str_src_text(part[1], part[2])
                    if text is None:
                        return "next"
                    rendered.append(text)
                elif part[0] == "table":
                    text = _table_source_text(ctx, part)
                    if text is None:
                        return "next"
                    rendered.append(text)
                elif part[0] == "ptable":
                    text = _ptr_table_text(ctx, part)
                    if text is None:
                        return "next"
                    rendered.append(text)
                else:
                    return "next"
            if not rendered:
                return "next"
            expr = rendered[0]
            for add in rendered[1:]:
                expr = f"{expr} + {add}"
            texts.append(expr)
            level += max(1, _string_chain_levels(parts))
        # TPC pushes arguments in declaration order, so the
        # first definer in the bytes is the first parameter.
        statement = f"  {callee}({', '.join(texts)});"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        if not ctx.allow_temps:
            return "next"
        consumed.update(range(pos, stop))
        ctx.frame_ws[0] = max(ctx.frame_ws[0], level)
        at = 0
        for temp, parts in args:
            at += max(1, _string_chain_levels(parts))
            ctx.chain_temps.append((temp, at))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_mixed_chain_call(pos):
        first = instructions[pos]
        # String expressions beside plain arguments (probe
        # chainargmixed_probe.py M1-M8): each chain evaluates
        # into its own temp whose pointer stays on the stack,
        # plain arguments push inline in declaration order,
        # and the call's ret N covers every argument. A chain
        # only ever feeds a value string slot (an expression
        # cannot satisfy `var` - TPC reports Error 20).
        try:
            mhit = str_mixed_arg_call(instructions, pos, span_set,
                                      ret_of, ctx.helpers,
                                      ctx.paragraph,
                                      cross_bytes=ctx.cross_bytes)
        except Exception:
            mhit = None
        if mhit is None:
            return "next"
        target, items, byte_length = mhit
        if target >= 1 << 16:
            seg, off = target >> 16, target & 0xFFFF
            slots = ctx.cross_slots.get((seg, off))
            callee = ctx.cross_names.get((seg, off))
        else:
            slots = ctx.params.get(target)
            callee = ctx.own_name(target)
        if slots is None or callee is None:
            return "next"
        declarable = [s for s in slots
                      if not getattr(s, "is_link", False)
                      and not getattr(s, "is_result", False)]
        if len(declarable) != len(items):
            return "next"
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        for mid in range(pos, stop):
            for origin in jumpers.get(instructions[mid].addr, []):
                opos = by_addr.get(origin)
                if opos is None or (opos < pos and mid > pos):
                    return "next"
        texts: List[str] = []
        level = 0
        for item, slot in zip(items, declarable):
            if item[0] == "chain":
                if slot.size != 4 or slot.typename != "string" \
                        or getattr(slot, "is_var", False):
                    return "next"
                _, temp, parts = item
                if not _temp_scratch_free(temp, stop) \
                        and not _temp_dead_slot(temp, pos, stop):
                    return "next"
                rendered: List[str] = []
                for part in parts:
                    if part[0] == "def":
                        core, inputs = part[1], part[2]
                        if core == "copy":
                            src = inputs[0]
                        elif core == "copyfn":
                            src, idx, cnt = inputs
                        elif core == "char":
                            space, ident, adjust = inputs
                            if space == "indexed":
                                ctext = _char_src_text(ctx, space, ident,
                                                       index=adjust)
                            else:
                                ctext = _char_src_text(ctx, space, ident)
                            if ctext is None:
                                return "next"
                            rendered.append(ctext)
                            continue
                        else:
                            return "next"
                        if src[0] == "table":
                            src_text = _table_source_text(ctx, src)
                        elif src[0] == "ptable":
                            src_text = _ptr_table_text(ctx, src)
                        else:
                            src_text = _str_src_text(src[0], src[1])
                        if src_text is None:
                            return "next"
                        if core == "copy":
                            rendered.append(src_text)
                        else:
                            idx_text = _index_text(idx[0], idx[1],
                                                   length_ok=True)
                            cnt_text = _index_text(cnt[0], cnt[1],
                                                   length_ok=True)
                            if idx_text is None or cnt_text is None:
                                return "next"
                            rendered.append(
                                f"Copy({src_text}, {idx_text}, "
                                f"{cnt_text})")
                    elif part[0] == "src":
                        text = _str_src_text(part[1], part[2])
                        if text is None:
                            return "next"
                        rendered.append(text)
                    elif part[0] == "table":
                        text = _table_source_text(ctx, part)
                        if text is None:
                            return "next"
                        rendered.append(text)
                    elif part[0] == "ptable":
                        text = _ptr_table_text(ctx, part)
                        if text is None:
                            return "next"
                        rendered.append(text)
                    else:
                        return "next"
                if not rendered:
                    return "next"
                expr = rendered[0]
                for add in rendered[1:]:
                    expr = f"{expr} + {add}"
                texts.append(expr)
                level += max(1, _string_chain_levels(parts))
                continue
            _, kind, pushes, start = item
            if (slot.size == 2 and (kind, pushes) != ("word", 1)) \
                    or (slot.size in (4, 6)
                        and (kind, pushes) not in
                        (("far", 2), ("frame", 2), ("table", 2),
                         ("long", 2))):
                return "next"
            text = _param_arg_text(
                instructions, start, slot, ctx.variables,
                ctx.record_text, ctx.prefix, found.order,
                ctx.frame_locals, ctx.slots, ctx.table_layouts,
                ctx.frame_caps, ctx.string_caps,
                sink=ctx.vrelax)
            if text is None:
                return "next"
            texts.append(text)
        statement = f"  {callee}({', '.join(texts)});"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        if not ctx.allow_temps:
            return "next"
        consumed.update(range(pos, stop))
        ctx.frame_ws[0] = max(ctx.frame_ws[0], level)
        at = 0
        for item in items:
            if item[0] != "chain":
                continue
            _, temp, parts = item
            at += max(1, _string_chain_levels(parts))
            ctx.chain_temps.append((temp, at))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_expr_chain(pos):
        first = instructions[pos]
        # One string-expression chain, matched atomically
        # (see str_expr_chain): a definer plus accumulator
        # appends plus the assignback, strictly adjacent -
        # gaps mean separate statements, and an unclosed
        # chain stays bytes (the order gate would strand its
        # literals otherwise). The temp must be scratch
        # (unnamed, never read back - a real local read
        # back would make it a plain copy, unbanked) or a
        # named slot with no reads outside the chain (see
        # _temp_dead_slot), and no branch may land inside -
        # the middle has no source position. Weak like the
        # plain assign; failures fall through.
        try:
            got = str_expr_chain(instructions, pos, ctx.helpers,
                                 span_starts=span_set,
                                 ret_plus=ret_plus,
                                 paragraph=ctx.paragraph)
        except Exception:
            got = None
        if got is None:
            got = _calldef_chain(pos)
            if got is None:
                return "next"
        temp, parts, dst_kind, dst, maxlen, byte_length = got
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        # Named temps pass through here: the scratch rule
        # below admits dead slots (see _temp_dead_slot).
        # Unnamed temps face the identical verdict either
        # way, so no early-out is lost.
        for mid in range(pos, stop):
            for origin in jumpers.get(instructions[mid].addr, []):
                opos = by_addr.get(origin)
                if opos is None:
                    return "next"
                if opos >= stop and mid > pos:
                    return "next"
                # Outside entries may only open the chain
                # (a then-block body, or a loop-back edge to
                # its start - probes R1/R2 pin the geometry,
                # R33-R35 the temp slot against the for-bound
                # temp below) - never its middle, which has
                # no source position.
                if opos < pos and mid > pos:
                    return "next"
        if dst_kind == "mov":
            record = _record_field_at(ctx, dst)
            if record is not None:
                target, kind, capacity = record
                if kind != "string" or capacity != maxlen:
                    return "next"
                dest = target
            else:
                var = ctx.variables.get(dst)
                if var is None or var[1] != "string" \
                        or ctx.string_caps.get(dst, 0xFF) != maxlen:
                    return "next"
                dest = f"{ctx.prefix}{var[0]}"
        elif dst_kind == "table":
            dest = _table_source_text(ctx, dst, maxlen)
            if dest is None:
                return "next"
        elif dst_kind == "farray":
            # A scaled frame string-array element as
            # destination (probes F1-F4 in
            # probes/py/farraytail_probe.py): the bounded
            # copy's maxlen is the element capacity, stride
            # minus one, like the frame-array Read rows.
            folded, stride, counter = dst
            if maxlen != stride - 1:
                return "next"
            dest = _frame_array_element(ctx, folded, stride,
                                        counter)
            if dest is None:
                return "next"
        elif dst_kind == "ptable":
            dest = _ptr_table_text(ctx, dst, maxlen)
            if dest is None:
                return "next"
        elif dst_kind == "ptr":
            # A far `var string` parameter is an open string.
            if maxlen != 0xFF:
                return "next"
            dest = _far_string_param(ctx, dst, var_only=True)
            if dest is None:
                return "next"
        else:
            resolved = _frame_string(dst)
            if resolved is None:
                return "next"
            if ctx.frame_caps.get(dst, 0xFF) != maxlen:
                return "next"
            dest = resolved[1]
        rendered: List[str] = []
        for part in parts:
            if part[0] == "threaded":
                # A char operand carried in its own scratch
                # temp plus a bare append (probe C1 in
                # probes/py/concatchain_probe.py): the chain
                # reads the char operand like a plain `+`
                # part; the spelling (`+` vs `Concat`) rides
                # the temp geometry (see the commit below).
                _, _, space, ident, adjust, _temp = part
                if space == "indexed":
                    text = _char_src_text(ctx, space, ident,
                                          index=adjust)
                else:
                    text = _char_src_text(ctx, space, ident)
                if text is None:
                    return "next"
                rendered.append(text)
            elif part[0] == "char":
                # A Char materialized through str_of_char: the
                # chain spells the assignment from the char
                # operand alone (probe CS1..CS7 in
                # probes/py/charassign_probe.py).
                _, space, ident, adjust = part
                if space == "indexed":
                    text = _char_src_text(ctx, space, ident,
                                          index=adjust)
                else:
                    text = _char_src_text(ctx, space, ident)
                if text is None:
                    return "next"
                rendered.append(text)
            elif part[0] == "copyfn":
                _, src, idx, cnt = part
                if src[0] == "table":
                    # A scaled string-table element as the
                    # Copy source (folded 1-based record arrays
                    # rebase here).
                    src_text = _table_source_text(ctx, src)
                elif src[0] == "ptable":
                    # A pointer-table field is a far source
                    # part, not a (kind, value) arm: its value
                    # is the whole field tuple.
                    src_text = _ptr_table_text(ctx, src)
                elif src[0] == "farray":
                    # A scaled frame string-array element
                    # (probe T3 in probes/py/threadcopy_probe.py).
                    src_text = _frame_array_element(ctx, *src[1])
                else:
                    src_text = _str_src_text(src[0], src[1])
                idx_text = _index_text(idx[0], idx[1], length_ok=True)
                cnt_text = _index_text(cnt[0], cnt[1], length_ok=True)
                if src_text is None or idx_text is None \
                        or cnt_text is None:
                    return "next"
                rendered.append(
                    f"Copy({src_text}, {idx_text}, {cnt_text})")
            elif part[0] == "tcopyfn":
                # A Copy result threaded through a bare append
                # (probe T4 in probes/py/threadcopy_probe.py):
                # renders exactly like the defining Copy, while
                # the operand temp rides the geometry checks
                # below like a threaded char operand.
                _, src, idx, cnt, _temp = part
                if src[0] == "table":
                    src_text = _table_source_text(ctx, src)
                elif src[0] == "ptable":
                    src_text = _ptr_table_text(ctx, src)
                elif src[0] == "farray":
                    src_text = _frame_array_element(ctx, *src[1])
                else:
                    src_text = _str_src_text(src[0], src[1])
                idx_text = _index_text(idx[0], idx[1], length_ok=True)
                cnt_text = _index_text(cnt[0], cnt[1], length_ok=True)
                if src_text is None or idx_text is None \
                        or cnt_text is None:
                    return "next"
                rendered.append(
                    f"Copy({src_text}, {idx_text}, {cnt_text})")
            elif part[0] == "callsrc":
                _, target, args = part
                slots = ctx.params.get(target)
                if slots is None:
                    return "next"
                declarable = [s for s in slots
                              if not getattr(s, "is_link", False)
                              and not getattr(s, "is_result", False)]
                if len(declarable) != len(args) - 1:
                    return "next"
                texts: List[str] = []
                for slot, (kind, pushes, start) in zip(declarable,
                                                       args[1:]):
                    if (slot.size == 2
                            and (kind, pushes) != ("word", 1)) \
                            or (slot.size in (4, 6)
                                and (kind, pushes) not in
                                (("far", 2), ("frame", 2), ("table", 2),
                                 ("long", 2))):
                        return "next"
                    text = _param_arg_text(
                        instructions, start, slot, ctx.variables,
                        ctx.record_text, ctx.prefix, found.order,
                        ctx.frame_locals, ctx.slots, ctx.table_layouts,
                        ctx.frame_caps, ctx.string_caps,
                        sink=ctx.vrelax)
                    if text is None:
                        return "next"
                    texts.append(text)
                rendered.append(
                    f"{ctx.own_name(target)}({', '.join(texts)})")
            elif part[0] == "call":
                _, target, texts = part
                rendered.append(
                    f"{ctx.own_name(target)}({', '.join(texts)})")
            elif part[0] == "table":
                text = _table_source_text(ctx, part)
                if text is None:
                    return "next"
                rendered.append(text)
            elif part[0] == "ptable":
                text = _ptr_table_text(ctx, part)
                if text is None:
                    return "next"
                rendered.append(text)
            else:
                src_text = _str_src_text(part[1], part[2])
                if src_text is None:
                    return "next"
                rendered.append(src_text)
        expr = rendered[0]
        for part in rendered[1:]:
            expr += f" + {part}"
        # TPC places a string function's result temp nearer bp than
        # the accumulator under `+`, and deeper under `Concat`
        # (probes STA/STF in probes/py/strtemp_probe.py; both
        # spellings are otherwise byte-identical), so a call result
        # deeper than the chain temp spells the chain as Concat.
        # The same holds for a threaded char operand (probe C1
        # in probes/py/concatchain_probe.py): `+` puts the
        # accumulator fresh-below the operand, `Concat` reuses
        # the top dead level for it - so the spelling rides the
        # observed temp geometry.
        deeper = False
        for part in parts:
            if part[0] == "callsrc" and part[2]:
                arm = lea_str_arm(instructions, part[2][0][2])
                if arm is not None and arm[0] > temp:
                    deeper = True
        threaded_concat = any(part[0] == "threaded" and part[5] > temp
                              for part in parts)
        tcopy_concat = any(part[0] == "tcopyfn" and part[4] > temp
                           for part in parts)
        if deeper and len(rendered) > 1:
            expr = f"Concat({', '.join(rendered)})"
        elif threaded_concat or tcopy_concat:
            expr = f"Concat({', '.join(rendered)})"
        statement = f"  {dest} := {expr};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        if not _temp_scratch_free(temp, stop) \
                and not _temp_dead_slot(temp, pos, stop):
            return "next"
        if not ctx.allow_temps:
            return "next"
        level = _string_chain_levels(parts)
        for part in parts:
            if part[0] != "threaded":
                continue
            # The operand temp must be scratch and land exactly
            # one level below the accumulator (probe C1 in
            # probes/py/concatchain_probe.py): the `+`
            # spelling puts the operand above instead, which
            # no proven game site shows yet - those stay raw.
            _, _, _, _, _, otemp = part
            if otemp <= temp:
                return "next"
            if not _temp_scratch_free(otemp, stop) \
                    and not _temp_dead_slot(otemp, pos, stop):
                return "next"
            if otemp != ctx.sub_sp - 256 * (level - 2) - 2 \
                    and otemp != ctx.sub_sp - 256 * (level - 2):
                return "next"
            ctx.chain_temps.append((otemp, level - 1))
        for part in parts:
            if part[0] != "tcopyfn":
                continue
            # A threaded Copy operand lands exactly like a
            # threaded char one (probes T1-T4 in
            # probes/py/threadcopy_probe.py): scratch, one
            # level below the accumulator, spelling Concat
            # when deeper than it.
            _, _, _, _, otemp = part
            if otemp <= temp:
                return "next"
            if not _temp_scratch_free(otemp, stop) \
                    and not _temp_dead_slot(otemp, pos, stop):
                return "next"
            if otemp != ctx.sub_sp - 256 * (level - 2) - 2 \
                    and otemp != ctx.sub_sp - 256 * (level - 2):
                return "next"
            ctx.chain_temps.append((otemp, level - 1))
        consumed.update(range(pos, stop))
        ctx.frame_ws[0] = max(ctx.frame_ws[0], level)
        ctx.chain_temps.append((temp, level))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_record_str_assign(pos):
        first = instructions[pos]
        try:
            lit = str_chain_arm(instructions, pos)
            dest = str_chain_arm(instructions, pos + 3)
        except Exception:
            return "next"
        if lit is None or lit[0] != "lit" \
                or dest is None or dest[0] != "mov":
            return "next"
        stop = pos + 6
        if stop + 3 > len(instructions):
            return "next"
        mov_ax, push_ax, call = instructions[stop:stop + 3]
        if mov_ax.raw[:1] != b"\xb8" or len(mov_ax.raw) != 3 \
                or mov_ax.reloc or push_ax.raw != b"\x50" \
                or push_ax.reloc or call.id != X86_INS_LCALL \
                or call.far_call is None:
            return "next"
        shape = ctx.helpers.get(call.far_call[1])
        if shape is None or shape.name != "str_insert":
            return "next"
        maxlen = int.from_bytes(mov_ax.raw[1:3], "little")
        field = _record_field_at(ctx, dest[1])
        if field is None:
            return "next"
        target, kind, capacity = field
        if kind != "string" or capacity != maxlen:
            return "next"
        literal = ctx.record_text.get(lit[1])
        if literal is None or not note_literal(lit[1]):
            return "next"
        statement = f"  {target} := {_pas_string_literal(literal)};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop + 3))
        found.flats[first.addr] = (instructions[stop + 2].end,
                                   [statement])
        return ("commit", stop + 3)

    def _counter_text(space: str, ident: int) -> Optional[str]:
        # Index-counter spelling shared by the indexed
        # rows: frame locals and globals resolve through
        # byte/word/integer names.
        if space == "local":
            entry = ctx.frame_locals.get(ident)
            if entry is None \
                    or entry[1] not in ("byte", "word", "integer"):
                return None
            return entry[0]
        var = ctx.variables.get(ident)
        if var is None or var[1] not in ("byte", "word", "integer"):
            return None
        return f"{ctx.prefix}{var[0]}"

    def attempt_indexed_assign(pos):
        first = instructions[pos]
        # A table-assign through a scaled index (probe W1 in
        # probes/py/tableidx_probe.py):
        # literal, index chain, explicit base, maxlen, and
        # the bounded-copy call. Dormant without a matching
        # table layout (factor and capacity agree); the
        # counter renders through locals and globals.
        try:
            got = indexed_str_assign(instructions, pos, ctx.helpers)
        except Exception:
            got = None
        if got is None:
            return "next"
        literal, counter, factor, base, maxlen, byte_length = got
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        index_text = _counter_text(counter[0], counter[1])
        if index_text is None:
            return "next"
        layout = ctx.table_layouts.get(base)
        if layout is not None and layout[1] == factor:
            count, _, elem, capacity = layout
            if elem != "string" or capacity != maxlen:
                return "next"
            variable = ctx.variables.get(base)
            if variable is None or variable[1] != "table":
                return "next"
            if not note_literal(literal):
                return "next"
            statement = (
                f"  {ctx.prefix}{variable[0]}[{index_text}] := "
                f"{_pas_string_literal(ctx.record_text[literal])};")
            if len(statement) > _STATEMENT_CAP:
                return "next"
            consumed.update(range(pos, stop))
            found.flats[first.addr] = (instructions[stop - 1].end,
                                       [statement])
            return ("commit", stop)
        # A scaled record string field: the swept base may fold
        # one stride out of the code address (see
        # _table_source_text), so subtract the folded element.
        for rec_base, layout in ctx.record_layouts.items():
            _, stride, fields = layout
            if stride != factor:
                continue
            name = _record_name(ctx, rec_base)
            if name is None:
                continue
            lo = _layout_lo(layout)
            for off, kind, capacity in fields:
                if kind != "string" or capacity != maxlen:
                    continue
                folded = base == rec_base + off - stride
                if not (folded or (base == rec_base + off and lo == 0)):
                    continue
                target = index_text
                if folded and lo == 0:
                    target = f"({target}) - 1" \
                        if any(c in target for c in " +-") \
                        else f"{target} - 1"
                if not note_literal(literal):
                    return "next"
                statement = (
                    f"  {name}[{target}].F{off:04X} := "
                    f"{_pas_string_literal(ctx.record_text[literal])};")
                if len(statement) > _STATEMENT_CAP:
                    return "next"
                consumed.update(range(pos, stop))
                found.flats[first.addr] = (instructions[stop - 1].end,
                                           [statement])
                return ("commit", stop)
        return "next"

    def attempt_word_table_store(pos):
        # `G3732[W] := V` (probes STORE1/ZERO1 in
        # probes/py/table3732_probe.py): value in ax (a frame
        # word load ahead of the index, or xor-zeroed behind
        # it), word counter direct or byte counter widened,
        # `shl di, 1`, `mov [di+disp], ax` - a word/integer
        # table element store through the carved layout. A
        # leading counter inc stays out (loop head-jumps
        # land past it, so consuming it would strand a jump
        # mid-statement). Dormant without a stride-2
        # word/integer layout naming a table at the base.
        first = instructions[pos]
        value = None
        chain = pos
        load = instructions[pos]
        if not load.reloc and load.id == X86_INS_MOV \
                and load.raw[0] == 0x8B \
                and ((len(load.raw) == 3 and load.raw[1] == 0x46)
                     or (len(load.raw) == 4
                         and load.raw[1] == 0x86)):
            disp = int.from_bytes(load.raw[2:], "little",
                                  signed=True)
            if disp < 0:
                entry = (ctx.frame_locals or {}).get(-disp)
                if entry is not None \
                        and entry[1] in ("word", "integer"):
                    value = entry[0]
                    chain = pos + 1
        try:
            scaled = _deep_scaled_index(instructions, chain,
                                        "unit")
        except Exception:
            scaled = None
        if scaled is None:
            return "next"
        counter, factor, loadpos = scaled
        if factor != 2 or counter[1] != "local":
            return "next"
        depth = counter[2]
        entry = (ctx.frame_locals or {}).get(depth)
        if entry is None \
                or entry[1] not in ("byte", "word", "integer"):
            return "next"
        widened = loadpos - chain - 1 == 3
        if (entry[1] == "byte") != widened:
            return "next"
        if value is None:
            if loadpos >= len(instructions) \
                    or instructions[loadpos].raw != b"\x31\xc0" \
                    or instructions[loadpos].reloc:
                return "next"
            value = "0"
            loadpos += 1
        if loadpos >= len(instructions):
            return "next"
        store = instructions[loadpos]
        if store.reloc or store.id != X86_INS_MOV \
                or len(store.raw) != 4 or store.raw[:2] != b"\x89\x85":
            return "next"
        base = int.from_bytes(store.raw[2:4], "little")
        layout = ctx.table_layouts.get(base)
        var = ctx.variables.get(base)
        if layout is None or layout[1] != 2 \
                or layout[2] not in ("word", "integer") \
                or var is None or var[1] != "table":
            return "next"
        name = var[0] if base in ctx.local_tables \
            else f"{ctx.prefix}{var[0]}"
        statement = f"  {name}[{entry[0]}] := {value};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        byte_length = sum(len(i.raw)
                          for i in instructions[pos:loadpos + 1])
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (store.end, [statement])
        return ("commit", stop)

    def attempt_word_table_read(pos):
        # `L4 := G3732[W]` (probe RMW1 in
        # probes/py/table3732_probe.py): word counter direct
        # or byte counter widened, `shl di, 1`, `mov ax,
        # [di+disp]`, `mov [bp-N], ax` - a word/integer
        # table element read into a frame word through the
        # carved layout. Dormant without a stride-2
        # word/integer layout naming a table at the base.
        first = instructions[pos]
        try:
            scaled = _deep_scaled_index(instructions, pos,
                                        "unit")
        except Exception:
            scaled = None
        if scaled is None:
            return "next"
        counter, factor, loadpos = scaled
        if factor != 2 or counter[1] != "local":
            return "next"
        depth = counter[2]
        entry = (ctx.frame_locals or {}).get(depth)
        if entry is None \
                or entry[1] not in ("byte", "word", "integer"):
            return "next"
        widened = loadpos - pos - 1 == 3
        if (entry[1] == "byte") != widened:
            return "next"
        if loadpos + 1 >= len(instructions):
            return "next"
        read = instructions[loadpos]
        if read.reloc or read.id != X86_INS_MOV \
                or len(read.raw) != 4 or read.raw[:2] != b"\x8b\x85":
            return "next"
        base = int.from_bytes(read.raw[2:4], "little")
        dest = instructions[loadpos + 1]
        if dest.reloc or dest.id != X86_INS_MOV \
                or dest.raw[0] != 0x89 \
                or not ((len(dest.raw) == 3 and dest.raw[1] == 0x46)
                        or (len(dest.raw) == 4
                            and dest.raw[1] == 0x86)):
            return "next"
        disp = int.from_bytes(dest.raw[2:], "little",
                              signed=True)
        if disp >= 0:
            return "next"
        target = (ctx.frame_locals or {}).get(-disp)
        if target is None or target[1] not in ("word", "integer"):
            return "next"
        layout = ctx.table_layouts.get(base)
        var = ctx.variables.get(base)
        if layout is None or layout[1] != 2 \
                or layout[2] not in ("word", "integer") \
                or var is None or var[1] != "table":
            return "next"
        name = var[0] if base in ctx.local_tables \
            else f"{ctx.prefix}{var[0]}"
        statement = f"  {target[0]} := {name}[{entry[0]}];"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        byte_length = sum(len(i.raw)
                          for i in instructions[pos:loadpos + 2])
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (dest.end, [statement])
        return ("commit", stop)

    def attempt_word_table_sub(pos):
        # `G3732[W] := G3732[W] - A0` (probe RMW1 in
        # probes/py/table3732_probe.py): a byte parameter
        # widened into dx, the indexed element read into
        # ax, `sub ax, dx`, the index recomputed, the
        # indexed store - a word/integer table element
        # read-modify-write through the carved layout.
        # Dormant without a stride-2 word/integer layout
        # naming a table at the base.
        first = instructions[pos]
        if pos + 2 >= len(instructions):
            return "next"
        load, clear, park = instructions[pos:pos + 3]
        if load.reloc or load.id != X86_INS_MOV \
                or load.raw[0] != 0x8A \
                or not ((len(load.raw) == 3 and load.raw[1] == 0x46)
                        or (len(load.raw) == 4
                            and load.raw[1] == 0x86)) \
                or clear.raw != b"\x30\xe4" or clear.reloc \
                or park.raw != b"\x8b\xd0" or park.reloc:
            return "next"
        disp = int.from_bytes(load.raw[2:], "little",
                              signed=True)
        if disp <= 0:
            return "next"
        got_param = _value_param(ctx, disp)
        if got_param is None or got_param[1].size != 2 \
                or got_param[1].typename != "Byte":
            return "next"
        arg = got_param[0]
        try:
            scaled = _deep_scaled_index(instructions, pos + 3,
                                        "unit")
        except Exception:
            scaled = None
        if scaled is None:
            return "next"
        counter, factor, loadpos = scaled
        if factor != 2 or counter[1] != "local":
            return "next"
        depth = counter[2]
        entry = (ctx.frame_locals or {}).get(depth)
        if entry is None \
                or entry[1] not in ("byte", "word", "integer"):
            return "next"
        if (entry[1] == "byte") != (loadpos - pos - 4 == 3):
            return "next"
        if loadpos + 1 >= len(instructions):
            return "next"
        read = instructions[loadpos]
        if read.reloc or read.id != X86_INS_MOV \
                or len(read.raw) != 4 or read.raw[:2] != b"\x8b\x85":
            return "next"
        base = int.from_bytes(read.raw[2:4], "little")
        sub = instructions[loadpos + 1]
        if sub.reloc or sub.raw != b"\x2b\xc2":
            return "next"
        try:
            rescaled = _deep_scaled_index(instructions,
                                          loadpos + 2, "unit")
        except Exception:
            rescaled = None
        if rescaled is None:
            return "next"
        counter2, factor2, loadpos2 = rescaled
        if factor2 != 2 or counter2 != counter:
            return "next"
        if loadpos2 >= len(instructions):
            return "next"
        store = instructions[loadpos2]
        if store.reloc or store.id != X86_INS_MOV \
                or len(store.raw) != 4 \
                or store.raw[:2] != b"\x89\x85":
            return "next"
        if int.from_bytes(store.raw[2:4], "little") != base:
            return "next"
        layout = ctx.table_layouts.get(base)
        var = ctx.variables.get(base)
        if layout is None or layout[1] != 2 \
                or layout[2] not in ("word", "integer") \
                or var is None or var[1] != "table":
            return "next"
        name = var[0] if base in ctx.local_tables \
            else f"{ctx.prefix}{var[0]}"
        statement = (f"  {name}[{entry[0]}] := "
                     f"{name}[{entry[0]}] - {arg};")
        if len(statement) > _STATEMENT_CAP:
            return "next"
        byte_length = sum(len(i.raw)
                          for i in instructions[pos:loadpos2 + 1])
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (store.end, [statement])
        return ("commit", stop)

    def attempt_byte_table_store(pos):
        # `B37AD[W] := 1` (probes BSTOREI/BSTOREZ in
        # probes/py/bytetable_probe.py): word counter
        # direct or byte counter widened, no shift, `mov
        # byte [di+disp], imm` - a byte-table element
        # imm store through the carved layout. A single
        # `add ax, K` adjust spells `T[C + K]` (probes
        # BSTORWA/BSTORBA). Dormant without a stride-1
        # byte layout naming a table at the base.
        first = instructions[pos]
        try:
            got = _byte_counter_load_adjust(instructions, pos,
                                            "unit")
        except Exception:
            got = None
        if got is None:
            return "next"
        counter, widened, adjust, endpos = got
        depth = counter[2]
        entry = (ctx.frame_locals or {}).get(depth)
        if entry is None \
                or entry[1] not in ("byte", "word", "integer"):
            return "next"
        if (entry[1] == "byte") != widened:
            return "next"
        if endpos >= len(instructions):
            return "next"
        store = instructions[endpos]
        if store.reloc or store.id != X86_INS_MOV \
                or len(store.raw) != 5 \
                or store.raw[:2] != b"\xc6\x85":
            return "next"
        base = int.from_bytes(store.raw[2:4], "little")
        layout = ctx.table_layouts.get(base)
        var = ctx.variables.get(base)
        if layout is None or layout[1] != 1 \
                or layout[2] != "byte" \
                or var is None or var[1] != "table":
            return "next"
        name = var[0] if base in ctx.local_tables \
            else f"{ctx.prefix}{var[0]}"
        index = entry[0] if not adjust \
            else f"{entry[0]} + {adjust}"
        statement = f"  {name}[{index}] := {store.raw[4]};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        byte_length = sum(len(i.raw)
                          for i in instructions[pos:endpos + 1])
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (store.end, [statement])
        return ("commit", stop)

    def attempt_byte_table_goto(pos):
        # `if B37AD[I] = 0 then goto L` over an unscaled
        # frame counter (probes BCMPB/BCMPW in
        # probes/py/bytetable_probe.py): the index is a
        # direct word or a widened byte, the element
        # compares against an immediate byte, and the
        # jcc-over-jmp pair spells the if-then-goto. A
        # single `add ax, K` adjust spells `T[C + K]`
        # (probes BCMPWA/BCMPBA). The jump must be
        # unsigned or equality (a Byte element never
        # takes a signed jump). Weak: failures fall
        # through.
        first = instructions[pos]
        try:
            got = _byte_counter_load_adjust(instructions, pos,
                                            "unit")
        except Exception:
            got = None
        if got is None:
            return "next"
        counter, widened, adjust, loadpos = got
        if loadpos + 3 > len(instructions):
            return "next"
        cmp_, jcc, jump = instructions[loadpos:loadpos + 3]
        if cmp_.reloc or len(cmp_.raw) != 5 \
                or cmp_.raw[:2] != b"\x80\xbd":
            return "next"
        if jump.reloc or (jump.id != X86_INS_JMP or _has_pfx(jump.raw, b"\xf2")) \
                or len(jump.raw) not in (2, 3) \
                or jump.branch_target is None:
            return "next"
        cond = {"jne": "=", "je": "<>", "jl": ">=", "jge": "<",
                "jle": ">", "jg": "<=", "jb": ">=", "jae": "<",
                "jbe": ">", "ja": "<="}.get(jcc.mnemonic)
        if cond is None or len(jcc.raw) != 2 or jcc.reloc \
                or jcc.branch_target is None:
            return "next"
        if jcc.branch_target != jump.end \
                or jump.branch_target == jump.end:
            return "next"
        base = int.from_bytes(cmp_.raw[2:4], "little")
        imm = cmp_.raw[4]
        target = jump.branch_target
        byte_length = sum(len(i.raw)
                          for i in instructions[pos:loadpos + 3])
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        depth = counter[2]
        entry = (ctx.frame_locals or {}).get(depth)
        if entry is None \
                or entry[1] not in ("byte", "word", "integer"):
            return "next"
        if (entry[1] == "byte") != widened:
            return "next"
        layout = ctx.table_layouts.get(base)
        var = ctx.variables.get(base)
        if layout is None or layout[1] != 1 \
                or layout[2] != "byte" \
                or var is None or var[1] != "table":
            return "next"
        if ((jcc.id == X86_INS_JL and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JGE and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JLE and not _has_pfx(jcc.raw, b"\xf2")) or (jcc.id == X86_INS_JG and not _has_pfx(jcc.raw, b"\xf2"))):
            return "next"
        if target != ctx.body_end and target not in by_addr:
            return "next"
        if any(instructions[m].addr in jumpers
               for m in range(pos + 1, stop)):
            return "next"
        name = var[0] if base in ctx.local_tables \
            else f"{ctx.prefix}{var[0]}"
        index = entry[0] if not adjust \
            else f"{entry[0]} + {adjust}"
        statement = (f"  if {name}[{index}] {cond} {imm} "
                     f"then goto L{target:04X};")
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop))
        found.gotos[first.addr] = (
            target, statement, instructions[stop - 1].end)
        return ("commit", stop)

    def attempt_byte_table_if(pos):
        # `if B37AD[W] = 0 then` (probes BCMPB/BCMPW in
        # probes/py/bytetable_probe.py): word counter
        # direct or byte counter widened, no shift, `cmp
        # byte [di+disp], imm`, jcc-direct-to-join - a
        # byte-table element short-if through the carved
        # layout. A single `add ax, K` adjust spells
        # `T[C + K]` (probes BCMPWA/BCMPBA). The jump
        # must be unsigned or equality. Weak: failures
        # fall through.
        first = instructions[pos]
        try:
            got = _byte_counter_load_adjust(instructions, pos,
                                            "unit")
        except Exception:
            got = None
        if got is None:
            return "next"
        counter, widened, adjust, loadpos = got
        depth = counter[2]
        entry = (ctx.frame_locals or {}).get(depth)
        if entry is None \
                or entry[1] not in ("byte", "word", "integer"):
            return "next"
        if (entry[1] == "byte") != widened:
            return "next"
        if loadpos + 1 >= len(instructions):
            return "next"
        cmp_ = instructions[loadpos]
        if cmp_.reloc or len(cmp_.raw) != 5 \
                or cmp_.raw[:2] != b"\x80\xbd":
            return "next"
        base = int.from_bytes(cmp_.raw[2:4], "little")
        jcc = instructions[loadpos + 1]
        cond = {"jne": "=", "je": "<>", "jb": ">=", "jae": "<",
                "jbe": ">", "ja": "<="}.get(jcc.mnemonic)
        if cond is None or len(jcc.raw) != 2 or jcc.reloc \
                or jcc.branch_target is None:
            return "next"
        layout = ctx.table_layouts.get(base)
        var = ctx.variables.get(base)
        if layout is None or layout[1] != 1 \
                or layout[2] != "byte" \
                or var is None or var[1] != "table":
            return "next"
        name = var[0] if base in ctx.local_tables \
            else f"{ctx.prefix}{var[0]}"
        index = entry[0] if not adjust \
            else f"{entry[0]} + {adjust}"
        cond_text = f"{name}[{index}] {cond} {cmp_.raw[4]}"
        length = sum(len(i.raw)
                     for i in instructions[pos:loadpos + 2])
        got = ("table", 0, 0, True, 1, jcc.mnemonic,
               jcc.branch_target, length)
        stop = commit_cond(got, pos, cond_text=cond_text)
        if stop is None:
            return "next"
        return ("commit", stop)

    def attempt_str_num(pos):
        first = instructions[pos]
        # A `Str(v, s)` conversion through the bounded core
        # (probes S1/S2 in probes/py/str124e_probe.py):
        # dx:ax value, zero width, destination,
        # maxlen, and the fingerprinted call. Values spell a
        # LongInt global pair or a zero/sign-extended word
        # (Word through `xor`, Integer through `cdq`) or
        # byte (through `cbw`) global or frame local, or
        # an indexed word-table element through `cdq`
        # (rendered `Integer(<elem>)`, see str_num_call),
        # or a scaled record field (rendered through its
        # carved layout, see scaled_word_field);
        # destinations check capacities like assigns, and
        # anything else pools to BASM instead of failing.
        try:
            got = str_num_call(instructions, pos, ctx.helpers)
        except Exception:
            got = None
        if got is None:
            return "next"
        value, dest, maxlen, byte_length = got
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        value_text = None
        if value[0] == "long":
            _, hi, lo = value
            var = ctx.variables.get(lo)
            if var is not None and var[1] == "longint" \
                    and hi == lo + 2:
                value_text = f"{ctx.prefix}{var[0]}"
        elif value[0] == "indexed":
            # An indexed word-table element widened for
            # `Str` (see str_num_call): with a word-table
            # decl only `Integer(<elem>)` regenerates the
            # sign extend (probe W5 in
            # probes/py/strtable_probe.py).
            _, signed, base, slot = value
            layout = ctx.table_layouts.get(base)
            var = ctx.variables.get(base)
            entry = ctx.frame_locals.get(slot)
            if signed and layout is not None and layout[1] == 2 \
                    and layout[2] == "word" and var is not None \
                    and var[1] == "table" and entry is not None \
                    and entry[1] in ("byte", "word", "integer"):
                name = var[0] if base in ctx.local_tables \
                    else f"{ctx.prefix}{var[0]}"
                value_text = f"Integer({name}[{entry[0]}])"
        elif value[0] == "recfield":
            # A scaled record field widened for `Str` (see
            # scaled_word_field): a sign-extended Word field
            # reads Integer, like the word-table element
            # above (probe RC6 in
            # probes/py/realconst_probe.py); an Integer
            # field reads bare, and a zero-extended one
            # declines (no Word()-cast site banked yet).
            _, signed, part = value
            text = _indexed_field_text(ctx, part)
            kind = _ifield_kind(ctx, part)
            if text is None or kind is None:
                value_text = None
            elif signed and kind == "word":
                value_text = f"Integer({text})"
            elif signed:
                value_text = text
            elif kind == "word":
                value_text = text
            else:
                value_text = None
        else:
            _, signed, space, ident, size = value
            if signed and size == 1:
                # A sign-extended byte (probes S4/S5 in
                # probes/py/str124e_probe.py): a ShortInt
                # cell reads bare, a Byte cell through
                # ShortInt() (the cast emits the same cbw;
                # the Integer()-over-Word twin already
                # renders above for table elements).
                if space == "global":
                    var = ctx.variables.get(ident)
                    if var is not None and var[1] == "shortint":
                        value_text = f"{ctx.prefix}{var[0]}"
                    elif var is not None and var[1] == "byte":
                        value_text = f"ShortInt({ctx.prefix}{var[0]})"
                elif space == "local":
                    entry = ctx.frame_locals.get(ident)
                    if entry is not None \
                            and entry[1] == "shortint":
                        value_text = entry[0]
                    elif entry is not None and entry[1] == "byte":
                        value_text = f"ShortInt({entry[0]})"
            else:
                want = "integer" if signed else ("byte" if size == 1
                                                else "word")
                if space == "global":
                    var = ctx.variables.get(ident)
                    if var is not None and var[1] == want:
                        value_text = f"{ctx.prefix}{var[0]}"
                elif space == "param":
                    # A value parameter rides its caller stack word;
                    # the zero/sign extension in the bytes decides
                    # the unsigned reading, so the slot must agree.
                    got_param = _value_param(ctx, ident)
                    if got_param is not None \
                            and str(got_param[1].typename).lower() == want:
                        value_text = got_param[0]
                else:
                    entry = ctx.frame_locals.get(ident)
                    if entry is not None and entry[1] == want:
                        value_text = entry[0]
        if value_text is None:
            return "next"
        dest_kind, dest_val = dest
        if dest_kind == "mov":
            if ctx.string_caps.get(dest_val, 0xFF) != maxlen:
                return "skip"
            var = ctx.variables.get(dest_val)
            if var is None or var[1] != "string":
                return "abort"
            dest_text = f"{ctx.prefix}{var[0]}"
        else:
            if ctx.frame_caps.get(dest_val, 0xFF) != maxlen:
                return "skip"
            resolved = _frame_string(dest_val)
            if resolved is None:
                return "abort"
            dest_text = resolved[1]
        statement = f"  Str({value_text}, {dest_text});"
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_local_repeat(pos):
        # A single-test frame-local repeat exit (probe F1 in
        # probes/py/framelocal_probe.py: `cmp; jne TOP` closes
        # a counter loop): the fallthrough meaning exits, so
        # the until text renders exactly like the then-if
        # condition above. Weak like the repeat exits;
        # failures fall through.
        first = instructions[pos]
        try:
            got = local_cmp_cond(instructions, pos)
        except Exception:
            got = None
        if got is None:
            return "next"
        _, depth, _, _, _, _, target, _ = got
        if target >= first.addr:
            return "next"
        entry = ctx.frame_locals.get(depth)
        if entry is None:
            return "next"
        text = if_cond_text(got, {depth: entry}, "")
        if text is None:
            return "next"
        stop = take(pos, got[7])
        if stop is None:
            return "next"
        statement = f"  until {text};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        if not loop_ok(target, pos, instructions[stop - 1].end):
            return "next"
        consumed.update(range(pos, stop))
        found.repeats[first.addr] = (
            target, instructions[stop - 1].end, statement)
        return ("commit", stop)

    def attempt_local_repeat_or(pos):
        # `until (A rel C) or (B rel D)` over frame scalars
        # (probes L1/L2/L3 in probes/py/localor_probe.py,
        # RC7 in probes/py/readchar_probe.py for Char):
        # every disjunct but the last jumps taken to the
        # chain end, the last jumps backward to TOP with
        # its fallthrough meaning, exactly like the global
        # or-chain. Near form only (the far E9 close has no
        # observed local sites). Weak like the repeat
        # exits; failures fall through (the last rung then
        # still closes through attempt_local_repeat).
        first = instructions[pos]
        rungs = []
        cur = pos
        top = None
        while cur < len(instructions) and len(rungs) <= 16:
            try:
                got = local_cmp_cond(instructions, cur)
            except Exception:
                got = None
            if got is None:
                break
            stop_i = take(cur, got[7])
            if stop_i is None:
                return "next"
            rungs.append((got, stop_i))
            if got[6] < first.addr:
                top = got[6]
                break
            cur = stop_i
        if top is None or len(rungs) < 2:
            return "next"
        stop = rungs[-1][1]
        end = instructions[stop - 1].end
        if any(got[6] != end for got, _ in rungs[:-1]):
            return "next"
        parts = []
        for got, _ in rungs[:-1]:
            entry = ctx.frame_locals.get(got[1])
            if entry is None:
                return "next"
            text = or_rung_text(got, {got[1]: entry}, "")
            if text is None:
                return "next"
            parts.append(f"({text})")
        got = rungs[-1][0]
        entry = ctx.frame_locals.get(got[1])
        if entry is None:
            return "next"
        text = if_cond_text(got, {got[1]: entry}, "")
        if text is None:
            return "next"
        parts.append(f"({text})")
        header = _fold_call("  until ", parts, ";", " or")
        if any(len(line) > _STATEMENT_CAP for line in header):
            return "next"
        if not loop_ok(top, pos, end):
            return "next"
        consumed.update(range(pos, stop))
        found.repeats[first.addr] = (top, end, "\n".join(header))
        return ("commit", stop)

    def attempt_case(pos):
        # A `case SEL of` dispatch (see disasm.case_chain;
        # probes C1..C5 in probes/py/case_probe.py). The
        # selector spells as a scalar load (global or frame
        # Word/Integer/Char) or one `Trunc(...)` evaluation
        # (see _realtruncx_text); the shape owns the
        # selector, every test, and every arm-exit jmp,
        # while arm bodies convert through the regular
        # rows. One evaluation only: an if-else chain on an
        # expression would re-evaluate per test, so the
        # register chain is the case spelling. The commit
        # stops at the first test so the scan converts the
        # bodies. Weak: failures fall through.
        from .disasm import _char_literal
        if pos >= len(instructions):
            return "next"
        first = instructions[pos]
        sel_text = sel_kind = None
        chain_pos = None
        got = None
        ins = first
        if not ins.reloc and ins.id == X86_INS_MOV:
            raw = ins.raw
            if raw[:1] == b"\xa1" and len(raw) == 3:
                var = ctx.variables.get(
                    int.from_bytes(raw[1:3], "little"))
                if var is not None and var[1] in ("word",
                                                  "integer"):
                    sel_text = f"{ctx.prefix}{var[0]}"
                    sel_kind = var[1]
                    chain_pos = pos + 1
            elif raw[:1] == b"\xa0" and len(raw) == 3:
                var = ctx.variables.get(
                    int.from_bytes(raw[1:3], "little"))
                if var is not None and var[1] == "char":
                    sel_text = f"{ctx.prefix}{var[0]}"
                    sel_kind = "char"
                    chain_pos = pos + 1
            elif raw[:1] in (b"\x8b", b"\x8a") \
                    and len(raw) in (3, 4) \
                    and (raw[1] & 0xC7) in (0x46, 0x86) \
                    and (raw[1] >> 3) & 7 == 0:
                size = 3 if (raw[1] & 0xC0) == 0x40 else 4
                if len(raw) == size:
                    disp = int.from_bytes(raw[2:size], "little",
                                          signed=True)
                    entry = ctx.frame_locals.get(-disp) \
                        if disp < 0 else None
                    wanted = ("word", "integer") \
                        if raw[:1] == b"\x8b" else ("char",)
                    if entry is not None and entry[1] in wanted:
                        sel_text = entry[0]
                        sel_kind = entry[1]
                        chain_pos = pos + 1
        if chain_pos is not None:
            try:
                got = case_chain(instructions, chain_pos)
            except Exception:
                got = None
        if got is None:
            for probe_pos in range(
                    pos + 1, min(len(instructions), pos + 65)):
                # The expression blade excludes its trunc
                # call, like the write_stmt group (see
                # _realtruncx_text): the call sits right
                # before the first test. Check it first -
                # it is one mnemonic test, while the chain
                # parse behind it is not.
                prev = instructions[probe_pos - 1]
                if prev.id != X86_INS_LCALL \
                        or _real_helper(ctx, prev) != "real_trunc":
                    continue
                try:
                    cand = case_chain(instructions, probe_pos)
                except Exception:
                    cand = None
                if cand is None:
                    continue
                text = _realtruncx_text(ctx, instructions, pos,
                                        probe_pos - 1)
                if text is None:
                    continue
                sel_text, sel_kind = text, "integer"
                chain_pos, got = probe_pos, cand
                break
        if got is None or sel_text is None or chain_pos is None:
            return "next"
        arms_raw, end, else_addr, _length = got
        if end > ctx.body_end:
            return "next"
        arms = []
        for value, form, test_addr, body_addr, body_end, \
                exit_addr in arms_raw:
            if form != (sel_kind == "char"):
                return "next"
            if sel_kind == "char":
                label = _char_literal(value)
            elif sel_kind == "integer" and value >= 0x8000:
                label = str(value - 0x10000)
            elif sel_kind == "word" and value < 0:
                return "next"
            else:
                label = str(value)
            arms.append((test_addr, body_addr, body_end,
                         exit_addr, label))
        if len({arm[4] for arm in arms}) != len(arms):
            return "next"
        start = first.addr
        end_pos = by_addr.get(end, len(instructions))
        for m in range(pos, end_pos):
            for origin in jumpers.get(instructions[m].addr, []):
                if origin < start or origin >= end:
                    if by_addr.get(origin) not in consumed:
                        return "next"
        claim = set(range(pos, chain_pos))
        for test_addr, _b, _e, exit_addr, _label in arms:
            tpos = by_addr.get(test_addr)
            if tpos is None:
                return "next"
            claim.update((tpos, tpos + 1))
            if exit_addr is not None:
                epos = by_addr.get(exit_addr)
                if epos is None:
                    return "next"
                claim.add(epos)
        if claim & consumed:
            return "next"
        header = f"  case {sel_text} of"
        if len(header) > _STATEMENT_CAP:
            return "next"
        consumed.update(claim)
        found.cases[start] = (instructions[chain_pos].addr, end,
                              header, tuple(arms), else_addr)
        return ("commit", chain_pos)

    def attempt_str_repeat(pos):
        # A string-compare repeat exit (probes R1/R2 in
        # probes/py/repeatstr_probe.py):
        # the frame-local equality shape closed by a
        # backward jump renders `until` exactly like the
        # then-if condition above (`jne` means `=`, `je`
        # means `<>` - probe EQB). Weak like the repeat
        # exits; failures fall through.
        first = instructions[pos]
        try:
            cond = str_eq_cmp(instructions, pos, ctx.helpers,
                              local=True)
        except Exception:
            cond = None
        if cond is None:
            return "next"
        depth, literal, target, byte_length, text = cond
        if target >= first.addr:
            return "next"
        variable = ctx.frame_locals.get(depth)
        if variable is None:
            if depth not in ctx.param_temps:
                return "next"
            variable = (ctx.param_temps[depth], "string")
        if variable[1] != "string":
            return "next"
        stop = take(pos, byte_length)
        if stop is None \
                or not note_literal(literal):
            return "next"
        statement = (f"  until {variable[0]} {text} "
                     f"{_pas_string_literal(ctx.record_text[literal])};")
        if len(statement) > _STATEMENT_CAP:
            return "next"
        if not loop_ok(target, pos, instructions[stop - 1].end):
            return "next"
        consumed.update(range(pos, stop))
        found.repeats[first.addr] = (
            target, instructions[stop - 1].end, statement)
        return ("commit", stop)

    def attempt_str_repeat_or(pos):
        # `until (S = 'a') or (S = 'b')` over global strings (probes
        # SRP2/SRP3 in probes/py/strrepeat_probe.py): `je EXIT` for
        # every disjunct but the last and a backward `jne TOP` for
        # the last, EXIT being the end of the chain. When TOP sits
        # past short range the last rung cannot close backward,
        # so every rung jumps `je EXIT` and a trailing E9 closes
        # back to TOP (probe SRPFAR; vision vision_polelf.md).
        # Shared with the main rows (the former _repeat_or_sites).
        # Weak like the repeat exits; failures fall through.
        first = instructions[pos]
        rungs: List[Tuple[int, int]] = []
        early: List[int] = []
        length = 0
        cur = pos
        top = None
        while cur + 8 <= len(instructions):
            try:
                got = str_eq_cmp(instructions, cur, ctx.helpers)
            except Exception:
                got = None
            if got is None:
                break
            var_off, literal, target, nbytes, cond = got
            rungs.append((var_off, literal))
            length += nbytes
            if cond == "<>":
                early.append(target)
                cur += 8
                continue
            chain_end = instructions[cur].addr + nbytes
            if target < first.addr and all(t == chain_end for t in early):
                top = target
            break
        if top is None and len(rungs) >= 2 \
                and len(early) == len(rungs) \
                and cur < len(instructions):
            jmp = instructions[cur]
            if (jmp.id == X86_INS_JMP and not _has_pfx(jmp.raw, b"\xf2")) and not jmp.reloc \
                    and jmp.raw[:1] == b"\xe9" \
                    and len(jmp.raw) == 3 \
                    and jmp.branch_target is not None \
                    and jmp.branch_target < first.addr \
                    and all(t == jmp.end for t in early):
                top = jmp.branch_target
                length += len(jmp.raw)
        if top is None or len(rungs) < 2:
            return "next"
        stop = take(pos, length)
        if stop is None:
            return "next"
        parts = []
        for var_off, literal in rungs:
            variable = ctx.variables.get(var_off)
            if variable is None or variable[1] != "string" \
                    or not note_literal(literal):
                return "next"
            parts.append(f"({ctx.prefix}{variable[0]} = "
                         f"{_pas_string_literal(ctx.record_text[literal])})")
        header = _fold_call("  until ", parts, ";", " or")
        if any(len(line) > _STATEMENT_CAP for line in header):
            return "next"
        end = instructions[stop - 1].end
        if end != ctx.body_end and end not in by_addr:
            return "next"
        if not loop_ok(top, pos, end):
            return "next"
        consumed.update(range(pos, stop))
        found.repeats[first.addr] = (top, end, "\n".join(header))
        return ("commit", stop)

    def attempt_str_eq_repeat(pos):
        # A global string-compare repeat exit (analyzed site):
        # the variable-side equality shape closed by a
        # backward jump renders `until` exactly like the
        # then-if condition above (`jne` means `=`, `je`
        # means `<>` - probe EQB). Weak like the repeat
        # exits; failures fall through.
        first = instructions[pos]
        try:
            cond = str_eq_cmp(instructions, pos, ctx.helpers)
        except Exception:
            cond = None
        if cond is None:
            return "next"
        var_off, literal, target, byte_length, text = cond
        if target >= first.addr:
            return "next"
        variable = ctx.variables.get(var_off)
        if variable is None or variable[1] != "string":
            return "next"
        stop = take(pos, byte_length)
        if stop is None \
                or not note_literal(literal):
            return "next"
        statement = (f"  until {ctx.prefix}{variable[0]} {text} "
                     f"{_pas_string_literal(ctx.record_text[literal])};")
        if len(statement) > _STATEMENT_CAP:
            return "next"
        if not loop_ok(target, pos, instructions[stop - 1].end):
            return "next"
        consumed.update(range(pos, stop))
        found.repeats[first.addr] = (
            target, instructions[stop - 1].end, statement)
        return ("commit", stop)

    def attempt_str_pair_repeat(pos):
        # A two-variable string compare closing a repeat loop
        # (`until A = B`), see disasm.str_pair_cmp. A far body
        # exits taken-to-exit (`je` to the exit plus a near
        # `jmp` back to the top, probe U2/U4 in
        # probes/py/strpairrep_probe.py), which inverts the
        # near reading like the far-then flip - the row flips
        # to the taken polarity. Weak like the other repeat
        # exits.
        first = instructions[pos]
        try:
            got = str_pair_cmp(instructions, pos, ctx.helpers)
        except Exception:
            got = None
        if got is None:
            return "next"
        (akind, aval), (bkind, bval), target, byte_length, text = got
        if target < first.addr:
            left = _str_side_text(akind, aval)
            if left is None:
                return "next"
            right = _str_side_text(bkind, bval)
            if right is None:
                return "next"
            stop = take(pos, byte_length)
            if stop is None:
                return "next"
            statement = f"  until {left} {text} {right};"
            if len(statement) > _STATEMENT_CAP:
                return "next"
            if not loop_ok(target, pos, instructions[stop - 1].end):
                return "next"
            consumed.update(range(pos, stop))
            found.repeats[first.addr] = (
                target, instructions[stop - 1].end, statement)
            return ("commit", stop)
        if target != ctx.body_end and target not in by_addr:
            return "next"
        # Far exit: the jump lands forward at the exit while a
        # near transfer behind it returns to the top. The
        # taken edge is the exit, so the polarity flips from
        # the jump reading.
        fstop = take(pos, byte_length)
        if fstop is None or fstop >= len(instructions):
            return "next"
        jmp = instructions[fstop]
        top = jmp.branch_target \
            if (jmp.id == X86_INS_JMP and not _has_pfx(jmp.raw, b"\xf2")) and not jmp.reloc else None
        total = take(pos, byte_length + len(jmp.raw)) \
            if top is not None else None
        fok = total is not None and top in by_addr and top < first.addr
        if fok and top is not None:
            disp = top - jmp.end
            if jmp.raw[:1] == b"\xEB":
                fok = abs(disp) <= 127
            else:
                fok = abs(disp) > 127
        if not fok or top is None:
            return "next"
        taken = [instructions[k].addr for k in range(pos, total)]
        if any(addr in jumpers for addr in taken[1:]):
            return "next"
        left = _str_side_text(akind, aval)
        if left is None:
            return "next"
        right = _str_side_text(bkind, bval)
        if right is None:
            return "next"
        taken_rel = "=" if text == "<>" else "<>"
        statement = f"  until {left} {taken_rel} {right};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        if not loop_ok(top, pos, instructions[total - 1].end):
            return "next"
        consumed.update(range(pos, total))
        found.repeats[first.addr] = (
            top, instructions[total - 1].end, statement)
        return ("commit", total)

    def attempt_str_pair_repeat_or(pos):
        # `until (A = B) or (C = D)` over two-variable string
        # compares (O1 in probes/py/streqescape_probe.py): one
        # or more str_pair rungs jumping taken (je) to the
        # forward exit, closed by a terminal str_pair that
        # either jumps backward to the top (near body) or
        # jumps taken to the exit plus a near jmp back to
        # the top (far body). Only equality disjuncts occur;
        # anything else stays bytes. Weak like the other
        # repeat exits; failures fall through.
        first = instructions[pos]
        rungs: List[Tuple[Tuple[str, int], Tuple[str, int]]] = []
        early: List[int] = []
        length = 0
        cur = pos
        top = None
        end = None
        while True:
            try:
                got = str_pair_cmp(instructions, cur, ctx.helpers)
            except Exception:
                got = None
            if got is None:
                break
            (akind, aval), (bkind, bval), target, nbytes, text = got
            nstop = take(cur, nbytes)
            if nstop is None:
                break
            if text == "<>" and target > first.addr:
                rung_end = instructions[cur].addr + nbytes
                nxt = instructions[nstop] \
                    if nstop < len(instructions) else None
                if nxt is not None and (nxt.id == X86_INS_JMP and not _has_pfx(nxt.raw, b"\xf2")) \
                        and not nxt.reloc \
                        and nxt.branch_target is not None \
                        and nxt.branch_target < first.addr \
                        and rung_end + len(nxt.raw) == target \
                        and rungs:
                    top = nxt.branch_target
                    disp = top - nxt.end
                    if nxt.raw[:1] == b"\xEB":
                        fok = abs(disp) <= 127
                    else:
                        fok = abs(disp) > 127
                    if fok and all(t == target for t in early):
                        rungs.append(((akind, aval), (bkind, bval)))
                        length += nbytes + len(nxt.raw)
                        end = target
                    break
                rungs.append(((akind, aval), (bkind, bval)))
                early.append(target)
                length += nbytes
                cur = nstop
                continue
            if text == "=" and target < first.addr \
                    and len(rungs) >= 1:
                chain_end = instructions[cur].addr + nbytes
                if all(t == chain_end for t in early):
                    rungs.append(((akind, aval), (bkind, bval)))
                    length += nbytes
                    top = target
                    end = chain_end
                break
            break
        if top is None or end is None or len(rungs) < 2:
            return "next"
        stop = take(pos, length)
        if stop is None:
            return "next"
        taken = [instructions[k].addr for k in range(pos, stop)]
        if any(addr in jumpers for addr in taken[1:]):
            return "next"
        parts = []
        for (akind, aval), (bkind, bval) in rungs:
            left = _str_side_text(akind, aval)
            right = _str_side_text(bkind, bval)
            if left is None or right is None:
                return "next"
            parts.append(f"({left} = {right})")
        header = _fold_call("  until ", parts, ";", " or")
        if any(len(line) > _STATEMENT_CAP for line in header):
            return "next"
        if end != ctx.body_end and end not in by_addr:
            return "next"
        if not loop_ok(top, pos, end):
            return "next"
        consumed.update(range(pos, stop))
        found.repeats[first.addr] = (top, end, "\n".join(header))
        return ("commit", stop)

    def attempt_bytefed_if(pos):
        first = instructions[pos]
        try:
            bfed = bytefed_cond(instructions, pos)
        except Exception:
            bfed = None
        # Weak like the numeric if above.
        stop = commit_cond(bfed, pos)
        if stop is None:
            return "next"
        return ("commit", stop)

    def attempt_len_if(pos):
        first = instructions[pos]
        try:
            lenc = len_cond(instructions, pos)
        except Exception:
            lenc = None
        # Length-byte header (`cmp byte [S], N ; jcc`, probes
        # LENNE/LENEQ): same rules again, weak like the rest.
        stop = commit_cond(lenc, pos)
        if stop is None:
            return "next"
        return ("commit", stop)

    def attempt_long_if(pos):
        try:
            longif = long_cond(instructions, pos)
        except Exception:
            longif = None
        # LongInt relational headers (jump_probe P1-P4 lowerings):
        # weak like the numeric ifs; failures fall through.
        stop = commit_cond(longif, pos)
        if stop is None:
            return "next"
        return ("commit", stop)

    def attempt_long_far(pos):
        first = instructions[pos]
        # A far taken-first LongInt `<=` (probe LN10 in
        # probes/py/longle10_probe.py): one
        # check split in hi/lo halves, each threading
        # taken-to-BODY plus a far transfer to JOIN. Near
        # forms belong to long_if above (their spans carry no
        # transfers); anything failing keeps today's bytes.
        try:
            got = long_cond(instructions, pos)
        except Exception:
            got = None
        if got is None or got[0] != "long":
            return "next"
        form, lo, value, is_imm, width, op, target, length = got
        stop = take(pos, length)
        if stop is None or stop <= pos + 5:
            return "next"
        if not any(instructions[k].raw[:1] == b"\xe9"
                   for k in range(pos, stop)):
            return "next"
        header_stop = instructions[stop - 1].end
        text = if_cond_text(got, ctx.variables, ctx.prefix) \
            if stop is not None else None
        if text is None:
            return "next"
        header = f"  if {text} then"
        if len(header) > _STATEMENT_CAP:
            return "next"
        tail = else_tail_ok(first.addr, header_stop, target)
        join = tail[1] if tail is not None else target
        if not far_then_body_ok(first.addr, header_stop, join):
            return "next"
        if tail is not None:
            else_start, join, tail_start = tail
            tpos = by_addr.get(tail_start)
            if tpos is not None:
                consumed.add(tpos)
        consumed.update(range(pos, stop))
        found.conds[first.addr] = (join, header, header_stop)
        if tail is not None:
            found.elses[first.addr] = tail
        return ("commit", stop)

    def attempt_if_delete(pos):
        # `if V[N] = 'c' then Delete(V, I, C);` sharing one les
        # (probe IN2/R in probes/py/insertdelete_probe.py):
        # TPC tests the char through `les di, [bp+P]` and the
        # Delete reuses es:di without reloading, so the test
        # and the Delete convert only together - either half
        # alone recompiles its own les and shifts the code.
        from .reconstruct import _pas_string_literal
        first = instructions[pos]
        if first.id != X86_INS_LES or first.reloc \
                or pos + 3 >= len(instructions):
            return "next"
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
            return "next"
        cmp_, jne = instructions[pos + 1:pos + 3]
        if cmp_.reloc or jne.reloc or (jne.id != X86_INS_JNE or _has_pfx(jne.raw, b"\xf2")) \
                or len(jne.raw) != 2 or jne.branch_target is None:
            return "next"
        if len(cmp_.raw) != 5 or cmp_.raw[:3] != b"\x26\x80\x7d":
            return "next"
        index = cmp_.raw[3]
        if index < 1:
            return "next"
        try:
            hit = delete_call(instructions, pos + 3, ctx.helpers)
        except Exception:
            hit = None
        if hit is None or hit[0] != "split":
            return "next"
        _, _, ikind, ival, ckind, cval, length = hit
        stop = take(pos + 3, length)
        if stop is None or jne.branch_target != instructions[stop - 1].end:
            return "next"
        if any(instructions[m].addr in jumpers
               for m in range(pos + 1, stop)):
            return "next"
        dst_text = _far_string_param(ctx, slot, var_only=True)
        index_text = _index_text(ikind, ival, length_ok=True)
        count_text = _index_text(ckind, cval, length_ok=True)
        if dst_text is None or index_text is None \
                or count_text is None:
            return "next"
        literal = _pas_string_literal(bytes([cmp_.raw[4]]))
        statement = (f"  if {dst_text}[{index}] = {literal} then "
                     f"Delete({dst_text}, {index_text}, {count_text});")
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_delete(pos):
        # `Delete(Dest, Index, Count);` over the far destination
        # arm and two pushed words (probe insertdelete_probe.py).
        # The destination resolves like a string source (named
        # frame local/temp or global string); a far dest must
        # be a `var string` slot (value strings Delete through
        # a frame-temp lea, probe IN2/P). Index and count use
        # the Copy operand spellings. The destination capacity
        # never enters the statement.
        first = instructions[pos]
        try:
            hit = delete_call(instructions, pos, ctx.helpers)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        dst_kind, dst, ikind, ival, ckind, cval, length = hit
        if dst_kind == "split":
            # A split dest shares its les with a preceding test
            # (probe IN2/R); only the fused if-row owns it - a
            # standalone split Delete recompiles its own les.
            return "next"
        if dst_kind == "ptr":
            dst_text = _far_string_param(ctx, dst, var_only=True)
        else:
            dst_text = _str_src_text(dst_kind, dst)
        index_text = _index_text(ikind, ival, length_ok=True)
        count_text = _index_text(ckind, cval, length_ok=True)
        if dst_text is None or index_text is None \
                or count_text is None:
            return "next"
        statement = (f"  Delete({dst_text}, {index_text}, "
                     f"{count_text});")
        if len(statement) > _STATEMENT_CAP:
            return "next"
        stop = take(pos, length)
        if stop is None:
            return "abort"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_str_assign(pos):
        first = instructions[pos]
        try:
            assign = str_const_assign(instructions, pos, ctx.helpers)
        except Exception:
            assign = None
        if assign is None:
            return "next"
        var_off, literal, maxlen, byte_length = assign
        record = _record_field_at(ctx, var_off)
        if record is not None:
            target, kind, capacity = record
            if kind != "string" or capacity != maxlen:
                return "skip"
            stop = take(pos, byte_length)
            if stop is None or not note_literal(literal):
                return "abort"
            statement = f"  {target} := " \
                        f"{_pas_string_literal(ctx.record_text[literal])};"
            if len(statement) > _STATEMENT_CAP:
                return "abort"
            consumed.update(range(pos, stop))
            found.flats[first.addr] = (
                instructions[stop - 1].end, [statement])
            return ("commit", stop)
        if ctx.string_caps.get(var_off, 0xFF) != maxlen:
            # Only capacity-evidenced destinations convert
            # (see sweep_string_capacities): anything else is
            # a sized destination without a model or an Insert
            # through another core (probe MAXLEN). The site
            # pools to BASM instead of failing the span.
            return "skip"
        stop = take(pos, byte_length)
        variable = ctx.variables.get(var_off)
        if stop is None or variable is None or variable[1] != "string" \
                or not note_literal(literal):
            return "abort"
        statement = (f"  {ctx.prefix}{variable[0]} := "
                     f"{_pas_string_literal(ctx.record_text[literal])};")
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [statement])
        return ("commit", stop)

    def attempt_str_far_assign(pos):
        # `A := 'literal'` where A is a far string `var`
        # parameter: the literal arm, then `les di, [bp+N] ;
        # push es ; push di`, the open-string maxlen 0xFF and the
        # bounded-copy call (the shape PREFIX_14 repeats; the
        # parameter slot recovered as `var string`).
        first = instructions[pos]
        try:
            src = str_chain_arm(instructions, pos)
        except Exception:
            src = None
        if src is None or src[0] != "lit":
            return "next"
        stop = pos + 3
        if stop + 5 > len(instructions):
            return "next"
        les, push_es, push_di, mov_ax, push_ax = \
            instructions[stop:stop + 5]
        if les.reloc or les.raw[:2] != b"\xc4\x7e" or len(les.raw) != 3 \
                or push_es.raw != b"\x06" or push_es.reloc \
                or push_di.raw != b"\x57" or push_di.reloc \
                or mov_ax.raw[:1] != b"\xb8" or len(mov_ax.raw) != 3 \
                or mov_ax.reloc or push_ax.raw != b"\x50" \
                or push_ax.reloc:
            return "next"
        stop += 5
        if stop >= len(instructions):
            return "next"
        call = instructions[stop]
        if call.id != X86_INS_LCALL or call.far_call is None:
            return "next"
        shape = ctx.helpers.get(call.far_call[1])
        if shape is None or shape.name != "str_insert":
            return "next"
        maxlen = int.from_bytes(mov_ax.raw[1:3], "little")
        if maxlen != 0xFF:
            return "next"
        depth = int.from_bytes(les.raw[2:3], "little", signed=True)
        slot = next((s for s in ctx.slots
                     if s.offset == depth and s.is_var), None)
        name = _far_param_name(ctx, depth)
        if slot is None or slot.typename != "string" or name is None:
            return "next"
        literal = ctx.record_text.get(src[1])
        if literal is None or not note_literal(src[1]):
            return "next"
        statement = f"  {name} := {_pas_string_literal(literal)};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop + 1))
        found.flats[first.addr] = (instructions[stop].end, [statement])
        return ("commit", stop + 1)

    def _frame_string(depth: int) -> Optional[Tuple[str, str]]:
        # A frame-tier string operand spelling (see
        # lea_str_arm): a recorded temp renders as its
        # parameter, a named string local as itself. None
        # when the depth names neither - the rows decline
        # instead of guessing an owner.
        if depth in ctx.param_temps:
            return "temp", ctx.param_temps[depth]
        entry = ctx.frame_locals.get(depth)
        if entry is not None and entry[1] == "string":
            return "local", entry[0]
        return None

    def _str_src_text(kind: str, val: int) -> Optional[str]:
        # Source-operand spelling shared by the string
        # statement rows: literals hoist, near variables
        # resolve globally, frame tiers through temps and
        # named locals. Sources need string kind only -
        # capacities bound destinations, never sources.
        if kind == "lit":
            if not note_literal(val):
                return None
            return _pas_string_literal(ctx.record_text[val])
        if kind == "mov":
            var = ctx.variables.get(val)
            if var is None or var[1] != "string":
                return None
            return f"{ctx.prefix}{var[0]}"
        if kind == "ptable":
            return _ptr_table_text(ctx, val)
        if kind == "ptr":
            return _far_string_param(ctx, val)
        resolved = _frame_string(val)
        if resolved is None:
            return None
        return resolved[1]

    def _str_dst_text(kind: str, val: int, maxlen: int) -> Optional[str]:
        # Destination-operand spelling with capacity
        # agreement (open temps take 0xFF, sized locals
        # their maxlen, globals their swept capacity).
        if kind == "mov":
            var = ctx.variables.get(val)
            if var is None or var[1] != "string" \
                    or ctx.string_caps.get(val, 0xFF) != maxlen:
                return None
            return f"{ctx.prefix}{var[0]}"
        resolved = _frame_string(val)
        if resolved is None:
            return None
        if resolved[0] == "temp":
            if maxlen != 0xFF:
                return None
        elif ctx.frame_caps.get(val, 0xFF) != maxlen:
            return None
        return resolved[1]

    def attempt_lea_assign(pos):
        first = instructions[pos]
        # A frame-tier string assignment (analyzed sites):
        # two address arms
        # with at least one frame-tier side (see
        # lea_str_assign), resolved through temps and
        # named locals. Destination capacities check
        # against declarations (open temps take 0xFF,
        # sized locals their maxlen); sources only need
        # string kind. Weak like the plain assign;
        # failures fall through.
        try:
            got = lea_str_assign(instructions, pos, ctx.helpers)
        except Exception:
            got = None
        if got is None:
            return "next"
        src_kind, src, dst_kind, dst, maxlen, byte_length = got
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        if src_kind == "lit":
            if not note_literal(src):
                return "next"
            source = _pas_string_literal(ctx.record_text[src])
        elif src_kind == "mov":
            var = ctx.variables.get(src)
            if var is None or var[1] != "string":
                return "next"
            source = f"{ctx.prefix}{var[0]}"
        elif src_kind == "ptable":
            source = _ptr_table_text(ctx, src)
            if source is None:
                return "next"
        elif src_kind == "table":
            source = _table_source_text(ctx, src)
            if source is None:
                return "next"
        elif src_kind == "ptr":
            source = _far_string_param(ctx, src)
            if source is None:
                return "next"
        elif src_kind == "farray":
            # A scaled frame-array element source (probe
            # farraydst_probe.py): name it through the carved
            # array like the call-arg row does.
            folded, stride, counter = src
            source = _frame_array_element(ctx, folded, stride,
                                          counter)
            if source is None:
                return "next"
        else:
            resolved = _frame_string(src)
            if resolved is None:
                return "next"
            source = resolved[1]
        if dst_kind == "mov":
            var = ctx.variables.get(dst)
            if var is None or var[1] != "string" \
                    or ctx.string_caps.get(dst, 0xFF) != maxlen:
                return "next"
            dest = f"{ctx.prefix}{var[0]}"
        elif dst_kind == "ptable":
            dest = _ptr_table_text(ctx, dst, maxlen)
            if dest is None:
                return "next"
        elif dst_kind == "table":
            # A scaled table element as destination
            # (`G457B[I] := L`): the bounded copy's maxlen
            # names the element capacity, like the
            # indexed-assign row.
            dest = _table_source_text(ctx, dst, maxlen)
            if dest is None:
                return "next"
        elif dst_kind == "ptr":
            # A far `var string` parameter is an open string.
            if maxlen != 0xFF:
                return "next"
            dest = _far_string_param(ctx, dst, var_only=True)
            if dest is None:
                # The span's own string-function result: the
                # hidden result pointer at its slot (the
                # `F := X` assignback). Procedures are named
                # P{offset}, so the enclosing span start names
                # the result like callers do.
                if ctx.funct != "string":
                    return "next"
                span = max((s for s in ctx.spans
                            if s <= first.addr), default=None)
                if span is None:
                    return "next"
                for slot in ctx.slots:
                    if slot.offset == dst \
                            and getattr(slot, "is_result", False) \
                            and slot.typename == "string":
                        break
                else:
                    return "next"
                dest = ctx.own_name(span)
        else:
            resolved = _frame_string(dst)
            if resolved is None:
                return "next"
            if ctx.frame_caps.get(dst, 0xFF) != maxlen:
                return "next"
            dest = resolved[1]
        statement = f"  {dest} := {source};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def _pointer_cell(addr: int):
        """(pointer text, field layout) for a direct or table cell.

        A carved pointer table supersedes its individual pointer
        cells, so an address inside the table resolves to
        `Tab[(addr-base)/stride]` with the pointee layout the
        original pointer cell evidenced.
        """
        variable = ctx.variables.get(addr)
        layout = ctx.pointer_layouts.get(addr)
        if variable is not None and variable[1] == "pointer" \
                and layout is not None:
            return f"{ctx.prefix}{variable[0]}", layout
        for base, (count, stride, kind, _) in ctx.table_layouts.items():
            if kind != "pointer" or not stride:
                continue
            var = ctx.variables.get(base)
            if var is None or var[1] != "table":
                continue
            rel = addr - base
            if rel < 0 or rel % stride:
                continue
            index = rel // stride
            if index >= count:
                continue
            for probe in range(base, base + count * stride, stride):
                layout = ctx.pointer_layouts.get(probe)
                if layout is not None:
                    name = var[0] if base in ctx.local_tables \
                        else f"{ctx.prefix}{var[0]}"
                    return f"{name}[{index}]", layout
        return None

    def _pointer_dest(pointer: str,
                      layout: Dict[int, Tuple[str, Optional[int]]],
                      field: int) -> Optional[str]:
        # Through-pointer destination spelling for a carved
        # pointer cell or table element (see pointer_type_decl):
        # a sole whole-pointee string field reads `P^`, anything
        # else `P^.F....`. None when the layout owns no such
        # field - the rows decline instead of guessing a type.
        if field == 0 and set(layout) == {0} \
                and layout[0][0] == "string":
            return f"{pointer}^"
        if field in layout:
            return f"{pointer}^.F{field:04X}"
        return None

    def attempt_ptr_assign(pos):
        first = instructions[pos]
        # A through-pointer string-constant assignment
        # (probes N1/N3/Q1 in probes/py/les3_probe.py,
        # probes/py/nfull_dump.py and probes/py/q1_dump.py):
        # the literal arm matches str_const_assign, the
        # destination arrives far. Dormant without a carved
        # pointer cell and a field layout (see
        # sweep_pointer_fields).
        try:
            got = ptr_str_assign(instructions, pos, ctx.helpers)
        except Exception:
            got = None
        if got is None:
            return "next"
        ptr, field, literal, maxlen, byte_length = got
        stop = take(pos, byte_length)
        cell = _pointer_cell(ptr)
        if stop is None or cell is None:
            return "next"
        pointer, layout = cell
        dest = _pointer_dest(pointer, layout, field)
        entry = layout.get(field)
        if dest is None or entry is None or entry[0] != "string" \
                or entry[1] != maxlen or not note_literal(literal):
            return "next"
        statement = (f"  {dest} := "
                     f"{_pas_string_literal(ctx.record_text[literal])};")
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_ptr_source(pos):
        first = instructions[pos]
        # A through-pointer string source (probe Q1 in
        # probes/py/q1_dump.py: `S := P^` loads far): the
        # destination is an ordinary near string variable.
        # Dormant without a carved pointer cell and a string
        # field at 0 (see sweep_pointer_fields); the
        # destination capacity types the destination, never
        # the pointer, so no capacity check applies here.
        try:
            got = ptr_str_source(instructions, pos, ctx.helpers)
        except Exception:
            got = None
        if got is None:
            return "next"
        ptr, var_off, maxlen, byte_length = got
        if maxlen != 0xFF:
            return "skip"
        stop = take(pos, byte_length)
        cell = _pointer_cell(ptr)
        target = ctx.variables.get(var_off)
        if stop is None or cell is None \
                or target is None or target[1] != "string":
            return "next"
        pointer, layout = cell
        dest = _pointer_dest(pointer, layout, 0)
        if dest is None or layout.get(0, (None,))[0] != "string":
            return "next"
        statement = f"  {ctx.prefix}{target[0]} := {dest};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_indexed_ptr_store(pos):
        # A through-pointer field store through a scaled pointer
        # table (`G3048[L2]^.F0009 := ''`):
        # index chain, `les di,[di+base]`, optional field add,
        # then `mov byte es:[di+d], imm8`. The plain ptr_store
        # row only sees the LES, so without this row the element
        # renders as index zero and the chain stays BASM.
        first = instructions[pos]
        try:
            scaled = _deep_scaled_index(instructions, pos, "unit")
        except Exception:
            scaled = None
        if scaled is None:
            return "next"
        counter, factor, loadpos = scaled
        if loadpos >= len(instructions):
            return "next"
        les = instructions[loadpos]
        if les.reloc or les.id != X86_INS_LES or len(les.raw) != 4 \
                or les.raw[:2] != b"\xc4\xbd":
            return "next"
        base = int.from_bytes(les.raw[2:4], "little")
        cursor = loadpos + 1
        field = 0
        if cursor < len(instructions):
            add = instructions[cursor]
            if not add.reloc and add.id == X86_INS_ADD \
                    and add.raw[:2] == b"\x81\xc7" and len(add.raw) == 4:
                field = int.from_bytes(add.raw[2:4], "little")
                cursor += 1
        if cursor >= len(instructions):
            return "next"
        store = instructions[cursor]
        raw = store.raw
        if store.reloc or store.id != X86_INS_MOV or raw[:2] != b"\x26\xc6":
            return "next"
        if raw[2] == 0x45 and len(raw) == 5:
            disp, value = raw[3], raw[4]
        elif raw[2] == 0x05 and len(raw) == 4:
            disp, value = 0, raw[3]
        elif raw[2] == 0x85 and len(raw) == 6:
            disp = int.from_bytes(raw[3:5], "little")
            value = raw[5]
        else:
            return "next"
        part = ("ptable", counter[1], counter[2], 0, factor, base, 0)
        got = _ptr_table_field(ctx, part)
        if got is None:
            return "next"
        pointer = got[0].split("^", 1)[0]
        cell = _pointer_cell(base)
        if cell is None:
            return "next"
        _, layout = cell
        dest = _pointer_dest(pointer, layout, field + disp)
        entry = layout.get(field + disp)
        if dest is None or entry is None:
            return "next"
        if entry[0] == "string":
            if value != 0:
                return "next"
            statement = f"  {dest} := '';"
        elif entry[0] == "byte":
            statement = f"  {dest} := {value};"
        else:
            return "next"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        stop = cursor + 1
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (store.end, [statement])
        return ("commit", stop)

    def attempt_ptr_store(pos):
        first = instructions[pos]
        # A through-pointer byte store (probe N2 in
        # probes/py/les3_probe.py: `P^[9] := 0` is `les` plus
        # `mov byte es:[di+d], imm8`). Dormant without a
        # carved pointer cell and a byte field at the combined
        # offset (see sweep_pointer_fields).
        try:
            got = ptr_byte_store(instructions, pos)
        except Exception:
            got = None
        if got is None:
            return "next"
        ptr, field, disp, value, byte_length = got
        stop = take(pos, byte_length)
        cell = _pointer_cell(ptr)
        if stop is None or cell is None:
            return "next"
        pointer, layout = cell
        dest = _pointer_dest(pointer, layout, field + disp)
        entry = layout.get(field + disp)
        if dest is None or entry is None:
            return "next"
        if entry[0] == "string":
            # A zero length byte clears the field: `P^.S := ''`.
            if value != 0:
                return "next"
            statement = f"  {dest} := '';"
        elif entry[0] == "byte":
            statement = f"  {dest} := {value};"
        else:
            return "next"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_call_result(pos):
        first = instructions[pos]
        hit = random_call(instructions, pos, ctx.helpers)
        if hit is None:
            return "next"
        var_off, limit, is_var, addend, callee, byte_length = hit
        if callee[0] == "helper":
            return "next"
        slots = None
        name = None
        result = None
        if callee[0] in ("manual", "near"):
            target = callee[1]
            if target is None:
                return "next"
            slots = ctx.params.get(target)
            result = ctx.results.get(target)
            observed = ctx.entries.get(ctx.paragraph, {})
            if target not in observed and target >= ctx.body_start - 3:
                return "next"
            name = ctx.own_name(target)
        elif callee[0] == "far":
            seg, off = callee[1], callee[2]
            if seg == ctx.paragraph:
                slots = ctx.params.get(off)
                result = ctx.results.get(off)
                if off not in ctx.entries.get(ctx.paragraph, {}) \
                        and off >= ctx.body_start - 3:
                    return "next"
                name = ctx.own_name(off)
            else:
                key = (seg, off)
                slots = ctx.cross_slots.get(key)
                result = ctx.cross_results.get(key)
                name = ctx.cross_names.get(key)
                if off not in ctx.entries.get(seg, {}):
                    return "next"
        if slots is None or name is None or result != "Word":
            return "next"
        declarable = [s for s in slots
                      if not getattr(s, "is_link", False)
                      and not getattr(s, "is_result", False)]
        if len(declarable) != 1 or declarable[0].size != 2:
            return "next"
        entry = ctx.variables.get(var_off)
        if entry is None or entry[1] not in ("word", "integer"):
            return "next"
        if is_var:
            arg = ctx.variables.get(limit)
            if arg is None or arg[1] not in ("word", "integer"):
                return "next"
            argument = f"{ctx.prefix}{arg[0]}"
        else:
            argument = str(limit)
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        suffix = f" + {addend}" if addend else ""
        statement = f"  {ctx.prefix}{entry[0]} := " \
            f"{name}({argument}){suffix};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_far_param_store(pos):
        first = instructions[pos]
        # A far var parameter store (`A1 := 0` in a far
        # procedure compiles through LES; probe PT2 in
        # probes/py/ptrfield_probe.py).
        try:
            got = far_slot_store(instructions, pos)
        except Exception:
            got = None
        if got is None:
            return "next"
        depth, kind, value, byte_length = got
        name = _far_param_name(ctx, depth)
        stop = take(pos, byte_length)
        if name is None or stop is None:
            return "next"
        slot = next((s for s in ctx.slots
                     if s.offset == depth and s.is_var), None)
        if slot is not None and slot.typename == "string" \
                and kind == "byte" and value == 0:
            # `mov byte es:[di], 0` through a var string pointer
            # clears the length byte; keep the source a string
            # assignment instead of an Integer type mismatch.
            statement = f"  {name} := '';"
        else:
            statement = f"  {name} := {value};"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_far_call_result(pos):
        first = instructions[pos]
        # A user-function result stored through a far var
        # parameter (`A1 := F(30) + 50`):
        # the random_call head, then an `es:` store.
        try:
            hit = far_slot_random(instructions, pos, ctx.helpers)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        depth, kind, limit, is_var, addend, callee, byte_length = hit
        name = _far_param_name(ctx, depth)
        if name is None:
            return "next"
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        if callee == ("helper", "random_limit"):
            if is_var:
                entry = ctx.variables.get(limit)
                if entry is None or entry[1] not in ("word", "integer"):
                    return "next"
                argument = f"{ctx.prefix}{entry[0]}"
            else:
                argument = str(limit)
            suffix = f" + {addend}" if addend else ""
            statement = f"  {name} := Random({argument}){suffix};"
        else:
            slots = None
            call_name = None
            result = None
            if callee[0] in ("manual", "near"):
                target = callee[1]
                if target is None:
                    return "next"
                slots = ctx.params.get(target)
                result = ctx.results.get(target)
                observed = ctx.entries.get(ctx.paragraph, {})
                if target not in observed and target >= ctx.body_start - 3:
                    return "next"
                call_name = ctx.own_name(target)
            elif callee[0] == "far":
                seg, off = callee[1], callee[2]
                if seg == ctx.paragraph:
                    slots = ctx.params.get(off)
                    result = ctx.results.get(off)
                    if off not in ctx.entries.get(ctx.paragraph, {}) \
                            and off >= ctx.body_start - 3:
                        return "next"
                    call_name = ctx.own_name(off)
                else:
                    key = (seg, off)
                    slots = ctx.cross_slots.get(key)
                    result = ctx.cross_results.get(key)
                    call_name = ctx.cross_names.get(key)
                    if off not in ctx.entries.get(seg, {}):
                        return "next"
            if slots is None or call_name is None or result != "Word":
                return "next"
            declarable = [s for s in slots
                          if not getattr(s, "is_link", False)
                          and not getattr(s, "is_result", False)]
            if len(declarable) != 1 or declarable[0].size != 2:
                return "next"
            if is_var:
                entry = ctx.variables.get(limit)
                if entry is None or entry[1] not in ("word", "integer"):
                    return "next"
                argument = f"{ctx.prefix}{entry[0]}"
            else:
                argument = str(limit)
            suffix = f" + {addend}" if addend else ""
            statement = f"  {name} := {call_name}({argument}){suffix};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_halt(pos):
        # `Halt;` / `Halt(N);` is the exit code in ax and one far
        # call to the finalization core (probe halt_probe.py
        # H1..H4; the helper is matched by fingerprint). TPC
        # spells Halt(0) exactly like Halt.
        if pos + 2 > len(instructions):
            return "next"
        setup, call = instructions[pos:pos + 2]
        if call.id != X86_INS_LCALL or call.far_call is None:
            return "next"
        shape = ctx.helpers.get(call.far_call[1])
        if shape is None or shape.name != "halt":
            return "next"
        if setup.raw in (b"\x31\xc0", b"\x33\xc0") \
                and not setup.reloc:
            code = 0
        elif setup.raw[:1] == b"\xb8" and len(setup.raw) == 3 \
                and not setup.reloc:
            code = int.from_bytes(setup.raw[1:3], "little")
        else:
            return "next"
        statement = "  Halt;" if code == 0 else f"  Halt({code});"
        length = len(setup.raw) + len(call.raw)
        stop = take(pos, length)
        if stop is None:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[instructions[pos].addr] = (
            instructions[stop - 1].end, [statement])
        return ("commit", stop)

    def attempt_randomize(pos):
        # `Randomize;` is one bare far call to the clock-seed core
        # (probe RANDRKEY in probes/py/randrkey_probe.py); the
        # helper is matched by fingerprint and its data words move
        # with the link.
        first = instructions[pos]
        length = randomize_call(instructions, pos, ctx.helpers)
        if length is None:
            return "next"
        stop = pos + 1
        statement = "  Randomize;"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_ioresult_check(pos):
        # `if IOResult <> 0 then Name(N);` after a file
        # operation (probes IOR1/IOR2 in
        # probes/py/ioresult_probe.py): the IOResult
        # read-and-clear call, `or ax, ax`, a short forward
        # `je` over the error call, one pushed word constant,
        # and the cross-unit far call. The callee resolves
        # through the linked unit's observed entry (bare name
        # via uses, qualified when an own same-named span
        # would shadow it, exactly like the trivial row); the
        # row stays dormant on any other argument spelling,
        # test, jump, or unnameable callee.
        first = instructions[pos]
        if first.id != X86_INS_LCALL or first.far_call is None:
            return "next"
        shape = ctx.helpers.get(first.far_call[1])
        if shape is None or shape.name != "ioresult":
            return "next"
        if pos + 4 >= len(instructions):
            return "next"
        test, jump, push, call = instructions[pos + 1:pos + 5]
        if test.reloc or test.raw != b"\x09\xc0":
            return "next"
        if jump.reloc or (jump.id != X86_INS_JE or _has_pfx(jump.raw, b"\xf2")) \
                or len(jump.raw) != 2 \
                or jump.branch_target is None \
                or jump.branch_target <= jump.end:
            return "next"
        if push.reloc:
            return "next"
        if push.raw[:1] == b"\x6a" and len(push.raw) == 2 \
                and push.raw[1] < 0x80:
            arg = push.raw[1]
        elif push.raw[:1] == b"\x68" and len(push.raw) == 3:
            arg = int.from_bytes(push.raw[1:], "little")
            if arg <= 0x7F:
                return "next"
        elif push.raw[:1] == b"\xb8" and len(push.raw) == 3 \
                and pos + 5 < len(instructions):
            nxt = instructions[pos + 4]
            if nxt.reloc or nxt.raw != b"\x50":
                return "next"
            arg = int.from_bytes(push.raw[1:], "little")
            call = instructions[pos + 5]
        else:
            return "next"
        if call.id != X86_INS_LCALL or call.far_call is None:
            return "next"
        seg, off = call.far_call
        if seg == ctx.paragraph or seg not in (ctx.code_units or {}):
            return "next"
        entry = (ctx.entries or {}).get(seg, {}).get(off)
        if entry is None:
            return "next"
        if ctx.far_arity is not None \
                and ctx.far_arity.get((seg, off)) != 1:
            return "next"
        lname = entry
        if lname in {ctx.own_name(s) for s in ctx.spans}:
            lname = ctx.cross_names.get((seg, off))
            if lname is None:
                return "next"
        byte_length = call.end - first.addr
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        statement = f"  if IOResult <> 0 then {lname}({arg});"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        found.crossed.add((seg, off))
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_ioresult_near(pos):
        # `if IOResult <> 0 then OwnProc(arg);` with a
        # same-unit near error call (probes IOR3/IOR4 in
        # probes/py/ioresult_probe.py): the shared IOResult
        # prefix (read-and-clear call, `or ax, ax`, short
        # forward `je`), one pushed word constant in the
        # far row's canonical spellings, and a near call to
        # a one-word-parameter own span popping exactly
        # that word. The constant spells from its slot
        # (Boolean takes True/False, Integer bounds the
        # range); cross-unit tails (the far row owns those),
        # static-link pushes, and other arities stay
        # dormant.
        first = instructions[pos]
        if first.id != X86_INS_LCALL or first.far_call is None:
            return "next"
        shape = ctx.helpers.get(first.far_call[1])
        if shape is None or shape.name != "ioresult":
            return "next"
        if pos + 4 >= len(instructions):
            return "next"
        test, jump, push = instructions[pos + 1:pos + 4]
        if test.reloc or test.raw != b"\x09\xc0":
            return "next"
        if jump.reloc or (jump.id != X86_INS_JE or _has_pfx(jump.raw, b"\xf2")) \
                or len(jump.raw) != 2 \
                or jump.branch_target is None \
                or jump.branch_target <= jump.end:
            return "next"
        if push.reloc:
            return "next"
        call_at = pos + 4
        if push.raw[:1] == b"\x6a" and len(push.raw) == 2 \
                and push.raw[1] < 0x80:
            arg = push.raw[1]
        elif push.raw[:1] == b"\x68" and len(push.raw) == 3:
            arg = int.from_bytes(push.raw[1:], "little")
            if arg <= 0x7F:
                return "next"
        elif push.raw[:1] == b"\xb8" and len(push.raw) == 3 \
                and pos + 5 < len(instructions):
            nxt = instructions[pos + 4]
            if nxt.reloc or nxt.raw != b"\x50":
                return "next"
            arg = int.from_bytes(push.raw[1:], "little")
            call_at = pos + 5
        else:
            return "next"
        call = instructions[call_at]
        if (call.id != X86_INS_CALL or _has_pfx(call.raw, b"\xf2")) or call.raw[:1] != b"\xE8" \
                or len(call.raw) != 3 \
                or call.branch_target is None \
                or call.branch_target not in span_set:
            return "next"
        target = call.branch_target
        if ret_of.get(target) != 2:
            return "next"
        slots = ctx.params.get(target)
        declarable = [s for s in slots
                      if not s.is_link and not s.is_result] \
            if slots is not None else []
        if len(declarable) != 1 or declarable[0].size != 2:
            return "next"
        typename = declarable[0].typename
        if typename == "Boolean":
            if arg not in (0, 1):
                return "next"
            text = "True" if arg else "False"
        elif typename == "Word":
            text = str(arg)
        elif typename == "Integer":
            if arg > 0x7FFF:
                return "next"
            text = str(arg)
        else:
            return "next"
        observed = ctx.entries.get(ctx.paragraph, {})
        if target not in observed and target >= ctx.body_start - 3:
            return "next"
        byte_length = call.end - first.addr
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        callee = ctx.own_name(target)
        statement = f"  if IOResult <> 0 then {callee}({text});"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_ioresult_zero(pos):
        # `if IOResult = 0 then begin ... end;`: the
        # IOResult read-and-clear call, `or ax, ax`, and
        # the inverted short forward `jne` over the block
        # (probe IOR5 in probes/py/ioresult_probe.py - an
        # `if <> 0 then goto` instead lowers to je-over-jmp,
        # so the direct jump only ever skips the zero
        # block). The join lands like any other condition
        # join; near jumps and invalid targets stay
        # dormant.
        first = instructions[pos]
        if first.id != X86_INS_LCALL or first.far_call is None:
            return "next"
        shape = ctx.helpers.get(first.far_call[1])
        if shape is None or shape.name != "ioresult":
            return "next"
        if pos + 2 >= len(instructions):
            return "next"
        test, jump = instructions[pos + 1], instructions[pos + 2]
        if test.reloc or test.raw != b"\x09\xc0":
            return "next"
        if jump.reloc or (jump.id != X86_INS_JNE or _has_pfx(jump.raw, b"\xf2")) \
                or len(jump.raw) != 2 \
                or jump.branch_target is None \
                or jump.branch_target <= jump.end:
            return "next"
        target = jump.branch_target
        if target != ctx.body_end and target not in by_addr:
            return "next"
        if abs(target - jump.end) > 127:
            return "next"
        statement = "  if IOResult = 0 then"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        header_stop = jump.end
        consumed.update(range(pos, pos + 3))
        found.conds[first.addr] = (target, statement, header_stop)
        return ("commit", pos + 3)

    def attempt_ioresult_nonzero(pos):
        # `if IOResult <> 0 then begin ... end;`: the
        # IOResult read-and-clear call, `or ax, ax`, and a
        # short forward `je` over the block (probe IOR6 in
        # probes/py/ioresult_probe.py). The single-call rows
        # above claim their one-liner first; this one takes
        # the block form. Near jumps and invalid targets
        # stay dormant.
        first = instructions[pos]
        if first.id != X86_INS_LCALL or first.far_call is None:
            return "next"
        shape = ctx.helpers.get(first.far_call[1])
        if shape is None or shape.name != "ioresult":
            return "next"
        if pos + 2 >= len(instructions):
            return "next"
        test, jump = instructions[pos + 1], instructions[pos + 2]
        if test.reloc or test.raw != b"\x09\xc0":
            return "next"
        if jump.reloc or (jump.id != X86_INS_JE or _has_pfx(jump.raw, b"\xf2")) \
                or len(jump.raw) != 2 \
                or jump.branch_target is None \
                or jump.branch_target <= jump.end:
            return "next"
        target = jump.branch_target
        if target != ctx.body_end and target not in by_addr:
            return "next"
        if abs(target - jump.end) > 127:
            return "next"
        statement = "  if IOResult <> 0 then"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        header_stop = jump.end
        consumed.update(range(pos, pos + 3))
        found.conds[first.addr] = (target, statement, header_stop)
        return ("commit", pos + 3)

    def attempt_random(pos):
        first = instructions[pos]
        hit = random_call(instructions, pos, ctx.helpers)
        if hit is None:
            return "next"
        var_off, limit, is_var, addend, callee, byte_length = hit
        fname = "Random"
        if isinstance(callee, tuple) and len(callee) == 3 \
                and callee[0] == "far" \
                and (callee[1], callee[2]) in ctx.far_funcs:
            # A recovered Word function in another unit (probes
            # SIGCALL/SIGCALL2), the main rows' unitcall form.
            fname = ctx.far_funcs[(callee[1], callee[2])]
        elif callee != ("helper", "random_limit"):
            # Signature-wide slot (probe SIGRAND); only the
            # helper callee renders - unit and near callees
            # need signature recovery. Abort like an
            # unnameable operand so smaller rows never carve
            # the shape.
            return "abort"
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        entry = ctx.variables.get(var_off)
        if entry is not None and entry[1] in ("word", "integer"):
            target = f"{ctx.prefix}{entry[0]}"
        else:
            # Byte cells: per-cell scalars, or array members by
            # index (probe ARRSTORE); unnameable destinations fail
            # the span as before.
            target = _byte_target(ctx, var_off)
            if target is None:
                return "abort"
        if is_var:
            lentry = ctx.variables.get(limit)
            if lentry is None or lentry[1] not in ("word", "integer"):
                return "abort"
            limit_text = ctx.prefix + lentry[0]
        else:
            limit_text = str(limit)
        plus = f" + {addend}" if addend else ""
        statement = f"  {target} := {fname}({limit_text}){plus};"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [statement])
        return ("commit", stop)

    def attempt_random_frame(pos):
        # `L := Random(N)` over a frame local (probe RF1 in
        # probes/py/randframe_probe.py), or `F := Random(N)`
        # over the Word function-result slot (probe RNDRES in
        # probes/py/randres_probe.py): the same call head and
        # addends as the global row, then a direct frame store.
        # The limit may be an immediate, a value parameter, a
        # global word, a frame local, or a byte cell (RNDAR
        # battery); only the Random helper names. A result-slot
        # store (depth `temps`, one word above the string temps
        # for a Word/Boolean result) is pad in the locals map,
        # so it names through the function itself.
        first = instructions[pos]
        try:
            hit = random_frame_call(instructions, pos, ctx.helpers)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        depth, width, lkind, limit, addend, byte_length = hit
        entry = ctx.frame_locals.get(depth)
        if entry is None:
            # The scalar function-result slot is pad in the
            # locals map (probe RNDRES in
            # probes/py/randres_probe.py): it sits above the
            # string temps and names through the function's
            # own entry. Mirror convert_span's bookkeeping:
            # string temps plus the result slot.
            temps = frame_temp_bytes(ctx.slots)
            if temps is None:
                return "next"
            result = _result_temp_bytes(ctx.funct, ctx.slots)
            if result is None:
                return "next"
            temps += result
            if ctx.funct not in ("Word", "Boolean") \
                    or depth != temps or width != 2:
                return "next"
            span = max((s for s in ctx.spans
                        if s <= first.addr), default=None)
            name = ctx.entries.get(ctx.paragraph, {}).get(span) \
                if span is not None else None
            if name is None:
                return "next"
            entry = (name, "word")
        if entry is not None and width == 2:
            if entry[1] not in ("word", "integer"):
                return "next"
        elif entry is not None:
            if entry[1] not in ("byte", "shortint"):
                return "next"
        if lkind == "imm":
            argument = str(limit)
        elif lkind == "local":
            got = _value_param(ctx, limit)
            if got is None or got[1].size != 2:
                return "next"
            argument = got[0]
        elif lkind in ("byte", "cbwbyte"):
            var = ctx.variables.get(limit)
            if var is None or var[1] not in ("byte", "shortint"):
                return "next"
            argument = _var_text(ctx, limit, var)
            if lkind == "cbwbyte" or var[1] == "shortint":
                argument = f"ShortInt({argument})"
        elif lkind == "frame":
            fentry = ctx.frame_locals.get(limit)
            if fentry is None or fentry[1] not in (
                    "byte", "shortint", "word", "integer"):
                return "next"
            argument = fentry[0]
        else:
            var = ctx.variables.get(limit)
            if var is None or var[1] not in ("word", "integer"):
                return "next"
            argument = f"{ctx.prefix}{var[0]}"
        suffix = f" + {addend}" if addend else ""
        statement = f"  {entry[0]} := Random({argument}){suffix};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_random_add(pos):
        first = instructions[pos]
        # A sum of two Random calls with a byte-fed left call
        # (probe RNDFULL in probes/py/min1610_probe.py):
        # `W := Random(N) + Random(ShortInt(B))` evaluates
        # right to left, so the byte-fed call leads in bytes.
        # A weak shape like random_call: failures fall through
        # to later shapes.
        try:
            hit = random_add_call(instructions, pos, ctx.helpers)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        dst_off, byte_off, const, byte_length = hit
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        entry = ctx.variables.get(dst_off)
        if entry is not None and entry[1] in ("word", "integer"):
            target = f"{ctx.prefix}{entry[0]}"
        else:
            target = _byte_target(ctx, dst_off)
            if target is None:
                return "abort"
        bentry = ctx.variables.get(byte_off)
        if bentry is None or bentry[1] not in ("byte", "shortint"):
            return "abort"
        source = (f"{ctx.prefix}{bentry[0]}"
                  if bentry[1] == "shortint"
                  else f"ShortInt({ctx.prefix}{bentry[0]})")
        statement = f"  {target} := Random({const}) + " \
            f"Random({source});"
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_long_sub_call(pos):
        # `L := L - F(N)` (probes SIGCALL/SIGCALL2): a recovered
        # Word function or Random, shared with the main rows
        # (the main rows' former long-sub row, probes SIGCALL).
        first = instructions[pos]
        try:
            hit = long_sub_call_assign(insn_list, pos, ctx.helpers)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        dst, kind, value, callee, byte_length = hit
        if callee == ("helper", "random_limit"):
            fname = "Random"
        elif isinstance(callee, tuple) and len(callee) == 3 \
                and callee[0] == "far" \
                and (callee[1], callee[2]) in ctx.far_funcs:
            fname = ctx.far_funcs[(callee[1], callee[2])]
        else:
            return "next"
        dentry = ctx.variables.get(dst)
        if dentry is None or dentry[1] != "longint":
            return "next"
        if kind == "imm":
            limit_text = str(value)
        elif kind == "varpush":
            lentry = ctx.variables.get(value)
            if lentry is None or lentry[1] not in ("word", "integer"):
                return "next"
            limit_text = _var_text(ctx, value, lentry)
        else:
            return "next"
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        name = _var_text(ctx, dst, dentry)
        statement = f"  {name} := {name} - {fname}({limit_text});"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [statement])
        return ("commit", stop)

    def _random_limit_text(kind, value, addend=0, computed=0):
        # `Random(...)` argument text (probe RNDAR battery): an
        # immediate spells numerically, a global word/integer
        # names itself, a byte names itself (implicit promotion,
        # no bytes) or through ShortInt for the cbw-fed form, a
        # value parameter names its slot, and a frame depth must
        # name a declared local of matching kind. A computed
        # `Random(V + C)` limit (probe RNDLIM L2) spells the add
        # inside the call. Anything else (regax computed limits,
        # mem kinds the row cannot name) declines. The addend
        # rides `+ C` (TPC's inc chain plus add immediate,
        # probes R3/R4/RNDADD).
        if kind == "imm":
            base = str(value)
        elif kind in ("mem", "varpush"):
            entry = ctx.variables.get(value)
            if entry is None or entry[1] not in ("word", "integer"):
                return None
            base = _var_text(ctx, value, entry)
            if computed:
                base = f"{base} + {computed}"
        elif kind == "byte":
            entry = ctx.variables.get(value)
            if entry is None or entry[1] not in ("byte", "shortint"):
                return None
            base = _var_text(ctx, value, entry)
            if entry[1] == "shortint":
                base = f"ShortInt({base})"
        elif kind == "cbwbyte":
            entry = ctx.variables.get(value)
            if entry is None or entry[1] not in ("byte", "shortint"):
                return None
            base = f"ShortInt({_var_text(ctx, value, entry)})"
        elif kind == "local":
            got = _value_param(ctx, value)
            if got is None or got[1].size != 2:
                return None
            base = got[0]
        elif kind == "frame":
            entry = ctx.frame_locals.get(value)
            if entry is None or entry[1] not in (
                    "byte", "shortint", "word", "integer"):
                return None
            base = entry[0]
        else:
            return None
        text = f"Random({base})"
        if addend:
            text += f" + {addend}"
        return text

    def _random_tail_text(ops, dest_kind=None):
        # Word-tail text (probe RNDAR battery): inc/dec spell
        # +1/-1, add/sub immediates spell numerically (TPC never
        # takes add/sub for 1/2, probe ARTOP), add/sub memory
        # names the global, shl spells `* 2`, shr spells `div 2`
        # for Word destinations only (a logical shift; Integer
        # `div 2` compiles to sar, unprobed), and mul spells
        # `* V`. Anything else declines.
        parts = []
        for op in ops:
            if op[0] == "inc":
                parts.append(" + 1")
            elif op[0] == "dec":
                parts.append(" - 1")
            elif op[0] in ("add", "sub") and op[1] is not None:
                parts.append(f" {'+' if op[0] == 'add' else '-'} "
                             f"{op[1]}")
            elif op[0] in ("add", "sub"):
                entry = ctx.variables.get(op[2])
                if entry is None or entry[1] not in (
                        "byte", "word", "integer"):
                    return None
                if entry[1] == "byte":
                    parts.append(f" {'+' if op[0] == 'add' else '-'} "
                                 f"{_var_text(ctx, op[2], entry)}")
                else:
                    parts.append(f" {'+' if op[0] == 'add' else '-'} "
                                 f"{_var_text(ctx, op[2], entry)}")
            elif op[0] == "shl":
                parts.append(" * 2")
            elif op[0] == "shr":
                if dest_kind != "word":
                    return None
                parts.append(" div 2")
            elif op[0] == "mul":
                entry = ctx.variables.get(op[1])
                if entry is None or entry[1] not in (
                        "word", "integer"):
                    return None
                parts.append(f" * {_var_text(ctx, op[1], entry)}")
            else:
                return None
        return "".join(parts)

    def _random_sink_text(sink):
        # Word-sink target text: globals name word/integer cells
        # (bytes fall back to _byte_target), frame depths name
        # declared locals of matching width, far depths name `var`
        # Word/Integer slots. Push/call sinks name nothing.
        kind, value, width = sink[:3]
        if kind == "global":
            entry = ctx.variables.get(value)
            if entry is not None and entry[1] in (
                    "word", "integer"):
                return _var_text(ctx, value, entry), entry[1]
            target = _byte_target(ctx, value)
            if target is None:
                return None
            return target, "byte"
        if kind == "frame":
            entry = ctx.frame_locals.get(value)
            if entry is None:
                return None
            if width == 2 and entry[1] in ("word", "integer"):
                return entry[0], entry[1]
            if width == 1 and entry[1] in ("byte", "shortint"):
                return entry[0], entry[1]
            return None
        if kind == "far":
            name = _far_param_name(ctx, value)
            if name is None:
                return None
            slot = next((x for x in ctx.slots
                         if x.offset == value and x.is_var), None)
            if slot is None or slot.typename not in (
                    "Word", "Integer", "Byte", "ShortInt"):
                return None
            want = {"Word": "word", "Integer": "integer",
                    "Byte": "byte",
                    "ShortInt": "shortint"}[slot.typename]
            if width == 2 and want not in ("word", "integer"):
                return None
            if width == 1 and want not in ("byte", "shortint"):
                return None
            return name, want
        return None

    def attempt_random_arith(pos):
        first = instructions[pos]
        # `G := Random(N)[ tail]` with a word tail and a word
        # sink (probe RNDAR battery: A01-A07/A12/C08/M01-M04;
        # A04/A05/A14 rev-sub `C - Random(N)` folds in here):
        # limit head (or the reversed-sub head), inc/dec/add/
        # sub-imm/add/sub-mem/shl/shr/mul on the ax result, then
        # a global/frame store. A Random feeding a trunc through
        # `xor dx, dx` is the conversion's numerator (probe
        # RNDAR Q01), never a word tail: the zeroing opens
        # int_to_real, so a bare `push ax` head (a computed
        # limit already in ax, probe RNDLIM L1) or a zeroing
        # tail start declines here. A weak shape like
        # random_call: failures fall through.
        if first.reloc or first.raw == b"\x50" \
                or first.raw == b"\x31\xd2":
            return "next"
        try:
            got = random_rev_sub(instructions, pos, ctx.helpers)
        except Exception:
            got = None
        lkind = limit = addend = rev_len = None
        left = None
        if got is not None:
            lkind, limit, subtr, op, rev_len = got
            if subtr[0] == "imm":
                left = str(subtr[1])
            else:
                entry = ctx.variables.get(subtr[1])
                if entry is None or entry[1] not in (
                        "word", "integer"):
                    return "next"
                left = _var_text(ctx, subtr[1], entry)
            base = _random_limit_text(lkind, limit)
            if base is None:
                return "next"
            base = f"{left} {op} {base}"
            mid = _walk_stop(instructions, pos, rev_len)
            if mid is None:
                return "next"
            head_len = rev_len
        else:
            try:
                got = _random_head(instructions, pos, ctx.helpers)
            except Exception:
                got = None
            if got is None:
                return "next"
            lkind, limit, doublings, computed, addend, callee, head_len = got
            if doublings or callee != ("helper", "random_limit"):
                return "next"
            base = _random_limit_text(lkind, limit, addend,
                                      computed)
            if base is None:
                return "next"
            mid = _walk_stop(instructions, pos, head_len)
            if mid is None:
                return "next"
        # A stashed combine owns its own tail (game 13ED
        # `.523`): `xor dx, dx` plus `mov cx, ax ; mov bx, dx`
        # open the long combine, so the word tail stops before
        # them. A bare zeroing opens a conversion (probe RNDLIM
        # L1, RNDAR Q01: `xor dx, dx ; call int_to_real`), so a
        # word tail never starts there: the rev-sub head always
        # stops before the zeroing, and other heads only pass a
        # stash-shaped stop.
        stop_at = None
        if left is not None:
            if mid < len(instructions) \
                    and instructions[mid].raw == b"\x31\xd2":
                stop_at = mid
        elif mid + 2 < len(instructions) \
                and instructions[mid].raw == b"\x31\xd2" \
                and instructions[mid + 1].raw == b"\x8b\xc8" \
                and instructions[mid + 2].raw == b"\x8b\xda":
            stop_at = mid
        try:
            tail = random_arith_tail(instructions, mid,
                                     stop_at=stop_at,
                                     no_zero=left is not None)
        except Exception:
            tail = None
        if tail is None:
            return "next"
        ops, tail_len = tail
        if not ops:
            # A bare conversion zeroing is not an arithmetic
            # op: without a real tail op the head is either a
            # rev-sub needing its subtract (checked above) or a
            # fed numerator the trunc rows own (probe RNDAR
            # Q01: `xor dx, dx` opens int_to_real).
            return "next"
        if left is not None and not ops:
            # The rev-sub head needs a real tail: a bare
            # conversion zeroing is not an arithmetic op.
            return "next"
        end = _walk_stop(instructions, mid, tail_len)
        if end is None:
            return "next"
        try:
            sink = random_word_sink(instructions, end)
        except Exception:
            sink = None
        if sink is None or sink[0] == "push":
            return "next"
        named = _random_sink_text(sink)
        if named is None:
            return "next"
        target, dest_kind = named
        tail_text = _random_tail_text(ops, dest_kind)
        if tail_text is None:
            return "next"
        byte_length = head_len + tail_len + sink[3]
        statement = f"  {target} := {base}{tail_text};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_random_divmod(pos):
        first = instructions[pos]
        # `G := Random(N)[ + C] div|mod K|V` (probe RNDAR
        # M05/M06): the head, `xor dx, dx`, the div, `xchg dx,
        # ax` for `mod`, then a global/frame store. Weak like
        # the other Random rows.
        try:
            got = random_divmod(instructions, pos, ctx.helpers)
        except Exception:
            got = None
        if got is None:
            return "next"
        lkind, limit, addend, form, divisor, div_len = got
        end = _walk_stop(instructions, pos, div_len)
        if end is None:
            return "next"
        try:
            sink = random_word_sink(instructions, end)
        except Exception:
            sink = None
        if sink is None or sink[0] == "push":
            return "next"
        base = _random_limit_text(lkind, limit, addend)
        if base is None:
            return "next"
        if divisor[0] == "imm":
            dtext = str(divisor[1])
        else:
            entry = ctx.variables.get(divisor[1])
            if entry is None or entry[1] not in ("word", "integer"):
                return "next"
            dtext = _var_text(ctx, divisor[1], entry)
        named = _random_sink_text(sink)
        if named is None:
            return "next"
        target, _ = named
        statement = f"  {target} := {base} {form} {dtext};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        stop = take(pos, div_len + sink[3])
        if stop is None:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_random_two(pos):
        first = instructions[pos]
        # `G := H2 OP H1` for two Random calls evaluated
        # right-first (probe RNDAR A08/A09/M08/M09): the first
        # head with its addend, `push ax`, the second head with
        # its addend, `pop dx`, then add/sub/mul. The first
        # head in bytes is the RIGHT source operand. A weak
        # shape like random_add: failures fall through.
        try:
            got = random_two_call(instructions, pos, ctx.helpers)
        except Exception:
            got = None
        if got is None:
            return "next"
        (k1, v1, a1), (k2, v2, a2), op, byte_length = got
        right = _random_limit_text(k1, v1, a1)
        left = _random_limit_text(k2, v2, a2)
        if right is None or left is None:
            return "next"
        end = _walk_stop(instructions, pos, byte_length)
        if end is None:
            return "next"
        try:
            sink = random_word_sink(instructions, end)
        except Exception:
            sink = None
        if sink is None or sink[0] == "push":
            return "next"
        named = _random_sink_text(sink)
        if named is None:
            return "next"
        target, _ = named
        symbol = {"add": "+", "sub": "-", "mul": "*"}[op]
        statement = f"  {target} := {left} {symbol} {right};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        stop = take(pos, byte_length + sink[3])
        if stop is None:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def _longexpr_funccall(pos):
        # (node, byte length) for a value call in a long chain.
        #
        # A same-unit Word/Integer callee with simple word args
        # (probes LONGEXPR L20/L22/L23/L24 in
        # probes/py/longexpr_probe.py): the shared
        # call_with_args shape, then the result widening (`xor
        # dx, dx` for Word, `cwd` for Integer). An Integer
        # call may fold a 16-bit mem side first (`call ;
        # add/sub ax, [mem] ; cwd`, probes LONGEXPR L21/L27);
        # Word calls with a fold decline (their widening is
        # unprobed). Gates mirror attempt_param_call
        # (recovered slots, observed or backward target,
        # arity agreement); cross-unit callees stay out.
        try:
            hit = call_with_args(instructions, pos, span_set,
                                 ret_of, ctx.paragraph,
                                 cross_bytes=ctx.cross_bytes)
        except Exception:
            hit = None
        if hit is not None:
            target, args, byte_length = hit
        else:
            # Bare near or manual-far call: call_with_args
            # only shapes calls with arguments, so a Word /
            # Integer zero-arg callee (probe LONGEXPR L23)
            # resolves here under the same gates (manual-far
            # zero-arg unprobed in chains).
            ins = instructions[pos]
            if ins.reloc:
                return None
            span_hit = None
            if (ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")) \
                    and ins.raw[:1] == b"\xE8" \
                    and len(ins.raw) == 3:
                span_hit = (ins.branch_target, len(ins.raw))
            elif ins.id == X86_INS_PUSH and ins.raw == b"\x0E" \
                    and pos + 1 < len(instructions):
                nxt = instructions[pos + 1]
                if (nxt.id == X86_INS_CALL and not _has_pfx(nxt.raw, b"\xf2")) \
                        and not nxt.reloc \
                        and nxt.raw[:1] == b"\xE8" \
                        and len(nxt.raw) == 3:
                    span_hit = (nxt.branch_target,
                                len(ins.raw) + len(nxt.raw))
            if span_hit is None:
                return None
            target, byte_length = span_hit
            if target is None or target not in span_set:
                return None
            if ret_of.get(target) != 0:
                return None
            args = []
        if target >= 1 << 16:
            return None
        slots = ctx.params.get(target)
        result = ctx.results.get(target)
        if slots is None or result not in ("Word", "Integer"):
            return None
        observed = ctx.entries.get(ctx.paragraph, {})
        if target not in observed \
                and target >= ctx.body_start - 3:
            return None
        declarable = [s for s in slots
                      if not s.is_link and not s.is_result]
        if len(declarable) != len(args):
            return None
        end = _adv_chain(instructions, pos, byte_length)
        if end is None or end >= len(instructions):
            return None
        widen = instructions[end]
        if widen.reloc:
            return None
        if result == "Word":
            if widen.raw != b"\x31\xd2":
                return None
            return ("funccall", target, args), \
                byte_length + len(widen.raw)
        if widen.raw == b"\x99":
            return ("funccall", target, args), \
                byte_length + len(widen.raw)
        fold = _long_fold_side(instructions, end)
        if fold is None or end + 1 >= len(instructions):
            return None
        op, off = fold
        widen = instructions[end + 1]
        if widen.reloc or widen.raw != b"\x99":
            return None
        length = byte_length + len(instructions[end].raw) \
            + len(widen.raw)
        return ("bin", op, ("funccall", target, args),
                ("fmem", off)), length

    def _longexpr_text(node):
        # Statement source for one long_expr_chain tree, else
        # None. Integer()/ShortInt() casts follow the widening
        # bytes (probes rndw W2/W4/W5, MONFREE, LONGEXPR),
        # composite operands parenthesize, value calls render
        # through the shared argument speller, helper calls
        # spell their canonical name, and fold sides name an
        # Integer cell (a Word side would widen differently).
        tag = node[0]
        if tag == "mem":
            _, off, op, const, widen = node
            entry = ctx.variables.get(off)
            if entry is None:
                return None
            if widen == "cwd":
                if entry[1] not in ("word", "integer"):
                    return None
                value = const - 0x10000 \
                    if const >= 0x8000 else const
                text = _var_text(ctx, off, entry)
                if op:
                    text += f" {op} {value}"
                if entry[1] == "word":
                    text = f"Integer({text})"
                return text
            if entry[1] != "word":
                return None
            return _var_text(ctx, off, entry)
        if tag == "const":
            value = node[1]
            return str(value - 0x10000
                       if value >= 0x8000 else value)
        if tag == "random":
            _, kind, value, shl, computed, addend = node
            if kind == "imm":
                limit = str(value)
            else:
                entry = ctx.variables.get(value)
                if entry is None \
                        or entry[1] not in ("word", "integer"):
                    return None
                limit = _var_text(ctx, value, entry)
                if shl:
                    limit += " * 2"
                if computed:
                    limit += f" + {computed}"
            text = f"Random({limit})"
            if addend:
                text = f"({text} + {addend})"
            return text
        if tag == "helpercall":
            return node[1]
        if tag == "fmem":
            entry = ctx.variables.get(node[1])
            if entry is None or entry[1] != "integer":
                return None
            return _var_text(ctx, node[1], entry)
        if tag == "param":
            _, disp, op, const = node
            got_param = _value_param(ctx, disp)
            if got_param is None or got_param[1].size != 2:
                return None
            text, slot = got_param
            if op:
                value = const - 0x10000 \
                    if const >= 0x8000 else const
                text += f" {op} {value}"
            if slot.typename.lower() == "word":
                text = f"Integer({text})"
            return text
        if tag == "byteprod":
            _, off, factor, signed = node
            entry = ctx.variables.get(off)
            if entry is None:
                return None
            if signed:
                if entry[1] not in ("byte", "shortint"):
                    return None
                base = _var_text(ctx, off, entry)
                if entry[1] == "byte":
                    base = f"ShortInt({base})"
            else:
                if entry[1] != "byte":
                    return None
                base = _var_text(ctx, off, entry)
            return f"{factor} * {base}"
        if tag == "funccall":
            _, target, args = node
            slots = ctx.params.get(target)
            if slots is None:
                return None
            declarable = [s for s in slots
                          if not s.is_link and not s.is_result]
            if len(declarable) != len(args):
                return None
            mark = len(found.order)
            items = []
            for slot, (kind, pushes, start) in zip(declarable,
                                                   args):
                if slot.size != 2 \
                        or (kind, pushes) != ("word", 1):
                    del found.order[mark:]
                    return None
                text = _param_arg_text(
                    instructions, start, slot, ctx.variables,
                    ctx.record_text, ctx.prefix, found.order,
                    ctx.frame_locals, ctx.slots,
                    ctx.table_layouts, ctx.frame_caps,
                    ctx.string_caps, sink=ctx.vrelax)
                if text is None:
                    del found.order[mark:]
                    return None
                items.append(text)
            name = ctx.own_name(target)
            if not items:
                return name
            return f"{name}({', '.join(items)})"
        if tag == "bin":
            _, op, left, right = node
            ltext = _longexpr_text(left)
            rtext = _longexpr_text(right)
            if ltext is None or rtext is None:
                return None
            if right[0] in ("bin", "adj"):
                rtext = f"({rtext})"
            return f"{ltext} {op} {rtext}"
        if tag == "adj":
            _, op, const, sub = node
            stext = _longexpr_text(sub)
            if stext is None:
                return None
            value = const - 0x10000 \
                if const >= 0x8000 else const
            return f"{stext} {op} {value}"
        return None

    def attempt_long_expr(pos):
        first = instructions[pos]
        # LongInt `+`/`-` chains, piece-wise (probe LONGEXPR
        # in probes/py/longexpr_probe.py banks L01-L29): the
        # shared long_expr_chain folds solo-widened leaves,
        # stash/spill moves, combines, and const tails; this
        # row renders the tree and supplies the value-call
        # leaf. Weak like the other rows.
        try:
            got = long_expr_chain(instructions, pos, ctx.helpers,
                                  extra_leaf=_longexpr_funccall)
        except Exception:
            got = None
        if got is None:
            return "next"
        dst, tree, byte_length = got
        if isinstance(dst, tuple):
            named = _random_sink_text(("far", dst[1], 2, 0))
            if named is None:
                return "next"
            target = named[0]
        else:
            dentry = ctx.variables.get(dst)
            if dentry is None \
                    or dentry[1] not in ("word", "integer"):
                return "next"
            target = _var_text(ctx, dst, dentry)
        text = _longexpr_text(tree)
        if text is None:
            return "next"
        statement = f"  {target} := {text};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_random_pushed_trunc(pos):
        first = instructions[pos]
        # `D := M + Trunc(M * C1) + Random(Trunc(M * C0))` long
        # (game 13ED `.2D8D/.2EA6/.2F11/.2F6B`, probes RNDAR Q04
        # and RNDLIM L1): a trunc pushed as the Random limit and
        # the call combined 32-bit beside a second trunc (see
        # `random_pushed_trunc_long`). The three widened leaves
        # name one cell or the row declines. Weak like the
        # other Random rows.
        try:
            got = random_pushed_trunc_long(instructions, pos,
                                           ctx.helpers)
        except Exception:
            got = None
        if got is None:
            return "next"
        ref, signed, const0, const1, addend, is_add, \
            push_len = got
        if ref[0] == "mem":
            side = ctx.variables.get(ref[1])
            if side is None or side[1] not in ("word", "integer"):
                return "next"
            side_text = _var_text(ctx, ref[1], side)
        else:
            got_param = _value_param(ctx, ref[1])
            if got_param is None or got_param[1].size != 2:
                return "next"
            side_text = got_param[0]
            if got_param[1].typename == "Word":
                side_text = f"Integer({side_text})"
            elif not signed:
                side_text = f"Word({side_text})"
        try:
            lit0 = _real_literal(const0)
            lit1 = _real_literal(const1)
        except Exception:
            return "next"
        base = f"Random(Trunc({side_text} * {lit0}))"
        if addend:
            base = f"({base} + {addend})"
        symbol = "+" if is_add else "-"
        statement = (f"{side_text} + Trunc({side_text} * {lit1}) "
                     f"{symbol} {base}")
        end = _walk_stop(instructions, pos, push_len)
        if end is None:
            return "next"
        try:
            sink = random_word_sink(instructions, end)
        except Exception:
            sink = None
        if sink is None or sink[0] not in ("global", "far"):
            return "next"
        named = _random_sink_text(sink)
        if named is None:
            return "next"
        target, _ = named
        statement = f"  {target} := {statement};"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        stop = take(pos, push_len + sink[3])
        if stop is None:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_random_index(pos):
        first = instructions[pos]
        # `G := Tbl[Random(N)]` / `Tbl[Random(N)] := G` word-table
        # accesses (probe RNDAR B05/B06/B08): the head, `mov di,
        # ax`, the scaled index use, then a global word load or
        # store. The table must name a swept word-table layout
        # at the used base (see sweep_data_tables); counters use
        # the shared spelling. Weak like the other Random rows.
        try:
            got = _random_head(instructions, pos, ctx.helpers)
        except Exception:
            got = None
        if got is None:
            return "next"
        lkind, limit, doublings, computed, addend, callee, head_len = got
        if doublings or computed or callee != ("helper", "random_limit"):
            return "next"
        base = _random_limit_text(lkind, limit, addend)
        if base is None:
            return "next"
        mid = _walk_stop(instructions, pos, head_len)
        if mid is None:
            return "next"
        try:
            use = random_index_use(instructions, mid)
        except Exception:
            use = None
        if use is None:
            return "next"
        form, basis, factor, use_len = use
        end = _walk_stop(instructions, mid, use_len)
        if end is None:
            return "next"
        layout = ctx.table_layouts.get(basis)
        if layout is None or layout[1] != factor:
            return "next"
        if layout[2] == "word":
            elem_ok = True
        elif layout[2] == "byte" and form == "bytetab":
            elem_ok = True
        else:
            elem_ok = False
        if not elem_ok:
            return "next"
        variable = ctx.variables.get(basis)
        if variable is None or variable[1] != "table":
            return "next"
        acc = f"{ctx.prefix}{variable[0]}[{base}]"
        if form in ("wordtab", "bytetab"):
            try:
                sink = random_word_sink(instructions, end)
            except Exception:
                sink = None
            if sink is None or sink[0] == "push":
                return "next"
            named = _random_sink_text(sink)
            if named is None:
                return "next"
            target, _ = named
            statement = f"  {target} := {acc};"
            stop = take(pos, head_len + use_len + sink[3])
            if stop is None:
                return "next"
            consumed.update(range(pos, stop))
            found.flats[first.addr] = (instructions[stop - 1].end,
                                       [statement])
            return ("commit", stop)
        if end >= len(instructions):
            return "next"
        store = instructions[end]
        if store.reloc or store.id != X86_INS_MOV \
                or len(store.raw) != 3 or store.raw[:1] != b"\xa1":
            return "next"
        entry = ctx.variables.get(int.from_bytes(store.raw[1:3],
                                                 "little"))
        if entry is None or entry[1] not in ("word", "integer"):
            return "next"
        value = _var_text(ctx, int.from_bytes(store.raw[1:3],
                                              "little"), entry)
        statement = f"  {acc} := {value};"
        stop = take(pos, head_len + use_len + len(store.raw))
        if stop is None:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_random_cond(pos):
        first = instructions[pos]
        # `if Random(N)[ + C] <rel> K then` (probe RNDAR C01):
        # the head with its addend, `cmp ax, imm16`, and the
        # skip jump. The condition renders through the shared
        # then-if path; signedness follows the destination the
        # row would store to (Word cells read unsigned, probe
        # COND1/COND2). Weak like the other if rows.
        try:
            got = random_cond_cmp(instructions, pos, ctx.helpers)
        except Exception:
            got = None
        if got is None:
            return "next"
        lkind, limit, addend, const, head_len = got
        base = _random_limit_text(lkind, limit, addend)
        if base is None:
            return "next"
        end = _walk_stop(instructions, pos, head_len)
        if end is None or end >= len(instructions):
            return "next"
        jump = instructions[end]
        if jump.reloc or jump.branch_target is None \
                or len(jump.raw) != 2:
            return "next"
        entry = (JCC_SKIP_ID.get(jump.id) if not _has_pfx(jump.raw, b"\xf2") else None)
        if entry is None:
            return "next"
        rel, signed = entry
        if signed == "s":
            return "next"
        cond = f"{base} {rel} {const}"
        got_tuple = ("mem", 0, 0, True, 2, jump.mnemonic,
                     jump.branch_target, head_len + 2)
        stop = commit_cond(got_tuple, pos, f"  if {cond} then")
        if stop is None:
            return "next"
        return ("commit", stop)

    def attempt_random_sub(pos):
        first = instructions[pos]
        # A Random drain with a long computation (probe PI):
        # `G := G - Random(N) - M` with G Integer already
        # lowers long (zero-extended Random, sign-widened
        # minuend, truncated word store). A weak shape like
        # random_call: failures fall through to later shapes.
        try:
            hit = random_sub_call(instructions, pos, ctx.helpers)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        dst_off, limit, sub, byte_length = hit
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        entry = ctx.variables.get(dst_off)
        if entry is None or entry[1] != "integer":
            return "abort"
        statement = f"  {ctx.prefix}{entry[0]} := " \
            f"{ctx.prefix}{entry[0]} - Random({limit}) - {sub};"
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def _random_self_acc(space, ident, kind):
        # Accumulator text for a Random self-op: a global
        # resolves through the variable table, a frame slot
        # through its locals; either must carry the pinned
        # kind, else the lowering would differ (F5/F6 prove
        # Word stays word-form) and the row declines.
        if space == "global":
            entry = ctx.variables.get(ident)
            if entry is None or entry[1] != kind:
                return None
            return f"{ctx.prefix}{entry[0]}"
        entry = ctx.frame_locals.get(ident)
        if entry is None or entry[1] != kind:
            return None
        return entry[0]

    def attempt_random_byte_self(pos):
        first = instructions[pos]
        # `B := B +/- Random(N)` with B Byte (probes N1/N2
        # over globals, F1/F2 over frame locals in
        # probes/py/rndnop_probe.py): the limit head, the
        # Random call, the dx park, the zero-extended load,
        # the word combine, and the truncated store. A weak
        # shape like random_sub: misses fall through, but a
        # matched shape with no spelling aborts like one.
        try:
            hit = random_byte_self_op(instructions, pos,
                                      ctx.helpers)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        space, ident, limit, op, byte_length = hit
        stop = take(pos, byte_length)
        acc = _random_self_acc(space, ident, "byte") \
            if stop is not None else None
        if stop is None or acc is None:
            return "abort"
        statement = f"  {acc} := {acc} {op} Random({limit});"
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_random_int_self(pos):
        first = instructions[pos]
        # `I := I +/- Random(N)` with I Integer (probes
        # N3/N4 over globals, F3/F4 over frame locals in
        # probes/py/rndnop_probe.py): the limit head, the
        # Random call, the cx:bx stash, the sign-widened
        # load, the long combine, and the truncated word
        # store. Weak like random_byte_self above.
        try:
            hit = random_int_self_op(instructions, pos,
                                     ctx.helpers)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        space, ident, limit, op, byte_length = hit
        stop = take(pos, byte_length)
        acc = _random_self_acc(space, ident, "integer") \
            if stop is not None else None
        if stop is None or acc is None:
            return "abort"
        statement = f"  {acc} := {acc} {op} Random({limit});"
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_readln(pos):
        first = instructions[pos]
        hit = readln_call(instructions, pos, ctx.helpers)
        if hit is None:
            try:
                local = readln_local_call(instructions, pos,
                                          ctx.helpers)
            except Exception:
                local = None
            if local is None:
                try:
                    elem = readln_frame_array_call(
                        instructions, pos, ctx.helpers)
                except Exception:
                    elem = None
                if elem is None:
                    try:
                        far = readln_farparam_call(
                            instructions, pos, ctx.helpers)
                    except Exception:
                        far = None
                    if far is None:
                        try:
                            bare = read_bare_call(
                                instructions, pos, ctx.helpers)
                        except Exception:
                            bare = None
                        if bare is None:
                            return "next"
                        file_off, byte_length = bare
                        stop = take(pos, byte_length)
                        file_name = _text_file_name(ctx, file_off)
                        if stop is None or file_name is None:
                            return "abort"
                        if _file_argument(file_name, file_off):
                            statement = f"  ReadLn({file_name});"
                        else:
                            statement = "  ReadLn;"
                        if len(statement) > _STATEMENT_CAP:
                            return "abort"
                        consumed.update(range(pos, stop))
                        found.flats[first.addr] = (
                            instructions[stop - 1].end, [statement])
                        return ("commit", stop)
                    file_off, depth, maxlen, byte_length = far
                    stop = take(pos, byte_length)
                    file_name = _text_file_name(ctx, file_off)
                    name = _far_string_param(ctx, depth,
                                             var_only=True)
                    slot = next((s for s in ctx.slots
                                 if s.offset == depth and s.is_var
                                 and s.typename == "string"
                                 and not s.is_link
                                 and not s.is_result), None)
                    cap = slot.capacity \
                        if slot is not None \
                        and slot.capacity is not None else 0xFF
                    if stop is None or file_name is None \
                            or name is None or slot is None \
                            or cap != maxlen:
                        return "abort"
                    statement = (
                        f"  ReadLn({_file_argument(file_name, file_off)}"
                        f"{name});")
                    if len(statement) > _STATEMENT_CAP:
                        return "abort"
                    consumed.update(range(pos, stop))
                    found.flats[first.addr] = (
                        instructions[stop - 1].end, [statement])
                    return ("commit", stop)
                file_off, folded, stride, counter, maxlen, byte_length = elem
                stop = take(pos, byte_length)
                file_name = _text_file_name(ctx, file_off)
                element = _frame_array_element(ctx, folded, stride,
                                               counter)
                if stop is None or file_name is None \
                        or element is None or maxlen != stride - 1:
                    return "abort"
                statement = (
                    f"  ReadLn({_file_argument(file_name, file_off)}"
                    f"{element});")
                if len(statement) > _STATEMENT_CAP:
                    return "abort"
                consumed.update(range(pos, stop))
                found.flats[first.addr] = (instructions[stop - 1].end,
                                           [statement])
                return ("commit", stop)
            file_off, depth, maxlen, byte_length = local
            stop = take(pos, byte_length)
            file_name = _text_file_name(ctx, file_off)
            if stop is None or file_name is None:
                return "abort"
            if ctx.frame_caps.get(depth, 0xFF) != maxlen:
                # Only capacity-evidenced destinations
                # convert; anything else pools to BASM.
                return "skip"
            resolved = _frame_string(depth)
            if resolved is None:
                return "abort"
            statement = (
                f"  ReadLn({_file_argument(file_name, file_off)}"
                f"{resolved[1]});")
            if len(statement) > _STATEMENT_CAP:
                return "abort"
            consumed.update(range(pos, stop))
            found.flats[first.addr] = (instructions[stop - 1].end,
                                       [statement])
            return ("commit", stop)
        file_off, str_off, maxlen, byte_length = hit
        stop = take(pos, byte_length)
        file_name = _text_file_name(ctx, file_off)
        target = ctx.variables.get(str_off)
        if stop is None or file_name is None or target is None \
                or target[1] != "string":
            return "abort"
        if ctx.string_caps.get(str_off, 0xFF) != maxlen:
            # A sized destination must carry the same measured
            # capacity (an open string's maxlen is 0xFF).
            return "skip"
        statement = (f"  ReadLn({_file_argument(file_name, file_off)}"
                     f"{ctx.prefix}{target[0]});")
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [statement])
        return ("commit", stop)

    def attempt_read_str(pos):
        # Read(Text, string): the closer-form twin of the ReadLn
        # row (probe RDBARE), shared with the main rows
        # (_qualify_chunk_strread_sites).
        first = instructions[pos]
        hit = read_str_call(instructions, pos, ctx.helpers)
        if hit is None:
            try:
                elem = read_frame_array_call(
                    instructions, pos, ctx.helpers)
            except Exception:
                elem = None
            if elem is None:
                return "next"
            file_off, folded, stride, counter, maxlen, byte_length = elem
            stop = take(pos, byte_length)
            file_name = _text_file_name(ctx, file_off)
            element = _frame_array_element(ctx, folded, stride, counter)
            if stop is None or file_name is None or element is None \
                    or maxlen != stride - 1:
                return "abort"
            statement = (f"  Read({_file_argument(file_name, file_off)}"
                         f"{element});")
            if len(statement) > _STATEMENT_CAP:
                return "abort"
            consumed.update(range(pos, stop))
            found.flats[first.addr] = (instructions[stop - 1].end,
                                       [statement])
            return ("commit", stop)
        file_off, str_off, maxlen, byte_length = hit
        stop = take(pos, byte_length)
        file_name = _text_file_name(ctx, file_off)
        target = ctx.variables.get(str_off)
        if stop is None or file_name is None or target is None \
                or target[1] != "string":
            return "abort"
        if ctx.string_caps.get(str_off, 0xFF) != maxlen:
            return "skip"
        statement = (f"  Read({_file_argument(file_name, file_off)}"
                     f"{_var_text(ctx, str_off, target)});")
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [statement])
        return ("commit", stop)

    def attempt_read_str_local(pos):
        # Read(Text, local): the closer-form twin of the
        # ReadLn local row (see read_str_local_call).
        first = instructions[pos]
        hit = read_str_local_call(instructions, pos, ctx.helpers)
        if hit is None:
            return "next"
        file_off, depth, maxlen, byte_length = hit
        stop = take(pos, byte_length)
        file_name = _text_file_name(ctx, file_off)
        if stop is None or file_name is None:
            return "abort"
        if ctx.frame_caps.get(depth, 0xFF) != maxlen:
            return "skip"
        resolved = _frame_string(depth)
        if resolved is None:
            return "abort"
        statement = (f"  Read({_file_argument(file_name, file_off)}"
                     f"{resolved[1]});")
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_read_str_tablecell(pos):
        # `Read(F, T[I].S)` / `ReadLn(F, T[I].S)`: the scaled
        # index adds the folded string-field base and pushes
        # the element pointer (see
        # disasm.read_str_tablecell_call; probe T464 in
        # probes/py/idxscale_probe.py). The dest resolves
        # like a Write-side table source at the read maxlen.
        # Weak: failures fall through.
        first = instructions[pos]
        try:
            hit = read_str_tablecell_call(instructions, pos,
                                          ctx.helpers)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        file_off, part, maxlen, terminator, byte_length = hit
        stop = take(pos, byte_length)
        file_name = _text_file_name(ctx, file_off)
        if stop is None or file_name is None:
            return "abort"
        dest = _table_source_text(ctx, part, capacity=maxlen)
        if dest is None:
            return "next"
        name = "ReadLn" if terminator else "Read"
        statement = (f"  {name}("
                     f"{_file_argument(file_name, file_off)}"
                     f"{dest});")
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_read_str_farfield(pos):
        # `Read(F, T[I]^.S)` / `ReadLn(F, T[I]^.S)`: the
        # scaled index loads the far pointer, the field
        # offset adds explicitly, and the far pointer pushes
        # for the read (see disasm.read_str_farfield_call;
        # probe FARFLD in probes/py/farfield_probe.py).
        # Weak: failures fall through.
        first = instructions[pos]
        try:
            hit = read_str_farfield_call(instructions, pos,
                                         ctx.helpers)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        file_off, part, maxlen, terminator, byte_length = hit
        stop = take(pos, byte_length)
        file_name = _text_file_name(ctx, file_off)
        if stop is None or file_name is None:
            return "abort"
        dest = _ptr_table_text(ctx, part, capacity=maxlen)
        if dest is None:
            return "next"
        name = "ReadLn" if terminator else "Read"
        statement = (f"  {name}("
                     f"{_file_argument(file_name, file_off)}"
                     f"{dest});")
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_long_div(pos):
        # LongInt `L := L div M` (probe RDPLAIN), shared with the
        # main rows (the former pre-entry div arm).
        first = instructions[pos]
        hit = long_div_assign(instructions, pos, ctx.helpers)
        if hit is None:
            return "next"
        dst, src, byte_length = hit
        stop = take(pos, byte_length)
        dentry = ctx.variables.get(dst)
        sentry = ctx.variables.get(src)
        if stop is None or dentry is None or dentry[1] != "longint" \
                or sentry is None or sentry[1] != "integer":
            return "skip"
        statement = (f"  {_var_text(ctx, dst, dentry)} := "
                     f"{_var_text(ctx, dst, dentry)} div "
                     f"{_var_text(ctx, src, sentry)};")
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [statement])
        return ("commit", stop)

    def attempt_read_int(pos):
        first = instructions[pos]
        hit = read_int_call(instructions, pos, ctx.helpers)
        if hit is None:
            return "next"
        file_off, dest, terminator, byte_length = hit
        stop = take(pos, byte_length)
        file_name = _text_file_name(ctx, file_off)
        if stop is None or file_name is None:
            return "abort"
        if dest[0] == "word":
            entry = ctx.variables.get(dest[1])
            if entry is None or entry[1] not in ("word", "integer"):
                return "abort"
        elif dest[0] == "long":
            entry = ctx.variables.get(dest[1])
            if entry is None or entry[1] != "longint":
                return "abort"
        elif dest[0] == "byte":
            # A byte store names a Byte/ShortInt cell, as in the
            # main rows (the former pre-entry read arm).
            entry = ctx.variables.get(dest[1])
            if entry is None or entry[1] not in ("byte", "shortint"):
                return "abort"
        else:
            return "abort"
        name = "ReadLn" if terminator else "Read"
        statement = (f"  {name}("
                     f"{_file_argument(file_name, file_off)}"
                     f"{ctx.prefix}{entry[0]});")
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [statement])
        return ("commit", stop)

    def attempt_read_int_tablecell(pos):
        # `Read(F, T[I].B)` / `ReadLn(F, T[I].B)`: the value
        # parks in cl while ax builds the mul index, then
        # stores into the record byte cell (see
        # disasm.read_int_tablecell_call; probes T1/T3 in
        # probes/py/readcell_probe.py). The dest resolves like
        # a Write-side table field; the park is register-only,
        # so no frame workspace is reported. Weak: failures
        # fall through.
        first = instructions[pos]
        try:
            hit = read_int_tablecell_call(instructions, pos,
                                          ctx.helpers)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        file_off, part, terminator, byte_length = hit
        stop = take(pos, byte_length)
        file_name = _text_file_name(ctx, file_off)
        if stop is None or file_name is None:
            return "abort"
        _, space, ident, adjust, factor, base = part
        dest = _table_field_text(
            ctx, ("tablefield", space, ident, adjust, factor,
                  0, base, 1, False))
        if dest is None:
            return "next"
        name = "ReadLn" if terminator else "Read"
        statement = (f"  {name}("
                     f"{_file_argument(file_name, file_off)}"
                     f"{dest});")
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_read_int_wordcell(pos):
        # `Read(F, T[I].A)` / `ReadLn(F, T[I].A)`: the value
        # parks in cx while ax builds the index, then stores
        # into the record word cell (see
        # disasm.read_int_wordcell_call; probe T464 in
        # probes/py/idxscale_probe.py). A store does not
        # widen, so Word and Integer cells take it alike.
        # Weak: failures fall through.
        first = instructions[pos]
        try:
            hit = read_int_wordcell_call(instructions, pos,
                                         ctx.helpers)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        file_off, part, terminator, byte_length = hit
        stop = take(pos, byte_length)
        file_name = _text_file_name(ctx, file_off)
        if stop is None or file_name is None:
            return "abort"
        dest = _indexed_field_text(ctx, part)
        kind = _ifield_kind(ctx, part)
        if dest is None or kind not in ("word", "integer"):
            return "next"
        name = "ReadLn" if terminator else "Read"
        statement = (f"  {name}("
                     f"{_file_argument(file_name, file_off)}"
                     f"{dest});")
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_read_int_plaintable(pos):
        # `Read(F, T[I])` / `ReadLn(F, T[I])` over a plain
        # word/integer table: the value parks in dx while
        # ax builds the shl index, then stores into the
        # folded cell (see
        # disasm.read_int_plaintable_call; probe R1 in
        # probes/py/absoverlay_probe.py, T4 in
        # probes/py/tablewrite_probe.py for the write
        # twin). A store does not widen, so Word and
        # Integer cells take it alike. Weak: failures
        # fall through.
        first = instructions[pos]
        try:
            hit = read_int_plaintable_call(instructions, pos,
                                           ctx.helpers)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        file_off, part, terminator, byte_length = hit
        stop = take(pos, byte_length)
        file_name = _text_file_name(ctx, file_off)
        if stop is None or file_name is None:
            return "abort"
        got = _word_table_text(ctx, part)
        if got is None:
            return "next"
        dest, _ = got
        name = "ReadLn" if terminator else "Read"
        statement = (f"  {name}("
                     f"{_file_argument(file_name, file_off)}"
                     f"{dest});")
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_write_int_plaintable(pos):
        # `Write(F, T[I])` / `WriteLn(F, T[I])` over a plain
        # word/integer table: the shl index feeds a folded
        # load widened and pushed through text_write_long
        # (see disasm.write_int_plaintable_call; probe T4
        # in probes/py/tablewrite_probe.py pins the value
        # triple, R1/A4 in
        # probes/py/absoverlay_probe.py the arm). An
        # Integer element reads bare, a signed Word
        # through Integer(), and a zero-extended Integer
        # declines (see the recfield renderer). Weak:
        # failures fall through.
        first = instructions[pos]
        try:
            hit = write_int_plaintable_call(instructions, pos,
                                            ctx.helpers)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        file_off, part, signed, terminator, width, byte_length = hit
        stop = take(pos, byte_length)
        file_name = _text_file_name(ctx, file_off)
        if stop is None or file_name is None:
            return "abort"
        got = _word_table_text(ctx, part)
        if got is None:
            return "next"
        text, kind = got
        if signed and kind == "word":
            text = f"Integer({text})"
        elif signed and kind != "integer":
            return "next"
        elif not signed and kind != "word":
            return "next"
        name = "WriteLn" if terminator else "Write"
        statement = (f"  {name}("
                     f"{_file_argument(file_name, file_off)}"
                     f"{text}" + (f":{width}" if width else "")
                     + ");")
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_read_char(pos):
        # `Read(F, C)` / `ReadLn(F, C)` with a Char
        # destination (see disasm.read_char_call; probes
        # RC2/RC5/RC6 in probes/py/readchar_probe.py). The
        # char core only serves Char cells, so a "char"
        # kind on the destination is the whole gate: frame
        # locals carve it from this same store (see
        # sweep_frame_chars); a global needs a Char item,
        # which the var model does not declare yet, so
        # global stores decline. Weak: failures fall
        # through.
        first = instructions[pos]
        try:
            hit = read_char_call(instructions, pos, ctx.helpers)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        file_off, dest, terminator, byte_length = hit
        stop = take(pos, byte_length)
        file_name = _text_file_name(ctx, file_off)
        if stop is None or file_name is None:
            return "abort"
        if dest[0] == "frame":
            entry = ctx.frame_locals.get(dest[1])
            if entry is None or entry[1] != "char":
                return "next"
            dest_text = entry[0]
        else:
            variable = ctx.variables.get(dest[1])
            if variable is None or variable[1] != "char":
                return "next"
            dest_text = f"{ctx.prefix}{variable[0]}"
        name = "ReadLn" if terminator else "Read"
        statement = (f"  {name}("
                     f"{_file_argument(file_name, file_off)}"
                     f"{dest_text});")
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_val(pos):
        # `Val(S, V, Code)`: the compiler passes the source and
        # the code variable to the Val core, then stores the
        # returned value itself (probe VAL in
        # probes/py/val_probe.py). A char source materializes
        # through its own operand temp first (probes V1/V2 in
        # probes/py/valchar_probe.py) and reports one workspace
        # level like a char chain.
        first = instructions[pos]
        try:
            hit = val_call(instructions, pos, ctx.helpers)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        dest, code, src, byte_length = hit
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        temp = None
        part = None
        if src[0] == "char":
            _, temp, space, ident, adjust = src
            part = ("char", space, ident, adjust)
            if space == "indexed":
                source = _char_src_text(ctx, space, ident,
                                        index=adjust)
            else:
                source = _char_src_text(ctx, space, ident)
        else:
            source = _str_src_text(src[0], src[1])
        if source is None:
            # An unnameable source temp pools as BASM: the
            # bytes stay exact and the rest of the span still
            # converts (the shape is weak, like the assign rows).
            return "next"
        if temp is not None:
            if not _temp_scratch_free(temp, stop) \
                    and not _temp_dead_slot(temp, pos, stop):
                return "next"
            if not ctx.allow_temps:
                return "next"
        if dest[0] in ("fword", "fbyte", "flong"):
            name = _far_param_name(ctx, dest[1])
            slot = next((s for s in ctx.slots if s.offset == dest[1]
                         and s.is_var), None)
            wanted = {"fword": ("Word", "Integer"),
                      "fbyte": ("Byte", "ShortInt"),
                      "flong": ("LongInt",)}[dest[0]]
            if name is None or slot is None \
                    or slot.typename not in wanted:
                return "next"
        else:
            kinds = {"word": ("word", "integer"),
                     "byte": ("byte", "shortint"),
                     "long": ("longint",)}
            if dest[0] in kinds:
                entry = ctx.variables.get(dest[1])
                if entry is None or entry[1] not in kinds[dest[0]]:
                    return "next"
                name = _var_text(ctx, dest[1], entry)
            else:
                entry = ctx.frame_locals.get(dest[1])
                if entry is None or entry[1] not in kinds[dest[0][1:]]:
                    return "next"
                name = entry[0]
        if code[0] == "global":
            entry = ctx.variables.get(code[1])
            if entry is None or entry[1] not in ("word", "integer"):
                return "next"
            code_name = _var_text(ctx, code[1], entry)
        else:
            entry = ctx.frame_locals.get(code[1])
            if entry is None or entry[1] not in ("word", "integer"):
                return "next"
            code_name = entry[0]
        statement = f"  Val({source}, {name}, {code_name});"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        if temp is not None and part is not None:
            level = _string_chain_levels([part])
            ctx.frame_ws[0] = max(ctx.frame_ws[0], level)
            ctx.chain_temps.append((temp, level))
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_assign(pos):
        first = instructions[pos]
        hit = assign_variable_call(instructions, pos, ctx.helpers)
        if hit is None:
            return "next"
        file_off, space, value, byte_length = hit
        stop = take(pos, byte_length)
        file_name = _text_file_name(ctx, file_off)
        untyped = False
        if file_name is None:
            file_name = _untyped_file_name(ctx, file_off)
            untyped = file_name is not None
        if stop is None or file_name is None:
            return "abort"
        if space == "cs":
            if not note_literal(value):
                return "abort"
            name_text = _pas_string_literal(ctx.record_text[value])
        elif space == "ds":
            entry = ctx.variables.get(value)
            if entry is None or entry[1] != "string":
                return "abort"
            name_text = f"{ctx.prefix}{entry[0]}"
        else:
            # A frame-local name arms a string variable by
            # address (probe FILELOCAL: `Assign(F, S)` with both
            # local).
            resolved = _frame_string(value)
            if resolved is None:
                return "abort"
            name_text = resolved[1]
        statement = f"  Assign({file_name}, {name_text});"
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        # Assign carries no I/O check in any spelling, so an
        # untyped Assign records no directive evidence.
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_open(pos):
        # Reset/Rewrite(f) (probe FILEIO in
        # probes/py/fileio_probe.py), shared with the main rows.
        # The file arm may be a declared frame file (probe
        # FILELOCAL); the sized untyped spelling (probe U1 in
        # probes/py/ufio_probe.py) carries the record size; the
        # unchecked spelling (probe J1 in
        # probes/py/iominus_probe.py, the analyzed Crt init)
        # carries no io_check call and records {$I-} evidence.
        first = instructions[pos]
        hit = reset_rewrite_call(instructions, pos, ctx.helpers)
        size = None
        iminus = False
        if hit is None:
            sized = reset_rewrite_sized_call(instructions, pos,
                                             ctx.helpers)
            if sized is not None:
                file_off, is_rewrite, size, byte_length = sized
                hit = (file_off, is_rewrite, byte_length)
        if hit is None:
            unchecked = reset_rewrite_unchecked(instructions, pos,
                                                ctx.helpers)
            if unchecked is not None:
                file_off, is_rewrite, byte_length = unchecked
                hit = (file_off, is_rewrite, byte_length)
                iminus = True
        if hit is None:
            return "next"
        file_off, is_rewrite, byte_length = hit
        stop = take(pos, byte_length)
        file_name = _text_file_name(ctx, file_off)
        if file_name is None:
            file_name = _untyped_file_name(ctx, file_off)
        if stop is None or file_name is None \
                or file_off in STANDARD_FILES:
            return "abort"
        name = "Rewrite" if is_rewrite else "Reset"
        statement = f"  {name}({file_name});" if size is None \
            else f"  {name}({file_name}, {size});"
        # A sized or unchecked open regenerates its core only
        # with I/O checking off; the row records the evidence
        # and wraps the statement itself, unless the unit
        # carries no checked I/O anywhere (see unit_checked),
        # in which case the header directive covers it and the
        # statement renders bare (units mix $I- and $I+
        # regions mid-procedure - OTCHLAN TPD0D57.P48F0
        # checks IOResult after an unchecked Reset, then runs
        # checked Rewrite/Eof/ReadLn - so mixed units cannot
        # share the pure header).
        if size is not None or iminus:
            ctx.i_minus.append(True)
            lines = [statement] if ctx.io_bare \
                else ["  {$I-}", statement, "  {$I+}"]
        else:
            lines = [statement]
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, lines)
        return ("commit", stop)

    def attempt_seek(pos):
        # Seek(f, N) with a constant position (probes
        # U1/U6/U7 in probes/py/ufio_probe.py). Seek rejects
        # Text files, so only `file` variables resolve;
        # variable positions stay BASM.
        first = instructions[pos]
        hit = seek_const_call(instructions, pos, ctx.helpers)
        if hit is None:
            return "next"
        file_off, position, byte_length = hit
        stop = take(pos, byte_length)
        file_name = _untyped_file_name(ctx, file_off)
        if stop is None or file_name is None \
                or file_off in STANDARD_FILES:
            return "abort"
        statement = f"  Seek({file_name}, {position});"
        # Unchecked-only row (the checked spelling stays
        # unbuilt): records the evidence like attempt_open and
        # renders bare under a pure header.
        ctx.i_minus.append(True)
        body = [statement] if ctx.io_bare \
            else ["  {$I-}", statement, "  {$I+}"]
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, body)
        return ("commit", stop)

    def attempt_blockrw(pos):
        # BlockRead/BlockWrite(f, buf, count[, got]) with a
        # constant count (probes B1..B10 in
        # probes/py/blockbuf_probe.py). Block calls reject
        # Text and typed files alike, so only `file`
        # variables resolve; variable counts stay BASM.
        first = instructions[pos]
        hit = block_transfer_call(instructions, pos, ctx.helpers)
        if hit is None:
            return "next"
        (file_off, is_write, buf_kind, buf_target, count,
         res_kind, res_target, byte_length) = hit
        stop = take(pos, byte_length)
        file_name = _untyped_file_name(ctx, file_off)
        if stop is None or file_name is None \
                or file_off in STANDARD_FILES:
            return "abort"
        buf_text = None
        if buf_kind == "global" and isinstance(buf_target, int):
            entry = ctx.arrays.get(buf_target)
            if entry is not None:
                buf_text = entry[0]
        elif buf_kind == "frame" and isinstance(buf_target, int):
            entry = ctx.frame_locals.get(-buf_target)
            if entry is not None and entry[1] == "buf":
                buf_text = entry[0]
        elif buf_kind == "gles" and isinstance(buf_target, int):
            variable = ctx.variables.get(buf_target)
            if variable is not None and variable[1] == "pointer":
                buf_text = f"{ctx.prefix}{variable[0]}^"
        elif buf_kind == "fles" and isinstance(buf_target, int):
            entry = ctx.frame_locals.get(-buf_target)
            if entry is not None and entry[1] == "pointer":
                buf_text = f"{entry[0]}^"
        elif buf_kind in ("abs", "mem") \
                and isinstance(buf_target, tuple):
            seg, off = buf_target
            if buf_kind == "abs":
                buf_text = f"Ptr(${seg:X}, {off})^"
            else:
                buf_text = f"Mem[${seg:X}:{off}]"
        if buf_text is None:
            return "abort"
        name = "BlockWrite" if is_write else "BlockRead"
        if res_kind is None:
            statement = (f"  {name}({file_name}, {buf_text},"
                         f" {count});")
        else:
            res_text = None
            if res_kind == "global" \
                    and isinstance(res_target, int):
                variable = ctx.variables.get(res_target)
                if variable is not None \
                        and variable[1] == "word":
                    res_text = f"{ctx.prefix}{variable[0]}"
            elif res_kind == "frame" \
                    and isinstance(res_target, int):
                entry = ctx.frame_locals.get(-res_target)
                if entry is not None and entry[1] == "word":
                    res_text = entry[0]
            if res_text is None:
                return "abort"
            statement = (f"  {name}({file_name}, {buf_text},"
                         f" {count}, {res_text});")
        # Unchecked-only row (the checked spelling stays
        # unbuilt): records the evidence like attempt_open and
        # renders bare under a pure header.
        ctx.i_minus.append(True)
        body = [statement] if ctx.io_bare \
            else ["  {$I-}", statement, "  {$I+}"]
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, body)
        return ("commit", stop)

    def attempt_move(pos):
        # Move(src, dst, count) with a constant count
        # (probes M1..M4 in probes/py/movefill_probe.py);
        # computed buffers and variable counts stay BASM.
        first = instructions[pos]
        hit = move_call(instructions, pos, ctx.helpers)
        if hit is None:
            return "next"
        (src_kind, src_target, dst_kind, dst_target, count,
         byte_length) = hit
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        src_text = _move_buf_text(ctx, src_kind, src_target)
        dst_text = _move_buf_text(ctx, dst_kind, dst_target)
        if src_text is None or dst_text is None:
            return "abort"
        statement = f"  Move({src_text}, {dst_text}, {count});"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [statement])
        return ("commit", stop)

    def attempt_fillchar(pos):
        # FillChar(dst, count, value) with constant count
        # and value (probes F1..F5 in
        # probes/py/movefill_probe.py; values spell
        # decimal); computed destinations and variable
        # counts/values stay BASM.
        first = instructions[pos]
        hit = fillchar_call(instructions, pos, ctx.helpers)
        if hit is None:
            return "next"
        dst_kind, dst_target, count, value, byte_length = hit
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        dst_text = _move_buf_text(ctx, dst_kind, dst_target)
        if dst_text is None:
            return "abort"
        statement = (f"  FillChar({dst_text}, {count},"
                     f" {value});")
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [statement])
        return ("commit", stop)

    def attempt_close(pos):
        first = instructions[pos]
        hit = close_call(instructions, pos, ctx.helpers)
        unchecked = False
        if hit is None:
            hit = close_call_unchecked(instructions, pos, ctx.helpers)
            unchecked = hit is not None
        if hit is None:
            return "next"
        file_off, byte_length = hit
        stop = take(pos, byte_length)
        file_name = _text_file_name(ctx, file_off)
        if file_name is None:
            file_name = _untyped_file_name(ctx, file_off)
        if stop is None or file_name is None \
                or file_off in STANDARD_FILES:
            return "abort"
        # Close always names its file; the standard pair stays
        # implicit-only and is never closed in application code.
        statement = f"  Close({file_name});"
        if unchecked:
            ctx.i_minus.append(True)
            lines = [statement] if ctx.io_bare \
                else ["  {$I-}", statement, "  {$I+}"]
        else:
            lines = [statement]
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, lines)
        return ("commit", stop)

    def attempt_repeat_bool_far(pos):
        first = instructions[pos]
        got = repeat_bool_far_end(instructions, pos)
        if got is None:
            return "next"
        seg, off, top, byte_length, bjcc = got
        stop = take(pos, byte_length)
        # A far boolean repeat exit (`repeat body until
        # <bool>`, probe REPEATFAR in
        # probes/py/repeatfar_probe.py): the boolean name
        # resolves from the call address (never matched by
        # name) - anything else falls through to the plain
        # call below. The over-jump exits the loop, so the
        # `je` mirror (probe RPTFARNE) exits negated.
        name = boolean_call(ctx.sigs, seg, off)
        if stop is not None and name is not None \
                and loop_ok(top, pos,
                            instructions[stop - 1].end):
            cond = name if bjcc == "jne" else f"not {name}"
            statement = f"  until {cond};"
            consumed.update(range(pos, stop))
            found.repeats[first.addr] = (
                top, instructions[stop - 1].end, statement)
            return ("commit", stop)
        return "next"

    def attempt_repeat_cond(pos):
        first = instructions[pos]
        got = repeat_cond_end(instructions, pos)
        if got is None:
            return "next"
        _, _, _, _, _, top, exit, endlen = got
        stop = take(pos, endlen)
        # A numeric repeat exit (`repeat body until A <> N`,
        # probe REP1 in probes/py/rep1_probe.py): the same
        # exit shape the main block converts (see R2), with
        # the same taken-meaning and signedness rules (see
        # repeat_exit_text). A shortenable back-jump would
        # re-emit short, so only the true far form converts.
        back = instructions[stop - 1] if stop is not None \
            else None
        cond = repeat_exit_text(got, ctx.variables, ctx.prefix)
        if stop is not None and cond is not None \
                and back is not None and not shortenable_jump(back) \
                and (exit == ctx.body_end or exit in by_addr) \
                and loop_ok(top, pos,
                            instructions[stop - 1].end):
            statement = f"  until {cond};"
            consumed.update(range(pos, stop))
            found.repeats[first.addr] = (
                top, instructions[stop - 1].end, statement)
            return ("commit", stop)
        return "next"

    def attempt_repeat_near(pos):
        first = instructions[pos]
        got = repeat_cond_near_end(instructions, pos)
        if got is None:
            return "next"
        tests, top, byte_length, xfer_term = got
        stop = take(pos, byte_length)
        conds: List[str] = []
        if stop is not None:
            for (num, (form, a, b, is_imm, width, jcc, _, _)) \
                    in enumerate(tests):
                if num < len(tests) - 1 or not xfer_term:
                    text = if_cond_text((form, a, b, is_imm, width,
                                         jcc, top, 0), ctx.variables,
                                        ctx.prefix)
                else:
                    # A transfer terminal jumps taken-meaning
                    # to the exit, so it renders taken-meaning.
                    text = or_rung_text((form, a, b, is_imm, width,
                                         jcc, top, 0), ctx.variables,
                                        ctx.prefix)
                if text is None:
                    break
                conds.append(text)
        # A weak shape (each test also matches lone shapes):
        # anything failing the rules falls through to later
        # shapes instead of failing the span.
        ok = stop is not None and len(conds) == len(tests)
        statement = ""
        if ok:
            if len(conds) == 1:
                statement = f"  until {conds[0]};"
            else:
                header = _fold_call("  until ",
                                    [f"({text})" for text in conds],
                                    ";", " and")
                if any(len(line) > _STATEMENT_CAP for line in header):
                    ok = False
                else:
                    statement = "\n".join(header)
        if ok and not loop_ok(top, pos, instructions[stop - 1].end):
            ok = False
        if ok:
            consumed.update(range(pos, stop))
            found.repeats[first.addr] = (
                top, instructions[stop - 1].end, statement)
            return ("commit", stop)
        return "next"

    def attempt_repeat_or(pos):
        first = instructions[pos]
        got = repeat_cond_or_end(instructions, pos)
        if got is None:
            return "next"
        tests, top, exit, byte_length = got
        stop = take(pos, byte_length)
        conds: List[str] = []
        if stop is not None:
            for (form, a, b, is_imm, width, jcc, _, _) in tests:
                text = or_rung_text((form, a, b, is_imm, width, jcc,
                                     exit, 0), ctx.variables,
                                    ctx.prefix)
                if text is None:
                    break
                conds.append(text)
        # A weak shape (each test also matches lone shapes):
        # anything failing the rules falls through to later
        # shapes instead of failing the span.
        ok = stop is not None and len(conds) == len(tests)
        statement = ""
        if ok:
            if len(conds) == 1:
                statement = f"  until {conds[0]};"
            else:
                header = _fold_call("  until ",
                                    [f"({text})" for text in conds],
                                    ";", " or")
                if any(len(line) > _STATEMENT_CAP for line in header):
                    ok = False
                else:
                    statement = "\n".join(header)
        if ok and (exit != ctx.body_end and exit not in by_addr):
            ok = False
        if ok and not loop_ok(top, pos, instructions[stop - 1].end):
            ok = False
        if ok:
            consumed.update(range(pos, stop))
            found.repeats[first.addr] = (
                top, instructions[stop - 1].end, statement)
            return ("commit", stop)
        return "next"

    def attempt_goto(pos):
        first = instructions[pos]
        try:
            goif = goto_cond(instructions, pos, over_ok=True)
        except Exception:
            goif = None
        fwd = False
        if goif is None:
            try:
                goif = goto_cond(
                    instructions, pos, forward=True, over_ok=True)
                fwd = True
            except Exception:
                goif = None
        if goif is None:
            return "next"
        # `if C then goto L` (probe WG): the repeat exits
        # above claim loop-structured matches first (their
        # 3-insn far form is identical), so only non-loop
        # leftovers land here. Backward targets resolve to
        # converted starts immediately; forward targets
        # resolve after the scan (see the fixup below).
        # A weak shape like the conds: failures fall
        # through to later shapes.
        form, a, b, is_imm, width, jcc, target, length = goif
        stop = take(pos, length)
        cond = if_cond_text(goif, ctx.variables, ctx.prefix) \
            if stop is not None else None
        header_stop = instructions[stop - 1].end \
            if stop is not None else None
        ok = stop is not None and cond is not None
        if ok:
            if target != ctx.body_end and target not in by_addr:
                ok = False
            elif not fwd and target >= first.addr:
                ok = False
            elif fwd and target <= first.addr:
                ok = False
        if ok and not fwd:
            starts = set(found.flats) | set(found.conds) \
                | set(found.ors)
            if target not in starts:
                # The goto needs a label definition, which
                # only converted statement starts render.
                ok = False
        if ok:
            tail = "Exit;" if target == ctx.body_end \
                else f"goto L{target:04X};"
            statement = f"  if {cond} then {tail}"
            if len(statement) > _STATEMENT_CAP:
                ok = False
        if ok:
            jmp = instructions[stop - 1]
            disp = target - jmp.end
            mirror_ok = True
            if jmp.raw[:1] == b"\xEB":
                # A short transfer stays short only inside a
                # byte: TPC widens beyond it (unprobed room).
                if abs(disp) > 127:
                    mirror_ok = False
            elif jmp.raw[:1] == b"\xE9":
                # The consumed transfer fits a short jump:
                # TPC emits EB for the goto statement where
                # the input has E9, shifting every later byte.
                # Mirror rule in _asm_block's shortenable bypass.
                # The flip below regenerates through TPC's own
                # if-lowering instead (E9 persisting past 122 -
                # probes G126/G131), so it reads shape-ok here.
                if abs(disp) <= 127:
                    mirror_ok = False
            elif abs(disp) > 127:
                # A direct conditional jump (70-7F) stays
                # short only inside a byte: TPC threads near
                # `then goto` through the short jump itself
                # and far ones through skip-over plus transfer
                # (probes ORGOTO/ORINEQ in
                # probes/py/orgoto2_probe.py - even a near
                # or-goto keeps its shared transfer, so bare
                # taken-chains are independent guard-gotos).
                mirror_ok = False
        if ok:
            taken = [instructions[k].addr
                     for k in range(pos, stop)]
            if any(addr in jumpers for addr in taken[1:]):
                ok = False
        if ok and fwd and target != ctx.body_end:
            # Guard-to-then flip: a lone `if C then goto` with
            # an E9 transfer and a straight-line fall-through
            # block past short range reads as the far-then
            # `if TAKEN(C) then begin ... end` it regenerates
            # (probes TF15/STRFAR/INTFAR in
            # probes/py/thenfar_probe.py plus G117/G122/G126
            # in probes/py/gap_probe.py - joins past 122
            # thread taken plus transfer (analyzed E9 sites
            # at +126/+125 displacement), skip-only
            # at or below 122, so the flip is exact past it;
            # anything failing keeps today's goto below).
            jmp = instructions[stop - 1]
            flipped = None
            tail = None
            if jmp.raw[:1] == b"\xe9" \
                    and target - jmp.addr > 122:
                taken_text = or_rung_text(
                    (form, a, b, is_imm, width, jcc, target,
                     length),
                    ctx.variables, ctx.prefix)
                if taken_text is not None:
                    header = f"  if {taken_text} then"
                    if len(header) <= _STATEMENT_CAP:
                        tail = else_tail_ok(
                            first.addr, jmp.end, target)
                        join = tail[1] if tail is not None \
                            else target
                        if far_then_body_ok(
                                first.addr, jmp.end, join):
                            flipped = header
            if flipped is not None:
                if tail is not None:
                    else_start, join, tail_start = tail
                    tpos = by_addr.get(tail_start)
                    if tpos is not None:
                        consumed.add(tpos)
                consumed.update(range(pos, stop))
                found.conds[first.addr] = (
                    join, flipped, jmp.end)
                if tail is not None:
                    found.elses[first.addr] = tail
                return ("commit", stop)
        if ok and mirror_ok:
            consumed.update(range(pos, stop))
            found.gotos[first.addr] = (
                target, statement, header_stop)
            return ("commit", stop)
        return "next"

    def attempt_if_else_near(pos):
        first = instructions[pos]
        # Near then-else (an analyzed site): `cmp` plus skip to
        # ELSE with a straight-line body ending in a tail jump
        # over a straight-line single. TPC lowers a near
        # if/else with the skip straight to the else body
        # (probes IE1/IE2 in probes/py/ifelse_probe.py) -
        # unlike a then-only plus source goto, whose skip
        # lands onto the goto itself (probe IE3) and which
        # the straight-line else check below declines, since
        # an else starting with a jump is no single. A weak
        # shape like the conds: failures fall through to
        # later shapes.
        try:
            cond = num_cond(instructions, pos)
        except Exception:
            cond = None
        if cond is None:
            return "next"
        form, a, b, is_imm, width, jcc, target, length = cond
        if jcc.endswith("-over") or JCC_TAKEN.get(jcc) is None:
            return "next"
        stop = take(pos, length)
        if stop is None or stop <= pos:
            return "next"
        jmp = instructions[stop - 1]
        if len(jmp.raw) != 2 or jmp.reloc:
            return "next"
        header_stop = instructions[stop - 1].end
        disp = target - header_stop
        if target <= first.addr or abs(disp) > 127:
            return "next"
        text = if_cond_text(cond, ctx.variables, ctx.prefix)
        if text is None:
            return "next"
        texts = [text]
        while stop < len(instructions):
            try:
                leg = num_cond(instructions, stop)
            except Exception:
                leg = None
            if leg is None:
                break
            _, _, _, _, _, jcc2, target2, length2 = leg
            if target2 != target or jcc2.endswith("-over") \
                    or JCC_TAKEN.get(jcc2) is None:
                break
            leg_stop = take(stop, length2)
            if leg_stop is None or leg_stop <= stop:
                break
            ljmp = instructions[leg_stop - 1]
            if len(ljmp.raw) != 2 or ljmp.reloc:
                break
            if any(instructions[k].addr in jumpers
                   for k in range(stop, leg_stop)):
                # A jumped-to leg head strands its
                # jumpers; the legs stay bytes.
                break
            text2 = if_cond_text(leg, ctx.variables, ctx.prefix)
            if text2 is None:
                break
            texts.append(text2)
            stop = leg_stop
        if len(texts) > 1:
            # And-legs skipping to the same else start
            # (probe AE1 in probes/py/ifelse_probe.py):
            # the condition extends and the then-body
            # starts after them.
            header_stop = instructions[stop - 1].end
            text = " and ".join(f"({leg})" for leg in texts)
        header = f"  if {text} then"
        if len(header) > _STATEMENT_CAP:
            return "next"
        tail = else_tail_ok(first.addr, header_stop, target)
        if tail is None:
            return "next"
        else_start, join, tail_start = tail
        if not far_then_body_ok(first.addr, header_stop, join):
            return "next"
        tpos = by_addr.get(tail_start)
        if tpos is not None:
            consumed.add(tpos)
        consumed.update(range(pos, stop))
        found.conds[first.addr] = (join, header, header_stop)
        found.elses[first.addr] = tail
        return ("commit", stop)

    def attempt_bare_goto(pos):
        first = instructions[pos]
        # A bare transfer with no pairing conditional jump
        # (probe IE3 in probes/py/ifelse_probe.py: a then-only
        # if plus an explicit source goto over a labeled single
        # statement lowers the skip onto the goto statement
        # itself, unlike a true else which skips straight to
        # the else body - probes IE1/IE2). Compiler-generated
        # transfers always ride directly behind their
        # conditional jump (skip+transfer, taken+transfer,
        # repeat exits), so a jmp following any other
        # instruction is a source-level goto. A weak shape
        # like the conds: failures fall through to later
        # shapes.
        if first.reloc or (first.id != X86_INS_JMP or _has_pfx(first.raw, b"\xf2")) \
                or first.branch_target is None:
            return "next"
        if pos > 0:
            prev = instructions[pos - 1]
            if not prev.reloc \
                    and not ((prev.id == X86_INS_CALL and not _has_pfx(prev.raw, b"\xf2")) or prev.id == X86_INS_LCALL) \
                    and prev.branch_target is not None:
                # Paired with the conditional jump above, not
                # a source goto (covers every generated
                # transfer family, including the and-chain and
                # repeat rows above).
                return "next"
        target = first.branch_target
        length = len(first.raw)
        stop = take(pos, length)
        fwd = target > first.addr
        ok = stop is not None
        if ok:
            if target != ctx.body_end and target not in by_addr:
                ok = False
            elif not fwd and target >= first.addr:
                ok = False
            elif fwd and target <= first.addr:
                ok = False
        if ok and not fwd:
            starts = set(found.flats) | set(found.conds) \
                | set(found.ors)
            if target not in starts:
                # The goto needs a label definition, which
                # only converted statement starts render.
                ok = False
        if ok:
            tail = "Exit;" if target == ctx.body_end \
                else f"goto L{target:04X};"
            statement = f"  {tail}"
            if len(statement) > _STATEMENT_CAP:
                ok = False
        if ok:
            disp = target - first.end
            if first.raw[:1] == b"\xEB":
                # A short transfer stays short only inside a
                # byte: TPC widens beyond it (unprobed room).
                if abs(disp) > 127:
                    ok = False
            elif abs(disp) <= 127:
                # The consumed transfer fits a short jump:
                # TPC emits EB for the goto statement where
                # the input has E9, shifting every later byte.
                # Mirror rule in _asm_block's shortenable bypass.
                ok = False
        if ok:
            consumed.update(range(pos, stop))
            found.gotos[first.addr] = (
                target, statement, first.end)
            return ("commit", stop)
        return "next"

    def attempt_trivial(pos):
        first = instructions[pos]
        # Signature-less entries convert on shape alone, in units
        # and main procedures alike (the main rows' rule too, see
        # _trivial_pre_sites): the consecutive-push check below
        # keeps an unclaimed argument from being stranded, and the
        # bundle gate verifies every conversion.
        hit = trivial_call(instructions, pos, ctx.entries, ctx.sigs,
                           custom=True)
        if hit is None:
            return "next"
        name, args, byte_length = hit
        if ctx.far_arity is not None:
            # The arguments a call pushes need not sit next to it
            # (string temps built between them), so a main
            # procedure's signature-less call converts only when
            # its callee's active declaration takes exactly the
            # words the shape spells (the main rows' rule, see
            # reconstruct._trivial_pre_sites).
            callee = next((instructions[k].far_call
                           for k in range(pos, len(instructions))
                           if instructions[k].far_call is not None),
                          None)
            sig = ctx.sigs.get(callee[0], {}).get(callee[1]) \
                if callee is not None else None
            if sig is None:
                want = sum(2 if arg[0] == "longvar" else 1
                           for arg in args)
                if callee is None \
                        or ctx.far_arity.get(callee) != want:
                    return "next"
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        # The shape must own every consecutive push behind
        # it: pushes emit adjacently before their call, so
        # unclaimed ones are further arguments this shape
        # cannot spell (an analyzed site takes two, yet the last
        # push plus call matches 1-argument and the bare
        # call matches 0-argument) - converting would strand
        # them and unbalance the stack. Claimed (converted)
        # pushes belong to earlier statements.
        back = pos - 1
        while back >= 0 and instructions[back].id == X86_INS_PUSH \
                and back not in consumed:
            back -= 1
        if back != pos - 1:
            return "next"
        lname = name
        fars = [i.far_call for i in instructions[pos:stop]
                if i.far_call is not None]
        if len(fars) == 1:
            seg, off = fars[0]
            if seg != ctx.paragraph and seg in (ctx.code_units or {}) \
                    and ctx.sigs.get(seg, {}).get(off) is None \
                    and name in {ctx.own_name(s)
                                 for s in ctx.spans}:
                # Custom cross-unit target shadowed by a
                # same-named own procedure (stock routines keep
                # their bare uses-resolved name): the bare entry
                # name would misresolve to the own proc (a bare
                # `lcall` to another unit's offset-0 entry
                # rendered as the own same-named 3-param proc -
                # Error 88), so only the wrapper-resolvable
                # qualified form renders; anything else stays
                # BASM (the far gate parks the span before an
                # unspellable transfer can strand bytes).
                lname = ctx.cross_names.get((seg, off))
                if lname is None:
                    return "next"
        if not args:
            text = f"  {lname};"
        elif args[0][0] == "imm":
            text = f"  {lname}({args[0][1]});"
        else:
            variable = ctx.variables.get(args[0][1])
            if variable is None or variable[1] not in ("word", "integer"):
                return "abort"
            text = f"  {lname}({ctx.prefix}{variable[0]});"
        if args and len(fars) == 1 and fars[0][0] != ctx.paragraph:
            # A rendered cross-unit call with arguments: record
            # the callee so the bundle layer matches its parked
            # declaration (unit cross_calls).
            found.crossed.add(fars[0])
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [text])
        return ("commit", stop)

    def attempt_random_call_arg(pos):
        first = instructions[pos]
        # `Name(Random(N)[ + C])` (probe RNDAR C04/C05/C07, game
        # 0D57:5411 `Delay(Random(9))`): a Random head with its
        # addend pushed straight as a call argument. The
        # consecutive-push check below owns the argument: the
        # Random head feeds it, so the check starts behind the
        # head. Far callees resolve through entries/sigs like
        # the trivial row; near callees need a recovered
        # single-word slot (probe RNDAR C04-C06). Weak like the
        # other Random rows.
        try:
            got = random_call_push(instructions, pos, ctx.helpers)
        except Exception:
            got = None
        if got is None:
            return "next"
        lkind, limit, addend, push_len = got
        call_at = _walk_stop(instructions, pos, push_len)
        if call_at is None or call_at >= len(instructions):
            return "next"
        call = instructions[call_at]
        base = _random_limit_text(lkind, limit, addend)
        if base is None:
            return "next"
        name = None
        if call.id == X86_INS_LCALL and call.far_call is not None \
                and call_at + 1 <= len(instructions):
            seg, off = call.far_call
            # The Random head supplies the whole pushed word, so
            # the callee resolves on the transfer alone (the
            # trivial row's setup grammar cannot see through a
            # computed argument).
            hit_entries = ctx.entries.get(seg, {})
            name = hit_entries.get(off)
            if name is not None:
                sig = ctx.sigs.get(seg, {}).get(off)
                if sig is not None and (
                        sig.nargs != 1 or sig.arg_bytes not in
                        (None, 2)):
                    name = None
            if name is None:
                return "next"
            back = pos - 1
            while back >= 0 and instructions[back].id == X86_INS_PUSH \
                    and back not in consumed:
                back -= 1
            if back != pos - 1:
                return "next"
            statement = f"  {name}({base});"
            stop = take(pos, push_len + len(call.raw))
            if stop is None:
                return "next"
            consumed.update(range(pos, stop))
            found.flats[first.addr] = (
                instructions[stop - 1].end, [statement])
            return ("commit", stop)
        if (call.id == X86_INS_CALL and not _has_pfx(call.raw, b"\xf2")) and not call.reloc \
                and call.raw[:1] == b"\xE8" \
                and len(call.raw) == 3 \
                and call.branch_target is not None:
            target = call.branch_target
            slots = ctx.params.get(target)
            result = ctx.results.get(target)
            observed = ctx.entries.get(ctx.paragraph, {})
            if slots is None or result is not None:
                return "next"
            if target not in observed \
                    and target >= ctx.body_start - 3:
                return "next"
            declarable = [slot for slot in slots
                          if not getattr(slot, "is_link", False)
                          and not getattr(slot, "is_result", False)]
            if len(declarable) != 1 or declarable[0].size != 2 \
                    or declarable[0].typename not in ("Word", "Integer"):
                return "next"
            back = pos - 1
            while back >= 0 and instructions[back].id == X86_INS_PUSH \
                    and back not in consumed:
                back -= 1
            if back != pos - 1:
                return "next"
            statement = f"  {ctx.own_name(target)}({base});"
            stop = take(pos, push_len + len(call.raw))
            if stop is None:
                return "next"
            consumed.update(range(pos, stop))
            found.flats[first.addr] = (
                instructions[stop - 1].end, [statement])
            return ("commit", stop)
        return "next"

    def attempt_long_arith(pos):
        first = instructions[pos]
        hit = long_arith_assign(instructions, pos)
        if hit is None:
            return "next"
        lo, src, op, arg, is_imm, sext, byte_length = hit
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        entry = ctx.variables.get(lo)
        if entry is None or entry[1] != "longint":
            # No literal or entry rides an arithmetic shape, so
            # an unnameable operand stays BASM exactly as before
            # instead of failing the span.
            return "skip"
        if op == "=":
            rhs = "0"
        elif is_imm and arg is not None:
            rhs = f"{ctx.prefix}{entry[0]} {op} {arg}"
        elif not is_imm:
            ventry = ctx.variables.get(src)
            if ventry is None or ventry[1] != (sext or ""):
                return "skip"
            rhs = f"{ctx.prefix}{entry[0]} + {ctx.prefix}{ventry[0]}"
        else:
            return "abort"
        statement = f"  {ctx.prefix}{entry[0]} := {rhs};"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [statement])
        return ("commit", stop)

    def attempt_word_div(pos):
        # `J := I div K` over Integer cells (probes DV1/DV2/
        # DV3/DV8/DV16/DVNS in probes/py/arithchain_probe.py):
        # cwd plus idiv reads Integer only (probe DV0), so
        # Word cells stay BASM.
        first = instructions[pos]
        hit = word_div_assign(instructions, pos)
        if hit is None:
            return "next"
        dst, src, divisor, byte_length = hit
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        entry = ctx.variables.get(dst)
        sentry = ctx.variables.get(src)
        if entry is None or entry[1] != "integer" \
                or sentry is None or sentry[1] != "integer":
            # Unnameable operands stay BASM (see long_arith_assign).
            return "skip"
        statement = (f"  {_var_text(ctx, dst, entry)} := "
                     f"{_var_text(ctx, src, sentry)} div {divisor};")
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [statement])
        return ("commit", stop)

    def attempt_word_mod(pos):
        # `I := I mod 4` over an Integer cell (probe MOD4):
        # the idiv threading with the remainder swapped
        # into ax for the store.
        first = instructions[pos]
        hit = word_mod_assign(instructions, pos)
        if hit is None:
            return "next"
        dst, src, divisor, byte_length = hit
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        entry = ctx.variables.get(dst)
        sentry = ctx.variables.get(src)
        if entry is None or entry[1] != "integer" \
                or sentry is None or sentry[1] != "integer":
            return "skip"
        statement = (f"  {_var_text(ctx, dst, entry)} := "
                     f"{_var_text(ctx, src, sentry)} mod {divisor};")
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [statement])
        return ("commit", stop)

    def attempt_word_shr_div(pos):
        # `V := W div K` over Word cells (probes SHR2/SHR4/
        # SHR8/SHR16/SHRNS): shr pairs read Word only
        # (Integer dividends take idiv), so anything else
        # stays BASM.
        first = instructions[pos]
        hit = word_shr_div_assign(instructions, pos)
        if hit is None:
            return "next"
        dst, src, divisor, byte_length = hit
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        entry = ctx.variables.get(dst)
        sentry = ctx.variables.get(src)
        if entry is None or entry[1] != "word" \
                or sentry is None or sentry[1] != "word":
            return "skip"
        statement = (f"  {_var_text(ctx, dst, entry)} := "
                     f"{_var_text(ctx, src, sentry)} div {divisor};")
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [statement])
        return ("commit", stop)

    def attempt_word_zero(pos):
        first = instructions[pos]
        hit = word_zero_assign(instructions, pos)
        if hit is None:
            return "next"
        offset, byte_length = hit
        stop = take(pos, byte_length)
        variable = ctx.variables.get(offset)
        if stop is None:
            return "abort"
        if variable is None \
                or variable[1] not in ("word", "integer"):
            # Unnameable operands stay BASM (see long_arith_assign).
            return "skip"
        statement = f"  {_var_text(ctx, offset, variable)} := 0;"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [statement])
        return ("commit", stop)

    def attempt_word_arith(pos):
        first = instructions[pos]
        hit = word_arith_assign(instructions, pos)
        if hit is None:
            return "next"
        dst, src, op, arg, is_imm, byte_length = hit
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        entry = ctx.variables.get(dst)
        sentry = ctx.variables.get(src)
        if entry is None \
                or entry[1] not in ("word", "integer") \
                or sentry is None \
                or sentry[1] not in ("word", "integer"):
            # Unnameable operands stay BASM (see long_arith_assign).
            return "skip"
        if is_imm:
            value = arg
            if entry[1] == "integer" and value >= 0x8000:
                value -= 0x10000
            rhs = f"{_var_text(ctx, src, sentry)} {op} {value}"
        else:
            aentry = ctx.variables.get(arg)
            if aentry is None or aentry[1] not in ("word", "integer"):
                # Unnameable operands stay BASM (see long_arith_assign).
                return "skip"
            if aentry[1] != sentry[1]:
                # Mixed word/integer pairs widen to 32-bit under
                # TPC (probe ARTOP3), so only same-kind pairs
                # reproduce these bytes; the rest stay BASM.
                return "skip"
            rhs = (f"{_var_text(ctx, src, sentry)} {op} "
                   f"{_var_text(ctx, arg, aentry)}")
        statement = f"  {_var_text(ctx, dst, entry)} := {rhs};"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [statement])
        return ("commit", stop)

    expr_names: Dict[int, Tuple[str, str]] = {}
    insn_list = list(instructions)

    def _frame_upcase_text(depth: int) -> Optional[str]:
        # A frame byte cell names itself through the shared cast
        # spelling; a byte inside a named string (or a value-string
        # parameter temp) is that string's char element, which is
        # already a Char (probe upcase_probe.py UC2, the same bytes
        # as the cast forms).
        entry = ctx.frame_locals.get(depth)
        if entry is not None and entry[1] in ("byte", "shortint"):
            return upcase_text(entry)
        best = None
        for cell, (name, kind) in ctx.frame_locals.items():
            if kind != "string":
                continue
            index = cell - depth
            cap = min(ctx.frame_caps.get(cell, 0xFF), 255)
            if 1 <= index <= cap and (best is None or cell < best[0]):
                best = (cell, name, index)
        for cell, name in ctx.param_temps.items():
            index = cell - depth
            if 1 <= index <= 255 and (best is None or cell < best[0]):
                best = (cell, name, index)
        if best is None:
            return None
        name = f"{best[1]}[{best[2]}]"
        return f"  {name} := UpCase({name});"

    def _commit_upcase_indexed(pos, got):
        # `S[I] := UpCase(S[I])` names a carved string global
        # through ctx.variables and a byte-sized index: a
        # global byte cell or a named frame byte (the for_byte
        # counter names itself before the body rows run).
        kind, operand, base, _ = got
        sentry = ctx.variables.get(base)
        if sentry is None or sentry[1] != "string":
            return "next"
        if kind == "mem":
            ientry = ctx.variables.get(operand)
        else:
            ientry = ctx.frame_locals.get(operand)
        if ientry is None or ientry[1] not in ("byte", "shortint"):
            return "next"
        name = f"{sentry[0]}[{ientry[0]}]"
        statement = f"  {name} := UpCase({name});"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        first = instructions[pos]
        stop = take(pos, got[3])
        if stop is None:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_upcase(pos):
        # `X := UpCase(X)` over a global byte cell or a frame byte
        # (probes UC1..UC5 in probes/py/upcase_probe.py), shared
        # with the main rows' former pre-entry arm through
        # reconstruct.upcase_text; the variable-index twin
        # `S[I] := UpCase(S[I])` (probes UC6/UC7) parses through
        # disasm.upcase_indexed_assign.
        first = instructions[pos]
        if first.id != X86_INS_MOV or first.reloc:
            return "next"
        try:
            hit = upcase_assign(insn_list, pos, ctx.helpers)
        except Exception:
            hit = None
        if hit is None:
            try:
                got = upcase_indexed_assign(insn_list, pos,
                                            ctx.helpers)
            except Exception:
                got = None
            if got is not None:
                return _commit_upcase_indexed(pos, got)
            return "next"
        if hit[0] == "mem":
            offset = hit[1]
            entry = ctx.variables.get(offset)
            statement = upcase_text(
                None if entry is None
                else (_var_text(ctx, offset, entry), entry[1]))
        elif hit[0] == "frame":
            statement = _frame_upcase_text(hit[1])
        else:
            return "next"
        if statement is None or len(statement) > _STATEMENT_CAP:
            return "next"
        stop = take(pos, hit[2])
        if stop is None:
            return "next"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [statement])
        return ("commit", stop)

    def attempt_expr_store(pos):
        # The main rows' expression stores (reconstruct.expr_stmt).
        from .reconstruct import expr_stmt
        first = instructions[pos]
        if first.id != X86_INS_MOV or first.reloc:
            return "next"
        names = ctx.expr_names_memo
        if names is None:
            if not expr_names:
                expr_names.update(
                    (off, (_var_text(ctx, off, entry), entry[1]))
                    for off, entry in ctx.variables.items())
            names = expr_names
        hit = expr_stmt(insn_list, pos, names)
        if hit is None:
            return "next"
        statement, byte_length = hit
        stop = take(pos, byte_length)
        if stop is None or len(statement) > _STATEMENT_CAP:
            return "skip"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [statement])
        return ("commit", stop)

    def frame_disp(ins: Insn, opcode: int, reg: int) -> Optional[int]:
        # Depth N of a plain `OP r, [bp-N]` / `OP [bp-N], r` form
        # (disp8 or disp16), else None.
        if ins.reloc or len(ins.raw) not in (3, 4) \
                or ins.raw[0] != opcode:
            return None
        modrm = ins.raw[1]
        if (modrm >> 3) & 7 != reg or modrm & 0xC7 not in (0x46, 0x86):
            return None
        size = 3 if modrm & 0xC0 == 0x40 else 4
        if len(ins.raw) != size:
            return None
        disp = int.from_bytes(ins.raw[2:size], "little", signed=True)
        return -disp if disp < 0 else None

    def attempt_for_byte(pos):
        # `for I := A to/downto B do BODY` over a frame-local Byte
        # counter (probes FBB/FBL/FBD/FBC in
        # probes/py/forbyte_probe.py): the byte-wide twin of the
        # word skeleton above. `to` evaluates B into a 1-byte
        # compiler temp, then
        #   mov al, B ; mov [bp-L], al ; mov al, A ;
        #   cmp al, [bp-L] ; j<past> END ;
        #   mov [bp-I], al ; jmp T ; L: inc/dec byte [bp-I] ; T:
        #   BODY ; mov al, [bp-I] ; cmp al, [bp-L] ;
        #   jne L (to) or cmp byte [bp-I], A ; jne L (downto,
        #   whose counter starts at the limit, so no limit temp
        #   is stored). `ja`/`jb` past-tests (unsigned: Byte is
        #   never signed), plus the far `jbe INIT ; jmp END`
        #   past-test and the far `je END ; jmp L` tail around
        #   long bodies (probe R33 in
        #   probes/py/looptop_probe.py). The limit loads here
        #   are Length(S)
        #   (`mov al, S` with no widening), Length(var param)
        #   (`les di, [bp+P] ; mov al, es:[di]`, probe R33 in
        #   probes/py/looptop_probe.py), a global byte,
        #   Length(global string) (`mov al, [G]`), and
        #   Length(table field) (`mov ax, K ; mul word [J] ;
        #   mov di, ax ; mov al, [di + D]`).
        # The limit slot is 2-aligned like the word row's (see
        # convert_span's frame books), so the recorded ldepth is
        # the store disp + 1 (the slot end); downto stores no
        # limit and records None, staying out of the books.
        if not ctx.allow_for:
            return "next"
        n = len(instructions)
        cur = pos
        load = instructions[cur]
        limit = None
        ldepth = None
        if cur + 4 <= n and not load.reloc \
                and load.id == X86_INS_MOV \
                and load.raw[:1] == b"\xB8" \
                and len(load.raw) == 3:
            # `for I := 1 to Length(TBL[J].F)`: a MUL-form
            # table bound reads the field length straight
            # into the limit store (`mov ax, K ; mul word
            # [J] ; mov di, ax ; mov al, [di + D]`).
            mul, mov_di, moval = instructions[cur + 1:cur + 4]
            space = None
            ident = 0
            if mul.raw[:2] == b"\xf7\xa6" and len(mul.raw) == 4 \
                    and not mul.reloc:
                disp = int.from_bytes(mul.raw[2:4], "little",
                                      signed=True)
                if disp < 0:
                    space, ident = "local", -disp
            elif mul.raw[:2] == b"\xf7\x26" and len(mul.raw) == 4 \
                    and not mul.reloc:
                space, ident = "global", int.from_bytes(
                    mul.raw[2:4], "little")
            elif mul.raw[:2] == b"\xf7\x66" and len(mul.raw) == 3 \
                    and not mul.reloc:
                disp = int.from_bytes(mul.raw[2:3], "little",
                                      signed=True)
                if disp < 0:
                    space, ident = "local", -disp
            factor = int.from_bytes(load.raw[1:3], "little")
            field = None
            if space is not None and not mov_di.reloc \
                    and mov_di.raw == b"\x8b\xf8" \
                    and not moval.reloc and len(moval.raw) == 4 \
                    and moval.raw[:2] == b"\x8a\x85":
                base = int.from_bytes(moval.raw[2:4], "little")
                field = _table_source_text(
                    ctx, ("table", space, ident, 0, factor, base))
            if field is None:
                return "next"
            limit = f"Length({field})"
            cur += 4
        elif not load.reloc and load.id == X86_INS_LES \
                and cur + 1 < n and len(load.raw) in (3, 4):
            modrm = load.raw[1]
            size = 3 if modrm & 0xC0 == 0x40 else 4
            moval = instructions[cur + 1]
            if (modrm >> 3) & 7 != 7 \
                    or modrm & 0xC7 not in (0x46, 0x86) \
                    or len(load.raw) != size \
                    or moval.reloc or moval.raw != b"\x26\x8a\x05":
                return "next"
            disp = int.from_bytes(load.raw[2:size], "little",
                                  signed=True)
            pname = _far_string_param(ctx, disp) if disp > 0 else None
            if pname is None:
                return "next"
            limit = f"Length({pname})"
            cur += 2
        elif load.reloc or len(load.raw) not in (3, 4) \
                or load.raw[:1] not in (b"\x8A", b"\xA0"):
            return "next"
        else:
            modrm = load.raw[1]
        if limit is None:
            if load.raw[:1] == b"\x8A" \
                    and modrm & 0xC7 in (0x46, 0x86):
                lboff = int.from_bytes(load.raw[2:], "little",
                                       signed=True)
                if lboff >= 0:
                    return "next"
                resolved = _frame_string(-lboff)
                if resolved is None:
                    return "next"
                limit = f"Length({resolved[1]})"
                cur += 1
            elif len(load.raw) == 3 and load.raw[:1] == b"\xA0":
                var = ctx.variables.get(
                    int.from_bytes(load.raw[1:3], "little"))
                if var is None:
                    return "next"
                if var[1] == "byte":
                    limit = f"{ctx.prefix}{var[0]}"
                elif var[1] == "string" \
                        or var[1].startswith("string["):
                    limit = f"Length({ctx.prefix}{var[0]})"
                else:
                    return "next"
                cur += 1
            else:
                return "next"
        past = {X86_INS_JA: "to", X86_INS_JB: "downto"}
        direction = None
        start_val = None
        if cur + 7 <= n:
            store = instructions[cur]
            sdepth = frame_disp(store, 0x88, 0)
            start_ins = instructions[cur + 1]
            cmp = instructions[cur + 2]
            jcc = instructions[cur + 3]
            if sdepth is not None and not start_ins.reloc \
                    and start_ins.raw[:1] == b"\xB0" \
                    and len(start_ins.raw) == 2 \
                    and frame_disp(cmp, 0x3A, 0) == sdepth \
                    and not jcc.reloc and len(jcc.raw) == 2 \
                    and jcc.branch_target is not None \
                    and jcc.id in past:
                # `to`: the limit lands in a 1-byte compiler
                # temp first, then the start imm is tested.
                ldepth = sdepth + 1
                start_val = start_ins.raw[1]
                direction = past[jcc.id]
                if direction != "to":
                    direction = None
                else:
                    end = jcc.branch_target
                    cur += 4
        if direction is None and cur + 8 <= n:
            store = instructions[cur]
            sdepth = frame_disp(store, 0x88, 0)
            start_ins = instructions[cur + 1]
            cmp = instructions[cur + 2]
            jcc = instructions[cur + 3]
            far = instructions[cur + 4]
            if sdepth is not None and not start_ins.reloc \
                    and start_ins.raw[:1] == b"\xB0" \
                    and len(start_ins.raw) == 2 \
                    and frame_disp(cmp, 0x3A, 0) == sdepth \
                    and not jcc.reloc and len(jcc.raw) == 2 \
                    and jcc.branch_target is not None \
                    and (jcc.id == X86_INS_JBE and not _has_pfx(jcc.raw, b"\xf2")) \
                    and not far.reloc and (far.id == X86_INS_JMP and not _has_pfx(far.raw, b"\xf2")) \
                    and far.raw[:1] == b"\xE9" \
                    and far.branch_target is not None \
                    and jcc.branch_target == far.end:
                # `to` with the far past-test (probe R33 in
                # probes/py/looptop_probe.py): `jbe INIT ;
                # jmp END` around a long body.
                ldepth = sdepth + 1
                start_val = start_ins.raw[1]
                direction = "to"
                end = far.branch_target
                cur += 5
        if direction is None and cur + 5 <= n:
            cmp = instructions[cur]
            jcc = instructions[cur + 1]
            if not cmp.reloc and cmp.raw[:1] == b"\x3C" \
                    and len(cmp.raw) == 2 \
                    and not jcc.reloc and len(jcc.raw) == 2 \
                    and jcc.branch_target is not None \
                    and jcc.id in past:
                # Downto compares the limit against the start
                # imm with no limit store (probe FBD): the
                # counter starts at the limit.
                start_val = cmp.raw[1]
                direction = past[jcc.id]
                if direction != "downto":
                    direction = None
                else:
                    end = jcc.branch_target
                    cur += 2
        if direction is None:
            return "next"
        if cur + 3 > n:
            return "next"
        init, skip, step = instructions[cur:cur + 3]
        idepth = frame_disp(init, 0x88, 0)
        op = 0 if direction == "to" else 1
        if idepth is None \
                or (ldepth is not None and idepth == ldepth - 1) \
                or frame_disp(step, 0xFE, op) != idepth \
                or skip.reloc or skip.raw[:1] != b"\xEB" \
                or len(skip.raw) != 2 or skip.branch_target != step.end:
            return "next"
        loop_top = step.addr
        body_start = step.end
        head_stop = cur + 3
        end_pos = by_addr.get(end)
        if end_pos is None:
            # The exit is the procedure end itself (no
            # instruction starts there): the tail runs to
            # the last instruction, like the global row.
            if end != ctx.body_end:
                return "next"
            end_pos = n
        if end_pos < head_stop + 2:
            return "next"
        last = instructions[end_pos - 1]
        if (last.id == X86_INS_JMP and not _has_pfx(last.raw, b"\xf2")) and last.raw[:1] == b"\xe9" \
                and not last.reloc and last.branch_target == loop_top \
                and end_pos >= head_stop + 4:
            back = instructions[end_pos - 2]
            if (back.id != X86_INS_JE or _has_pfx(back.raw, b"\xf2")) or len(back.raw) != 2 \
                    or back.branch_target != last.end:
                return "next"
            tail_pos = end_pos - 4
        elif (last.id == X86_INS_JNE and not _has_pfx(last.raw, b"\xf2")) and len(last.raw) == 2 \
                and last.branch_target == loop_top:
            tail_pos = end_pos - 3
        else:
            return "next"
        if direction == "to":
            if tail_pos < head_stop:
                return "next"
            reload, tcmp = instructions[tail_pos:tail_pos + 2]
            if frame_disp(reload, 0x8A, 0) != idepth \
                    or frame_disp(tcmp, 0x3A, 0) != ldepth - 1:
                return "next"
        else:
            tail_pos = end_pos - 2
            tcmp = instructions[tail_pos]
            if tcmp.reloc or tcmp.raw[:1] != b"\x80" \
                    or len(tcmp.raw) not in (4, 5):
                return "next"
            modrm = tcmp.raw[1]
            if (modrm >> 3) & 7 != 7 \
                    or modrm & 0xC7 not in (0x7E, 0xBE):
                return "next"
            size = 4 if modrm & 0xC0 == 0x40 else 5
            if len(tcmp.raw) != size:
                return "next"
            disp = int.from_bytes(tcmp.raw[2:size - 1], "little",
                                  signed=True)
            if disp != -idepth or tcmp.raw[size - 1] != start_val:
                return "next"
        tail_start = instructions[tail_pos].addr
        if any(k in consumed for k in range(pos, head_stop)) \
                or any(k in consumed for k in range(tail_pos, end_pos)):
            return "next"
        # Only the loop's own edges reach the head and tail; the
        # body jumps nowhere but inside itself, to its own end
        # (the tail, a natural statement end), at or past the
        # loop (`Break`, early `goto` out), or to the procedure
        # exit; nothing outside jumps into the body. Outside
        # edges may land on the head start itself: an enclosing
        # `if' ladder enters the loop through an explicit
        # conditional jump there.
        head_addrs = {instructions[k].addr for k in range(pos, head_stop)}
        tail_addrs = {instructions[k].addr
                      for k in range(tail_pos, end_pos)}
        own = head_addrs | tail_addrs
        for target, origins in jumpers.items():
            for origin in origins:
                if target in own and target != load.addr \
                        and origin not in own:
                    if not (target == tail_start
                            and body_start <= origin < tail_start):
                        return "next"
                if body_start < target < tail_start \
                        and not body_start <= origin < tail_start:
                    return "next"
        for k in range(head_stop, tail_pos):
            ins = instructions[k]
            target = ins.branch_target
            if target is None or ((ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")) or ins.id == X86_INS_LCALL):
                continue
            if not (body_start <= target <= tail_start
                    or target == end or target == ctx.body_end
                    or target >= end):
                return "next"
        counter = ctx.frame_locals.get(idepth)
        if counter is None or counter[1] != "byte":
            return "next"
        header = (f"  for {counter[0]} := {start_val} "
                  f"{direction} {limit} do")
        if len(header) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, head_stop))
        consumed.update(range(tail_pos, end_pos))
        found.fors[load.addr] = (body_start, tail_start, end, header,
                                 idepth, False, ldepth)
        return ("commit", head_stop)

    def attempt_for_global(pos):
        # `for V := A to/downto B do BODY` over a global counter
        # with a constant limit (probes PGLOB/PGBYT/PGDWN/PGBDY in
        # probes/py/forglobal_probe.py, forword_probe.py):
        #   mov V, A ; jmp T ; L: inc/dec V ; T: BODY ;
        #   cmp V, B ; jne L
        # (the main rows' _fuse_for_loops reads the same bytes).
        n = len(instructions)
        if pos + 3 > n:
            return "next"
        init, skip, step = instructions[pos:pos + 3]
        if init.reloc or skip.reloc or step.reloc:
            return "next"
        if init.raw[:2] == b"\xc7\x06" and len(init.raw) == 6:
            width, start_val = 2, int.from_bytes(init.raw[4:6], "little")
        elif init.raw[:2] == b"\xc6\x06" and len(init.raw) == 5:
            width, start_val = 1, init.raw[4]
        else:
            return "next"
        var_off = int.from_bytes(init.raw[2:4], "little")
        if skip.raw != b"\xeb\x04" or len(step.raw) != 4 \
                or step.addr != skip.end \
                or int.from_bytes(step.raw[2:4], "little") != var_off:
            return "next"
        op = (b"\xff" if width == 2 else b"\xfe")
        if step.raw[:2] == op + b"\x06":
            direction = "to"
        elif step.raw[:2] == op + b"\x0e":
            direction = "downto"
        else:
            return "next"
        loop_top, body_start = step.addr, step.end
        # The tail: the one `jne L` back to the step, after a
        # compare of the counter with an immediate.
        tail_pos = None
        for k in range(pos + 3, n):
            ins = instructions[k]
            if (ins.id == X86_INS_JNE and not _has_pfx(ins.raw, b"\xf2")) and len(ins.raw) == 2 \
                    and ins.branch_target == loop_top:
                tail_pos = k - 1
                break
        if tail_pos is None or tail_pos < pos + 3:
            return "next"
        tcmp = instructions[tail_pos]
        if tcmp.reloc or int.from_bytes(tcmp.raw[2:4], "little") != var_off:
            return "next"
        if width == 2 and tcmp.raw[:2] == b"\x81\x3e" and len(tcmp.raw) == 6:
            limit = int.from_bytes(tcmp.raw[4:6], "little")
        elif width == 2 and tcmp.raw[:2] == b"\x83\x3e" \
                and len(tcmp.raw) == 5:
            limit = tcmp.raw[4] - 0x100 if tcmp.raw[4] >= 0x80 \
                else tcmp.raw[4]
        elif width == 1 and tcmp.raw[:2] == b"\x80\x3e" \
                and len(tcmp.raw) == 5:
            limit = tcmp.raw[4]
        else:
            return "next"
        end_pos = tail_pos + 2
        end = instructions[end_pos].addr if end_pos < n else ctx.body_end
        tail_start = tcmp.addr
        if any(k in consumed for k in range(pos, pos + 3)) \
                or any(k in consumed for k in range(tail_pos, end_pos)):
            return "next"
        # The same edge rules as the frame-local row: only the
        # loop's own edges reach head and tail, and the body
        # jumps only within itself, to its end, past the loop,
        # or to the exit.
        own = {instructions[k].addr for k in range(pos, pos + 3)} \
            | {instructions[k].addr for k in range(tail_pos, end_pos)}
        for target, origins in jumpers.items():
            for origin in origins:
                if target in own and target != init.addr \
                        and origin not in own:
                    if not (target == tail_start
                            and body_start <= origin < tail_start):
                        return "next"
                if body_start < target < tail_start \
                        and not body_start <= origin < tail_start:
                    return "next"
        for k in range(pos + 3, tail_pos):
            ins = instructions[k]
            target = ins.branch_target
            if target is None or ((ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")) or ins.id == X86_INS_LCALL):
                continue
            if not (body_start <= target <= tail_start
                    or target == end or target == ctx.body_end):
                return "next"
        entry = ctx.variables.get(var_off)
        kinds = ("word", "integer") if width == 2 else ("byte",)
        if entry is None or entry[1] not in kinds:
            return "next"
        if entry[1] == "integer":
            start_val -= 0x10000 if start_val >= 0x8000 else 0
            limit -= 0x10000 if limit >= 0x8000 else 0
        elif limit < 0:
            return "next"
        # The bound must run in the loop's direction: a `for`
        # whose start already passed the limit compiles a guard
        # this shape does not have.
        if (direction == "to" and start_val > limit) \
                or (direction == "downto" and start_val < limit):
            return "next"
        header = (f"  for {_var_text(ctx, var_off, entry)} := "
                  f"{start_val} {direction} {limit} do")
        if len(header) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, pos + 3))
        consumed.update(range(tail_pos, end_pos))
        found.fors[init.addr] = (body_start, tail_start, end, header,
                                 None, entry[1] == "integer", None)
        return ("commit", pos + 3)

    def attempt_for_local(pos):
        # `for I := A to/downto B do BODY` over a frame-local
        # counter with a non-constant limit (probes FLA/FLI/FLG/
        # FLD/FLF in probes/py/forlocal_probe.py): TPC evaluates
        # B into a compiler temp at the frame bottom, then
        #   mov [bp-L], ax ; mov ax, A ; cmp ax, [bp-L] ;
        #   j<past> END (or j<not past> +3 ; jmp END) ;
        #   mov [bp-I], ax ; jmp T ; L: inc/dec word [bp-I] ; T:
        #   BODY ; mov ax, [bp-I] ; cmp ax, [bp-L] ;
        #   jne L (or je +3 ; jmp L) ; END:
        # `ja`/`jbe` past-tests mean a Word counter, `jg`/`jle`
        # an Integer one. The limit loads here are Length(S)
        # (`mov al, S ; xor ah, ah`) and a word variable.
        if not ctx.allow_for:
            return "next"
        n = len(instructions)
        cur = pos
        load = instructions[cur]
        limit = None
        if load.raw[:1] == b"\xa0" and len(load.raw) == 3 \
                and not load.reloc and cur + 1 < n \
                and instructions[cur + 1].raw == b"\x30\xe4":
            var = ctx.variables.get(int.from_bytes(load.raw[1:3], "little"))
            if var is None or var[1] != "string":
                return "next"
            limit = f"Length({ctx.prefix}{var[0]})"
            cur += 2
        elif frame_disp(load, 0x8A, 0) is not None and cur + 1 < n \
                and instructions[cur + 1].raw == b"\x30\xe4":
            resolved = _frame_string(frame_disp(load, 0x8A, 0))
            if resolved is None:
                return "next"
            limit = f"Length({resolved[1]})"
            cur += 2
        elif load.raw[:1] == b"\xa1" and len(load.raw) == 3 \
                and not load.reloc:
            var = ctx.variables.get(int.from_bytes(load.raw[1:3], "little"))
            if var is None or var[1] not in ("word", "integer"):
                return "next"
            limit = f"{ctx.prefix}{var[0]}"
            cur += 1
        else:
            return "next"
        if cur + 6 > n:
            return "next"
        store = instructions[cur]
        ldepth = frame_disp(store, 0x89, 0)
        start_ins = instructions[cur + 1]
        cmp = instructions[cur + 2]
        if ldepth is None or start_ins.reloc \
                or start_ins.raw[:1] != b"\xb8" or len(start_ins.raw) != 3 \
                or frame_disp(cmp, 0x3B, 0) != ldepth:
            return "next"
        start_val = int.from_bytes(start_ins.raw[1:3], "little")
        jcc = instructions[cur + 3]
        cur += 4
        past = {X86_INS_JA: ("to", False), X86_INS_JG: ("to", True),
                X86_INS_JB: ("downto", False), X86_INS_JL: ("downto", True)}
        notpast = {X86_INS_JBE: X86_INS_JA, X86_INS_JLE: X86_INS_JG,
                   X86_INS_JAE: X86_INS_JB, X86_INS_JGE: X86_INS_JL}
        if jcc.reloc or len(jcc.raw) != 2 or jcc.branch_target is None:
            return "next"
        if jcc.id in past:
            direction, signed = past[jcc.id]
            end = jcc.branch_target
        elif jcc.id in notpast and cur < n:
            far = instructions[cur]
            if far.reloc or (far.id != X86_INS_JMP or _has_pfx(far.raw, b"\xf2")) \
                    or far.raw[:1] != b"\xe9" \
                    or jcc.branch_target != far.end \
                    or far.branch_target is None:
                return "next"
            direction, signed = past[notpast[jcc.id]]
            end = far.branch_target
            cur += 1
        else:
            return "next"
        if cur + 3 > n:
            return "next"
        init, skip, step = instructions[cur:cur + 3]
        idepth = frame_disp(init, 0x89, 0)
        op = 0 if direction == "to" else 1
        if idepth is None or idepth == ldepth \
                or frame_disp(step, 0xFF, op) != idepth \
                or skip.reloc or skip.raw[:1] != b"\xeb" \
                or len(skip.raw) != 2 or skip.branch_target != step.end:
            return "next"
        loop_top = step.addr
        body_start = step.end
        head_stop = cur + 3
        end_pos = by_addr.get(end)
        if end_pos is None or end_pos < head_stop + 3:
            return "next"
        # The tail sits right before END: the near `jne L` or the
        # far `je +3 ; jmp L` form.
        last = instructions[end_pos - 1]
        if (last.id == X86_INS_JMP and not _has_pfx(last.raw, b"\xf2")) and last.raw[:1] == b"\xe9" \
                and not last.reloc and last.branch_target == loop_top \
                and end_pos >= head_stop + 4:
            back = instructions[end_pos - 2]
            if (back.id != X86_INS_JE or _has_pfx(back.raw, b"\xf2")) or len(back.raw) != 2 \
                    or back.branch_target != last.end:
                return "next"
            tail_pos = end_pos - 4
        elif (last.id == X86_INS_JNE and not _has_pfx(last.raw, b"\xf2")) and len(last.raw) == 2 \
                and last.branch_target == loop_top:
            tail_pos = end_pos - 3
        else:
            return "next"
        if tail_pos < head_stop:
            return "next"
        reload, tcmp = instructions[tail_pos:tail_pos + 2]
        if frame_disp(reload, 0x8B, 0) != idepth \
                or frame_disp(tcmp, 0x3B, 0) != ldepth:
            return "next"
        tail_start = reload.addr
        if any(k in consumed for k in range(pos, head_stop)) \
                or any(k in consumed for k in range(tail_pos, end_pos)):
            return "next"
        # Only the loop's own edges reach the head and tail; the
        # body jumps nowhere but inside itself, to its own end
        # (the tail, a natural statement end), past the loop
        # (`Break`), or to the procedure exit; nothing outside
        # jumps into the body.
        head_addrs = {instructions[k].addr for k in range(pos, head_stop)}
        tail_addrs = {instructions[k].addr
                      for k in range(tail_pos, end_pos)}
        own = head_addrs | tail_addrs
        for target, origins in jumpers.items():
            for origin in origins:
                if target in own and target != pos and origin not in own:
                    if not (target == tail_start
                            and body_start <= origin < tail_start):
                        return "next"
                if body_start < target < tail_start \
                        and not body_start <= origin < tail_start:
                    return "next"
        for k in range(head_stop, tail_pos):
            ins = instructions[k]
            target = ins.branch_target
            if target is None or ((ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")) or ins.id == X86_INS_LCALL):
                continue
            if not (body_start <= target <= tail_start
                    or target == end or target == ctx.body_end):
                return "next"
        counter = ctx.frame_locals.get(idepth)
        if counter is None or counter[1] not in ("word", "integer"):
            return "next"
        value = start_val - 0x10000 if signed and start_val >= 0x8000 \
            else start_val
        header = (f"  for {counter[0]} := {value} {direction} "
                  f"{limit} do")
        if len(header) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, head_stop))
        consumed.update(range(tail_pos, end_pos))
        found.fors[load.addr] = (body_start, tail_start, end, header,
                                 idepth, signed, ldepth)
        return ("commit", head_stop)

    def attempt_word_const(pos):
        first = instructions[pos]
        hit = word_const_assign(first)
        if hit is None:
            # `RandSeed := Random(N)` (game 0D57:48B9/4A93):
            # the call zero-extended and stored over the
            # System.RandSeed view halves, lo first.
            try:
                seed = random_seed_store(instructions, pos,
                                         ctx.helpers)
            except Exception:
                seed = None
            if seed is None:
                try:
                    frame_hit = frame_word_const(first)
                except Exception:
                    frame_hit = None
                if frame_hit is None:
                    return "next"
                depth, value, _ = frame_hit
                entry = ctx.frame_locals.get(depth)
                if entry is None \
                        or entry[1] not in ("word", "integer"):
                    return "skip"
                if value == 0:
                    # TPC never spells a single-word zero
                    # store as C7 (probe LZ in
                    # probes/py/longzero_probe.py: word
                    # zeros take `xor; mov` on both
                    # toolchains, G+ or not); a C7 imm0 is
                    # hand asm or a LongInt half, so it
                    # stays bytes for the BASM fallback.
                    return "next"
                if entry[1] == "integer" and value >= 0x8000:
                    value -= 0x10000
                found.flats[first.addr] = (
                    first.end, [f"  {entry[0]} := {value};"])
                consumed.add(pos)
                return ("commit", pos + 1)
            off, lkind, limit, addend, seed_len = seed
            base_text = _random_limit_text(lkind, limit, addend)
            if base_text is None:
                return "next"
            low = ctx.variables.get(off)
            high = ctx.variables.get(off + 2)
            if low is None or high is None \
                    or not low[0].endswith("[0]") \
                    or not high[0].endswith("[1]") \
                    or low[0][:-3] != high[0][:-3] \
                    or low[1] not in ("word", "integer") \
                    or high[1] != low[1]:
                return "next"
            base = _var_text(ctx, off, low)[:-3]
            stop = take(pos, seed_len)
            if stop is None:
                return "next"
            found.flats[first.addr] = (
                instructions[stop - 1].end,
                [f"  LongInt({base}) := {base_text};"])
            consumed.update(range(pos, stop))
            return ("commit", stop)
        offset, value = hit
        pair = long_const_assign(instructions, pos)
        low = ctx.variables.get(offset)
        high = ctx.variables.get(offset + 2)
        if pair is not None and low is not None and high is not None \
                and low[0].endswith("[0]") and high[0].endswith("[1]") \
                and low[0][:-3] == high[0][:-3] \
                and low[1] in ("word", "integer") \
                and high[1] == low[1]:
            # Both halves of a two-word array view stored as
            # immediates: the LongInt constant assignment (an
            # `X[1] := 0` alone lowers to `xor ax, ax ; mov`, one
            # byte short). The typecast over the view stores both
            # halves as immediates, lo first (probes RSLNG/RSCST
            # in probes/py/randseed_probe.py).
            base = _var_text(ctx, offset, low)[:-3]
            stop = pos + 2
            found.flats[first.addr] = (
                instructions[pos + 1].end,
                [f"  LongInt({base}) := {pair[1]};"])
            consumed.update(range(pos, stop))
            return ("commit", stop)
        record = _record_field_at(ctx, offset)
        if record is not None:
            target, kind, _ = record
            if kind not in ("word", "integer"):
                return "skip"
            if value == 0:
                # Record zeros take `xor; mov` too (probe
                # LZREC); a C7 imm0 is hand asm.
                return "next"
            found.flats[first.addr] = (
                first.end, [f"  {target} := {value};"])
            consumed.add(pos)
            return ("commit", pos + 1)
        variable = ctx.variables.get(offset)
        if pair is not None and variable is not None \
                and variable[1] == "longint" and pair[0] == offset:
            # The pair of adjacent halves over a joined LongInt is
            # one LongInt constant (probe LCONST in
            # probes/py/lconst_probe.py: 1000, -1 and 100000 all
            # spell one mov-pair, lo first), the main rows'
            # long-const reading.
            name = _var_text(ctx, offset, variable)
            statement = f"  {name} := {pair[1]};"
            stop = pos + 2
            found.flats[first.addr] = (instructions[pos + 1].end,
                                       [statement])
            consumed.update(range(pos, stop))
            return ("commit", stop)
        if variable is not None and variable[1] == "longint":
            # A low half store through a longint variable: only
            # the pair base names one (a high half has no entry
            # and still aborts below). `Word(V) := N` regenerates
            # exactly `mov word ptr [V], N` (probe HALFSTORE:
            # both the cast store and the absolute-var form
            # compile to C7 /0); halves hold raw values, so no
            # Integer sign adjustment applies. Zero takes
            # `xor; mov` instead (probe LZPRES), so it stays
            # bytes.
            if value == 0:
                return "next"
            found.flats[first.addr] = (
                first.end, [f"  Word({_var_text(ctx, offset, variable)}) := "
                            f"{value};"])
            consumed.add(pos)
            return ("commit", pos + 1)
        if value == 0:
            # TPC never spells `G := 0` as C7 (probe LZGLOB:
            # `xor; mov` on both toolchains); a C7 imm0 is
            # hand asm, so it stays bytes for the BASM
            # fallback instead of failing the span below.
            return "next"
        if variable is None or variable[1] not in ("word", "integer"):
            return "abort"
        if variable[1] == "integer" and value >= 0x8000:
            value -= 0x10000
        found.flats[first.addr] = (
            first.end, [f"  {_var_text(ctx, offset, variable)} := {value};"])
        consumed.add(pos)
        return ("commit", pos + 1)

    def attempt_byte_const(pos):
        first = instructions[pos]
        try:
            bhit = byte_const_assign(first)
        except Exception:
            bhit = None
        if bhit is None:
            try:
                frame_hit = frame_byte_const(first)
            except Exception:
                frame_hit = None
            if frame_hit is None:
                return "next"
            depth, value, _ = frame_hit
            entry = ctx.frame_locals.get(depth)
            if entry is None:
                return "skip"
            if entry[1] == "string" and value == 0:
                statement = f"  {entry[0]} := '';"
            elif entry[1] in ("byte", "boolean"):
                text = ("True" if value else "False") \
                    if entry[1] == "boolean" else str(value)
                statement = f"  {entry[0]} := {text};"
            else:
                return "skip"
            found.flats[first.addr] = (first.end, [statement])
            consumed.add(pos)
            return ("commit", pos + 1)
        offset, value = bhit
        record = _record_field_at(ctx, offset)
        if record is not None:
            target, kind, _ = record
            if kind == "string" and value == 0:
                statement = f"  {target} := '';"
            elif kind == "byte":
                statement = f"  {target} := {value};"
            else:
                return "skip"
            found.flats[first.addr] = (first.end, [statement])
            consumed.add(pos)
            return ("commit", pos + 1)
        variable = ctx.variables.get(offset)
        if value == 0 and variable is not None \
                and variable[1] == "string":
            # Empty-string assignment zeroes the length
            # byte (probe SEMP).
            found.flats[first.addr] = (
                first.end,
                [f"  {_var_text(ctx, offset, variable)} := '';"])
            consumed.add(pos)
            return ("commit", pos + 1)
        target = _byte_target(ctx, offset)
        if target is None:
            # Unnameable destinations stay BASM (see
            # long_arith_assign).
            return "skip"
        found.flats[first.addr] = (
            first.end, [f"  {target} := {value};"])
        consumed.add(pos)
        return ("commit", pos + 1)

    def attempt_byte_self_arith(pos):
        first = instructions[pos]
        try:
            bahit = byte_self_arith(instructions, pos)
        except Exception:
            bahit = None
        if bahit is None:
            return "next"
        offset, oper, arg, byte_length = bahit
        stop = take(pos, byte_length)
        target = _byte_target(ctx, offset) if stop is not None else None
        if stop is None or target is None:
            return "skip"
        entry = ctx.variables.get(offset)
        cast = "" if entry is not None \
            and entry[1] == "shortint" else "ShortInt("
        close = "" if cast == "" else ")"
        found.flats[first.addr] = (
            instructions[stop - 1].end,
            [f"  {target} := {cast}{target}{close} {oper} {arg};"])
        consumed.update(range(pos, stop))
        return ("commit", stop)

    def attempt_byte_add_word(pos):
        first = instructions[pos]
        try:
            bshit = byte_add_word(instructions, pos)
        except Exception:
            bshit = None
        if bshit is None:
            return "next"
        store_addr, word_addr, byte_addr, byte_length = bshit
        stop = take(pos, byte_length)
        variable = ctx.variables.get(word_addr) \
            if stop is not None else None
        stored = ctx.variables.get(store_addr) \
            if stop is not None else None
        target = _byte_target(ctx, byte_addr) \
            if stop is not None else None
        bentry = ctx.variables.get(byte_addr)
        if stop is None or target is None or variable is None \
                or variable[1] not in ("word", "integer") \
                or stored is None \
                or stored[1] not in ("word", "integer"):
            return "skip"
        source = target if bentry is not None \
            and bentry[1] == "shortint" else f"ShortInt({target})"
        found.flats[first.addr] = (
            instructions[stop - 1].end,
            [f"  {ctx.prefix}{stored[0]} := "
             f"{ctx.prefix}{variable[0]} + {source};"])
        consumed.update(range(pos, stop))
        return ("commit", stop)

    def attempt_word_copy(pos):
        first = instructions[pos]
        hit = word_copy(instructions, pos)
        if hit is None:
            return "next"
        dst, src, _ = hit
        dst_var = ctx.variables.get(dst)
        src_var = ctx.variables.get(src)
        if dst_var is None or dst_var[1] not in ("word", "integer") \
                or src_var is None \
                or src_var[1] not in ("word", "integer"):
            return "abort"
        found.flats[first.addr] = (
            instructions[pos + 1].end,
            [f"  {ctx.prefix}{dst_var[0]} := {ctx.prefix}{src_var[0]};"])
        consumed.update((pos, pos + 1))
        return ("commit", pos + 2)

    def attempt_byte_copy(pos):
        first = instructions[pos]
        hit = byte_copy(instructions, pos)
        if hit is None:
            return "next"
        dst, src, _ = hit
        dst_var = ctx.variables.get(dst)
        src_var = ctx.variables.get(src)
        if dst_var is None or dst_var[1] not in ("byte", "shortint") \
                or src_var is None \
                or src_var[1] not in ("byte", "shortint"):
            return "abort"
        found.flats[first.addr] = (
            instructions[pos + 1].end,
            [f"  {ctx.prefix}{dst_var[0]} := {ctx.prefix}{src_var[0]};"])
        consumed.update((pos, pos + 1))
        return ("commit", pos + 2)

    def attempt_dword_copy(pos):
        first = instructions[pos]
        hit = dword_copy(instructions, pos)
        if hit is None:
            return "next"
        dst, src, _ = hit
        dst_var = ctx.variables.get(dst)
        src_var = ctx.variables.get(src)
        if dst_var is None or dst_var[1] != "longint" \
                or src_var is None or src_var[1] != "longint":
            return "abort"
        found.flats[first.addr] = (
            instructions[pos + 3].end,
            [f"  {ctx.prefix}{dst_var[0]} := {ctx.prefix}{src_var[0]};"])
        consumed.update((pos, pos + 1, pos + 2, pos + 3))
        return ("commit", pos + 4)

    def attempt_near_call(pos):
        first = instructions[pos]
        hit = near_call_pair(instructions, pos, span_set,
                             declined=ctx.declined_calls)
        if hit is None:
            return "next"
        target, byte_length = hit
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        # A bare far call owns no pushes: consecutive
        # unclaimed pushes behind it are arguments it cannot
        # spell (like the 1-argument guard in
        # attempt_trivial) - converting would strand them.
        # Claimed (converted) pushes belong to earlier
        # statements.
        back = pos - 1
        while back >= 0 and instructions[back].id == X86_INS_PUSH \
                and back not in consumed:
            back -= 1
        if back != pos - 1:
            return "next"
        # An observed entry is interface-declared (visible
        # everywhere); a private span must already be defined.
        observed = ctx.entries.get(ctx.paragraph, {})
        if target not in observed and target >= ctx.body_start - 3:
            return "abort"
        statement = f"  {ctx.own_name(target)};"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, [statement])
        return ("commit", stop)

    def resolve_bool_call(pos):
        """(target, args, bytes, slots, name, crossed) or None.

        Shared by the single-call and or-chain rows: same- and
        cross-unit Boolean callees, signature-backed only.
        """
        if not (ctx.params or ctx.cross_slots) \
                or pos >= len(instructions):
            return None
        try:
            hit = call_with_args(instructions, pos, span_set,
                                 ret_of, ctx.paragraph,
                                 cross_bytes=ctx.cross_bytes)
        except Exception:
            hit = None
        if hit is None:
            return None
        target, args, byte_length = hit
        crossed = None
        if target >= 1 << 16:
            seg, off = target >> 16, target & 0xFFFF
            slots = ctx.cross_slots.get((seg, off))
            callee = ctx.cross_names.get((seg, off))
            result = ctx.cross_results.get((seg, off))
            if slots is None or callee is None or result != "Boolean" \
                    or off not in ctx.entries.get(seg, {}):
                return None
            crossed = (seg, off)
        else:
            slots = ctx.params.get(target)
            callee = ctx.own_name(target)
            result = ctx.results.get(target)
            observed = ctx.entries.get(ctx.paragraph, {})
            if slots is None or result != "Boolean" \
                    or (target not in observed
                        and target >= ctx.body_start - 3):
                return None
        declarable = [s for s in slots
                      if not s.is_link and not s.is_result]
        if len(declarable) != len(args):
            return None
        return target, args, byte_length, declarable, callee, crossed

    def render_bool_call(callee, args, declarable):
        """Call text, or None after rolling back noted literals."""
        mark = len(found.order)
        items: List[str] = []
        for slot, (kind, pushes, start) in zip(declarable, args):
            if (slot.size == 2 and (kind, pushes) != ("word", 1)) \
                    or (slot.size in (4, 6)
                        and (kind, pushes) not in (("far", 2),
                                                   ("frame", 2),
                                                   ("table", 2),
                                                   ("long", 2))):
                del found.order[mark:]
                return None
            text = _param_arg_text(
                instructions, start, slot, ctx.variables,
                ctx.record_text, ctx.prefix, found.order,
                ctx.frame_locals, ctx.slots, ctx.table_layouts,
                ctx.frame_caps, ctx.string_caps,
                sink=ctx.vrelax)
            if text is None:
                del found.order[mark:]
                return None
            items.append(text)
        return f"{callee}({', '.join(items)})"

    def attempt_bool_call_if(pos):
        # `if F(args) then body` with a recovered Boolean
        # callee: argument setup, call, `or al, al`, and a
        # short je/jne over the then body (probe FUNCRES
        # compiles `if FB(100) then G := 1;` to this shape).
        # Same- and cross-unit callees share call_with_args;
        # the body validator admits the break-out idiom (an
        # unconditional forward jump past the join, probe
        # BCT3) while other transfers out still decline.
        # Weak like the other if rows.
        first = instructions[pos]
        got = resolve_bool_call(pos)
        if got is None:
            return "next"
        target, args, byte_length, declarable, callee, crossed = got
        call_stop = take(pos, byte_length)
        if call_stop is None or call_stop + 1 >= len(instructions):
            return "next"
        test, jump = instructions[call_stop], instructions[call_stop + 1]
        if test.raw != b"\x08\xc0" or test.reloc \
                or jump.reloc or len(jump.raw) != 2 \
                or not ((jump.id == X86_INS_JE and not _has_pfx(jump.raw, b"\xf2")) or (jump.id == X86_INS_JNE and not _has_pfx(jump.raw, b"\xf2"))) \
                or jump.branch_target is None:
            return "next"
        total = byte_length + len(test.raw) + len(jump.raw)
        stop = take(pos, total)
        if stop is None:
            return "next"
        join = jump.branch_target
        header_stop = instructions[stop - 1].end
        if join <= header_stop:
            return "next"
        if check_then_body(instructions, pos, stop - pos, join,
                           ctx.body_end, by_addr, jumpers,
                           jumpers, past_ok=True) is None:
            return "next"
        call_text = render_bool_call(callee, args, declarable)
        if call_text is None:
            return "next"
        if (jump.id == X86_INS_JNE and not _has_pfx(jump.raw, b"\xf2")):
            call_text = f"not {call_text}"
        statement = f"  if {call_text} then"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        spans = [(addr, stop2) for addr, (stop2, _)
                 in found.flats.items()]
        spans += [(addr, t) for addr, (t, _, _)
                  in found.conds.items()]
        spans += [(addr, t) for addr, (_, t, _)
                  in found.ors.items()]
        spans += [(t2, s2) for _, (t2, s2, _)
                  in found.repeats.items()]
        for lo, hi in spans:
            if first.addr < lo < join < hi \
                    or lo < first.addr < hi < join:
                return "next"
        consumed.update(range(pos, stop))
        found.conds[first.addr] = (join, statement, header_stop)
        if crossed is not None:
            found.crossed.add(crossed)
        return ("commit", stop)

    def attempt_bool_call_or(pos):
        # `if F1(args) or F2(args) then body` with recovered
        # Boolean callees: each call tests its
        # AL result with `or al, al`; every call but the last
        # jumps to the body on true, and the last jumps past the
        # body on false. Probe BCT2 in
        # probes/py/boolcall_probe.py compiles the two-call chain
        # to exactly this pair of transfers.
        if pos >= len(instructions):
            return "next"
        first = instructions[pos]
        mark = len(found.order)
        calls: List[str] = []
        crossed_all: List[Tuple[int, int]] = []
        cur = pos
        body = None
        join = None
        stop = None
        while True:
            got = resolve_bool_call(cur)
            if got is None:
                del found.order[mark:]
                return "next"
            target, args, byte_length, declarable, callee, crossed = got
            call_stop = take(cur, byte_length)
            if call_stop is None or call_stop + 1 >= len(instructions):
                del found.order[mark:]
                return "next"
            test, jump = instructions[call_stop], instructions[call_stop + 1]
            if test.raw != b"\x08\xc0" or test.reloc \
                    or jump.reloc or len(jump.raw) != 2 \
                    or not ((jump.id == X86_INS_JE and not _has_pfx(jump.raw, b"\xf2")) or (jump.id == X86_INS_JNE and not _has_pfx(jump.raw, b"\xf2"))) \
                    or jump.branch_target is None:
                del found.order[mark:]
                return "next"
            text = render_bool_call(callee, args, declarable)
            if text is None:
                del found.order[mark:]
                return "next"
            calls.append(text)
            if crossed is not None:
                crossed_all.append(crossed)
            stop = call_stop + 2
            if (jump.id == X86_INS_JNE and not _has_pfx(jump.raw, b"\xf2")):
                if body is None:
                    body = jump.branch_target
                elif jump.branch_target != body:
                    del found.order[mark:]
                    return "next"
                cur = stop
                continue
            join = jump.branch_target
            break
        if len(calls) < 2 or body is None or join is None:
            del found.order[mark:]
            return "next"
        if stop >= len(instructions):
            body_start = ctx.body_end
        else:
            body_start = instructions[stop].addr
        if body != body_start:
            del found.order[mark:]
            return "next"
        header_stop = instructions[stop - 1].end
        if join <= header_stop:
            del found.order[mark:]
            return "next"
        if join != ctx.body_end and join not in by_addr:
            del found.order[mark:]
            return "next"
        if check_then_body(instructions, pos, stop - pos, join,
                           ctx.body_end, by_addr, jumpers,
                           jumpers) is None:
            del found.order[mark:]
            return "next"
        header = _fold_call("  if ", calls, " then", " or")
        if any(len(line) > _STATEMENT_CAP for line in header):
            del found.order[mark:]
            return "next"
        consumed.update(range(pos, stop))
        found.conds[first.addr] = (join, "\n".join(header), header_stop)
        for crossed in crossed_all:
            found.crossed.add(crossed)
        return ("commit", stop)

    def _param_cond_text(first, jump):
        # Condition text for `cmp [bp+OFF], IMM ; jcc` on a
        # recovered parameter, else None. Shared by the
        # then-block and goto rows: the slot spells the name,
        # the skip-meaning table the relation - every common
        # idiom (`= <> > < <= >=`, probes PARREL/PARREL2 in
        # probes/py/parrel_probe.py). The skip jumps on the
        # false condition in both threadings (past the body,
        # past the transfer), so both rows spell it alike.
        from .reconstruct import _pas_string_literal
        skip = (JCC_SKIP_ID.get(jump.id) if not _has_pfx(jump.raw, b"\xf2") else None)
        if skip is None:
            return None
        rel, signed = skip
        match = re.match(
            r"^cmp (byte|word) ptr \[bp \+ (0x[0-9a-f]+|\d+)\], "
            r"(-)?(0x[0-9a-f]+|\d+)$", first.text)
        if match is None:
            return None
        width_s, off_s, neg_s, imm_s = match.groups()
        off = int(off_s, 16) if off_s[:2] == "0x" else int(off_s)
        imm = int(imm_s, 16) if imm_s[:2] == "0x" else int(imm_s)
        if neg_s:
            imm = -imm
        index = next((k for k, slot in enumerate(ctx.slots)
                      if slot.offset == off and not slot.is_link
                      and not slot.is_result), None)
        if index is None:
            return None
        slot = ctx.slots[index]
        # A parameter is local to the unit: the host prefix names
        # the shared data only, never a parameter.
        name = param_slot_name(index)
        if width_s == "byte" and slot.size != 2:
            return None
        if width_s == "word" and slot.size != 2:
            return None
        if slot.typename == "Boolean" and imm == 0 \
                and signed is None:
            return name if (jump.id == X86_INS_JE and not _has_pfx(jump.raw, b"\xf2")) else f"not {name}"
        if slot.typename == "Char" and width_s == "byte":
            if imm > 0xFF or signed == "s":
                return None
            return f"{name} {rel} {_pas_string_literal(bytes([imm]))}"
        if slot.typename == "Byte" and width_s == "byte":
            if signed == "s":
                return None
            return f"{name} {rel} {imm}"
        if slot.typename == "Word" and width_s == "word":
            if signed == "s":
                return None
            return f"{name} {rel} {imm}"
        if slot.typename == "Integer" and width_s == "word":
            if signed == "u":
                return None
            if len(first.raw) == 4 and imm >= 0x80:
                imm -= 0x100
            elif len(first.raw) == 5 and imm >= 0x8000:
                imm -= 0x10000
            return f"{name} {rel} {imm}"
        return None

    def attempt_param_goto(pos):
        # `cmp [bp+OFF], IMM ; jcc-over ; jmp L` on a recovered
        # parameter: `if <param-cond> then goto L` (probe
        # PARGOTO in probes/py/parrel_probe.py pins je-over
        # plus the EB-near/E9-far transfer split). The
        # condition spells through the shared helper; the skip
        # must land exactly past the transfer, the transfer
        # mirrors EB/E9 by displacement, and the forward
        # target resolves after the scan like every forward
        # goto. Weak: failures fall through; never aborts.
        if not ctx.slots or pos + 2 >= len(instructions):
            return "next"
        first, jump, jmp = instructions[pos:pos + 3]
        if first.id != X86_INS_CMP or jump.branch_target is None:
            return "next"
        if len(jump.raw) != 2 or (jmp.id != X86_INS_JMP or _has_pfx(jmp.raw, b"\xf2")) \
                or jmp.reloc or jmp.branch_target is None:
            return "next"
        if jump.branch_target != jmp.end:
            return "next"
        cond = _param_cond_text(first, jump)
        if cond is None:
            return "next"
        gtarget = jmp.branch_target
        if gtarget == ctx.body_end:
            tail = "Exit;"
        else:
            if gtarget <= first.addr or gtarget not in by_addr:
                return "next"
            tail = f"goto L{gtarget:04X};"
        disp = gtarget - jmp.end
        if jmp.raw[:1] == b"\xEB":
            if abs(disp) > 127:
                return "next"
        elif jmp.raw[:1] == b"\xE9":
            if abs(disp) <= 127:
                return "next"
        else:
            return "next"
        total = take(pos, len(first.raw) + len(jump.raw)
                     + len(jmp.raw))
        if total is None:
            return "next"
        taken = [instructions[k].addr for k in range(pos, total)]
        if any(addr in jumpers for addr in taken[1:]):
            return "next"
        statement = f"  if {cond} then {tail}"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, total))
        found.gotos[first.addr] = (gtarget, statement, jmp.end)
        return ("commit", total)

    def attempt_param_cond(pos):
        # `cmp (byte|word) ptr [bp+OFF], IMM ; jcc` on a
        # recovered parameter: the shared weak-condition path
        # (same join/body/label rules and cap as the numeric
        # rows), with the condition spelled from the slot
        # through the shared skip-meaning table - every common
        # idiom (`= <> > < <= >=`, probes PARREL/PARREL2 in
        # probes/py/parrel_probe.py: a Word `> 10` skips with
        # jbe, an Integer `<= 10` with jg, a Char `> 'm'` with
        # jbe). Anything else falls through; never aborts.
        if not ctx.slots or pos + 1 >= len(instructions):
            return "next"
        first, jump = instructions[pos], instructions[pos + 1]
        if first.id != X86_INS_CMP or jump.branch_target is None:
            return "next"
        if len(jump.raw) != 2:
            return "next"
        cond = _param_cond_text(first, jump)
        if cond is None:
            return "next"
        length = len(first.raw) + len(jump.raw)
        width = 1 if first.text.startswith("cmp byte") else 2
        got = ("param", 0, 0, True, width,
               jump.mnemonic, jump.branch_target, length)
        stop = commit_cond(got, pos, cond)
        if stop is None:
            return "next"
        return ("commit", stop)

    def attempt_param_call(pos):
        # Push sequences then a near call, a manual-far `push
        # cs` plus call, or a same-paragraph `lcall` to a
        # recovered-parameter span, or a cross-paragraph `lcall`
        # to a recovered cross-unit callee (the shared
        # call_with_args family): `Pxxxx(args);` - cross targets
        # qualified through their owning unit - with each
        # argument spelled from its slot. Unnameable arguments
        # (caller locals, computed values other than scaled
        # table elements, reals) fall through to BASM; never
        # aborts except the shared undefined-target guard
        # below.
        if not (ctx.params or ctx.cross_slots) \
                or pos >= len(instructions):
            return "next"
        from .reconstruct import _pas_string_literal
        first = instructions[pos]
        try:
            hit = call_with_args(instructions, pos, span_set,
                                 ret_of, ctx.paragraph,
                                 cross_bytes=ctx.cross_bytes)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        target, args, byte_length = hit
        if target >= 1 << 16:
            # Cross-unit callee: the encoded key decodes to the
            # callee's segment and offset; the call renders
            # unit-qualified (see _span_ctx.cross_names) and the
            # argument slots are the callee's own recovered ones.
            seg, off = target >> 16, target & 0xFFFF
            slots = ctx.cross_slots.get((seg, off))
            callee = ctx.cross_names.get((seg, off))
            if slots is None or callee is None:
                return "next"
        else:
            slots = ctx.params.get(target)
            if slots is None:
                return "next"
            callee = ctx.own_name(target)
        declarable = [s for s in slots
                      if not s.is_link and not s.is_result]
        ckey = (seg, off) if target >= 1 << 16 \
            else (ctx.paragraph, target)
        stop = take(pos, byte_length)
        if stop is None:
            return "next"
        items: List[str] = []
        ok = True
        kind_only = True
        provisional: List[Tuple] = []
        for slot, (kind, pushes, start) in zip(declarable, args):
            if (slot.size == 2 and (kind, pushes) != ("word", 1)) \
                    or (slot.size in (4, 6)
                        and (kind, pushes) not in (("far", 2),
                                                   ("frame", 2),
                                                   ("table", 2),
                                                   ("long", 2))):
                ok = False
                kind_only = False
                break
            before = len(provisional)
            text = _param_arg_text(
                instructions, start, slot, ctx.variables,
                ctx.record_text, ctx.prefix, found.order,
                ctx.frame_locals, ctx.slots, ctx.table_layouts,
                ctx.frame_caps, ctx.string_caps,
                sink=ctx.vrelax, vsink=provisional,
                param_temps=ctx.param_temps)
            if text is None:
                ok = False
                if len(provisional) == before:
                    kind_only = False
                    break
                _record_slot_vote(provisional, ctx.variables,
                                  ckey, slot)
                continue
            items.append(text)
        if not ok:
            if kind_only:
                # Every unrenderable argument voted its cell
                # to its `var` slot's kind: the row is one
                # re-carve from landing (see _SpanCtx.vsink).
                ctx.vsink.extend(provisional)
            return "next"
        if len(items) != len(declarable):
            return "next"
        if target >= 1 << 16:
            # Cross-unit callee: the owning unit's observed
            # entries name the public (a missing entry pools
            # the call - the wrapper declares only observed
            # publics).
            if (target & 0xFFFF) not in ctx.entries.get(
                    target >> 16, {}):
                return "next"
        else:
            observed = ctx.entries.get(ctx.paragraph, {})
            if target not in observed and \
                    target >= ctx.body_start - 3:
                # An unobserved target names no interface: pool
                # the call (the gates strand its literals if
                # any) instead of failing the span around it.
                return "next"
        lines = _fold_call(f"  {callee}(", items, closer=");")
        if any(len(line) > _STATEMENT_CAP for line in lines):
            return "next"
        if target >= 1 << 16:
            # The cross render's external must spell the same
            # params: record the callee so the bundle layer
            # matches its declaration (unit cross_calls).
            found.crossed.add((seg, off))
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end, lines)
        return ("commit", stop)

    def attempt_char_arg_call(pos):
        # A call with a Char coerced at a value-string
        # parameter (probes OFC1/OFC2 in
        # probes/py/str0b86_probe.py pin the definer): the
        # str_of_char definer materializes the operand into
        # a scratch temp, and the core pops only the char,
        # so the temp's address rides the stack as the
        # call's first far argument (the pushed bias).
        # Cross and own callees resolve like
        # attempt_param_call; the slot must be a value
        # string (a temp never feeds `var`), and the temp
        # claims one workspace level (probe OFC1's frame
        # grows exactly 0x100). Weak: failures fall
        # through.
        if not (ctx.params or ctx.cross_slots) \
                or pos >= len(instructions):
            return "next"
        first = instructions[pos]
        try:
            defin = str_expr_def(instructions, pos, ctx.helpers)
        except Exception:
            defin = None
        if defin is None or defin[0] != "char":
            return "next"
        _, temp, operand, deflen = defin
        call_pos = take(pos, deflen)
        if call_pos is None:
            return "next"
        try:
            hit = call_with_args(instructions, call_pos, span_set,
                                 ret_of, ctx.paragraph,
                                 cross_bytes=ctx.cross_bytes,
                                 pushed_bias=4)
        except Exception:
            hit = None
        if hit is None:
            return "next"
        target, args, byte_length = hit
        if target >= 1 << 16:
            seg, off = target >> 16, target & 0xFFFF
            slots = ctx.cross_slots.get((seg, off))
            callee = ctx.cross_names.get((seg, off))
            if slots is None or callee is None:
                return "next"
        else:
            slots = ctx.params.get(target)
            if slots is None:
                return "next"
            callee = ctx.own_name(target)
        declarable = [s for s in slots
                      if not s.is_link and not s.is_result]
        if not declarable:
            return "next"
        head = declarable[0]
        if head.size != 4 or head.is_var \
                or head.typename != "string":
            return "next"
        space, ident, adjust = operand
        if space == "indexed":
            arg0 = _char_src_text(ctx, space, ident,
                                  index=adjust)
        else:
            arg0 = _char_src_text(ctx, space, ident)
        if arg0 is None:
            return "next"
        stop = take(call_pos, byte_length)
        if stop is None:
            return "next"
        items = [arg0]
        ok = True
        kind_only = True
        ckey = (seg, off) if target >= 1 << 16 \
            else (ctx.paragraph, target)
        provisional: List[Tuple] = []
        for slot, (akind, apushes, astart) in zip(
                declarable[1:], args):
            if (slot.size == 2 and (akind, apushes) != ("word", 1)) \
                    or (slot.size in (4, 6)
                        and (akind, apushes) not in (("far", 2),
                                                    ("frame", 2),
                                                    ("table", 2),
                                                    ("long", 2))):
                ok = False
                kind_only = False
                break
            before = len(provisional)
            text = _param_arg_text(
                instructions, astart, slot, ctx.variables,
                ctx.record_text, ctx.prefix, found.order,
                ctx.frame_locals, ctx.slots, ctx.table_layouts,
                ctx.frame_caps, ctx.string_caps,
                sink=ctx.vrelax, vsink=provisional)
            if text is None:
                ok = False
                if len(provisional) == before:
                    kind_only = False
                    break
                _record_slot_vote(provisional, ctx.variables,
                                  ckey, slot)
                continue
            items.append(text)
        if not ok:
            if kind_only:
                # Every unrenderable argument voted its cell
                # to its `var` slot's kind: the row is one
                # re-carve from landing (see _SpanCtx.vsink).
                ctx.vsink.extend(provisional)
            return "next"
        if len(items) != len(declarable):
            return "next"
        if target >= 1 << 16:
            if (target & 0xFFFF) not in ctx.entries.get(
                    target >> 16, {}):
                return "next"
        else:
            observed = ctx.entries.get(ctx.paragraph, {})
            if target not in observed and \
                    target >= ctx.body_start - 3:
                return "next"
        if not _temp_scratch_free(temp, stop) \
                and not _temp_dead_slot(temp, pos, stop):
            return "next"
        if not ctx.allow_temps:
            return "next"
        lines = _fold_call(f"  {callee}(", items, closer=");")
        if any(len(line) > _STATEMENT_CAP for line in lines):
            return "next"
        if target >= 1 << 16:
            found.crossed.add((seg, off))
        consumed.update(range(pos, stop))
        ctx.frame_ws[0] = max(ctx.frame_ws[0], 1)
        ctx.chain_temps.append((temp, 1))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   lines)
        return ("commit", stop)

    def _alloc_element(counter, factor: int, base: int,
                       size: int) -> Optional[str]:
        """Pascal pointer-table element for a New/Dispose pair.

        The source already declares the table over its typed
        pointee; the size word must agree with that pointee's
        field extents, so a different record layout never
        changes the emitted allocator call.
        """
        layout = ctx.table_layouts.get(base)
        var = ctx.variables.get(base)
        if layout is None or var is None or var[1] != "table" \
                or layout[2] != "pointer" or layout[1] != factor:
            return None
        _, kind, value = counter
        if kind == "local":
            entry = ctx.frame_locals.get(value)
            if entry is None or entry[1] not in ("word", "integer"):
                return None
            index = entry[0]
        elif kind == "global":
            entry = ctx.variables.get(value)
            if entry is None or entry[1] not in ("word", "integer"):
                return None
            index = f"{ctx.prefix}{entry[0]}"
        else:
            return None
        fields = None
        for probe in range(base, base + layout[0] * layout[1],
                           layout[1]):
            got = ctx.pointer_layouts.get(probe)
            if got is not None:
                fields = got
                break
        if not fields:
            return None
        extent = 0
        for off, (field_kind, cap) in fields.items():
            if field_kind == "string":
                if cap is None:
                    return None
                length = cap + 1
            elif field_kind == "byte":
                length = 1
            elif field_kind == "word":
                length = 2
            else:
                return None
            extent = max(extent, off + length)
        if extent != size:
            return None
        name = var[0] if base in ctx.local_tables \
            else f"{ctx.prefix}{var[0]}"
        return f"{name}[{index}]"

    def _alloc_shape(pos: int, dispose: bool):
        """(element, stop) for a New/Dispose pointer-table call."""
        n = len(instructions)
        if dispose:
            scaled = _scaled_index(instructions, pos, "unit")
            if scaled is None:
                return None
            counter, factor, end = scaled
            if end + 5 > n:
                return None
            push_hi, push_lo, size_ins, push_size, call = \
                instructions[end:end + 5]
            if push_hi.reloc or push_hi.raw[:2] != b"\xff\xb5" \
                    or len(push_hi.raw) != 4:
                return None
            if push_lo.reloc or push_lo.raw[:2] != b"\xff\xb5" \
                    or len(push_lo.raw) != 4:
                return None
            base = int.from_bytes(push_lo.raw[2:4], "little")
            if int.from_bytes(push_hi.raw[2:4], "little") \
                    != (base + 2) & 0xFFFF:
                return None
            end += 5
        else:
            if pos + 3 > n:
                return None
            size_ins, push_size, call = instructions[pos:pos + 3]
            if size_ins.reloc or size_ins.raw[:1] != b"\xb8" \
                    or len(size_ins.raw) != 3:
                return None
            if push_size.reloc or push_size.raw != b"\x50":
                return None
            scaled = _scaled_index(instructions, pos + 3, "unit")
            if scaled is None:
                return None
            counter, factor, end = scaled
            if end + 2 > n:
                return None
            store_lo, store_hi = instructions[end:end + 2]
            if store_lo.reloc or store_lo.raw[:2] != b"\x89\x85" \
                    or len(store_lo.raw) != 4:
                return None
            if store_hi.reloc or store_hi.raw[:2] != b"\x89\x95" \
                    or len(store_hi.raw) != 4:
                return None
            base = int.from_bytes(store_lo.raw[2:4], "little")
            if int.from_bytes(store_hi.raw[2:4], "little") \
                    != (base + 2) & 0xFFFF:
                return None
            end += 2
        if size_ins.reloc or len(size_ins.raw) != 3:
            return None
        if push_size.reloc or push_size.raw != b"\x50":
            return None
        if call.id != X86_INS_LCALL or call.far_call is None:
            return None
        seg, off = call.far_call
        shape = ctx.helpers.get(off) if seg == ctx.system_seg else None
        want = "freemem" if dispose else "getmem"
        if shape is None or shape.name != want:
            return None
        size = int.from_bytes(size_ins.raw[1:3], "little")
        element = _alloc_element(counter, factor, base, size)
        if element is None:
            return None
        return element, end

    def attempt_new(pos):
        first = instructions[pos]
        got = _alloc_shape(pos, False)
        if got is None:
            return "next"
        element, stop = got
        statement = f"  New({element});"
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_dispose(pos):
        first = instructions[pos]
        got = _alloc_shape(pos, True)
        if got is None:
            return "next"
        element, stop = got
        statement = f"  Dispose({element});"
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def _frame_file_arm(pos: int):
        """(depth, next index) for `lea REG,[bp-N]; push ss; push REG`."""
        if pos + 3 > len(instructions):
            return None
        lea, push_ss, push_reg = instructions[pos:pos + 3]
        if lea.id != X86_INS_LEA or lea.reloc \
                or len(lea.raw) not in (3, 4) \
                or lea.raw[:1] != b"\x8d":
            return None
        modrm = lea.raw[1]
        if modrm & 0xC7 not in (0x46, 0x86):
            return None
        reg = (modrm >> 3) & 7
        if reg not in (3, 6, 7) or push_ss.raw != b"\x16" \
                or push_ss.reloc \
                or push_reg.raw != bytes((0x50 + reg,)) \
                or push_reg.reloc:
            return None
        depth = -int.from_bytes(lea.raw[2:], "little", signed=True)
        return (depth, pos + 3) if depth > 0 else None

    def _helper_named(ins: Insn, name: str) -> bool:
        return ins.id == X86_INS_LCALL and ins.far_call is not None \
            and ins.far_call[0] == ctx.system_seg \
            and getattr(ctx.helpers.get(ins.far_call[1]), "name", None) == name

    def attempt_eof_goto(pos):
        # `if Eof(F) then goto L;` with F a frame Text local:
        # lea/push file arm, Eof, IOResult check, `or al,al`,
        # and the branch-around pair (`je` over the near goto).
        # Eof returns nonzero at end-of-file, so `je` skips the
        # goto on false exactly like TPC's spelling.
        first = instructions[pos]
        arm = _frame_file_arm(pos)
        if arm is None:
            return "next"
        depth, cursor = arm
        if cursor + 5 > len(instructions):
            return "next"
        eof_call, check, test, skip, jump = instructions[cursor:cursor + 5]
        if not _helper_named(eof_call, "eof") \
                or not _helper_named(check, "io_check"):
            return "next"
        if test.reloc or test.raw != b"\x08\xc0":
            return "next"
        if skip.reloc or len(skip.raw) != 2 or (skip.id != X86_INS_JE or _has_pfx(skip.raw, b"\xf2")) \
                or skip.branch_target is None:
            return "next"
        if jump.reloc or (jump.id != X86_INS_JMP or _has_pfx(jump.raw, b"\xf2")) \
                or jump.branch_target is None:
            return "next"
        if skip.branch_target != jump.end:
            return "next"
        target = jump.branch_target
        if target != ctx.body_end and target not in by_addr:
            return "next"
        entry = ctx.frame_locals.get(depth)
        if entry is None or entry[1] != "text":
            return "next"
        disp = target - jump.end
        if len(jump.raw) == 3 and abs(disp) <= 127:
            return "next"
        if len(jump.raw) == 2 and abs(disp) > 127:
            return "next"
        tail = "Exit;" if target == ctx.body_end \
            else f"goto L{target:04X};"
        statement = f"  if Eof({entry[0]}) then {tail}"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        stop = cursor + 5
        consumed.update(range(pos, stop))
        found.gotos[first.addr] = (target, statement, jump.end)
        found.eof_targets.add(target)
        return ("commit", stop)

    def attempt_real_if(pos):
        # A Real comparison with a skip to the join (probes P14..P18
        # in probes/py/realarith_probe.py: the operands ride
        # dx:bx:ax and cx:si:di, real_compare sets the unsigned-style
        # flags, and the jcc is the negated relation).
        first = instructions[pos]
        got = _real_cmp_at(ctx, instructions, pos)
        if got is None:
            return "next"
        left, right, relation, stop, header_stop = got
        target = instructions[stop - 1].branch_target
        if target is None or target <= header_stop:
            return "next"
        if target != ctx.body_end and target not in by_addr:
            return "abort"
        statement = f"  if {left} {relation} {right} then"
        if len(statement) > _STATEMENT_CAP:
            return "abort"
        consumed.update(range(pos, stop))
        found.conds[first.addr] = (target, statement, header_stop)
        return ("commit", stop)

    def _real_store_at(pos):
        # (ref, kind, length) for a word/byte store of ax/al, or a
        # two-word LongInt store of dx:ax.
        if pos >= len(instructions):
            return None
        ins = instructions[pos]
        if ins.reloc:
            return None
        raw = ins.raw
        ref = None
        width = None
        if len(raw) == 3 and raw[0] == 0xA3:
            ref = ("mem", int.from_bytes(raw[1:3], "little"))
            width = 2
        elif len(raw) == 3 and raw[0] == 0xA2:
            ref = ("mem", int.from_bytes(raw[1:3], "little"))
            width = 1
        elif len(raw) == 4 and raw[:2] in (b"\x89\x06", b"\x88\x06"):
            ref = ("mem", int.from_bytes(raw[2:4], "little"))
            width = 2 if raw[0] == 0x89 else 1
        elif len(raw) == 3 and raw[:2] in (b"\x89\x46", b"\x88\x46"):
            ref = ("frame", int.from_bytes(raw[2:3], "little",
                                           signed=True))
            width = 2 if raw[0] == 0x89 else 1
        elif len(raw) == 4 and raw[:2] in (b"\x89\x86", b"\x88\x86"):
            ref = ("frame", int.from_bytes(raw[2:4], "little",
                                           signed=True))
            width = 2 if raw[0] == 0x89 else 1
        elif raw[:2] == b"\xc4\x7e" and len(raw) == 3:
            ref = ("far", int.from_bytes(raw[2:3], "little",
                                         signed=True))
            width = 2
        elif raw[:2] == b"\xc4\xbe" and len(raw) == 4:
            ref = ("far", int.from_bytes(raw[2:4], "little",
                                         signed=True))
            width = 2
        if ref is None:
            return None
        if ref[0] == "far":
            if pos + 1 >= len(instructions):
                return None
            st = instructions[pos + 1]
            if st.reloc or st.raw != b"\x26\x89\x05":
                return None
            if pos + 2 < len(instructions) \
                    and instructions[pos + 2].raw == b"\x26\x89\x55\x02":
                return (ref, "longint", 3)
            return (ref, "word", 2)
        if width == 2 and pos + 1 < len(instructions):
            hi = instructions[pos + 1]
            if not hi.reloc and hi.raw[:2] in (b"\x89\x16", b"\x89\x56",
                                               b"\x89\x96"):
                hraw = hi.raw
                if hraw[:2] == b"\x89\x16" and len(hraw) == 4:
                    href = ("mem", int.from_bytes(hraw[2:4], "little"))
                elif hraw[:2] == b"\x89\x56" and len(hraw) == 3:
                    href = ("frame", int.from_bytes(hraw[2:3], "little",
                                                    signed=True))
                else:
                    href = ("frame", int.from_bytes(hraw[2:4], "little",
                                                    signed=True))
                if href[0] == ref[0] and href[1] == ref[1] + 2:
                    return (ref, "longint", 2)
        return (ref, "word" if width == 2 else "byte", 1)

    def attempt_real_trunc_store(pos):
        # `D := Trunc(<real expression>)`, with an optional 32-bit
        # +1/-1 before the store (probe RC3 in
        # build/tmp/reacomp3.py: byte, word and LongInt destinations
        # store al, ax and dx:ax; the add/adc and sub/sbb pairs are
        # the LongInt increment/decrement the compiler keeps).
        # A Random call result also feeds the trunc directly (the
        # `random_feed_trunc` head names the numerator where
        # `_real_int_leaf` has no widening to read).
        first = instructions[pos]
        fed = None
        try:
            fed = random_feed_trunc(instructions, pos, ctx.helpers)
        except Exception:
            fed = None
        fed_text = None
        if fed is not None:
            fed_text = _fed_numer_text(ctx, fed[0], fed[1], fed[2])
            if fed_text is None:
                fed = None
        fed_end = _walk_stop(instructions, pos, fed[3]) \
            if fed is not None else None
        if fed_end is not None:
            # The conversion itself is one past the fed region.
            fed_end += 1
        parses = real_parses(pos)
        if fed is not None:
            # The fed head opens a word call, not a Real
            # expression, so it never parses from `pos`
            # (probe randfeed_probe.py F1): the fed numerator
            # only parses from its own end at the conversion.
            # A fed numerator inside a larger expression
            # (probe RNDAR Q01: `Trunc(X / (Random(9) + 1))`)
            # already parses through `_real_parses`, so the
            # override only applies when the conversion is
            # followed straight by the trunc (the F1 direct
            # form).
            if fed_end is None or fed_end >= len(instructions) \
                    or _real_helper(
                        ctx, instructions[fed_end]) != "real_trunc":
                fed = None
            else:
                parses = [(fed_text, fed_end, 0)]
        for text, mid, trprec in parses:
            _ = trprec
            if mid >= len(instructions):
                continue
            if _real_helper(ctx, instructions[mid]) == "real_trunc":
                stop = mid + 1
            else:
                continue
            delta = ""
            if stop + 2 <= len(instructions):
                a, b = instructions[stop], instructions[stop + 1]
                if a.raw == b"\x05\x01\x00" and b.raw == b"\x83\xd2\x00":
                    delta = " + 1"
                    stop += 2
                elif a.raw == b"\x2d\x01\x00" \
                        and b.raw == b"\x83\xda\x00":
                    delta = " - 1"
                    stop += 2
            store = _real_store_at(stop)
            if store is None:
                continue
            ref, kind, length = store
            if kind == "longint":
                dest = _word_ref_text(ctx, ref, "longint")
            elif kind == "word":
                dest = _word_ref_text(ctx, ref, "word") \
                    or _word_ref_text(ctx, ref, "integer")
            else:
                dest = _word_ref_text(ctx, ref, "byte") \
                    or _word_ref_text(ctx, ref, "shortint")
            if dest is None:
                continue
            statement = f"  {dest} := Trunc({text}){delta};"
            if len(statement) > _STATEMENT_CAP:
                continue
            stop += length
            consumed.update(range(pos, stop))
            found.flats[first.addr] = (instructions[stop - 1].end,
                                       [statement])
            return ("commit", stop)
        return "next"

    def attempt_real_trunc_arith(pos):
        # `D := D +/- Trunc(<real expression>)[ +/- C]` for a
        # 16-bit, LongInt or far-var destination (probes RC4 and
        # RC5 in build/tmp/reacomp4.py, reacomp5.py): the trunc
        # result moves to cx:bx, the left side loads into dx:ax,
        # the two combine with add/adc or sub/sbb, an optional
        # constant follows, and the store widens by destination.
        # A Random call result also feeds the trunc directly (see
        # `attempt_real_trunc_store`).
        first = instructions[pos]
        fed = None
        try:
            fed = random_feed_trunc(instructions, pos, ctx.helpers)
        except Exception:
            fed = None
        fed_text = None
        if fed is not None:
            fed_text = _fed_numer_text(ctx, fed[0], fed[1], fed[2])
            if fed_text is None:
                fed = None
        fed_end = _walk_stop(instructions, pos, fed[3]) \
            if fed is not None else None
        if fed_end is not None:
            # The conversion itself is one past the fed region.
            fed_end += 1
        parses = real_parses(pos)
        if fed is not None:
            # Like the store row: the fed numerator only parses
            # from its own end at the conversion, and only for
            # the direct form (see above).
            if fed_end is None or fed_end >= len(instructions) \
                    or _real_helper(
                        ctx, instructions[fed_end]) != "real_trunc":
                fed = None
            else:
                parses = [(fed_text, fed_end, 0)]
        for text, mid, _ in parses:
            if mid >= len(instructions):
                continue
            if _real_helper(ctx, instructions[mid]) == "real_trunc":
                stop = mid + 1
            else:
                continue
            if stop + 2 > len(instructions) \
                    or instructions[stop].raw not in (b"\x8b\xc8",
                                                      b"\x89\xc1") \
                    or instructions[stop + 1].raw not in (b"\x8b\xda",
                                                          b"\x89\xd3"):
                continue
            stop += 2
            source = _long_leaf(ctx, instructions, stop)
            if source is None:
                continue
            source_text, source_kind, stop = source
            if stop + 2 > len(instructions):
                continue
            a, b = instructions[stop], instructions[stop + 1]
            if a.raw == b"\x03\xc1" and b.raw == b"\x13\xd3":
                operator = "+"
            elif a.raw == b"\x2b\xc1" and b.raw == b"\x1b\xd3":
                operator = "-"
            else:
                continue
            stop += 2
            tail = ""
            if stop + 2 <= len(instructions):
                a, b = instructions[stop], instructions[stop + 1]
                delta = None
                if a.raw[:1] == b"\x05" and len(a.raw) == 3 \
                        and b.raw == b"\x83\xd2\x00":
                    delta = int.from_bytes(a.raw[1:3], "little")
                    if delta >= 0x8000:
                        delta -= 0x10000
                    tail = f" + {delta}"
                elif a.raw[:1] == b"\x2d" and len(a.raw) == 3 \
                        and b.raw == b"\x83\xda\x00":
                    delta = int.from_bytes(a.raw[1:3], "little")
                    if delta >= 0x8000:
                        delta -= 0x10000
                    tail = f" - {delta}"
                if tail:
                    stop += 2
            store = _real_store_at(stop)
            if store is None:
                continue
            ref, kind, length = store
            dest = None
            if ref[0] == "far":
                dest = _far_param_name(ctx, ref[1])
                want = {"longint": "LongInt", "word": "Word",
                        "integer": "Integer"}[kind]
                slot = next((s for s in ctx.slots
                             if s.offset == ref[1] and s.is_var), None)
                if slot is None or slot.typename != want:
                    dest = None
            elif kind == "longint":
                dest = _word_ref_text(ctx, ref, "longint")
            elif kind == "word":
                dest = _word_ref_text(ctx, ref, "word") \
                    or _word_ref_text(ctx, ref, "integer")
            else:
                dest = _word_ref_text(ctx, ref, "byte") \
                    or _word_ref_text(ctx, ref, "shortint")
            if dest is None:
                continue
            statement = (f"  {dest} := {source_text} {operator} "
                         f"Trunc({text}){tail};")
            if len(statement) > _STATEMENT_CAP:
                continue
            stop += length
            consumed.update(range(pos, stop))
            found.flats[first.addr] = (instructions[stop - 1].end,
                                       [statement])
            return ("commit", stop)
        return "next"

    def attempt_real_trunc(pos):
        # `A := Trunc(Integer(B) / 2.0);` for a far var Word/Integer
        # destination: signed load, int-to-real, 2.0 in the Real
        # argument registers, divide, truncate, then the LES store
        # (probe probes/py/real_probe.py). The compiler calls the
        # block-34 wrappers directly, so this row is also what pulls
        # blocks 33/34 into the stock System subset.
        # The source slot may be value or var (a var Integer
        # reads through the same load; the store decides the
        # destination kind, probe RNDAR G01).
        first = instructions[pos]
        if pos + 10 > len(instructions):
            return "next"
        load, extend, to_real, mantissa, zero_si, zero_di, divide, \
            trunc, les, store = instructions[pos:pos + 10]
        if load.reloc or load.id != X86_INS_MOV or len(load.raw) not in (3, 4) \
                or load.raw[:1] != b"\x8b":
            return "next"
        modrm = load.raw[1]
        if modrm & 0xC7 != 0x46:
            return "next"
        src_depth = int.from_bytes(load.raw[2:], "little", signed=True)
        if src_depth <= 0:
            return "next"
        if extend.reloc or extend.raw != b"\x99":
            return "next"
        if not _helper_named(to_real, "int_to_real"):
            return "next"
        if mantissa.reloc or mantissa.raw != b"\xb9\x82\x00":
            return "next"
        if zero_si.reloc or zero_si.raw != b"\x31\xf6" \
                or zero_di.reloc or zero_di.raw != b"\x31\xff":
            return "next"
        if not _helper_named(divide, "real_div") \
                or not _helper_named(trunc, "real_trunc"):
            return "next"
        if les.reloc or les.id != X86_INS_LES or len(les.raw) not in (3, 4) \
                or les.raw[:1] != b"\xc4" \
                or les.raw[1] & 0xC7 != 0x46:
            return "next"
        dst_depth = int.from_bytes(les.raw[2:], "little", signed=True)
        if dst_depth <= 0:
            return "next"
        if store.reloc or store.raw != b"\x26\x89\x05":
            return "next"
        source = _value_param(ctx, src_depth)
        if source is None:
            var_slot = next((slot for slot in ctx.slots
                             if slot.offset == src_depth
                             and slot.is_var and not slot.is_link
                             and not slot.is_result), None)
            if var_slot is None or var_slot.size != 2:
                return "next"
            from .reconstruct import param_slot_name as _psn
            source = (_psn(next(
                index for index, slot in enumerate(ctx.slots)
                if slot.offset == src_depth)), var_slot)
        destination = _far_param_name(ctx, dst_depth)
        dst_slot = next((slot for slot in ctx.slots
                         if slot.offset == dst_depth and slot.is_var), None)
        if source is None or destination is None or dst_slot is None \
                or source[1].size != 2 \
                or source[1].typename not in ("Integer", "Word") \
                or dst_slot.typename not in ("Integer", "Word"):
            return "next"
        argument = source[0] if source[1].typename == "Integer" \
            else f"Integer({source[0]})"
        statement = f"  {destination} := Trunc({argument} / 2.0);"
        if len(statement) > _STATEMENT_CAP:
            return "next"
        consumed.update(range(pos, pos + 10))
        found.flats[first.addr] = (store.end, [statement])
        return ("commit", pos + 10)

    def attempt_real_trunc_selfop(pos):
        # `T[i] := T[i] + Trunc(<real>);` over an indexed
        # element (probe T15 in probes/py/pushop_probe.py):
        # the right side evaluates first and reg-stashes
        # (the plain second leaf clobbers neither cx nor bx),
        # the element loads second, a long add combines, the
        # low word parks in cx, the index recomputes - TPC
        # tracks no liveness, so the recompute spells the
        # load's index bytes verbatim - and stores. Plain
        # self-ops are the arith row's; the subtractive twin
        # is unobserved and stays bytes.
        first = instructions[pos]
        for text, mid, _ in real_parses(pos):
            if mid + 3 >= len(instructions) or _real_helper(
                    ctx, instructions[mid]) != "real_trunc":
                continue
            stash = instructions[mid + 1:mid + 3]
            if any(i.reloc for i in stash) \
                    or stash[0].raw != b"\x8b\xc8" \
                    or stash[1].raw != b"\x8b\xda":
                continue
            try:
                leaf = _int_leaf_load(ctx, instructions, mid + 3)
            except Exception:
                leaf = None
            if leaf is None:
                continue
            ltext, _, stop = leaf
            if stop < mid + 5:
                continue
            load = instructions[stop - 2]
            wide = instructions[stop - 1]
            if load.reloc or wide.reloc \
                    or load.raw[:1] != b"\x8b" \
                    or load.raw[1] not in (0x45, 0x85) \
                    or len(load.raw) != (
                        3 if load.raw[1] == 0x45 else 4) \
                    or wide.raw not in (b"\x99", b"\x31\xd2"):
                continue
            disp = int.from_bytes(load.raw[2:], "little",
                                  signed=True)
            idx = instructions[mid + 3:stop - 2]
            if not idx:
                continue
            if stop + 2 >= len(instructions):
                continue
            low = instructions[stop]
            high = instructions[stop + 1]
            if low.reloc or high.reloc \
                    or low.raw != b"\x03\xc1" \
                    or high.raw != b"\x13\xd3":
                continue
            save_at = stop + 2
            if save_at >= len(instructions):
                continue
            save = instructions[save_at]
            if save.reloc or save.raw != b"\x8b\xc8":
                continue
            recomp_at = save_at + 1
            recomp = instructions[recomp_at:recomp_at + len(idx)]
            if len(recomp) != len(idx) or any(
                    mine.raw != theirs.raw or mine.reloc
                    or theirs.reloc for mine, theirs in zip(
                        recomp, idx)):
                continue
            store_at = recomp_at + len(idx)
            if store_at >= len(instructions):
                continue
            store = instructions[store_at]
            if store.reloc or store.raw[:1] != b"\x89" \
                    or store.raw[1] not in (0x4D, 0x8D) \
                    or len(store.raw) != (
                        3 if store.raw[1] == 0x4D else 4):
                continue
            if int.from_bytes(store.raw[2:], "little",
                               signed=True) != disp:
                continue
            stop = store_at + 1
            statement = (f"  {ltext} := {ltext} + "
                         f"Trunc({text});")
            if len(statement) > _STATEMENT_CAP:
                continue
            consumed.update(range(pos, stop))
            found.flats[first.addr] = (
                instructions[stop - 1].end, [statement])
            return ("commit", stop)
        return "next"

    def attempt_real_trunc_pushleaf(pos):
        # `D := Trunc(<real>) + L;` (and `-`) for a byte-local
        # or frame-word destination (probes T12/T13/T14 in
        # probes/py/pushop_probe.py): TPC evaluates the right
        # operand first, so with the call on the right the
        # leaf's value stashes (push dx:ax) while the Trunc
        # side - the left source operand - follows; pops
        # restore, a long add/sub combines, and the low word
        # or byte stores. The stashed leaf is any int leaf or
        # a Trunc-argument call (see _trunccall_at) widened to
        # dx:ax. This row precedes callarg: the call is a
        # prefix of this statement, and the longer match wins.
        first = instructions[pos]
        cands: List[Tuple[str, int]] = []
        try:
            leaf = _int_leaf_load(ctx, instructions, pos)
        except Exception:
            leaf = None
        if leaf is not None:
            cands.append((leaf[0], leaf[2]))
        for text, mid, _ in real_parses(pos):
            got = _trunccall_at(ctx, instructions, mid, text,
                                span_set, ret_of)
            if got is None:
                continue
            calltext, call_stop, result = got
            if result == "Word" and call_stop < len(instructions):
                wide = instructions[call_stop]
                if not wide.reloc and wide.raw == b"\x31\xd2":
                    cands.append((calltext, call_stop + 1))
            elif result == "Integer" \
                    and call_stop < len(instructions):
                wide = instructions[call_stop]
                if not wide.reloc and wide.raw == b"\x99":
                    cands.append((calltext, call_stop + 1))
        for ltext, cur in cands:
            if cur + 1 >= len(instructions):
                continue
            stash = instructions[cur:cur + 2]
            if any(i.reloc for i in stash) \
                    or stash[0].raw != b"\x52" \
                    or stash[1].raw != b"\x50":
                continue
            for rtext, mid, _ in real_parses(cur + 2):
                if mid + 4 >= len(instructions) \
                        or _real_helper(ctx, instructions[mid]) \
                        != "real_trunc":
                    continue
                pops = instructions[mid + 1:mid + 3]
                if any(i.reloc for i in pops) \
                        or pops[0].raw != b"\x59" \
                        or pops[1].raw != b"\x5b":
                    continue
                low = instructions[mid + 3]
                high = instructions[mid + 4]
                if low.reloc or high.reloc:
                    continue
                if low.raw == b"\x03\xc1" \
                        and high.raw == b"\x13\xd3":
                    op = "+"
                elif low.raw == b"\x2b\xc1" \
                        and high.raw == b"\x1b\xd3":
                    op = "-"
                else:
                    continue
                dest_at = mid + 5
                if dest_at >= len(instructions):
                    continue
                store = instructions[dest_at]
                dest = None
                if not store.reloc and store.raw[:1] == b"\x88" \
                        and len(store.raw) in (3, 4) \
                        and store.raw[1] in (0x46, 0x86):
                    depth = int.from_bytes(store.raw[2:],
                                           "little", signed=True)
                    if depth < 0:
                        entry = ctx.frame_locals.get(-depth)
                        if entry is not None and entry[1] in (
                                "byte", "shortint"):
                            dest = entry[0]
                elif not store.reloc \
                        and store.raw[:1] == b"\x89" \
                        and len(store.raw) in (3, 4) \
                        and store.raw[1] in (0x46, 0x86):
                    depth = int.from_bytes(store.raw[2:],
                                           "little", signed=True)
                    if depth < 0:
                        entry = ctx.frame_locals.get(-depth)
                        if entry is not None and entry[1] in (
                                "word", "integer"):
                            dest = entry[0]
                if dest is None:
                    continue
                stop = dest_at + 1
                statement = (f"  {dest} := Trunc({rtext}) "
                             f"{op} {ltext};")
                if len(statement) > _STATEMENT_CAP:
                    continue
                consumed.update(range(pos, stop))
                found.flats[first.addr] = (
                    instructions[stop - 1].end, [statement])
                return ("commit", stop)
        return "next"

    def attempt_real_trunc_callarg(pos):
        # `P(Trunc(<real expression>));` for a one-word-param
        # callee (probe T465 in probes/py/idxscale_probe.py):
        # the truncated value pushes straight into the call.
        # Near, same-segment far (`push cs` plus near), and
        # cross-unit (`lcall`, relocated) callees share the
        # shape; a result, if any, is discarded by the
        # statement, like any procedure-position call.
        first = instructions[pos]
        for text, mid, _ in real_parses(pos):
            got = _trunccall_at(ctx, instructions, mid, text,
                                span_set, ret_of)
            if got is None:
                continue
            calltext, stop, _ = got
            statement = f"  {calltext};"
            if len(statement) > _STATEMENT_CAP:
                continue
            consumed.update(range(pos, stop))
            found.flats[first.addr] = (instructions[stop - 1].end,
                                       [statement])
            return ("commit", stop)
        return "next"

    def attempt_real_trunc_pushop(pos):
        # `D := L - Trunc(<real expression>);` (and the `+`
        # twin) for a word destination (probes T1..T8 in
        # probes/py/pushop_probe.py): the Trunc side stashes
        # as a LongInt - pushed when the second leaf is a
        # call that would clobber cx/bx, moved into cx:bx
        # otherwise - the leaf widens into dx:ax, the stash
        # returns through pops or sits in the registers, a
        # long add/sub combines, and only ax stores back. A
        # post-Trunc `+ N` spells `add ax, N ; adc dx, 0`
        # before the stash; the Trunc side is any Real parse
        # (a call-fed leaf or bare Random included); the
        # destination is a frame-local, global, or far var
        # Word/Integer.
        first = instructions[pos]
        for text, mid, _ in real_parses(pos):
            if mid + 6 >= len(instructions) or _real_helper(
                    ctx, instructions[mid]) != "real_trunc":
                continue
            cur = mid + 1
            ttext = f"Trunc({text})"
            if cur + 1 < len(instructions):
                add, adc = instructions[cur:cur + 2]
                if not add.reloc and not adc.reloc \
                        and len(add.raw) == 3 \
                        and add.raw[:1] == b"\x05" \
                        and adc.raw == b"\x83\xd2\x00":
                    imm = int.from_bytes(add.raw[1:3], "little")
                    if imm >= 0x8000:
                        continue
                    ttext = f"({ttext} + {imm})"
                    cur += 2
            if cur + 1 >= len(instructions):
                continue
            stash = instructions[cur:cur + 2]
            if any(i.reloc for i in stash):
                continue
            if stash[0].raw == b"\x52" \
                    and stash[1].raw == b"\x50":
                stacked = True
            elif stash[0].raw == b"\x8b\xc8" \
                    and stash[1].raw == b"\x8b\xda":
                stacked = False
            else:
                continue
            try:
                leaf = _int_leaf_load(ctx, instructions, cur + 2)
            except Exception:
                leaf = None
            if leaf is None:
                continue
            ltext, _, stop = leaf
            if stacked:
                if stop + 1 >= len(instructions):
                    continue
                pops = instructions[stop:stop + 2]
                if any(i.reloc for i in pops) \
                        or pops[0].raw != b"\x59" \
                        or pops[1].raw != b"\x5b":
                    continue
                stop += 2
            if stop + 3 >= len(instructions):
                continue
            low = instructions[stop]
            high = instructions[stop + 1]
            if low.reloc or high.reloc:
                continue
            if low.raw == b"\x03\xc1" \
                    and high.raw == b"\x13\xd3":
                op = "+"
            elif low.raw == b"\x2b\xc1" \
                    and high.raw == b"\x1b\xd3":
                op = "-"
            else:
                continue
            dest_at = stop + 2
            if dest_at >= len(instructions):
                continue
            store = instructions[dest_at]
            dest = None
            if not store.reloc and store.raw[:1] == b"\xa3" \
                    and len(store.raw) == 3:
                entry = ctx.variables.get(int.from_bytes(
                    store.raw[1:3], "little"))
                if entry is not None and entry[1] in (
                        "word", "integer"):
                    dest = f"{ctx.prefix}{entry[0]}"
            elif not store.reloc and len(store.raw) in (3, 4) \
                    and store.raw[:1] == b"\x89" \
                    and store.raw[1] in (0x46, 0x86):
                depth = int.from_bytes(store.raw[2:], "little",
                                       signed=True)
                if depth < 0:
                    entry = ctx.frame_locals.get(-depth)
                    if entry is not None and entry[1] in (
                            "word", "integer"):
                        dest = entry[0]
            elif dest_at + 1 < len(instructions):
                les = store
                esta = instructions[dest_at + 1]
                if not les.reloc and not esta.reloc \
                        and les.id == X86_INS_LES \
                        and len(les.raw) in (3, 4) \
                        and les.raw[:1] == b"\xc4" \
                        and les.raw[1] & 0xC7 == 0x46 \
                        and esta.raw == b"\x26\x89\x05":
                    far_depth = int.from_bytes(les.raw[2:],
                                               "little", signed=True)
                    if far_depth > 0:
                        dst_slot = next(
                            (slot for slot in ctx.slots
                             if slot.offset == far_depth
                             and slot.is_var), None)
                        if dst_slot is not None \
                                and dst_slot.typename in (
                                    "Integer", "Word"):
                            dest = _far_param_name(ctx, far_depth)
                            dest_at += 1
            if dest is None:
                continue
            stop = dest_at + 1
            statement = f"  {dest} := {ltext} {op} {ttext};"
            if len(statement) > _STATEMENT_CAP:
                continue
            consumed.update(range(pos, stop))
            found.flats[first.addr] = (instructions[stop - 1].end,
                                       [statement])
            return ("commit", stop)
        return "next"

    def attempt_byte_widen(pos):
        # `mov al, S; xor ah, ah; mov W, ax` spells `W := B`
        # for a Byte source and word/integer destination cell
        # (probe ARTOPL; ShortInt takes cbw and Char/Boolean
        # mismatch instead, so xor means Byte; string length
        # bytes take the same shape but stay out - a first
        # reference to an undeclared slot triggers a bad pad,
        # see vision_bytewiden.md). Sits with the arithmetic
        # fallbacks; unnameable operands stay BASM.
        if pos + 3 > len(instructions):
            return "next"
        first = instructions[pos]
        middle = instructions[pos + 1]
        last = instructions[pos + 2]
        if first.reloc or middle.reloc or last.reloc:
            return "next"
        if (middle.id != X86_INS_XOR or _has_pfx(middle.raw, b"\xf0")) or middle.raw != b"\x30\xe4":
            return "next"
        if first.id != X86_INS_MOV or last.id != X86_INS_MOV:
            return "next"
        src = _widen_operand(first.raw, True)
        dst = _widen_operand(last.raw, False)
        if src is None or dst is None:
            return "next"
        if dst[0] == "param":
            return "next"
        sname = _widen_name(ctx, src, ("byte",))
        dname = _widen_name(ctx, dst, ("word", "integer"))
        if sname is None or dname is None:
            return "skip"
        byte_length = len(first.raw) + 2 + len(last.raw)
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        statement = f"  {dname} := {sname};"
        if len(statement) > _STATEMENT_CAP:
            return "skip"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_word_zero_local(pos):
        # `xor ax, ax; mov [bp-N], ax` spells `V := 0` for a
        # named frame word local (probe ARTOPL; globals
        # convert through word_zero_assign). A following
        # zero-store to the adjacent slot declines the pair
        # (LongInt halves belong to the long rows). Sits with
        # the arithmetic fallbacks; unnameable operands stay
        # BASM.
        if pos + 2 > len(instructions):
            return "next"
        first = instructions[pos]
        second = instructions[pos + 1]
        if first.reloc or second.reloc:
            return "next"
        if (first.id != X86_INS_XOR or _has_pfx(first.raw, b"\xf0")) or first.raw != b"\x31\xc0":
            return "next"
        if second.id != X86_INS_MOV:
            return "next"
        raw = second.raw
        if len(raw) == 3 and raw[:2] == b"\x89\x46":
            disp = int.from_bytes(raw[2:3], "little", signed=True)
        elif len(raw) == 4 and raw[:2] == b"\x89\x86":
            disp = int.from_bytes(raw[2:4], "little", signed=True)
        else:
            return "next"
        if disp >= 0:
            return "next"
        if pos + 2 < len(instructions):
            nxt = instructions[pos + 2]
            if not nxt.reloc and nxt.id == X86_INS_MOV:
                nraw = nxt.raw
                if len(nraw) == 3 and nraw[:2] == b"\x89\x46":
                    ndisp = int.from_bytes(nraw[2:3], "little",
                                           signed=True)
                elif len(nraw) == 4 and nraw[:2] == b"\x89\x86":
                    ndisp = int.from_bytes(nraw[2:4], "little",
                                           signed=True)
                else:
                    ndisp = None
                if ndisp is not None and abs(ndisp - disp) == 2:
                    return "next"
        entry = ctx.frame_locals.get(-disp)
        if entry is None or entry[1] not in ("word", "integer"):
            return "skip"
        byte_length = 2 + len(raw)
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        statement = f"  {entry[0]} := 0;"
        if len(statement) > _STATEMENT_CAP:
            return "skip"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_word_self_arith(pos):
        # `mov ax, M; inc/dec ax; mov M, ax` on a named frame
        # word cell spells `V := V +/- 1` (probes ARTOP for
        # globals, ARTOPL for locals/params: `Inc(V)` takes the
        # lone mem op instead, so the 3-insn form is
        # unambiguous). Sits with the arithmetic fallbacks, so
        # specific multi-insn shapes win first; unnameable
        # operands stay BASM.
        if pos + 3 > len(instructions):
            return "next"
        first = instructions[pos]
        middle = instructions[pos + 1]
        last = instructions[pos + 2]
        if first.reloc or middle.reloc or last.reloc:
            return "next"
        if first.id != X86_INS_MOV or last.id != X86_INS_MOV:
            return "next"
        if (middle.id == X86_INS_INC and not _has_pfx(middle.raw, b"\xf0")) and middle.raw == b"\x40":
            op = "+"
        elif (middle.id == X86_INS_DEC and not _has_pfx(middle.raw, b"\xf0")) and middle.raw == b"\x48":
            op = "-"
        else:
            return "next"
        load, store = first.raw, last.raw
        if len(load) == 3 and load[:2] == b"\x8b\x46" \
                and len(store) == 3 and store[:2] == b"\x89\x46" \
                and load[2:3] == store[2:3]:
            disp = int.from_bytes(load[2:3], "little", signed=True)
        elif len(load) == 4 and load[:2] == b"\x8b\x86" \
                and len(store) == 4 and store[:2] == b"\x89\x86" \
                and load[2:4] == store[2:4]:
            disp = int.from_bytes(load[2:4], "little", signed=True)
        else:
            return "next"
        if disp > 0:
            got = _value_param(ctx, disp)
            if got is None \
                    or got[1].typename not in ("Word", "Integer"):
                return "skip"
            name = got[0]
        else:
            entry = ctx.frame_locals.get(-disp)
            if entry is None or entry[1] not in ("word", "integer"):
                return "skip"
            name = entry[0]
        byte_length = len(first.raw) + 1 + len(last.raw)
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        statement = f"  {name} := {name} {op} 1;"
        if len(statement) > _STATEMENT_CAP:
            return "skip"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_word_copy_frame(pos):
        # `mov ax, S; mov D, ax` with a frame side spells `D := S`
        # for word/integer cells (probe ARTOPL matrix: local,
        # param and global on either side, A1/A3 absolutes plus
        # 8B/89 frame moves). Global-global pairs belong to
        # word_copy earlier; unnameable operands stay BASM.
        if pos + 2 > len(instructions):
            return "next"
        first = instructions[pos]
        second = instructions[pos + 1]
        if first.reloc or second.reloc:
            return "next"
        if first.id != X86_INS_MOV or second.id != X86_INS_MOV:
            return "next"
        src = _widen_operand(first.raw, True, word_load=True)
        dst = _widen_operand(second.raw, False)
        if src is None or dst is None:
            return "next"
        if src[0] == "global" and dst[0] == "global":
            return "next"
        sname = _widen_name(ctx, src, ("word", "integer"))
        dname = _widen_name(ctx, dst, ("word", "integer"))
        if sname is None or dname is None:
            return "skip"
        byte_length = len(first.raw) + len(second.raw)
        stop = take(pos, byte_length)
        if stop is None:
            return "abort"
        statement = f"  {dname} := {sname};"
        if len(statement) > _STATEMENT_CAP:
            return "skip"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    def attempt_incdec(pos):
        # Lone `inc`/`dec` on a named byte/word cell spells
        # `Inc(V)`/`Dec(V)` (probe ARTOP/ARTOPB: TPC emits
        # exactly the mem op; `V := V +/- 1` instead takes the
        # 3-insn load/op/store). Last in the chain, so any
        # specific multi-insn shape (for-rows included) wins
        # first; unnameable operands stay BASM.
        ins = instructions[pos]
        if ins.reloc or not ((ins.id == X86_INS_INC and not _has_pfx(ins.raw, b"\xf0")) or (ins.id == X86_INS_DEC and not _has_pfx(ins.raw, b"\xf0"))):
            return "next"
        raw = ins.raw
        if len(raw) < 3 or raw[0] not in (0xFE, 0xFF):
            return "next"
        modrm = raw[1]
        want = 0 if (ins.id == X86_INS_INC and not _has_pfx(ins.raw, b"\xf0")) else 1
        if (modrm >> 3) & 7 != want or modrm & 7 != 6:
            return "next"
        mod = modrm >> 6
        if mod == 0 and len(raw) == 4:
            width = 1 if raw[0] == 0xFE else 2
            addr = int.from_bytes(raw[2:4], "little")
            entry = ctx.variables.get(addr)
            if entry is None:
                return "skip"
            name = _var_text(ctx, addr, entry)
            kind = entry[1]
        elif mod in (1, 2) and len(raw) == mod + 2:
            disp = int.from_bytes(raw[2:], "little", signed=True)
            if disp >= 0:
                return "skip"
            width = 1 if raw[0] == 0xFE else 2
            entry = ctx.frame_locals.get(-disp)
            if entry is None:
                return "skip"
            name, kind = entry
        else:
            return "next"
        ok = ({"byte", "shortint", "char", "boolean"} if width == 1
              else {"word", "integer"})
        if kind not in ok:
            return "skip"
        first = instructions[pos]
        stop = take(pos, len(raw))
        if stop is None:
            return "abort"
        verb = "Inc" if (ins.id == X86_INS_INC and not _has_pfx(ins.raw, b"\xf0")) else "Dec"
        statement = f"  {verb}({name});"
        if len(statement) > _STATEMENT_CAP:
            return "skip"
        consumed.update(range(pos, stop))
        found.flats[first.addr] = (instructions[stop - 1].end,
                                   [statement])
        return ("commit", stop)

    # Shape attempts in scan order. Rows that commit return the
    # stop position; "next" falls through to the next row,
    # "skip" advances one instruction, "abort" fails the span.
    # Order matters: repeat exits claim loop-structured matches
    # before the goto row sees them, and weak shapes (or-chains,
    # lone ifs) fall through to later rows instead of failing.
    table = [
        ("for_local", attempt_for_local),
        ("for_byte", attempt_for_byte),
        ("for_global", attempt_for_global),
        ("case", attempt_case),
        ("write", attempt_write),
        ("write_int_plaintable", attempt_write_int_plaintable),
        ("new", attempt_new),
        ("dispose", attempt_dispose),
        ("eof_goto", attempt_eof_goto),
        ("real_if", attempt_real_if),
        ("real_trunc_store", attempt_real_trunc_store),
        ("real_trunc_arith", attempt_real_trunc_arith),
        ("real_trunc", attempt_real_trunc),
        ("real_trunc_pushleaf", attempt_real_trunc_pushleaf),
        ("real_trunc_callarg", attempt_real_trunc_callarg),
        ("real_trunc_pushop", attempt_real_trunc_pushop),
        ("real_trunc_selfop", attempt_real_trunc_selfop),
        ("str_repeat_or", attempt_str_repeat_or),
        ("or", attempt_or),
        ("str_empty_or", attempt_str_empty_or),
        ("or_ands", attempt_or_ands),
        ("num_or", attempt_num_or),
        ("far_and", attempt_far_and),
        ("str_eq", attempt_str_eq),
        ("str_eq_local_far", attempt_str_eq_local_far),
        ("str_eq_local", attempt_str_eq_local),
        ("str_eq_table", attempt_str_eq_table),
        ("str_pair", attempt_str_pair),
        ("str_callres", attempt_str_callres),
        ("str_charelem", attempt_str_charelem),
        ("str_idx_cmp", attempt_str_idx_cmp),
        ("word_table_goto", attempt_word_table_goto),
        ("word_table_if", attempt_word_table_if),
        ("ifield_zero_store", attempt_ifield_zero_store),
        ("ifield_word_goto", attempt_ifield_word_goto),
        ("ifield_word_if", attempt_ifield_word_if),
        ("ifield_word_read", attempt_ifield_word_read),
        ("ifield_byte_goto", attempt_ifield_byte_goto),
        ("ifield_byte_if", attempt_ifield_byte_if),
        ("ifield_byte_const", attempt_ifield_byte_const),
        ("ptr_empty", attempt_ptr_empty),
        ("bool_call_if", attempt_bool_call_if),
        ("bool_call_or", attempt_bool_call_or),
        ("param_goto", attempt_param_goto),
        ("param_cond", attempt_param_cond),
        ("num_if", attempt_num_if),
        ("local_if", attempt_local_if),
        ("local_repeat", attempt_local_repeat),
        ("local_repeat_or", attempt_local_repeat_or),
        ("str_repeat", attempt_str_repeat),
        ("str_eq_repeat", attempt_str_eq_repeat),
        ("str_pair_repeat", attempt_str_pair_repeat),
        ("str_pair_repeat_or", attempt_str_pair_repeat_or),
        ("param_copy", attempt_param_copy),
        ("bytefed_if", attempt_bytefed_if),
        ("len_if", attempt_len_if),
        ("arith_if", attempt_arith_if),
        ("long_if", attempt_long_if),
        ("long_far", attempt_long_far),
        ("str_assign", attempt_str_assign),
        ("if_delete", attempt_if_delete),
        ("delete", attempt_delete),
        ("str_far_assign", attempt_str_far_assign),
        ("lea_assign", attempt_lea_assign),
        ("indexed_assign", attempt_indexed_assign),
        ("word_table_store", attempt_word_table_store),
        ("word_table_read", attempt_word_table_read),
        ("word_table_sub", attempt_word_table_sub),
        ("byte_table_store", attempt_byte_table_store),
        ("byte_table_goto", attempt_byte_table_goto),
        ("byte_table_if", attempt_byte_table_if),
        ("record_str_assign", attempt_record_str_assign),
        ("str_num", attempt_str_num),
        ("expr_call", attempt_expr_call),
        ("expr_chain", attempt_expr_chain),
        ("chain_arg_call", attempt_chain_arg_call),
        ("ptr_assign", attempt_ptr_assign),
        ("ptr_source", attempt_ptr_source),
        ("indexed_ptr_store", attempt_indexed_ptr_store),
        ("ptr_store", attempt_ptr_store),
        ("far_store", attempt_far_param_store),
        ("far_call_result", attempt_far_call_result),
        ("call_result", attempt_call_result),
        ("halt", attempt_halt),
        ("randomize", attempt_randomize),
        ("ioresult_check", attempt_ioresult_check),
        ("ioresult_near", attempt_ioresult_near),
        ("ioresult_zero", attempt_ioresult_zero),
        ("ioresult_nonzero", attempt_ioresult_nonzero),
        ("random", attempt_random),
        ("random_frame", attempt_random_frame),
        ("random_add", attempt_random_add),
        ("random_sub", attempt_random_sub),
        ("random_byte_self", attempt_random_byte_self),
        ("random_int_self", attempt_random_int_self),
        ("random_arith", attempt_random_arith),
        ("random_divmod", attempt_random_divmod),
        ("random_two", attempt_random_two),
        ("long_expr", attempt_long_expr),
        ("random_pushed_trunc", attempt_random_pushed_trunc),
        ("random_index", attempt_random_index),
        ("random_cond", attempt_random_cond),
        ("long_sub_call", attempt_long_sub_call),
        ("readln", attempt_readln),
        ("read_int", attempt_read_int),
        ("read_int_tablecell", attempt_read_int_tablecell),
        ("read_int_wordcell", attempt_read_int_wordcell),
        ("read_int_plaintable", attempt_read_int_plaintable),
        ("read_char", attempt_read_char),
        ("val", attempt_val),
        ("read_str", attempt_read_str),
        ("read_str_local", attempt_read_str_local),
        ("read_str_tablecell", attempt_read_str_tablecell),
        ("read_str_farfield", attempt_read_str_farfield),
        ("long_div", attempt_long_div),
        ("close", attempt_close),
        ("open", attempt_open),
        ("assign", attempt_assign),
        ("seek", attempt_seek),
        ("blockrw", attempt_blockrw),
        ("move", attempt_move),
        ("fillchar", attempt_fillchar),
        ("repeat_bool_far", attempt_repeat_bool_far),
        ("repeat_cond", attempt_repeat_cond),
        ("repeat_near", attempt_repeat_near),
        ("repeat_or", attempt_repeat_or),
        ("repeat_arith", attempt_repeat_arith),
        ("goto", attempt_goto),
        ("arith_far", attempt_arith_far),
        ("if_else_near", attempt_if_else_near),
        ("bare_goto", attempt_bare_goto),
        ("trivial", attempt_trivial),
        ("random_call_arg", attempt_random_call_arg),
        ("long_arith", attempt_long_arith),
        ("word_div", attempt_word_div),
        ("word_mod", attempt_word_mod),
        ("word_shr_div", attempt_word_shr_div),
        ("word_zero", attempt_word_zero),
        ("word_arith", attempt_word_arith),
        ("word_const", attempt_word_const),
        ("byte_const", attempt_byte_const),
        ("byte_self_arith", attempt_byte_self_arith),
        ("byte_add_word", attempt_byte_add_word),
        ("word_copy", attempt_word_copy),
        ("byte_copy", attempt_byte_copy),
        ("dword_copy", attempt_dword_copy),
        ("upcase", attempt_upcase),
        ("expr_store", attempt_expr_store),
        ("near_call", attempt_near_call),
        ("char_arg_call", attempt_char_arg_call),
        ("param_call", attempt_param_call),
        ("word_self_arith", attempt_word_self_arith),
        ("word_zero_local", attempt_word_zero_local),
        ("byte_widen", attempt_byte_widen),
        ("word_copy_frame", attempt_word_copy_frame),
        ("incdec", attempt_incdec),
    ]
    if soft_abort:
        table = [(name, _soften_abort(attempt))
                 for name, attempt in table]

    def _rolled_back(attempt):
        """Run one row and drop any literal uses it noted on failure.

        A row may render an argument or write operand, note the
        string record it names into `found.order`, and then still
        decline (a later slot has no spelling, a store fails, the
        span aborts). Only a committed statement owns its literals:
        a stale note makes `found.order` cover the run, suppresses
        the dead pool, and the record's bytes vanish from the
        linked image. Snapshot and restore on every verdict but
        commit.
        """
        def run(pos):
            mark = len(found.order)
            verdict = attempt(pos)
            if not (isinstance(verdict, tuple) and verdict
                    and verdict[0] == "commit"):
                del found.order[mark:]
            return verdict
        return run

    table = [(name, _rolled_back(attempt)) for name, attempt in table]
    if _drive_scan(len(instructions), table,
                   skip=lambda pos: pos in consumed) is None:
        return None
    starts = set(found.flats) | set(found.conds) | set(found.ors)
    for test_addr, (top, rep_stop, _) in list(found.repeats.items()):
        # A skip landing on a loop's test forces goto-loop form:
        # the repeat must yield so the test takes a label (`if
        # <again> then goto Ltop` regenerates the far repeat
        # exit byte-exact: cmp, jne-over, jmp top).
        if not any(t == test_addr for t, _, _
                   in found.gotos.values()):
            continue
        testpos = by_addr.get(test_addr)
        if testpos is None:
            continue
        try:
            goif = goto_cond(instructions, testpos, over_ok=True)
        except Exception:
            goif = None
        if goif is None:
            continue
        form, a, b, is_imm, width, jcc, target, length = goif
        if target != top or top not in starts:
            continue
        # The repeat owns these bytes: free them for the goto
        # take, restoring on any later failure (the repeat
        # shape stays valid underneath).
        stop_pos = by_addr.get(rep_stop, len(instructions))
        freed = [k for k in range(testpos, stop_pos)
                 if k in consumed]
        for k in freed:
            consumed.discard(k)
        stop = take(testpos, length)
        cond = if_cond_text(goif, ctx.variables, ctx.prefix) \
            if stop is not None else None
        ok = stop is not None and cond is not None
        if ok:
            jmp = instructions[stop - 1]
            disp = target - jmp.end
            if jmp.raw[:1] == b"\xEB":
                ok = abs(disp) <= 127
            else:
                ok = abs(disp) > 127
        if ok:
            taken = [instructions[k].addr
                     for k in range(testpos, stop)]
            if any(addr in jumpers for addr in taken[1:]):
                ok = False
        if ok:
            tail = "Exit;" if target == ctx.body_end \
                else f"goto L{target:04X};"
            statement = f"  if {cond} then {tail}"
            if len(statement) > _STATEMENT_CAP:
                ok = False
        if not ok:
            for k in freed:
                consumed.add(k)
            continue
        for k in freed:
            if k >= stop:
                consumed.add(k)
        del found.repeats[test_addr]
        consumed.update(range(testpos, stop))
        found.gotos[test_addr] = (
            target, statement, instructions[stop - 1].end)
    for addr in list(found.gotos):
        # Forward-goto fixup: labels resolve after the scan,
        # so a target that never became a converted statement
        # start drops here (its bytes return to the pool for
        # BASM emission - the shapes hold no literal refs).
        # The procedure-epilogue target is exempt: it renders
        # as a trailing label before `end;` (probe WG: TPC
        # lands the goto's jmp on the epilogue byte-exact).
        # So is a fellow goto's address (a loop test rewritten
        # above carries the skips landing on it).
        target = found.gotos[addr][0]
        if target != ctx.body_end and target not in starts \
                and target not in found.gotos \
                and target not in found.eof_targets:
            end = found.gotos[addr][2]
            pos0 = by_addr.get(addr, len(instructions))
            # Return only the transfer to the pool: the header
            # stays claimed (its bytes still pool as BASM, and
            # a string header's literal setup stays owned, so
            # no stray gate can fire on it).
            jpos = pos0
            while jpos < len(instructions) \
                    and instructions[jpos].addr < end:
                jpos += 1
            if jpos > pos0 and instructions[jpos - 1].end == end \
                    and (instructions[jpos - 1].id == X86_INS_JMP and not _has_pfx(instructions[jpos - 1].raw, b"\xf2")):
                consumed.discard(jpos - 1)
            del found.gotos[addr]
    # TPC pools only the literals statements name, in first-use
    # order. A run the live statements do not name in exactly its
    # order (some records reached only by raw asm, or named out of
    # order) pools through dead statements instead: a literal inside
    # a branch TPC folds away still pools, in source order, and
    # generates no code, and a later live use reuses the pooled copy
    # (probes POLIV in probes/py/poolorder_probe.py and DLFLS in
    # probes/py/deadlit_probe.py; the main procedures' route,
    # _pool_leading_records, rests on the same probes).
    own_run = set(ctx.run_order)
    for n, ins in enumerate(instructions):
        if ins.id == X86_INS_MOV and ins.raw[:1] == b"\xbf" \
                and len(ins.raw) == 3 and n + 2 < len(instructions) \
                and instructions[n + 1].raw == b"\x0e" \
                and instructions[n + 2].raw == b"\x57":
            literal = int.from_bytes(ins.raw[1:3], "little")
            if n in consumed or literal in own_run:
                # The span's own run is pooled either way (by the
                # statements naming it in order, or by the dead
                # pool), so a raw reference finds its record.
                continue
            # Every other code-segment literal reference must sit
            # inside a converted statement: a stray numeric
            # reference into another procedure's run would point at
            # whatever that procedure pools.
            if any(lo <= literal < hi for lo, hi in ctx.run_ranges):
                return None
    if found.order != list(ctx.run_order):
        pool = _run_pool_lines(ctx)
        if pool is None:
            return None
        found.pool = pool
    # No branch may land inside a converted statement: its middle
    # has no source position to label. Repeat ranges stay out:
    # their bodies are full code regions whose jumps and labels
    # loop_ok already vetted strictly at commit time. Edges
    # inside one converted range stay invisible too (a far-`and`
    # chain's rungs land on the next head by construction -
    # like consumed origins in loop_ok, they need no label).
    for addr, (body_start, tail_start, end, _, _, _, _) \
            in found.fors.items():
        # A statement inside the loop must close inside the body
        # (the emitter closes the body at the tail); otherwise the
        # span runs again without the `for` row.
        inner = [(a, stop) for a, (stop, _) in found.flats.items()]
        inner += [(a, t) for a, (t, _, _) in found.conds.items()]
        inner += [(a, t) for a, (_, t, _) in found.ors.items()]
        inner += [(a, e) for a, (_, _, e) in found.gotos.items()]
        inner += [(a, st) for a, (_, st, _) in found.repeats.items()]
        inner += [(top, st) for _, (top, st, _) in found.repeats.items()]
        inner += [(a, e) for a, (_, _, e, _, _, _, _)
                  in found.fors.items()]
        inner += [(a, e) for a, (_, e, _, _, _)
                  in found.cases.items()]
        for a, stop in inner:
            if body_start <= a < tail_start and stop > tail_start:
                ctx.allow_for = False
                return _span_shapes(instructions, ctx, soft_abort)
    converted = [(addr, stop) for addr, (stop, _) in found.flats.items()]

    converted += [(addr, stop) for addr, (_, _, stop) in found.conds.items()]
    converted += [(addr, head) for addr, (head, _, _) in found.ors.items()]
    for ins in instructions:
        target = ins.branch_target
        if target is None:
            continue
        for start, stop in converted:
            if start < target < stop \
                    and not start <= ins.addr < stop:
                return None
        for head, (body_start, tail_start, end, _, _, _, _) \
                in found.fors.items():
            # The loop's head and tail are compiler code: only the
            # loop's own edges (head and tail jumps, the back-jump
            # to the step) may land inside them.
            own = head <= ins.addr < body_start \
                or tail_start <= ins.addr < end
            if not own and (head < target < body_start
                            or tail_start < target < end):
                return None
        for start, (first_test, _end, _h, arms, _els) \
                in found.cases.items():
            # The selector and tests are compiler code like a
            # for head: only the chain's own edges may land
            # inside them.
            zones = [(start, first_test)] + [
                (t, b) for t, b, _e, _x, _l in arms]
            own = any(lo <= ins.addr < hi for lo, hi in zones)
            if not own and any(lo < target < hi
                               for lo, hi in zones):
                return None
    return found


def _emit_span(instructions: Sequence[Insn], shapes: _SpanShapes,
               ctx: _SpanCtx) -> Optional[Tuple[List[_Line], Dict[int, str]]]:
    """Identity-bearing lines for one converted span body.

    A label names only a target some emitted jump references:
    the jumps of converted shapes (condition skips, repeat
    exits) are consumed by their statements, so their targets
    stay undeclared unless surviving BASM still jumps there.
    Every line rides `stmt` so the surrounding wrapper emits
    it as a Pascal statement (the renderer owns its own
    `asm`/`end;` delimiters); the statement and instruction
    lines carry their byte counts, spans, and branch targets
    so the Error 124 statement metric meters them at the real
    rates (probes COSTASM/COSTDB) instead of the bare
    `1.5 + _STMT_EXTRA` floor a bare `_Line` would meter.
    """
    if (_enabled() and hasattr(_rust, "linked_span_structure")
            and type(instructions) in (tuple, list)
            and all(type(ins) is Insn for ins in instructions)
            and type(shapes) is _SpanShapes):
        structured = _rust.linked_span_structure(
            instructions, shapes, ctx.body_start, ctx.body_end)
        if structured is not None:
            operations, labels, live, dead = structured
            data_names = {off: ctx.prefix + name for off, (name, _) in ctx.variables.items()}
            span_starts = frozenset(ctx.spans)
            lines = []
            for line, indices in operations:
                if line is None:
                    lines.extend(_asm_block(
                        [instructions[index] for index in indices],
                        ctx.code_units, ctx.own_entries, ctx.system_seg, labels, span_starts,
                        own_para=ctx.paragraph, data_syms=ctx.data_syms, data_names=data_names))
                    continue
                text, span, defines, references, cont = line
                lines.append(_Line(
                    text, stmt=defines is None, plabel=defines is not None,
                    nbytes=0 if span is None else span[1] - span[0], span=span,
                    defs=() if defines is None else (defines,),
                    refs=() if references is None else (references,), cont=cont))
            return _finish_span_lines(lines, shapes, live, dead)
    return _emit_span_py(instructions, shapes, ctx)


def _emit_span_py(instructions, shapes, ctx):
    converted_starts = set(shapes.flats) | set(shapes.conds) | set(shapes.ors) \
        | set(shapes.gotos) | set(shapes.fors) | set(shapes.cases) \
        | {tail for _, tail, _, _, _, _, _ in shapes.fors.values()}
    pascal_labels: Dict[int, str] = {}
    for ins in instructions:
        target = ins.branch_target
        if target is None or ((ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")) or ins.id == X86_INS_LCALL) \
                or target not in converted_starts \
                or target in pascal_labels or shortenable_jump(ins):
            continue
        pascal_labels[target] = f"L{target:04X}"
    for _, (target, _, _) in shapes.gotos.items():
        # Consumed transfers name no label above; the goto
        # statement still needs its target declared.
        if target not in pascal_labels:
            pascal_labels[target] = f"L{target:04X}"
    by_addr = {ins.addr: pos for pos, ins in enumerate(instructions)}
    source_ids: List[_Line] = []
    asm_run: List[Insn] = []
    used: Set[int] = set()
    repeat_tops = {top: (test, stop)
                   for test, (top, stop, _)
                   in shapes.repeats.items()}
    # Loop-invariant render maps, hoisted: rebuilding them per
    # asm run dominated profiles (one 32K-entry dict build
    # per flush). Contents derive from ctx alone, which the
    # emitter never mutates.
    data_names = {off: ctx.prefix + name
                  for off, (name, _) in ctx.variables.items()}
    span_starts = frozenset(ctx.spans)

    def flush() -> None:
        if asm_run:
            for ins in asm_run:
                if ins.branch_target is not None \
                        and not ((ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")) or ins.id == X86_INS_LCALL) \
                        and ins.branch_target in pascal_labels:
                    used.add(ins.branch_target)
            source_ids.extend(_asm_block(asm_run, ctx.code_units,
                                            ctx.own_entries, ctx.system_seg,
                                            pascal_labels,
                                            span_starts,
                                            own_para=ctx.paragraph,
                                            data_syms=ctx.data_syms,
                                            data_names=data_names))
            asm_run.clear()

    def emit_range(lo: int, hi: int) -> bool:
        """Convert [lo, hi); False when the range splits a statement."""
        pos = by_addr.get(lo)
        while pos is not None and pos < len(instructions) \
                and instructions[pos].addr < hi:
            ins = instructions[pos]
            if ins.addr in pascal_labels \
                    and ins.addr not in converted_starts:
                # A goto statement's target that no shape starts:
                # the label still needs its definition here (the
                # goto's row committed the transfer, and the
                # statement part is legal as long as the label is
                # declared and defined in it).
                flush()
                source_ids.append(_Line(
                    f"  {pascal_labels[ins.addr]}:", plabel=True,
                    defs=(ins.addr,)))
            if ins.addr in repeat_tops:
                # A pure marker like the body's: the loop opens
                # here and the `until` closes it at the test;
                # the address's own shape (if any) emits below.
                # A range ending mid-loop cannot close it.
                if repeat_tops[ins.addr][1] > hi:
                    return False
                flush()
                source_ids.append(_Line("  repeat", stmt=True))
            if ins.addr in shapes.fors:
                body_start, tail_start, end, header, _, _, _ = \
                    shapes.fors[ins.addr]
                if end > hi:
                    return False
                flush()
                if ins.addr in pascal_labels:
                    source_ids.append(_Line(
                        f"  {pascal_labels[ins.addr]}:", plabel=True,
                        defs=(ins.addr,)))
                source_ids.append(_Line(
                    header, stmt=True, nbytes=body_start - ins.addr,
                    span=(ins.addr, body_start)))
                source_ids.append(_Line("  begin", stmt=True))
                if not emit_range(body_start, tail_start):
                    return False
                if tail_start in pascal_labels:
                    # A body jump to its own end (the tail) lands on
                    # the statement end: the label sits before `end`.
                    source_ids.append(_Line(
                        f"  {pascal_labels[tail_start]}:", plabel=True,
                        defs=(tail_start,)))
                source_ids.append(_Line(
                    "  end;", stmt=True, nbytes=end - tail_start,
                    span=(tail_start, end)))
                pos = by_addr.get(end, len(instructions))
                continue
            if ins.addr in shapes.cases:
                first_test, end, header, arms, else_addr = \
                    shapes.cases[ins.addr]
                if end > hi:
                    return False
                flush()
                if ins.addr in pascal_labels:
                    source_ids.append(_Line(
                        f"  {pascal_labels[ins.addr]}:", plabel=True,
                        defs=(ins.addr,)))
                source_ids.append(_Line(
                    header, stmt=True,
                    nbytes=first_test - ins.addr,
                    span=(ins.addr, first_test)))
                ok = True
                for n, (test_addr, body_addr, body_end,
                        exit_addr, label) in enumerate(arms):
                    source_ids.append(_Line(
                        f"  {label}: begin", stmt=True,
                        nbytes=body_addr - test_addr,
                        span=(test_addr, body_addr)))
                    if not emit_range(body_addr, body_end):
                        ok = False
                        break
                    if exit_addr is not None:
                        exit_end = arms[n + 1][0] \
                            if n + 1 < len(arms) else \
                            else_addr if else_addr is not None \
                            else end
                        source_ids.append(_Line(
                            "  end;", stmt=True,
                            nbytes=exit_end - exit_addr,
                            span=(exit_addr, exit_end)))
                    else:
                        source_ids.append(_Line("  end;",
                                                stmt=True))
                if ok and else_addr is not None:
                    source_ids.append(_Line("  else begin",
                                            stmt=True))
                    if not emit_range(else_addr, end):
                        ok = False
                    else:
                        source_ids.append(_Line("  end;",
                                                stmt=True))
                if not ok:
                    return False
                source_ids.append(_Line("  end;", stmt=True))
                pos = by_addr.get(end, len(instructions))
                continue
            if ins.addr in shapes.flats:
                stop, lines = shapes.flats[ins.addr]
                if stop > hi:
                    return False
                flush()
                if ins.addr in pascal_labels:
                    source_ids.append(_Line(
                        f"  {pascal_labels[ins.addr]}:", plabel=True,
                        defs=(ins.addr,)))
                source_ids.append(_Line(
                    lines[0], stmt=True, nbytes=stop - ins.addr,
                    span=(ins.addr, stop)))
                source_ids.extend(_Line(line, stmt=True, cont=True)
                                  for line in lines[1:])
                pos = by_addr.get(stop, len(instructions))
                continue
            if ins.addr in shapes.conds:
                target, statement, header_stop = shapes.conds[ins.addr]
                if target > hi:
                    return False
                flush()
                if ins.addr in pascal_labels:
                    source_ids.append(_Line(
                        f"  {pascal_labels[ins.addr]}:", plabel=True,
                        defs=(ins.addr,)))
                source_ids.append(_Line(
                    statement, stmt=True, nbytes=header_stop - ins.addr,
                    span=(ins.addr, header_stop)))
                source_ids.append(_Line("  begin", stmt=True))
                if ins.addr in shapes.elses:
                    else_start, join, tail_start = \
                        shapes.elses[ins.addr]
                    if target != join:
                        return False
                    if not emit_range(header_stop, tail_start):
                        return False
                    source_ids.append(_Line(
                        "  end else begin", stmt=True,
                        nbytes=else_start - tail_start,
                        span=(tail_start, else_start)))
                    if not emit_range(else_start, join):
                        return False
                    source_ids.append(_Line("  end;", stmt=True))
                else:
                    if not emit_range(header_stop, target):
                        return False
                    source_ids.append(_Line("  end;", stmt=True))
                pos = by_addr.get(target, len(instructions))
                continue
            if ins.addr in shapes.ors:
                head, target, header = shapes.ors[ins.addr]
                if target > hi:
                    return False
                flush()
                if ins.addr in pascal_labels:
                    source_ids.append(_Line(
                        f"  {pascal_labels[ins.addr]}:", plabel=True,
                        defs=(ins.addr,)))
                source_ids.append(_Line(
                    header[0], stmt=True, nbytes=head - ins.addr,
                    span=(ins.addr, head)))
                source_ids.extend(_Line(line, stmt=True, cont=True)
                                  for line in header[1:])
                source_ids.append(_Line("  begin", stmt=True))
                if not emit_range(head, target):
                    return False
                source_ids.append(_Line("  end;", stmt=True))
                pos = by_addr.get(target, len(instructions))
                continue
            if ins.addr in shapes.gotos:
                target, statement, end = shapes.gotos[ins.addr]
                if end > hi:
                    return False
                flush()
                if ins.addr in pascal_labels:
                    source_ids.append(_Line(
                        f"  {pascal_labels[ins.addr]}:", plabel=True,
                        defs=(ins.addr,)))
                source_ids.append(_Line(
                    statement, stmt=True, nbytes=end - ins.addr,
                    span=(ins.addr, end), refs=(target,)))
                if target < ctx.body_end:
                    used.add(target)
                pos = by_addr.get(end, len(instructions))
                continue
            if ins.addr in shapes.repeats:
                top, stop, statement = shapes.repeats[ins.addr]
                # A range starting mid-loop cannot open it.
                if top < lo or stop > hi:
                    return False
                flush()
                if ins.addr in pascal_labels:
                    source_ids.append(_Line(
                        f"  {pascal_labels[ins.addr]}:", plabel=True,
                        defs=(ins.addr,)))
                source_ids.append(_Line(
                    statement, stmt=True, nbytes=stop - ins.addr,
                    span=(ins.addr, stop)))
                pos = by_addr.get(stop, len(instructions))
                continue
            if pos in shapes.dropped:
                # A dropped row (the compiler's own value-string
                # copy prologue): TPC regenerates it from the
                # parameter declaration, so no asm line stands
                # for it.
                pos += 1
                continue
            asm_run.append(ins)
            pos += 1
        # The trailing run belongs to this range: a condition body
        # must close inside its own begin/end block.
        flush()
        return True

    if shapes.pool:
        # The run's dead pool statements open the body (see
        # _span_shapes): first use in run order.
        source_ids.extend(_Line(line, stmt=True) for line in shapes.pool)
    if not emit_range(ctx.body_start, ctx.body_end):
        return None
    flush()
    for addr in sorted(used):
        # A goto to the procedure epilogue (past every body
        # instruction) defines its label trailing, before
        # `end;` (probe WG: the label emits no bytes and the
        # goto's jmp lands on the epilogue byte-exact).
        if addr >= ctx.body_end and addr in pascal_labels:
            source_ids.append(_Line(f"  {pascal_labels[addr]}:",
                                    plabel=True, defs=(addr,)))
    live = {addr: name for addr, name in pascal_labels.items()
            if addr in used}
    dead_defs = {f"  {name}:" for addr, name in pascal_labels.items()
                 if addr not in used}
    return _finish_span_lines(source_ids, shapes, live, dead_defs)


def _finish_span_lines(source_ids, shapes, live, dead_defs):
    # Dead label definitions drop before peephole/fusion: they
    # filter after anyway, but chain-internal dead labels (a far
    # string-plus-long `and` whose inner test and body open on
    # branch targets) would veto the text
    # fusion that removes the nesting. Live labels stay and
    # still veto, preserving external gotos.
    source_ids = [line for line in source_ids
                  if line.text not in dead_defs]
    or_lines = {line for _, _, header in shapes.ors.values()
                for line in header}
    texts = [line.text for line in source_ids]
    if _enabled() and hasattr(_rust, "linked_line_rewrites"):
        from .reconstruct import _and_merged_id, _goto_merged_id

        for index, text, other, drop, parts in _rust.linked_line_rewrites(texts, or_lines):
            if other is None:
                source_ids[index].text = text
            elif parts:
                source_ids[index] = _and_merged_id(
                    text, source_ids[index], source_ids[other], tuple(parts))
            else:
                source_ids[index] = _goto_merged_id(text, source_ids[index], source_ids[other])
            for position in drop:
                del source_ids[position]
        return [line for line in source_ids if line.text not in dead_defs], live

    _goto_peephole(texts, or_lines, source_ids)
    _fuse_and_strings(texts, or_lines, source_ids)
    fused_texts: List[str] = []
    fused_ids: List[_Line] = []
    for text, line_id in zip(texts, source_ids):
        if fused_texts and not fused_texts[-1].lstrip().startswith("{") \
                and not text.lstrip().startswith("{"):
            merged = _then_begin_merged(fused_texts[-1], text)
            if merged is not None:
                fused_texts[-1] = merged
                fused_ids[-1].text = merged
                continue
        fused_texts.append(text)
        fused_ids.append(line_id)
    return [line for line in fused_ids
            if line.text not in dead_defs], live


def _table_layout_declares(layout: Tuple[int, int, str, Optional[int]]
                           ) -> bool:
    """Whether a carved table layout emits a declaration.

    Item 6 statement catalog. Mirrors the table branch of
    the declaration rule (see _global_record): sized
    strings need capacity + 1 == stride, words need
    stride 2, pointers stride 4; byte tables always
    declare. The pre-entry bridge (see
    scan_pre_entry_spans) names only declaring tables,
    so a row can never spell an undeclared global.
    """
    _, stride, elem, capacity = layout
    if elem == "string":
        return capacity is not None and capacity + 1 == stride
    if elem == "byte":
        return True
    if elem == "word":
        return stride == 2
    if elem == "pointer":
        return stride == 4
    return False


def _previous_span_end(start: int,
                       spans: Sequence[Tuple[int, int]]) -> int:
    """End offset of the span preceding the one starting at `start`."""
    previous = 0
    for span_start, span_end in spans:
        if span_start >= start:
            break
        previous = span_end
    return previous


_SCAN_SHARED: dict = {}


def _init_scan_shared(spec: dict) -> None:
    global _SCAN_SHARED
    _SCAN_SHARED = spec


def _scan_ctx_factory(span_variables, span_tables, run_records,
                      run_order):
    shared = _SCAN_SHARED

    def make_ctx(locals_map, frame_caps, b_start, b_end, b_slots):
        return _SpanCtx(
            helpers=shared["helpers"], variables=span_variables,
            prefix="", record_text=run_records, run_order=run_order,
            run_ranges=shared["run_ranges"],
            spans=shared["all_starts"],
            entries=shared["entry_maps"],
            own_entries=shared["entry_maps"],
            code_units=shared["code_units"],
            system_seg=shared["system_seg"],
            paragraph=shared["pseudo_para"],
            body_start=b_start, body_end=b_end,
            sigs=shared["sigs"], arrays=shared["arrays"],
            params=shared["param_map"], slots=b_slots,
            frame_locals=locals_map, frame_caps=frame_caps,
            far_arity=shared["far_arity"],
            far_funcs=shared["far_funcs"],
            string_caps=shared["string_caps"],
            table_layouts=span_tables,
            pointer_layouts=shared["pointer_layouts"],
            record_layouts=shared["record_layouts"],
            cross_bytes=shared["crossed_bytes"],
            cross_slots=shared["cross_slots"],
            cross_names=shared["cross_names"],
            cross_results=shared["cross_results"],
            local_tables=shared["local_tables"],
            rtl_safe=shared["rtl_safe"])

    return make_ctx


def _scan_span_job(job):
    """One pre-entry span conversion, worker-side.

    Mirrors the scan's whole-shell-then-raw order and
    returns a reduced outcome the parent folds into the
    span list in located order.
    """
    (start, full, instructions, body_start, body_end, slots,
     shell, recovered_slots, per_span) = job
    shared = _SCAN_SHARED
    make_ctx = _scan_ctx_factory(*per_span)
    helpers = shared["helpers"]
    all_starts = shared["all_starts"]
    callee_rets = shared["callee_rets"]
    code_units = shared["code_units"]
    pseudo_para = shared["pseudo_para"]
    cache_in = shared.get("span_cache")
    cache_out: Optional[Dict] = {} if cache_in is not None else None

    def cached():
        return tuple(cache_out.items()) if cache_out else ()
    if shell is not None:
        check_end, sub_end, epi_start, check_off, sub_sp, ret, _ = \
            shell
        kept = [i for i in full if sub_end <= i.addr < epi_start]
        frame = frame_of(kept)
        shell_slots = None
        if frame.params or ret:
            if recovered_slots is not None:
                shell_slots = recovered_slots
        else:
            shell_slots = ()
        if kept and shell_slots is not None:
            conv = convert_span(
                kept, shell_slots, sub_sp, kept[0].addr,
                kept[-1].end, helpers, all_starts, callee_rets,
                code_units, pseudo_para, make_ctx,
                cross_bytes=shared["crossed_bytes"],
                cache_in=cache_in, cache_out=cache_out,
                cache_key=(start, "shell"))
            if not isinstance(conv, str) \
                    and conv.funct in (None, "Word", "Boolean") \
                    and _chain_temps_land(conv.ctx, sub_sp):
                owned = tuple(conv.shapes.order)
                if conv.shapes.pool:
                    # The dead pool names the whole run in run
                    # order (all-or-nothing: see _run_pool_lines),
                    # so it owns what live statements did not
                    # name (DIGIWARR 0x133's two banner records).
                    owned = tuple(dict.fromkeys(
                        owned + tuple(per_span[3])))
                return (start, "shell", conv.source_ids,
                        sorted(conv.pascal_labels.items()),
                        conv.var_decls, conv.funct,
                        bool(frame.params), check_off is not None,
                        shell_slots, bool(conv.ctx.vrelax),
                        tuple(conv.ctx.vsink), owned, cached())
    if full and full[0].id == X86_INS_ENTER:
        # An `enter` head fuses frame and allocation: only
        # the whole-shell outcome above can regenerate it
        # (from the declared locals). The raw outcome below
        # would splice the converted body under the kept raw
        # enter bytes, and the begin wrapper's own frame
        # would double it.
        return start, "reject", "enter-needs-shell", cached()
    temps = frame_temp_bytes(slots)
    if temps is None:
        return start, "reject", "unit-scan-declined", cached()
    conv = convert_span(
        instructions, slots, temps, body_start, body_end, helpers,
        all_starts, callee_rets, code_units, pseudo_para, make_ctx,
        cross_bytes=shared["crossed_bytes"],
        cache_in=cache_in, cache_out=cache_out,
        cache_key=(start, "raw"))
    if isinstance(conv, str):
        return (start, "reject",
                "unit-scan-declined" if conv == "shapes"
                else "unit-" + conv, cached())
    shapes = conv.shapes
    if not (shapes.flats or shapes.conds or shapes.ors
            or shapes.repeats or shapes.gotos or shapes.fors
            or shapes.cases):
        return start, "reject", "no-native-shape", cached()
    return (start, "raw", conv.source_ids,
            sorted(conv.pascal_labels.items()),
            bool(conv.ctx.vrelax), tuple(conv.ctx.vsink),
            tuple(conv.shapes.order), cached())


def scan_pre_entry_spans(
        pre_entry: bytes, relocs: Set[int], helpers: dict,
        variables: Dict[int, Tuple[str, str]],
        arrays: Dict[int, Tuple[str, int]], system_seg: Optional[int],
        main_body: Sequence[Insn],
        code_units: Optional[Dict[int, Tuple[str, str]]] = None,
        unit_entries: Optional[Dict[int, Dict[int, str]]] = None,
        sigs: Optional[Dict[int, Dict[int, "Signature"]]] = None,
        protected_literals: Set[int] = frozenset(),
        recovered: Optional[Dict[int, Tuple[Tuple, int]]] = None,
        ifaces: Optional[Dict[Tuple[int, int], Tuple]] = None,
        string_caps: Optional[Dict[int, int]] = None,
        table_layouts: Optional[Dict[int, Tuple[int, int, str,
                                                   Optional[int]]]] = None,
        pointer_layouts: Optional[Dict[int, Dict[int, Tuple[str,
                                                             Optional[int]]]]] = None,
        record_layouts: Optional[Dict[int, Tuple[int, int, Tuple[Tuple[int, str, Optional[int]], ...]]]] = None,
        low_tables: Optional[Dict[int, Tuple[int, int]]] = None,
        low_unit: Optional[str] = None,
        rtl_safe: bool = True,
        span_cache: Optional[Dict] = None,
        ) -> PreEntryScan:
    """Run the unit statement backend over near pre-entry procedures.

    This is the deliberately narrow bridge between the two code-layout
    domains.  It does *not* pretend the pre-entry bytes are a linked unit:
    every candidate keeps its original near frame and epilogue in the main
    emitter.  The bridge supplies the unit scanner with only the facts it
    actually needs - frame spans, record runs, globals, and entry evidence -
    then returns source lines for an owning main-side wrapper to splice in.

    A direct ``call near`` into a framed span, whether from another pre-entry
    procedure or the main body, is the sole entry hint.  This is stronger
    than simply treating every prologue as public and keeps dead/embedded
    byte patterns out of the experiment.  Literal runs must tile exactly and
    cannot also be owned by main-body source, because TPC's pooled literals
    have one source owner.
    """
    # These live in reconstruct.py because the main's pre-entry classifier
    # owns the byte-domain facts.  The scanner and renderer themselves stay
    # here; importing lazily avoids the module cycle.
    from .reconstruct import _pre_entry_segments, _procedure_spans

    located = []
    for start, end in _procedure_spans(pre_entry):
        # A prologue pattern inside an already recovered span is code, not a
        # second top-level procedure.  This mirrors _span_pieces.
        if not located or start >= located[-1][1]:
            located.append((start, end))
    starts = {start for start, _ in located}

    def near_targets(instructions: Sequence[Insn]) -> Set[int]:
        return {ins.branch_target for ins in instructions
                if (ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")) and ins.raw[:1] == b"\xE8"
                and not ins.reloc and ins.branch_target in starts}

    span_insns: Dict[int, List[Insn]] = {}
    entries = set(near_targets(main_body))
    for start, end in located:
        full = disassemble(pre_entry[start:end], start, relocs)
        span_insns[start] = full
        entries.update(near_targets(full))
    # Parameterized (ret-N) spans recover through the shared
    # recognizer (see recover_pre_entry_params): a recovered
    # span flows through the same tiling, linkability and
    # shape path as a plain one, carrying its slots for the
    # splice header and the param-aware shapes. The driver
    # passes its own recovery (computed before piece cutting);
    # direct callers recompute here.
    if recovered is None:
        recovered = recover_pre_entry_params(
            pre_entry, relocs, helpers, variables, main_body)
    param_map = {s: slots for s, (slots, _) in recovered.items()}
    callee_rets = {s: sum(slot.size for slot in slots if not slot.is_result)
                   for s, slots in param_map.items()}

    segments, _, _ = _pre_entry_segments(pre_entry, relocs)
    records = [(start, bytes(text)) for kind, start, _, text in segments
               if kind == "string"]
    record_text = dict(records)
    run_ranges: List[Tuple[int, int]] = []
    previous = 0
    for start, end in located:
        run_ranges.append((previous, start))
        previous = end

    # The fake paragraph exists only so the existing scanner can identify
    # observed same-segment entries.  It is not exposed to BASM or the
    # linker: direct near calls remain in the raw runs unless a future
    # near-call source lowering proves their encoding.
    pseudo_para = -1
    entry_maps = dict(unit_entries or {})
    entry_maps[pseudo_para] = {start: f"P{start:04X}"
                               for start in sorted(entries)}
    all_starts = tuple(start for start, _ in located)
    far_funcs = {key: name for key, entry in (ifaces or {}).items()
                 if entry[2] == "Word" and entry[3] == 1
                 for name in [(unit_entries or {}).get(key[0], {})
                              .get(key[1])] if name}
    far_arity = {key: entry[3] for key, entry in (ifaces or {}).items()
                 if not any(slot.is_var or slot.size > 2
                            for slot in entry[4]
                            if not slot.is_link and not slot.is_result)}
    # Cross-unit callees: the main's uses clause names every
    # decoded unit, so a span's true far call can render through
    # the callee's recovered slots exactly like a physical unit's
    # (see reconstruct_linked_unit's cross maps).
    cross_slots: Dict[Tuple[int, int], Tuple] = {}
    cross_names: Dict[Tuple[int, int], str] = {}
    cross_results: Dict[Tuple[int, int], str] = {}
    crossed_bytes: Dict[int, int] = {}
    for (seg, off), rec in sorted((ifaces or {}).items()):
        if seg == pseudo_para or seg not in (code_units or {}) \
                or off not in (unit_entries or {}).get(seg, {}):
            continue
        _, _, cross_result, argwords, callee_slots = rec
        if any(getattr(s, "is_link", False)
               or getattr(s, "is_result", False)
               for s in callee_slots):
            continue
        key = (seg, off)
        cross_slots[key] = tuple(callee_slots)
        crossed_bytes[(seg << 16) | off] = argwords * 2
        cross_names[key] = (f"{(code_units or {})[seg][0]}."
                            + (unit_entries or {}).get(seg, {}).get(
                                off, f"P{off:04X}"))
        if cross_result is not None:
            cross_results[key] = cross_result
    # Near shells (see _split_span_shell): the check pair drops
    # only on a unanimous helper, as in the units.
    shells = {start: _split_span_shell(span_insns[start], start, end,
                                       system_seg, near=True)
              for start, end in located}
    check_offs = {shell[3] for shell in shells.values()
                  if shell is not None and shell[3] is not None}
    shell_check = next(iter(check_offs)) if len(check_offs) == 1 else None
    out: List[PreEntrySpan] = []
    pendings: List[tuple] = []
    jobs: List[tuple] = []
    rejected: List[Tuple[int, str]] = []
    previous = 0
    for start, end in located:
        run_start = previous
        full = span_insns[start]
        if start not in entries:
            rejected.append((start, "no-entry-hint"))
            previous = end
            continue
        # A plain near frame ends `5D C3`; a recovered
        # parameterized span ends `5D C2 imm16` (its declared
        # parameters regenerate the callee-cleaned epilogue).
        # {$G+} spellings pair either head (`enter N,0` or
        # the push pair) with a `C9` leave tail instead
        # (probes/py/gplusregen_probe.py GPA/GPB).
        # Anything else declines as before.
        head_len = 1 if full and full[0].id == X86_INS_ENTER \
            and len(full[0].raw) == 4 else 2
        framed = len(full) >= 4 and (
            (head_len == 1 and full[0].raw[3] == 0)
            or (head_len == 2 and full[0].raw == b"\x55"
                and full[1].raw == b"\x89\xE5")) \
            and full[-2].raw in (b"\x5D", b"\xC9")
        slots: Tuple = ()
        if framed and full[-1].raw[:1] == b"\xC2" \
                and len(full[-1].raw) == 3 \
                and start in recovered:
            slots = recovered[start][0]
        elif not (framed and full[-1].raw == b"\xC3"):
            rejected.append((start, "not-plain-near-frame"))
            previous = end
            continue
        cursor = previous
        run: List[int] = []
        tiled = True
        for offset, text in records:
            if not previous <= offset < start:
                continue
            if offset != cursor:
                tiled = False
                break
            run.append(offset)
            cursor += len(text) + 1
        previous = end
        if not tiled or cursor != start:
            rejected.append((start, "literal-run-not-tiled"))
            continue
        # A protected run (main-side dead poolers own its
        # records) still runs: the poolers are droppable
        # scaffolding, and a whole-shell outcome whose live
        # statements cover the run re-pools them natively
        # (probes/py/streqdeclits_probe.py).
        # Anything else rejects below, as before.
        owned = any(offset in protected_literals for offset in run)
        instructions = full[head_len:-2]
        body_start = instructions[0].addr if instructions \
            else full[head_len - 1].end
        body_end = full[-2].addr
        # A sized frame (`mov ax, N`, an optional check call,
        # then `sub sp, N`) keeps its prologue middle and
        # epilogue explicit under `$S-` (see PreEntrySpan):
        # only the raw frame and final pop drop at the
        # splice. Positive `[bp+N]` accesses would read the
        # wrapper's return address (no caller pushes them),
        # so such spans never splice. An `enter` head has no
        # explicit middle to keep (the shell path drops it
        # whole), so it never counts as sized here.
        sized = False
        if head_len == 2 and len(full) >= 5 \
                and full[2].raw[:1] == b"\xB8" \
                and len(full[2].raw) == 3:
            rest = full[3:]
            if rest and rest[0].id == X86_INS_LCALL:
                rest = rest[1:]
            if rest and ((rest[0].raw[:1] == b"\x83"
                          and rest[0].raw[1:2] == b"\xEC"
                          and len(rest[0].raw) == 3)
                         or (rest[0].raw[:1] == b"\x81"
                             and rest[0].raw[1:2] == b"\xEC"
                             and len(rest[0].raw) == 4)):
                sized = True
        params = any(((_bp_offset(ins.op_str) or 0) > 0)
                   for ins in full)
        # Same link-safety guards as reconstruct_linked_unit: a
        # relocated data word or a far transfer the emission cannot
        # name (target segment not bundled, or not an observed entry
        # of this segment) must stay raw - basm only *annotates* such
        # transfers as "not assemblable as-is", which would not
        # regenerate the original bytes.
        linkable = True
        for ins in instructions:
            if ins.reloc and ins.far_call is None:
                linkable = False
                break
            if ins.far_call is not None:
                target_segment, target_offset = ins.far_call
                if target_segment not in (code_units or {}):
                    linkable = False
                    break
                if target_segment == pseudo_para \
                        and target_offset not in entries:
                    linkable = False
                    break
        if not linkable:
            rejected.append((start, "far-target-unnamed"))
            previous = end
            continue
        run_records = {offset: record_text[offset] for offset in run}

        span_variables = variables
        span_tables = table_layouts or {}
        if table_layouts:
            # Bundle-carved tables the main block does not
            # own: the declaration lives in a unit
            # interface, reached bare through the main uses
            # clause (like any other unit-hosted global).
            # Only declaring layouts lend a name (see
            # _table_layout_declares); anything else stays
            # out so no row spells an undeclared global. A
            # base the low tables also claim keeps its K
            # view instead: the K declaration is linked and
            # byte-verified, while no G declaration can
            # exist below the var block (OTCHLAN base 0 is
            # both the str_eq TABLE and TPDLOW's K0002 head;
            # the K view spells both).
            declared = {base: (f"G{base:04X}", "table")
                        for base, layout in table_layouts.items()
                        if base not in variables
                        and base not in (low_tables or {})
                        and _table_layout_declares(layout)}
            if declared:
                span_variables = dict(span_variables)
                span_variables.update(declared)
        if low_tables:
            # Linked typed constants below the var block (see
            # sweep_absolute_tables): the shared unit declares
            # them as K views, and the main names them through
            # TPDLOW exactly like a demoted guest does.
            span_variables = dict(span_variables)
            span_tables = {base: layout
                           for base, layout in span_tables.items()
                           if base not in low_tables}
            for low_base, low_layout in low_tables.items():
                low_name = f"K{low_base:04X}" if low_unit is None \
                    else f"{low_unit}.Low.K{low_base + low_layout[1]:04X}"
                span_variables.setdefault(low_base, (low_name, "table"))
                span_tables.setdefault(
                    low_base, (low_layout[0], low_layout[1],
                               "string", low_layout[1] - 1))

        shell = shells.get(start)
        if shell is not None and not (shell[3] is None
                                      or shell[3] == shell_check):
            shell = None
        jobs.append((start, full, instructions, body_start,
                     body_end, slots, shell,
                     recovered[start][0] if start in recovered
                     else None,
                     (span_variables, span_tables, run_records,
                      tuple(run))))
        pendings.append((start, end, run_start, tuple(run), sized,
                         params, slots, owned))
    shared = dict(
        helpers=helpers, run_ranges=tuple(run_ranges),
        all_starts=all_starts, entry_maps=entry_maps,
        code_units=code_units or {}, system_seg=system_seg,
        pseudo_para=pseudo_para, sigs=sigs or {}, arrays=arrays,
        param_map=param_map, far_arity=far_arity,
        far_funcs=far_funcs, string_caps=string_caps or {},
        pointer_layouts=pointer_layouts or {},
        record_layouts=record_layouts or {},
        crossed_bytes=crossed_bytes, cross_slots=cross_slots,
        cross_names=cross_names, cross_results=cross_results,
        local_tables=frozenset(low_tables or ()),
        callee_rets=callee_rets, rtl_safe=rtl_safe,
        span_cache=span_cache)
    _init_scan_shared(shared)
    outcomes = {outcome[0]: outcome for outcome in run_jobs(
        _scan_span_job, jobs, initializer=_init_scan_shared,
        initargs=(shared,))}
    if span_cache is not None:
        for outcome in outcomes.values():
            span_cache.update(dict(outcome[-1]))
    for start, end, run_start, run, sized, params, slots, owned \
            in pendings:
        outcome = outcomes[start]
        if outcome[1] == "reject":
            rejected.append((start, outcome[2]))
        elif owned and (outcome[1] != "shell"
                        or not set(run) <= set(outcome[-2])):
            rejected.append((start, "literal-run-owned-elsewhere"))
        elif outcome[1] == "shell":
            (_, _, lines, labels, var_decls, funct, has_params,
             needs, shell_slots, vrelax, votes, _, _) = outcome
            out.append(PreEntrySpan(
                start, end, run_start, run, tuple(lines),
                tuple(labels), False, has_params, shell_slots,
                (needs, param_decl_text(shell_slots),
                 tuple(var_decls), funct), vrelax,
                votes=votes))
        else:
            _, _, lines, labels, vrelax, votes, _, _ = outcome
            out.append(PreEntrySpan(start, end, run_start, run,
                                     tuple(lines), tuple(labels),
                                     sized, params, slots,
                                     needs_vrelax=vrelax,
                                     votes=votes))
    return PreEntryScan(tuple(sorted(entries)), tuple(out), tuple(rejected))


def code_val_evidence(code: Sequence["Insn"],
                      helpers: Dict[int, HelperShape]
                      ) -> Dict[int, str]:
    """Word evidence from Val argument addresses.

    The Val core stores the error position through its code
    pointer and the compiler stores the returned value, so a
    data-segment argument in either role is a word variable even
    when the surrounding stream never loads or stores it directly.
    Both the units' and the main program's variable evidence use
    this sweep to carve such cells out of filler gaps (see
    unit_var_evidence and reconstruct_bundle).
    """
    out: Dict[int, str] = {}
    for pos in range(len(code)):
        try:
            hit = val_call(code, pos, helpers)
        except Exception:
            hit = None
        if hit is None:
            continue
        value, dest, _src, _length = hit
        if dest[0] == "global":
            out.setdefault(dest[1], "word")
        if value[0] == "word":
            out.setdefault(value[1], "word")
    return out


def unit_var_evidence(data: bytes, paragraph: int
                      ) -> Optional[Dict[int, str]]:
    """Word/integer/pointer variable evidence from one unit's spans.

    Walks every located span with the statement recognizers; each
    referenced data offset reports its strongest evidenced kind:
    `integer` (airtight signedness) wins over the generic `word`
    evidence of stores, copies and Random arguments, and the
    refinement carves a generic note as an Integer cell unless a
    separately computed airtight unsigned set (see
    _unsigned_word_refs) forces Word. String/text/file shapes are
    not evidence (their sizes live in the var model already), and
    computed longs have no rendering. A far-pointer `les`
    load evidences Pointer (field layouts ride a separate
    sweep - see sweep_pointer_fields). None when any span fails
    to decode cleanly - the emitter rejects such units too, so
    the evidence never outruns it.
    """
    from .reconstruct import analyse

    mz = parse_mz(data)
    analysis = analyse_unit(data, paragraph)
    art, _, system_seg, _, _ = analyse(data)
    if art.version != "7.0" or system_seg is None:
        return None
    bounds = dict(mz.relocation_segment_ranges())
    if system_seg not in bounds:
        return None
    helpers = shape_offsets(mz.image[system_seg * 16:bounds[system_seg] * 16])
    relocs: Set[int] = {offset for seg, offset in mz.relocs
                        if seg == paragraph}
    base = paragraph * 16
    segment = mz.image[base:base + analysis.size]
    evidence: Dict[int, str] = {}

    def note(offset: int, kind: str) -> None:
        # Airtight signedness wins outright; the generic word
        # note only fills gaps.
        if kind == "integer" or offset not in evidence:
            evidence[offset] = kind

    for start, end in analysis.spans:
        body_start, body_end = start + 3, end - 2
        body = disassemble(segment[body_start:body_end], body_start,
                           {o for o in relocs
                            if body_start <= o < body_end})
        if not body or body[0].addr != body_start \
                or body[-1].end != body_end:
            return None
        if any(left.end != right.addr
               for left, right in zip(body, body[1:])):
            return None
        # Crt variable arguments are deliberately not evidence (they
        # need entry maps): one on an unmodeled offset fails its span
        # at emission instead, which is the safe direction.
        pos = 0
        while pos < len(body):
            hit = write_stmt(body, pos, helpers)
            if hit is not None:
                for group in hit[1]:
                    if group[0] == "long":
                        note(group[1], "integer")
                pos += 1
                continue
            hit = random_call(body, pos, helpers)
            if hit is not None:
                # A byte store evidences nothing new (this walk
                # reports word/integer kinds only); the limit, when
                # variable, evidences independently of the store.
                # Widths are signature properties, so every callee
                # evidences alike (probe SIGRAND).
                var_off, limit, is_var, addend, callee, byte_length = hit
                total, sub = 0, pos
                while total < byte_length:
                    total += len(body[sub].raw)
                    sub += 1
                if body[sub - 1].raw[:1] == b"\xa3":
                    note(var_off, "word")
                if is_var:
                    note(limit, "word")
                pos += 1
                continue
            hit = word_const_assign(body[pos])
            if hit is not None:
                note(hit[0], "word")
                pos += 1
                continue
            hit = word_copy(body, pos)
            if hit is not None:
                note(hit[0], "word")
                note(hit[1], "word")
                pos += 1
                continue
            hit = word_arith_assign(body, pos)
            if hit is not None:
                # A computed word store evidences its cells
                # like a copy (probes ARTOP/ARTOP2 in
                # probes/py/artop_probe.py): dst, src and a
                # variable addend are word variables even when
                # no other shape touches them (OTCHLAN 586Eh
                # is read only through `G := G -/+ 1` and a
                # Str widening, so no narrower note reaches
                # it).
                note(hit[0], "word")
                note(hit[1], "word")
                if not hit[4]:
                    note(hit[3], "word")
                pos += 1
                continue
            # A far-pointer load evidences Pointer for its
            # data offset (probes M1/M2 in
            # probes/py/les2_probe.py: typed-pointer access
            # loads `les di, [P]`): only absolute loads
            # evidence (an indexed `les di, [di+D]` names an
            # array base, whose modeling is future work).
            got = les_ptr_load(body, pos)
            if got is not None and not got[2]:
                note(got[0], "pointer")
                pos += 1
                continue
            # A signed jump on a compare evidences Integer for its
            # operands (TPC uses unsigned jumps for Word - probes
            # COND1/COND2): the binary proves signedness where
            # stores only suggest word, in either direction like
            # the main map's _integer_refs. Kind-free (je/jne)
            # jumps evidence nothing here; airtight unsigned use is
            # computed separately (see _unsigned_word_refs) and
            # reaches the refinement as its word_cells set.
            if pos + 1 < len(body):
                cmp, jump = body[pos], body[pos + 1]
                if jump.branch_target is not None \
                        and not cmp.reloc and not jump.reloc \
                        and cmp.id == X86_INS_CMP \
                        and cmp.raw[:2] in (b"\x83\x3e", b"\x81\x3e") \
                        and (len(cmp.raw), cmp.raw[:2]) in (
                            (5, b"\x83\x3e"), (6, b"\x81\x3e")) \
                        and ((jump.id == X86_INS_JL and not _has_pfx(jump.raw, b"\xf2")) or (jump.id == X86_INS_JGE and not _has_pfx(jump.raw, b"\xf2")) or (jump.id == X86_INS_JLE and not _has_pfx(jump.raw, b"\xf2")) or (jump.id == X86_INS_JG and not _has_pfx(jump.raw, b"\xf2"))) \
                        and len(jump.raw) == 2:
                    note(int.from_bytes(cmp.raw[2:4], "little"),
                         "integer")
            pos += 1
        # Byte-width data references evidence a one-byte cell: a
        # guest that stores a byte into the shared record names
        # the cell, so the host declares it (the carve splits the
        # filler gap) instead of the access staying numeric. The
        # note comes last: a word or integer kind at the same
        # offset wins, so a byte access to the low half of a word
        # cell never contests the wider cell.
        from .reconstruct import _collect_ds_refs
        _words, byte_refs, _sites = _collect_ds_refs(body)
        for offset in sorted(byte_refs):
            note(offset, "byte")
        for offset, kind in code_val_evidence(body, helpers).items():
            note(offset, kind)
    return evidence


def unit_data_refs(data: bytes, paragraph: int
                   ) -> Optional[Set[int]]:
    """Bare ds-referenced data offsets from one unit's spans.

    Same evidence stream as unit_var_evidence (every located span
    disassembles cleanly) but the result is the reference set, not
    kinds: the var-carve partition uses it to pick each data cell's
    home unit (see reconstruct_bundle). Push sites count as well -
    a `mov di, imm / push ds / push di` triad names a Text or
    string cell exactly where the model took it from.
    """
    from .reconstruct import analyse, _collect_ds_refs

    mz = parse_mz(data)
    analysis = analyse_unit(data, paragraph)
    art, _, system_seg, _, _ = analyse(data)
    if art.version != "7.0" or system_seg is None:
        return None
    bounds = dict(mz.relocation_segment_ranges())
    if system_seg not in bounds:
        return None
    relocs: Set[int] = {offset for seg, offset in mz.relocs
                        if seg == paragraph}
    base = paragraph * 16
    segment = mz.image[base:base + analysis.size]
    insns: List[Insn] = []
    for start, end in analysis.spans:
        body_start, body_end = start + 3, end - 2
        if body_start >= body_end:
            # A degenerate span (frame plus epilogue with no
            # middle, like a 5-byte init tail) carries no
            # references; only a decodable middle can fail.
            continue
        body = disassemble(segment[body_start:body_end], body_start,
                           {o for o in relocs
                            if body_start <= o < body_end})
        if not body or body[0].addr != body_start \
                or body[-1].end != body_end:
            return None
        if any(left.end != right.addr
               for left, right in zip(body, body[1:])):
            return None
        insns.extend(body)
    word_refs, byte_refs, sites = _collect_ds_refs(insns)
    return word_refs | byte_refs | {off for off, _ in sites}


def sweep_pointer_fields(
        data: bytes, paragraphs: Sequence[int],
        main_insns: Sequence["Insn"]
        ) -> Dict[int, Dict[int, Tuple[str, Optional[int]]]]:
    """Pointer-field layouts evidenced by through-pointer access.

    Item 6 statement catalog. Sweeps unit spans plus the main
    body with the pointer recognizers (probes M/N/Q in
    probes/py/les2_probe.py, probes/py/les3_probe.py,
    probes/py/q1_dump.py, probes/py/nfull_dump.py): an
    Insert-assign destination evidences a string field with
    its maxlen capacity, an Insert-assign whole-pointee
    source evidences an uncapable string field, and an
    `es:` byte store evidences a byte field. A string field
    with unknown capacity upgrades when a capable access
    agrees; any other disagreement (two capacities, string
    versus byte) drops the whole pointer - the rows decline
    on it instead of guessing a type.
    """
    from .reconstruct import analyse

    mz = parse_mz(data)
    art, _, system_seg, _, _ = analyse(data)
    if art.version != "7.0" or system_seg is None:
        return {}
    bounds = dict(mz.relocation_segment_ranges())
    if system_seg not in bounds:
        return {}
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    relocs: Dict[int, Set[int]] = {}
    bodies: List[Sequence["Insn"]] = [main_insns]
    for paragraph in paragraphs:
        analysis = analyse_unit(data, paragraph)
        base = paragraph * 16
        segment = mz.image[base:base + analysis.size]
        prel = {o for seg, o in mz.relocs if seg == paragraph}
        for start, end in analysis.spans:
            bodies.append(disassemble(
                segment[start:end], start,
                {o for o in prel if start <= o < end}))
    layouts: Dict[int, Dict[int, Tuple[str, Optional[int]]]] = {}
    bad: Set[int] = set()

    def note(ptr: int, field: int,
             entry: Tuple[str, Optional[int]]) -> None:
        if ptr in bad:
            return
        fields = layouts.setdefault(ptr, {})
        if field not in fields:
            fields[field] = entry
            return
        old = fields[field]
        if old == entry:
            return
        if old[0] == "string" and entry[0] == "string" \
                and (old[1] is None or entry[1] is None):
            fields[field] = ("string",
                             old[1] if entry[1] is None else entry[1])
            return
        bad.add(ptr)
        layouts.pop(ptr, None)

    for body in bodies:
        pos = 0
        while pos < len(body):
            try:
                assign = ptr_str_assign(body, pos, helpers)
            except Exception:
                assign = None
            if assign is not None:
                ptr, field, _, maxlen, _ = assign
                load = les_ptr_load(body, pos + 3)
                if load is not None and not load[2]:
                    note(ptr, field, ("string", maxlen))
                pos += 1
                continue
            try:
                source = ptr_str_source(body, pos, helpers)
            except Exception:
                source = None
            if source is not None:
                ptr, _, _, _ = source
                load = les_ptr_load(body, pos)
                if load is not None and not load[2]:
                    note(ptr, 0, ("string", None))
                pos += 1
                continue
            try:
                store = ptr_byte_store(body, pos)
            except Exception:
                store = None
            if store is not None:
                ptr, field, disp, _, _ = store
                load = les_ptr_load(body, pos)
                if load is not None and not load[2]:
                    note(ptr, field + disp, ("byte", None))
                pos += 1
                continue
            pos += 1
    return layouts


def _unit_span_bodies(data: bytes, paragraph: int
                      ) -> List[Tuple[int, int, List["Insn"]]]:
    """(start, end, full disassembly) per located span."""
    mz = parse_mz(data)
    analysis = analyse_unit(data, paragraph)
    base = paragraph * 16
    segment = mz.image[base:base + analysis.size]
    relocs = {off for seg, off in mz.relocs if seg == paragraph}
    return [(start, end, disassemble(segment[start:end], start,
                                     {o for o in relocs
                                      if start <= o < end}))
            for start, end in analysis.spans]


def pointer_type_decl(offset: int,
                      fields: Dict[int, Tuple[str, Optional[int]]]
                      ) -> Optional[Tuple[str, List[str]]]:
    """(pointee type name, type-section lines) for one pointer layout.

    Item 6 statement catalog. A sole whole-pointee string
    field declares `T.... = string[N]` (probe Q1 in
    probes/py/q1_dump.py names its capacity type the same
    way); anything else declares a packed record tiling
    [0, extent) with string/byte fields at their evidenced
    offsets and Byte fillers between (probes N1/N2/N3 in
    probes/py/les3_probe.py: `string[28]` at 9 plus
    `string[8]` at 0 tile 38 bytes exactly). A field without
    capacity, an overlap, or an empty layout declines - the
    rows decline on the pointer instead of guessing a type.
    """
    if not fields:
        return None
    for kind, capacity in fields.values():
        if kind == "string" and capacity is None:
            return None
        if kind not in ("string", "byte"):
            return None
    if set(fields) == {0} and fields[0][0] == "string":
        capacity = fields[0][1]
        assert capacity is not None
        return f"T{offset:04X}", [f"  T{offset:04X} = string[{capacity}];"]
    sized: List[Tuple[int, int, str]] = []
    for field, (kind, capacity) in fields.items():
        if kind == "string":
            assert capacity is not None
            sized.append((field, capacity + 1,
                          f"F{field:04X}: string[{capacity}];"))
        else:
            sized.append((field, 1, f"F{field:04X}: Byte;"))
    sized.sort()
    extent = 0
    for field, size, _ in sized:
        extent = max(extent, field + size)
    lines = [f"  T{offset:04X} = record"]
    cursor = 0
    for field, size, decl in sized:
        if field < cursor:
            return None
        if field > cursor:
            gap = field - cursor
            if gap == 1:
                lines.append(f"    F{cursor:04X}: Byte;")
            else:
                lines.append(f"    F{cursor:04X}: "
                             f"array[0..{gap - 1}] of Byte;")
        lines.append(f"    {decl}")
        cursor = field + size
    lines.append("  end;")
    return f"T{offset:04X}", lines


def record_type_decl(
        offset: int,
        fields: Tuple[Tuple[int, str, Optional[int]], ...]
        ) -> Optional[Tuple[str, List[str]]]:
    """(record type name, type-section lines) for one record layout.

    Item 6 statement catalog. A sweep-exact field tiling
    (see sweep_record_tables) declares `T.... = record`
    with `F....` fields at their offsets (word/integer/
    byte/pointer/string spellings, string capacities
    exact); anything else declines - the rows decline on
    the table instead of guessing a layout.
    """
    if not fields:
        return None
    lines = [f"  T{offset:04X} = record"]
    cursor = 0
    for off, kind, capacity in fields:
        if off != cursor:
            return None
        if kind == "byte":
            text, size = "Byte", 1
        elif kind == "word":
            text, size = "Word", 2
        elif kind == "integer":
            text, size = "Integer", 2
        elif kind == "pointer":
            text, size = "Pointer", 4
        elif kind == "string" and capacity is not None:
            text, size = f"string[{capacity}]", capacity + 1
        else:
            return None
        lines.append(f"    F{off:04X}: {text};")
        cursor += size
    lines.append("  end;")
    return f"T{offset:04X}", lines



def sweep_string_capacities(
        data: bytes, paragraphs: Sequence[int],
        main_insns: Sequence["Insn"],
        main_pre: bytes = b"",
        main_relocs: FrozenSet[int] = frozenset()
        ) -> Dict[int, int]:
    """String capacities evidenced by bounded-copy destinations.

    Item 6 statement catalog. Sweeps unit spans plus the main
    body and its pre-entry procedure spans for Insert-assign
    shapes with a near `mov di`
    destination (probes ASGSTR/MIXU in
    probes/py/strassign_probe.py), assign tails and Str
    dests (see str_expr_tail, str_num_call - TPC selects the
    helper from the destination's type, so any source kind
    evidences the same capacity), and ReadLn shapes with
    one (probes RD/RD1 in probes/py/read_probe.py): the copy's maxlen is the
    destination's declared capacity (0xFF for open strings),
    compiler-airtight like any evidence kind. Two capacities
    for one offset, or a static data reference inside the
    capacity's extent, drops the offset - the rows decline on
    it instead of guessing a size.
    """
    from .reconstruct import analyse, _collect_ds_refs

    mz = parse_mz(data)
    art, _, system_seg, _, _ = analyse(data)
    if art.version != "7.0" or system_seg is None:
        return {}
    bounds = dict(mz.relocation_segment_ranges())
    if system_seg not in bounds:
        return {}
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    import re as _re
    memref = _re.compile(
        r"(byte|word|dword) ptr \[(0x[0-9a-f]+)\]")
    bodies: List[Sequence["Insn"]] = [main_insns]
    if main_pre:
        from .reconstruct import _procedure_spans
        for start, end in _procedure_spans(main_pre):
            bodies.append(disassemble(
                main_pre[start:end], start,
                {o for o in main_relocs if start <= o < end}))
    for paragraph in paragraphs:
        analysis = analyse_unit(data, paragraph)
        base = paragraph * 16
        segment = mz.image[base:base + analysis.size]
        prel = {o for seg, o in mz.relocs if seg == paragraph}
        for start, end in analysis.spans:
            bodies.append(disassemble(
                segment[start:end], start,
                {o for o in prel if start <= o < end}))
    caps: Dict[int, int] = {}
    bad: Set[int] = set()
    static: Set[int] = set()

    def note(off: int, capacity: int) -> None:
        if off in bad:
            return
        if off not in caps:
            caps[off] = capacity
            return
        if caps[off] != capacity:
            bad.add(off)
            caps.pop(off, None)

    for body in bodies:
        for pos, ins in enumerate(body):
            for match in memref.finditer(ins.text):
                # A byte access strictly inside a string's
                # characters is an element read (S[1] sits at
                # base+1), not evidence of a different object;
                # only wider accesses conflict.
                if match.group(1) != "byte":
                    static.add(int(match.group(2), 16))
            try:
                assign = str_const_assign(body, pos, helpers)
            except Exception:
                assign = None
            if assign is not None:
                var_off, _, maxlen, _ = assign
                note(var_off, maxlen)
                continue
            # Any bounded-copy destination's maxlen is its
            # declared capacity whatever the source kind
            # (mirrors sweep_frame_caps, which does the same
            # for lea dests): two-arm pairs, tails, and Str
            # dests. Only near (mov) dests name data offsets.
            try:
                pair = lea_str_assign(body, pos, helpers)
            except Exception:
                pair = None
            if pair is not None:
                _, _, dst_kind, dst, maxlen, _ = pair
                if dst_kind == "mov":
                    note(dst, maxlen)
                continue
            try:
                tail = str_expr_tail(body, pos, helpers)
            except Exception:
                tail = None
            if tail is not None:
                dst_kind, dst, maxlen, _ = tail
                if dst_kind == "mov":
                    note(dst, maxlen)
                continue
            try:
                called = str_num_call(body, pos, helpers)
            except Exception:
                called = None
            if called is not None:
                _, (dest_kind, dest_val), maxlen, _ = called
                if dest_kind == "mov":
                    note(dest_val, maxlen)
                continue
            try:
                read = readln_call(body, pos, helpers)
            except Exception:
                read = None
            if read is not None:
                _, str_off, maxlen, _ = read
                note(str_off, maxlen)
    for off, capacity in list(caps.items()):
        size = 256 if capacity == 0xFF else capacity + 1
        # A reference strictly inside the extent evidences a
        # different object overlaid (an access at the base
        # itself is the length byte - `S := ''` zeroes it
        # through a byte store, probe SEMP - so only the
        # interior conflicts).
        if any(off < ref < off + size for ref in static):
            bad.add(off)
            caps.pop(off, None)
    for off in bad:
        caps.pop(off, None)
    return caps


def _carve_string_cells(
        items: Sequence[Tuple[str, int, int]],
        caps: Dict[int, int]
        ) -> List[Tuple[str, int, int]]:
    """Carve capacity-evidenced strings, leniently.

    Item 6 statement catalog. A bounded-copy destination's
    maxlen is its declared capacity (compiler-airtight -
    TPC selects the helper from the destination's type), so
    it wins over filler and heuristic byte runs alike; only
    a static reference strictly inside the extent evidences
    a different object and already declined the capacity in
    the sweep. Deterministic in (items, caps): every decoded
    unit carves the same cells. Carves leniently like
    _carve_pointer_cells - uncarvable capacities stay
    whatever they were, and their rows stay dormant.
    """
    carved: List[Tuple[str, int, int]] = []
    for kind, off, size in items:
        if kind == "string":
            # An open string's evidenced capacity can be
            # smaller: `S := 'literal'` and bounded copies
            # pass the declared size, so the cell shrinks and
            # a filler keeps the following offsets exact.
            # Only a cap at the cell's own base shrinks it; a
            # cap inside the characters would be an overlay.
            capacity = caps.get(off)
            if size == 256 and capacity is not None \
                    and capacity != 0xFF:
                extent = capacity + 1
                carved.append(("string", off, extent))
                if extent < size:
                    carved.append(("filler", off + extent,
                                   size - extent))
                continue
            carved.append((kind, off, size))
            continue
        if kind not in ("filler", "bytes"):
            carved.append((kind, off, size))
            continue
        cuts = sorted(
            o for o in caps
            if off <= o < off + size and not o % 2)
        size_of = lambda o: 256 if caps[o] == 0xFF else caps[o] + 1
        if not cuts or any(o + size_of(o) > off + size for o in cuts) \
                or any(b < a + size_of(a)
                       for a, b in zip(cuts, cuts[1:])):
            carved.append((kind, off, size))
            continue
        cursor = off
        for target in cuts:
            if target > cursor:
                carved.append((kind, cursor, target - cursor))
            extent = size_of(target)
            carved.append(("string", target, extent))
            cursor = target + extent
        if cursor < off + size:
            carved.append((kind, cursor, off + size - cursor))
    return carved


_OVERLAY_KINDS = {"filler", "bytes", "shbytes", "byte", "shortint",
                  "word", "integer", "longint", "string", "pointer"}
_TRIM_KINDS = {"filler", "bytes", "shbytes"}
_WORD_COVER_KINDS = {"filler", "bytes", "shbytes", "word", "integer"}


def _spans_overlap(a: Tuple[int, int], b: Tuple[int, int]) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def _record_cover(items: Sequence[Tuple[str, int, int]], base: int,
                  end: int) -> Optional[List[Tuple[str, int, int]]]:
    """Items tiling one record extent, or None.

    Every item must be a kind the record layout can
    supersede; a partial item at either edge must be a
    plain filler/bytes run the carve can split.
    """
    first = next((n for n, (_, o, s) in enumerate(items)
                  if o + s > base), None)
    if first is None:
        return None
    cover: List[Tuple[str, int, int]] = []
    pos = base
    n = first
    while pos < end:
        if n >= len(items):
            return None
        kind, off, size = items[n]
        if off > pos or off + size <= pos:
            return None
        if kind not in _OVERLAY_KINDS:
            return None
        if (off < base or off + size > end) \
                and kind not in _TRIM_KINDS:
            return None
        cover.append((kind, off, size))
        pos = min(end, off + size)
        n += 1
    return cover


def _record_overlay_bases(
        records: Dict[int, Tuple[int, int, Tuple[Tuple[int, str, Optional[int]], ...]]],
        tables: Dict[int, Tuple[int, int, str, Optional[int]]],
        items: Sequence[Tuple[str, int, int]]
        ) -> Dict[int, List[Tuple[str, int, int]]]:
    """Bases whose record layout supersedes its extent's cells.

    Shared by the unit cell carve and the main var-names map
    so both agree on which records declare arrays: a
    string-bearing record overlays whenever its extent tiles
    (a string field cannot be spelled by split scalar
    cells), while a word-only record overlays only over
    filler and word cells (the OTCHLAN 0x58CA stride-4
    index needs the array spelling; a byte, string, or
    pointer cell inside keeps its own spelling instead).
    Returns base -> tiling cover.
    """
    table_spans = [(base, base + count * stride)
                   for base, (count, stride, _, _) in tables.items()]
    record_spans = [(base, base + count * stride)
                    for base, (count, stride, _) in records.items()]
    overlaid: Dict[int, List[Tuple[str, int, int]]] = {}
    for base, (count, stride, fields) in sorted(records.items()):
        string_bearing = any(kind == "string" for _, kind, _ in fields)
        span = (base, base + count * stride)
        if any(_spans_overlap(span, other) for other in table_spans):
            continue
        if sum(1 for other in record_spans
               if _spans_overlap(span, other)) != 1:
            continue
        cover = _record_cover(items, *span)
        if cover is None:
            continue
        if not string_bearing and any(kind not in _WORD_COVER_KINDS
                                      for kind, _, _ in cover):
            continue
        overlaid[base] = cover
    return overlaid


def _carve_table_cells(
        items: Sequence[Tuple[str, int, int]],
        tables: Dict[int, Tuple[int, int, str, Optional[int]]],
        records: Dict[int, Tuple[int, int, Tuple[Tuple[int, str, Optional[int]], ...]]]
        ) -> List[Tuple[str, int, int]]:
    """Carve table cells for layout-backed arrays, leniently.

    Item 6 statement catalog. Deterministic in (items,
    tables, records): every decoded unit carves the same
    cells. A table carves only from covering filler or bytes
    runs with exact tiling; anything else stays whatever it
    was, and its rows stay dormant. A string-bearing record
    also supersedes the evidenced scalar/string cells that
    tile its exact extent (the same cluster evidence that
    proves its fields), so a folded 1-based table whose
    direct field accesses split the data model still
    declares; word-only records overlay only over filler
    and word cells (see _record_overlay_bases). A Text cell
    or another table/record inside the extent vetoes the
    overlay. Table and record extents must not overlap.
    """
    overlays = []
    for base, cover in sorted(_record_overlay_bases(
            records, tables, items).items()):
        count, stride, _ = records[base]
        overlays.append(((base, base + count * stride), cover))

    for base, (count, stride, kind, _) in sorted(tables.items()):
        # A pointer table supersedes the individual pointer cells
        # and filler it tiles (a pointer array at stride 4);
        # the pointee storage is elsewhere, so a
        # folded record base overlapping the numeric extent does
        # not veto this overlay.
        if kind != "pointer":
            continue
        span = (base, base + count * stride)
        record_spans = [(other, other + count2 * stride2)
                        for other, (count2, stride2, _)
                        in records.items()]
        if any(_spans_overlap(span, other) for other in record_spans):
            continue
        cover = _record_cover(items, *span)
        if cover is not None:
            overlays.append((span, cover))

    overlays.sort(key=lambda item: item[0][0])
    if overlays:
        source = list(items)
        merged: List[Tuple[str, int, int]] = []
        pos = 0
        for (base, end), cover in overlays:
            while pos < len(source) \
                    and source[pos][1] + source[pos][2] <= base:
                merged.append(source[pos])
                pos += 1
            if pos < len(source) and source[pos][1] < base:
                kind, off, size = source[pos]
                merged.append((kind, off, base - off))
                source[pos] = (kind, base, off + size - base)
            while pos < len(source) and source[pos][1] < end:
                kind, off, size = source[pos]
                if off + size > end:
                    source[pos] = (kind, end, off + size - end)
                    break
                pos += 1
            merged.append(("filler", base, end - base))
        merged.extend(source[pos:])
        items = merged

    carved: List[Tuple[str, int, int]] = []
    for kind, off, size in items:
        if kind not in ("filler", "bytes"):
            carved.append((kind, off, size))
            continue
        cuts = sorted(
            [(base, count * stride, "table")
             for base, (count, stride, _, _) in tables.items()
             if off <= base < off + size]
            + [(base, count * stride, "record")
               for base, (count, stride, _) in records.items()
               if off <= base < off + size])
        spans = [(base, base + extent) for base, extent, _ in cuts]
        # No even-alignment rule (unlike word cells): byte
        # tables tile at any offset, and the link gates
        # arbitrate the layout either way.
        if not cuts or any(
                base < off or end > off + size
                for base, end in spans) \
                or any(a2 < b and a < b2
                       for k, (a, b) in enumerate(spans)
                       for a2, b2 in spans[k + 1:]):
            carved.append((kind, off, size))
            continue
        cursor = off
        for (base, end), (_, _, cell) in zip(spans, cuts):
            if base > cursor:
                carved.append((kind, cursor, base - cursor))
            carved.append((cell, base, end - base))
            cursor = end
        if cursor < off + size:
            carved.append((kind, cursor, off + size - cursor))
    return carved


def _carve_file_cells(items: Sequence[Tuple[str, int, int]],
                      file_offsets: Set[int]
                      ) -> List[Tuple[str, int, int]]:
    """Carve 256-byte Text cells for file-evidenced offsets.

    Item 6 statement catalog. Deterministic in (items,
    file_offsets): every decoded unit carves the same
    cells. An even offset with a clean 256-byte extent
    inside a covering filler or bytes run becomes a Text
    cell; odd offsets, overruns, and overlaps decline the
    run. Anything else stays whatever it was, and file
    rows decline without a cell instead of guessing a
    layout.
    """
    carved: List[Tuple[str, int, int]] = []
    for kind, off, size in items:
        if kind not in ("filler", "bytes"):
            carved.append((kind, off, size))
            continue
        cuts = sorted(base for base in file_offsets
                      if base % 2 == 0 and off <= base
                      and base + 256 <= off + size)
        spans = [(base, base + 256) for base in cuts]
        if any(a2 < b and a < b2
               for k, (a, b) in enumerate(spans)
               for a2, b2 in spans[k + 1:]):
            carved.append((kind, off, size))
            continue
        cursor = off
        for base, end in spans:
            if base > cursor:
                carved.append((kind, cursor, base - cursor))
            carved.append(("text", base, end - base))
            cursor = end
        if cursor < off + size:
            carved.append((kind, cursor, off + size - cursor))
    return carved


def _carve_untyped_cells(items: Sequence[Tuple[str, int, int]],
                         file_offsets: Set[int]
                         ) -> List[Tuple[str, int, int]]:
    """Carve 128-byte untyped-file cells for file-evidenced offsets.

    Mirrors _carve_file_cells for kind "file": TPC's
    untyped/typed file record is 128 bytes (see
    sweep_untyped_offsets), so an even offset with a clean
    128-byte extent inside a covering filler or bytes run
    becomes a `file` cell; odd offsets, overruns, and
    overlaps decline the run. Anything else stays whatever
    it was, and file rows decline without a cell instead
    of guessing a layout.
    """
    carved: List[Tuple[str, int, int]] = []
    for kind, off, size in items:
        if kind not in ("filler", "bytes"):
            carved.append((kind, off, size))
            continue
        cuts = sorted(base for base in file_offsets
                      if base % 2 == 0 and off <= base
                      and base + 128 <= off + size)
        spans = [(base, base + 128) for base in cuts]
        if any(a2 < b and a < b2
               for k, (a, b) in enumerate(spans)
               for a2, b2 in spans[k + 1:]):
            carved.append((kind, off, size))
            continue
        cursor = off
        for base, end in spans:
            if base > cursor:
                carved.append((kind, cursor, base - cursor))
            carved.append(("file", base, end - base))
            cursor = end
        if cursor < off + size:
            carved.append((kind, cursor, off + size - cursor))
    return carved


def _carve_buf_arrays(items: Sequence[Tuple[str, int, int]],
                      bufs: Dict[int, int]
                      ) -> List[Tuple[str, int, int]]:
    """Carve byte-array cells for block-transfer buffers.

    Mirrors _carve_file_cells for `bytes` cells: an even
    offset with an even count-times-recsize extent (see
    sweep_buf_offsets) inside a covering filler or bytes
    run becomes a byte array; odd offsets, odd or
    out-of-range extents, overruns, and overlaps decline
    the run. Anything else stays whatever it was, and
    block rows decline without a cell instead of guessing
    a layout.
    """
    carved: List[Tuple[str, int, int]] = []
    for kind, off, size in items:
        if kind not in ("filler", "bytes"):
            carved.append((kind, off, size))
            continue
        cuts = sorted(base for base, extent in bufs.items()
                      if base % 2 == 0 and extent % 2 == 0
                      and 2 <= extent <= 65520 and off <= base
                      and base + extent <= off + size)
        spans = [(base, base + bufs[base]) for base in cuts]
        if any(a2 < b and a < b2
               for k, (a, b) in enumerate(spans)
               for a2, b2 in spans[k + 1:]):
            carved.append((kind, off, size))
            continue
        cursor = off
        for base, end in spans:
            if base > cursor:
                carved.append((kind, cursor, base - cursor))
            carved.append(("bytes", base, end - base))
            cursor = end
        if cursor < off + size:
            carved.append((kind, cursor, off + size - cursor))
    return carved


def _carve_buf_pointers(items: Sequence[Tuple[str, int, int]],
                        ptrs: Set[int]
                        ) -> List[Tuple[str, int, int]]:
    """Carve layout-less Pointer cells for les buffers.

    Mirrors _carve_pointer_cells without the layout
    requirement: a les block-transfer buffer (see
    sweep_buf_offsets) evidences an untyped far pointer,
    which declares exactly like a layout-less cell (see
    _global_record). An even offset with a clean 4-byte
    extent inside a covering filler or bytes run becomes
    a `pointer` cell; odd offsets, overruns, and overlaps
    decline the run.
    """
    carved: List[Tuple[str, int, int]] = []
    for kind, off, size in items:
        if kind not in ("filler", "bytes"):
            carved.append((kind, off, size))
            continue
        cuts = sorted(base for base in ptrs
                      if base % 2 == 0 and off <= base
                      and base + 4 <= off + size)
        spans = [(base, base + 4) for base in cuts]
        if any(a2 < b and a < b2
               for k, (a, b) in enumerate(spans)
               for a2, b2 in spans[k + 1:]):
            carved.append((kind, off, size))
            continue
        cursor = off
        for base, end in spans:
            if base > cursor:
                carved.append((kind, cursor, base - cursor))
            carved.append(("pointer", base, end - base))
            cursor = end
        if cursor < off + size:
            carved.append((kind, cursor, off + size - cursor))
    return carved


def _carve_pointer_cells(        items: Sequence[Tuple[str, int, int]],
        layouts: Dict[int, Dict[int, Tuple[str, Optional[int]]]]
        ) -> List[Tuple[str, int, int]]:
    """Carve 4-byte pointer cells for layout-backed pointers, leniently.

    Item 6 statement catalog. Deterministic in (items,
    layouts), so every decoded unit carves the same cells
    whether it hosts the var block or merely references it.
    A pointer carves only from a covering filler at an even
    offset; anything else (no layout, conflicting evidence,
    non-filler cover) stays filler and its rows stay dormant
    - the stray-literal gate, not this carve, decides such
    spans. Never fails: layout-less evidence cannot strand a
    segment here.
    """
    carved: List[Tuple[str, int, int]] = []
    for kind, off, size in items:
        if kind != "filler":
            carved.append((kind, off, size))
            continue
        cuts = sorted(o for o in layouts if off <= o < off + size)
        if not cuts or any(o % 2 or o + 4 > off + size for o in cuts) \
                or any(b - a < 4 for a, b in zip(cuts, cuts[1:])):
            carved.append((kind, off, size))
            continue
        cursor = off
        for target in cuts:
            if target > cursor:
                carved.append(("filler", cursor, target - cursor))
            carved.append(("pointer", target, 4))
            cursor = target + 4
        if cursor < off + size:
            carved.append(("filler", cursor, off + size - cursor))
    return carved


def _scoped_bodies(
        data: bytes, paragraphs: Sequence[int],
        main_insns: Sequence["Insn"],
        pre_entry: bytes = b"",
        pre_relocs: FrozenSet[int] = frozenset()
        ) -> List[Tuple[object, Sequence["Insn"]]]:
    """Scoped bodies: unit spans plus the main body.

    Shared by the data sweeps (see _table_scopes_counts,
    sweep_file_offsets): scope tags the span so
    same-numbered frame locals in different frames never
    merge (frameless main contributes no locals). The
    table sweep additionally passes the main pre-entry
    bytes: each procedure span becomes its own scope, so
    shell frame locals (a runtime-filled table's fill
    loop, pre-entry readers) evidence tables the bare
    main body never sees.
    """
    scoped: List[Tuple[object, Sequence["Insn"]]] = [("main", main_insns)]
    for paragraph in paragraphs:
        for start, _, ins in _unit_span_bodies(data, paragraph):
            scoped.append(((paragraph, start), ins))
    for start, end in _procedure_spans(pre_entry):
        scoped.append((("pre", start), disassemble(
            pre_entry[start:end], start,
            {o for o in pre_relocs if start <= o < end})))
    return scoped


def _table_scopes_counts(
        data: bytes, paragraphs: Sequence[int],
        main_insns: Sequence["Insn"],
        pre_entry: bytes = b"",
        pre_relocs: FrozenSet[int] = frozenset()
        ) -> Tuple[List[Tuple[object, Sequence["Insn"]]],
                   Dict[Tuple[object, str, int], int]]:
    """Scoped bodies plus max loop bound per scope-tagged counter.

    Shared by the unanimous-table and record-table sweeps
    (see sweep_data_tables, sweep_record_tables): unit spans,
    the main body, and the main pre-entry procedure spans
    (each its own scope, so shell frame locals evidence
    tables), 0-based maximum wins per counter, link gates
    arbitrating exactness.
    """
    scoped: List[Tuple[object, Sequence["Insn"]]] = _scoped_bodies(
        data, paragraphs, main_insns, pre_entry, pre_relocs)
    counts: Dict[Tuple[object, str, int], int] = {}
    for scope, body in scoped:
        for counter, bound in sweep_table_bounds(
                body, scope).items():
            if counter not in counts or bound > counts[counter]:
                counts[counter] = bound
    return scoped, counts


def sweep_data_tables(
        data: bytes, paragraphs: Sequence[int],
        main_insns: Sequence["Insn"],
        pre_entry: bytes = b"",
        pre_relocs: FrozenSet[int] = frozenset()
        ) -> Dict[int, Tuple[int, int, str, Optional[int]]]:
    """Data-table layouts from index bounds and uses.

    Item 6 statement catalog. Sweeps unit spans plus the
    main body plus the main pre-entry procedure spans:
    loop bounds per counter (see sweep_table_bounds,
    0-based maximum wins) and scaled index uses (see
    sweep_table_uses) with element evidence from their
    consumers (an assign maxlen names string capacity, a
    folded self-fill store its width, a `les` a pointer).
    A table needs an explicit base, a bound counter, and
    unanimous element evidence; same-base factor
    conflicts, overlapping extents, and element sizes
    disagreeing with the stride decline it. Rows decline
    without a layout instead of guessing sizes. Unit and
    main-body uses are full citizens: they carve and
    their extents veto overlaps. Pre-entry uses only
    nominate: a pre-entry-only cell carves when it
    overlaps no full span, and never vetoes one. Shell
    loops fold 1-based record-field accesses into
    phantom anchors (a folded access naming a record
    field, not a table), so their evidence must not
    kill honest tables. Returns
    base -> (count, stride, elem kind, capacity).
    """
    from .reconstruct import analyse

    mz = parse_mz(data)
    art, _, system_seg, _, _ = analyse(data)
    if art.version != "7.0" or system_seg is None:
        return {}
    bounds = dict(mz.relocation_segment_ranges())
    if system_seg not in bounds:
        return {}
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    scoped, counts = _table_scopes_counts(
        data, paragraphs, main_insns, pre_entry, pre_relocs)
    raw: Dict[Tuple[int, int],
              Dict[str, object]] = {}

    def elem(counter: Tuple[object, str, int], factor: int,
             base: Optional[int], end: int,
             body: Sequence["Insn"]) -> Optional[Tuple[str, Optional[int]]]:
        if base is None:
            return None
        tail = body[end:end + 6]
        if len(tail) >= 5 and tail[0].raw == b"\x1e" \
                and tail[1].raw == b"\x57":
            direct = tail[2]
            if direct.id == X86_INS_LCALL \
                    and direct.far_call is not None:
                found = helpers.get(direct.far_call[1])
                if found is not None and found.name == "str_eq":
                    # A str_eq consumer reads the pushed table
                    # element as a string; packed density sizes
                    # it at stride - 1 like the WriteStr path
                    # (probe T2 in
                    # probes/py/strdstable_probe.py).
                    return ("string", None)
            mov, push, call = tail[2:5]
            if mov.raw[:1] == b"\xb8" and len(mov.raw) == 3 \
                    and not mov.reloc and push.raw == b"\x50" \
                    and not push.reloc and call.id == X86_INS_LCALL \
                    and call.far_call is not None:
                found = helpers.get(call.far_call[1])
                if found is not None \
                        and found.name == "str_insert":
                    capacity = int.from_bytes(mov.raw[1:3],
                                              "little")
                    if capacity + 1 == factor:
                        return ("string", capacity)
                    return None
            if mov.raw == b"\x31\xc0" and push.raw == b"\x50" \
                    and not push.reloc and call.id == X86_INS_LCALL \
                    and call.far_call is not None:
                found = helpers.get(call.far_call[1])
                if found is not None \
                        and found.name == "text_write_str":
                    # A computed WriteStr source reads a
                    # string element; packed density sizes it
                    # at stride - 1 (see the decl rule).
                    return ("string", None)
            return None
        if tail and tail[0].id == X86_INS_MOV:
            text = tail[0].text
            if "byte ptr" in text and "[di +" in text:
                return ("byte", None)
            if "word ptr" in text and "[di +" in text:
                return ("word", None)
        if tail and tail[0].id == X86_INS_LES:
            return ("pointer", None)
        return None

    def folded_base(end: int, body: Sequence["Insn"],
                      factor: int) -> Optional[int]:
        # The displacement a folded `[di + D]` store
        # names, else None. Only a counted self-fill
        # counts, where the stored register was loaded
        # from the same frame counter slot immediately
        # before the index chain (probe F1 in
        # probes/py/strtablefill_probe.py) - a far-pointer
        # store (dx:ax from a call, the G3048 shape) names
        # no word table. Folded loads never name a base
        # here: reads ride the layout the fill's store
        # evidences, while record fields keep their own
        # anchors in the record sweep.
        if end >= len(body):
            return None
        head = body[end]
        if head.id != X86_INS_MOV or head.reloc \
                or len(head.raw) != 4 \
                or head.raw[0] not in (0x88, 0x89) \
                or head.raw[1] & 0xC7 != 0x85:
            return None
        base = int.from_bytes(head.raw[2:4], "little")
        pos = end - 1
        shifts = 0
        while pos >= 0 and not body[pos].reloc \
                and body[pos].raw == b"\xd1\xe7":
            shifts += 1
            pos -= 1
        if shifts < 1 or 2 ** shifts != factor or pos < 1:
            return None
        index = body[pos]
        if index.reloc or index.raw[:2] != b"\x8b\x7e" \
                or len(index.raw) != 3:
            return None
        slot = -int.from_bytes(index.raw[2:3], "little",
                               signed=True)
        if slot <= 0:
            return None
        value = body[pos - 1]
        want = 0x8b if head.raw[0] == 0x89 else 0x8a
        if value.reloc or value.raw[:1] != bytes([want]) \
                or len(value.raw) not in (3, 4) \
                or (value.raw[1] >> 3) & 7 != (head.raw[1] >> 3) & 7:
            return None
        if len(value.raw) == 3:
            if value.raw[1] & 0xC7 != 0x46:
                return None
            vslot = -int.from_bytes(value.raw[2:3], "little",
                                    signed=True)
        else:
            if value.raw[1] & 0xC7 != 0x86:
                return None
            vslot = -int.from_bytes(value.raw[2:4], "little",
                                    signed=True)
        if vslot != slot or vslot <= 0:
            return None
        return base

    def anchor_of(base: Optional[int], end: int,
                  body: Sequence["Insn"],
                  factor: int) -> Optional[int]:
        # The anchor one scaled use names: an explicit ADD
        # base, a far-pointer LES displacement, or a
        # folded `[di + D]` consumer displacement. Mirrors
        # the base resolution in the sweep loop below, so
        # the cluster test sees the same anchors.
        if base is None and end < len(body):
            les = body[end]
            if les.id == X86_INS_LES and not les.reloc \
                    and len(les.raw) in (3, 4) \
                    and les.raw[:1] == b"\xc4" \
                    and les.raw[1] in (0x3D, 0x7D, 0xBD):
                if len(les.raw) == 4:
                    return int.from_bytes(les.raw[2:4], "little")
                return les.raw[2]
        if base is None:
            return folded_base(end, body, factor)
        return base

    # Anchor clustering: one (counter, factor) naming two
    # anchors closer than a stride is a record cluster (or
    # junk), not two tables - the record sweep owns
    # multi-anchor clusters while single-anchor clusters
    # stay with this unanimous path (see
    # sweep_record_tables). Bound evidence from a
    # clustered counter sizes no table, so a record-shaped
    # span (one loop variable over several nearby bases)
    # can neither carve nor veto honest tables. Same base
    # twice is one anchor, not a window; far-apart
    # same-stride anchors under one counter never cluster.
    anchors: Dict[Tuple[object, int], Set[int]] = {}
    for scope, body in scoped:
        for counter, factor, base, end in sweep_table_uses(
                body, scope):
            if factor <= 0:
                continue
            anchor = anchor_of(base, end, body, factor)
            if anchor is None:
                continue
            anchors.setdefault((counter, factor),
                               set()).add(anchor)
    clustered = set()
    for (counter, factor), bases in anchors.items():
        ordered = sorted(bases)
        if any(near - far < factor
               for far, near in zip(ordered, ordered[1:])):
            clustered.add((counter, factor))

    for scope, body in scoped:
        for counter, factor, base, end in sweep_table_uses(
                body, scope):
            explicit_pointer = False
            if base is None and end < len(body):
                # A far-pointer table carries the base in the LES
                # displacement instead of an ADD:
                # `les di, ptr [di + BASE]` is itself the pointer
                # evidence, and the use end stays on the LES so
                # elem() sees it as the consumer.
                les = body[end]
                if les.id == X86_INS_LES and not les.reloc \
                        and len(les.raw) in (3, 4) \
                        and les.raw[:1] == b"\xc4" \
                        and les.raw[1] in (0x3D, 0x7D, 0xBD):
                    if len(les.raw) == 4:
                        base = int.from_bytes(les.raw[2:4], "little")
                    else:
                        base = les.raw[2]
                    explicit_pointer = True
            if base is None:
                # A folded `[di + D]` self-fill store names
                # its own base: the scale feeds a direct
                # access with no ADD (see folded_base,
                # probe F1 in
                # probes/py/strtablefill_probe.py), for
                # tables the record clustering cannot take
                # (single-anchor clusters stay with the
                # unanimous path). Pointer tables keep
                # their LES path above, and elem() below
                # re-checks the same access for unanimity.
                base = folded_base(end, body, factor)
            if base is None or factor <= 0:
                continue
            entry = ("pointer", None) if explicit_pointer \
                else elem(counter, factor, base, end, body)
            if entry is None:
                continue
            if entry == ("string", None):
                # Read-only string elements size at stride -
                # 1 by packed density (no maxlen site types
                # them); capacity-checked assigns agree
                # through the same spelling below.
                entry = ("string", factor - 1)
            key = (base, factor)
            cell = raw.setdefault(
                key, {"elems": set(), "bounds": [], "full": False})
            cell["elems"].add(entry)  # type: ignore[union-attrs]
            if not (isinstance(scope, tuple) and scope[0] == "pre"):
                cell["full"] = True
            bound = _loop_bound_after(body, end, counter, scope)
            if bound is None and counter in counts:
                bound = counts[counter]
            if bound is not None and (counter, factor) not in clustered:
                cell["bounds"].append(bound)  # type: ignore[union-attrs]
    layouts: Dict[int, Tuple[int, int, str, Optional[int]]] = {}
    spans = sorted((base, base + (max(cell["bounds"]) + 1) * factor)  # type: ignore[operator]
                    for (base, factor), cell in raw.items()
                    if cell["bounds"] and len(cell["elems"]) == 1
                    and cell["full"])
    accepted = list(spans)
    for base, factor in sorted(raw, key=lambda key: key[0]):
        cell = raw[(base, factor)]
        if not cell["bounds"] or len(cell["elems"]) != 1:
            continue
        count = max(cell["bounds"]) + 1  # type: ignore[operator]
        kind, capacity = next(iter(cell["elems"]))  # type: ignore[union-attrs]
        extent = count * factor
        # A pointer table owns pointer-sized cells, not the pointee
        # storage; a folded record-field base can numerically overlap
        # its phantom string extent, so pointer tables skip
        # that veto. Nominated (pre-entry-only) cells check
        # the accepted extents while full cells check the
        # full spans: a nomination overlaps no honest table,
        # and overlapping nominations decline in base order.
        pool = spans if cell["full"] else accepted
        if kind != "pointer" and any(
                other < base + extent and base < other_end
                for other, other_end in pool if other != base):
            continue
        if not cell["full"]:
            accepted.append((base, base + extent))
        layouts[base] = (count, factor, kind, capacity)
    return layouts


def _loop_bound_after(body: Sequence["Insn"], end: int,
                      counter: Tuple[object, str, int],
                      scope: object) -> Optional[int]:
    """Bound of the loop that encloses a use at `end`, else None.

    A `for` loop tests its counter after the body: a
    `cmp counter, B` followed by a backward `je/jne` whose
    target is at or before the use. This is the local bound
    for one indexed access; the global per-counter maximum
    in `sweep_table_bounds` over-counts when the same
    counter drives unrelated loops with different bounds.
    """
    limit = min(len(body), end + 256)
    use_addr = body[end].addr if end < len(body) else body[-1].end
    for pos in range(end, limit):
        first = body[pos]
        if first.id != X86_INS_CMP or first.reloc:
            continue
        found = None
        value = 0
        if len(first.raw) == 4 and first.raw[:2] == b"\x80\x7e":
            disp = int.from_bytes(first.raw[2:3], "little", signed=True)
            if disp < 0 and scope != "main":
                found = (scope, "local", -disp)
            value = first.raw[3]
        elif len(first.raw) == 5 and first.raw[:2] == b"\x80\x3e":
            found = (scope, "global",
                     int.from_bytes(first.raw[2:4], "little"))
            value = first.raw[4]
        elif len(first.raw) == 4 and first.raw[:2] == b"\x83\x7e":
            disp = int.from_bytes(first.raw[2:3], "little", signed=True)
            if disp < 0 and scope != "main":
                found = (scope, "local", -disp)
            value = first.raw[3]
        elif len(first.raw) == 5 and first.raw[:2] == b"\x83\x3e":
            found = (scope, "global",
                     int.from_bytes(first.raw[2:4], "little"))
            value = first.raw[4]
        elif len(first.raw) == 5 and first.raw[:2] == b"\x83\xbe":
            # Deep-frame word bound with a small constant
            # (`cmp word [bp-N], B`, the disp16/imm8 form;
            # probe F6 in probes/py/strtablefill_probe.py).
            disp = int.from_bytes(first.raw[2:4], "little", signed=True)
            if disp < 0 and scope != "main":
                found = (scope, "local", -disp)
            value = first.raw[4]
        elif len(first.raw) == 5 and first.raw[:2] == b"\x80\xbe":
            disp = int.from_bytes(first.raw[2:4], "little", signed=True)
            if disp < 0 and scope != "main":
                found = (scope, "local", -disp)
            value = first.raw[4]
        elif len(first.raw) == 6 and first.raw[:2] == b"\x81\xbe":
            disp = int.from_bytes(first.raw[2:4], "little", signed=True)
            if disp < 0 and scope != "main":
                found = (scope, "local", -disp)
            else:
                continue
            value = int.from_bytes(first.raw[4:6], "little")
        elif len(first.raw) == 5 and first.raw[:2] == b"\x81\x7e":
            disp = int.from_bytes(first.raw[2:3], "little", signed=True)
            if disp < 0 and scope != "main":
                found = (scope, "local", -disp)
            else:
                continue
            value = int.from_bytes(first.raw[3:5], "little")
        elif len(first.raw) == 6 and first.raw[:2] == b"\x81\x3e":
            found = (scope, "global",
                     int.from_bytes(first.raw[2:4], "little"))
            value = int.from_bytes(first.raw[4:6], "little")
        if found != counter or pos + 1 >= len(body):
            continue
        jump = body[pos + 1]
        if not ((jump.id == X86_INS_JE and not _has_pfx(jump.raw, b"\xf2")) or (jump.id == X86_INS_JNE and not _has_pfx(jump.raw, b"\xf2"))) or jump.reloc \
                or jump.branch_target is None:
            continue
        if jump.branch_target <= use_addr:
            return value
    return None


def sweep_absolute_tables(data: bytes, paragraph: int, limit: int,
                          known: Set[int]
                          ) -> Dict[int, Tuple[int, int]]:
    """Absolute string-table views below the host var block.

    A unit can index linked typed constants at low DS offsets.
    They allocate no source bytes and the
    host block starts after them, so a unit-local `absolute`
    alias reproduces the same addresses without shifting the
    layout. Sweep every scaled source arm in the unit's spans;
    a base below `limit` that is neither a carved table nor a
    record becomes an alias with the code's own stride. Counts
    cover through the host block boundary (bounds are not
    checked in the emitted build); a base seen with two
    different strides is left alone.
    """
    uses: Dict[int, Optional[int]] = {}
    for _, _, instructions in _unit_span_bodies(data, paragraph):
        for pos in range(len(instructions)):
            table = str_table_arm(instructions, pos)
            if table is None:
                continue
            part, _ = table
            _, _, _, _, factor, base = part
            if factor < 2 or base >= limit or base in known:
                continue
            if base in uses and uses[base] != factor:
                uses[base] = None
            else:
                uses.setdefault(base, factor)
    out: Dict[int, Tuple[int, int]] = {}
    for base, factor in sorted(uses.items()):
        if factor is None:
            continue
        count = max(1, (limit - base) // factor)
        out[base] = (count, factor)
    return out


def sweep_absolute_vars(data: bytes, paragraph: int,
                        variables: Dict[int, Tuple[str, str]]
                        ) -> Dict[int, Tuple[str, str, str]]:
    """Unit-local absolute aliases for unnamed table counters.

    A scaled source's counter can live in a host gap that the
    main-side layout does not name. The unit declares its own
    absolute view
    instead: no bytes allocate, and the host gap declaration
    stays untouched. Returns offset -> (name, kind, type).
    """
    out: Dict[int, Tuple[str, str, str]] = {}
    for _, _, instructions in _unit_span_bodies(data, paragraph):
        for pos in range(len(instructions)):
            table = str_table_arm(instructions, pos)
            if table is None:
                continue
            part, _ = table
            _, space, ident, _, _, _ = part
            if space != "global" or ident in variables or ident in out:
                continue
            first = instructions[pos]
            byte = first.raw[:1] == b"\xa0" \
                or first.raw[:2] in (b"\x8a\x86", b"\x8a\x46")
            kind, typename = ("byte", "Byte") if byte else ("word", "Word")
            out[ident] = (f"{'B' if byte else 'W'}{ident:04X}",
                          kind, typename)
    return out


def low_data_unit_source(
        raw: bytes, tables: Dict[int, Tuple[int, int]],
        unit_name: str) -> Optional[str]:
    """Source of a data-only unit for the linked low tables.

    TPC places typed constants from ds:0002h, after its two-byte
    prefix; each code-observed base is one-based, so the field
    starts one stride past the base and the compiler folds the
    lower bound back into the displacement. A packed variant
    record gives the overlapping string widths one byte image:
    the `Bytes` variant initializes every byte, and each table
    variant reads the same bytes at its own offset. `raw` is the
    original ds:0002h..block-end image.
    """
    if not tables or not raw:
        return None
    variants: List[Tuple[int, int, int, str]] = []
    used: Set[int] = set()
    for base, (count, factor) in sorted(tables.items()):
        if factor < 2 or count < 2:
            return None
        offset = base + factor - 2
        size = (count - 1) * factor
        if offset < 0 or offset in used or offset + size > len(raw):
            return None
        used.add(offset)
        variants.append((offset, factor, count - 1, f"K{base + factor:04X}"))
    if not variants:
        return None
    lines = [f"unit {unit_name};", "interface", "type",
             "  TLow = packed record", "    case Integer of",
             "      0: (Bytes: array[0..%d] of Byte);" % (len(raw) - 1)]
    for number, (offset, factor, count, name) in enumerate(variants, 1):
        pad = ""
        if offset:
            pad = f"Pad{offset:04X}: array[0..{offset - 1}] of Byte; "
        lines.append(
            f"      {number}: ({pad}{name}: array[1..{count}] of "
            f"string[{factor - 1}]);")
    lines.extend(["  end;", "const Low: TLow = (Bytes: ("])
    values = [str(byte) for byte in raw]
    for pos in range(0, len(values), 16):
        suffix = "," if pos + 16 < len(values) else ""
        lines.append("      " + ",".join(values[pos:pos + 16]) + suffix)
    lines.extend(["));", "implementation", "end.", ""])
    return "\n".join(lines)


def _cell_bounds(cell: Dict[str, object]) -> List[int]:
    """Effective loop bounds of one record-sweep cell.

    Item 6 statement catalog. Anchors carry the bound of
    the loop enclosing their use when the loop test sits
    right after it (see _loop_bound_after), else the
    per-counter maximum. A fallback from a counter that
    already has an immediate in the same cell sizes an
    unrelated loop reusing that counter, so the immediate
    wins for that counter; other counters keep the
    maximum.
    """
    immediate = cell.get("immediate") or []
    owned = set()
    vals = []
    for item in immediate:  # type: ignore[union-attrs]
        counter, bound = item
        owned.add(counter)
        vals.append(bound)
    for item in cell.get("bounds", []):  # type: ignore[union-attrs]
        if isinstance(item, tuple):
            counter, bound = item
            if counter in owned:
                continue
            vals.append(bound)
        else:
            vals.append(item)
    return vals


def _cell_full_bounds(cell: Dict[str, object]) -> bool:
    """True when a unit/main-body loop bounds one record-sweep cell.

    Single-anchor clusters tile only on full-span bound
    evidence: pre-entry shell loops fold record-field
    accesses into phantom anchors with stale scales, so
    their bounds never size a one-field layout.
    """
    items = list(cell.get("immediate") or []) \
        + list(cell.get("bounds") or [])
    for item in items:
        if not isinstance(item, tuple):
            continue
        counter, _ = item
        scope = counter[0] if isinstance(counter, tuple) else counter
        if isinstance(scope, tuple) and scope[:1] == ("pre",):
            continue
        return True
    return False


def fold_straddled_records(
        records: Dict[int, Tuple[int, int, Tuple[Tuple[int, str, Optional[int]], ...]]],
        items: Sequence[Tuple[str, int, int]]
        ) -> Dict[int, Tuple[int, int, Tuple[Tuple[int, str, Optional[int]], ...]]]:
    """Reposition 0-based record layouts straddled by evidenced cells.

    Item 6 statement catalog. A 1-based source array folds one
    stride out of every code address (probes/py/arrlo1_probe.py):
    when the sweep carves the code address instead (no direct
    field access confirms the shift), the layout can land
    inside an independently evidenced scalar cell (the 0x2D6
    code base inside the G027C string), which the overlay
    cannot trim and no declaration can spell. An evidenced
    non-filler cell straddling a 0-based layout's base marks
    such a fold: reposition at base + stride with lower
    bound 1 and one fewer element (the bound sizes 1-based
    counts), provided the folded base is itself clean of
    straddlers. A layout whose folded base is also straddled
    cannot declare either way, so it drops and its rows stay
    dormant. Returns the rewritten mapping.
    """
    trim = {"filler", "bytes", "shbytes"}
    out = {}
    for base, layout in records.items():
        count, stride, fields = layout
        if _layout_lo(layout) != 0 or count <= 1 or not stride:
            out[base] = layout
            continue
        if not any(off < base < off + size and kind not in trim
                   for kind, off, size in items):
            out[base] = layout
            continue
        actual = base + stride
        if count - 1 <= 0 or any(
                off < actual < off + size and kind not in trim
                for kind, off, size in items):
            continue
        out[actual] = RecordLayout(count - 1, stride, fields, 1)
    return out


def sweep_overlay_tables(
        data: bytes, paragraphs: Sequence[int],
        main_insns: Sequence["Insn"],
        tables: Dict[int, Tuple[int, int, str, Optional[int]]],
        records: Dict[int, Tuple[int, int, Tuple[Tuple[int, str, Optional[int]], ...]]],
        pre_entry: bytes = b"",
        pre_relocs: FrozenSet[int] = frozenset()
        ) -> Tuple[Dict[int, Tuple[int, int, str, Optional[int]]],
                   Dict[int, int],
                   List[Tuple[int, int]]]:
    """(overlay layouts, record truncations, filler splits) for file-I/O overlays.

    Item 6 statement catalog. Bulk text save/load can overlay
    live bytes: 13ED's P3082 loops move Integers between a
    frame Text file and [I*2+3732h] (see
    vision_absoverlay.md), but 3732h sits inside G31EA's
    last record cell and the span covers live scalars, so
    no flat table can carve there. A file-I/O-evidenced
    table (a `write_int_plaintable_call` span: shl index,
    folded word load, signed/zero widening, dx:ax pushed
    through text_write_long) with a bound counter carves
    an overlay layout instead: the host record truncates
    to the cells below the base, the tail splits into
    filler (whose head at the base anchors the overlay's
    absolute declaration, probe A4 in
    probes/py/absoverlay_probe.py), and the overlapped
    scalars keep their declarations (absolute allocates
    no bytes, so every later offset stays put).

    Soundness gates: unit-body evidence only (main-body
    and pre-entry shells never evidence an overlay),
    one overlay per host record, the anchor inside the
    record's span with at least one cell surviving, the
    overlay overlapping no unanimous table and no
    non-host record, and unanimous element evidence (a
    cwd widens Integer, `xor dx, dx` Word, like
    _word_anchor_kind). Anything else declines and the
    sites stay raw. Returns the overlay layouts (kept
    separate from the unanimous tables: their extents
    must not scrub the overlapped scalar evidence),
    the host truncations (record base -> surviving cell
    count), and the filler (offset, size) splits for
    the var model, in offset order. The caller applies
    truncations and splits jointly against the refined
    items (see _apply_overlay_truncations): a split the
    items refuse drops its overlay and keeps its host
    whole, so rows decline instead of spelling a
    shifted layout.
    """
    from .reconstruct import analyse

    mz = parse_mz(data)
    art, _, system_seg, _, _ = analyse(data)
    if art.version != "7.0" or system_seg is None:
        return {}, {}, []
    bounds = dict(mz.relocation_segment_ranges())
    if system_seg not in bounds:
        return {}, {}, []
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    scoped, counts = _table_scopes_counts(
        data, paragraphs, main_insns, pre_entry, pre_relocs)
    raw: Dict[int, Dict[str, object]] = {}
    for scope, body in scoped:
        if isinstance(scope, tuple) and scope and scope[0] == "pre":
            continue
        if scope == "main":
            # Main-body overlays stay uncarved: only unit
            # blocks thread overlays to their emitter and
            # rows, so a main-side file-I/O table keeps
            # its record intact and its sites raw until
            # the main path learns the spelling.
            continue
        seq = list(body)
        total = len(seq)
        for pos in range(total):
            try:
                hit = write_int_plaintable_call(seq, pos, helpers)
            except Exception:
                hit = None
            if hit is None:
                continue
            _, part, signed, _, _, byte_length = hit
            _, space, ident, _, factor, base = part
            if factor != 2 or space == "param":
                continue
            counter = (scope, space, ident)
            stop = pos
            got = 0
            while stop < total and got < byte_length:
                got += len(seq[stop].raw)
                stop += 1
            if got != byte_length:
                continue
            bound = _loop_bound_after(seq, stop, counter, scope)
            if bound is None and counter in counts:
                bound = counts[counter]
            if bound is None:
                continue
            cell = raw.setdefault(base, {"elems": set(), "bounds": []})
            cell["elems"].add("integer" if signed else "word")  # type: ignore[union-attrs]
            cell["bounds"].append(bound)  # type: ignore[union-attrs]
    overlays: Dict[int, Tuple[int, int, str, Optional[int]]] = {}
    truncations: Dict[int, int] = {}
    splits: List[Tuple[int, int]] = []
    claimed_hosts: Set[int] = set()
    for base in sorted(raw):
        cell = raw[base]
        if len(cell["elems"]) != 1 or not cell["bounds"]:
            continue
        elems = cell["elems"]
        count = max(cell["bounds"]) + 1  # type: ignore[operator]
        extent = count * 2
        host = None
        for rec_base, layout in records.items():
            rec_count, stride = layout[0], layout[1]
            if not stride or rec_base in claimed_hosts:
                continue
            rec_end = rec_base + rec_count * stride
            if rec_base < base < rec_end:
                host = rec_base
                break
        if host is None:
            continue
        rec_count, stride = records[host][0], records[host][1]
        rec_end = host + rec_count * stride
        new_count = (base - host) // stride
        if new_count < 1:
            continue
        split_at = host + new_count * stride
        if split_at > base:
            continue
        if any(other < base + extent and base < other_end
               for other, other_end in [
                   (o, o + c * s)
                   for o, (c, s, _, _) in tables.items()]):
            continue
        clash = False
        for rec_base, layout in records.items():
            if rec_base == host:
                continue
            other_end = rec_base + layout[0] * layout[1]
            if rec_base < base + extent and base < other_end:
                clash = True
                break
        if clash:
            continue
        claimed_hosts.add(host)
        truncations[host] = new_count
        if split_at < base:
            splits.append((split_at, base - split_at))
        splits.append((base, rec_end - base))
        overlays[base] = OverlayLayout(count, 2, next(iter(elems)),
                                       None)
    splits.sort()
    return overlays, truncations, splits


def sweep_byte_overlays(
        data: bytes, paragraphs: Sequence[int],
        main_insns: Sequence["Insn"],
        tables: Dict[int, Tuple[int, int, str, Optional[int]]],
        records: Dict[int, Tuple[int, int, Tuple[Tuple[int, str, Optional[int]], ...]]],
        pre_entry: bytes = b"",
        pre_relocs: FrozenSet[int] = frozenset()
        ) -> Tuple[Dict[int, Tuple[int, int, str, Optional[int]]],
                   List[Tuple[int, int]]]:
    """(overlay layouts, anchor splits) for scalar-hosted byte tables.

    Item 6 statement catalog. A factor-1 indexed byte table
    (see sweep_byte_uses, probes BYTE1 in
    probes/py/bytetable_probe.py) whose bytes alias live
    scalars carves an overlay layout instead of a flat
    table: the anchor split subdivides the covering filler
    at the base (a 1-byte head anchors the absolute
    declaration) while the overlapped scalars keep their
    declarations (absolute allocates no bytes, so every
    later offset stays put).

    Soundness gates mirror the record-host path: unit-body
    evidence only (main-body and pre-entry shells never
    evidence an overlay), unanimous byte element evidence
    (any word use at the base declines it), a bound
    counter, and no overlap with a unanimous table or a
    record. Referenced scalars never veto (the union is
    the point). Returns the overlay layouts (kept separate
    from the unanimous tables like the record overlays)
    and the anchor (offset, 1) splits for the var model.
    """
    from .reconstruct import analyse

    mz = parse_mz(data)
    art, _, system_seg, _, _ = analyse(data)
    if art.version != "7.0" or system_seg is None:
        return {}, []
    scoped, counts = _table_scopes_counts(
        data, paragraphs, main_insns, pre_entry, pre_relocs)
    raw: Dict[int, Dict[str, object]] = {}
    for scope, body in scoped:
        if isinstance(scope, tuple) and scope and scope[0] == "pre":
            continue
        if scope == "main":
            continue
        seq = list(body)
        for counter, base, end, elem in sweep_byte_uses(seq, scope):
            bound = _loop_bound_after(seq, end, counter, scope)
            if bound is None and counter in counts:
                bound = counts[counter]
            if bound is None:
                continue
            cell = raw.setdefault(base, {"elems": set(), "bounds": []})
            cell["elems"].add(elem)  # type: ignore[union-attrs]
            cell["bounds"].append(bound)  # type: ignore[union-attrs]
    overlays: Dict[int, Tuple[int, int, str, Optional[int]]] = {}
    splits: List[Tuple[int, int]] = []
    for base in sorted(raw):
        cell = raw[base]
        if cell["elems"] != {"byte"} or not cell["bounds"]:
            continue
        count = max(cell["bounds"]) + 1  # type: ignore[operator]
        extent = count
        if any(other < base + extent and base < other_end
               for other, other_end in [
                   (o, o + c * s)
                   for o, (c, s, _, _) in tables.items()]):
            continue
        clash = False
        for rec_base, layout in records.items():
            other_end = rec_base + layout[0] * layout[1]
            if rec_base < base + extent and base < other_end:
                clash = True
                break
        if clash:
            continue
        overlays[base] = OverlayLayout(count, 1, "byte", None)
        splits.append((base, 1))
    splits.sort()
    return overlays, splits


class RecordLayout(tuple):
    """(count, stride, fields) of a carved record table plus its lower bound.

    `lo` is the source array's first index. A 1-based source array
    (`array[1..N]`) folds one stride out of every code address, and
    only that declaration reproduces the original's bytes: declaring
    it `[0..N-1]` and indexing `[I - 1]` adds a `dec ax`
    (probes/py/arrlo1_probe.py).
    """

    lo: int

    def __new__(cls, count: int, stride: int, fields: tuple,
                lo: int = 0) -> "RecordLayout":
        self = super().__new__(cls, (count, stride, fields))
        self.lo = lo
        return self

    def __getnewargs__(self) -> tuple:
        return self[0], self[1], self[2]


def _layout_lo(layout: object) -> int:
    return getattr(layout, "lo", 0)


class OverlayLayout(tuple):
    """(count, stride, elem, capacity) of a file-I/O overlay table.

    Mirrors RecordLayout: the tuple carries the plain-table
    layout, and the `overlay` flag marks file-I/O-evidenced
    provenance (see sweep_overlay_tables). The flag tells
    the declaration emitter to spell the layout absolute
    over its anchor filler instead of failing the block
    for want of an item; every other consumer reads the
    tuple half only.
    """

    overlay: bool

    def __new__(cls, count: int, stride: int, elem: str,
                capacity: Optional[int]) -> "OverlayLayout":
        self = super().__new__(cls, (count, stride, elem, capacity))
        self.overlay = True
        return self

    def __getnewargs__(self) -> tuple:
        return self[0], self[1], self[2], self[3]


def _reassigns_index(ins: "Insn") -> bool:
    """True when `ins` overwrites di or si (a nested index head).

    mov/pop/les/lds/lea into di/si start a fresh index value;
    updates (add/sub/shl) and ax/dx writers (mul) keep the
    chain's register, so consumers past them still anchor.
    """
    raw = ins.raw
    if not raw:
        return False
    if raw[0] in (0x5E, 0x5F):
        return True
    if raw[0] in (0xBE, 0xBF):
        return True
    if raw[0] in (0x8B, 0x8D, 0xC4, 0xC5) and len(raw) >= 2:
        return (raw[1] >> 3) & 7 in (6, 7)
    if raw[0] == 0x89 and len(raw) >= 2:
        modrm = raw[1]
        return modrm >> 6 == 3 and modrm & 7 in (6, 7)
    return False


def _word_anchor_kind(tail: Sequence["Insn"], pos: int) -> str:
    """Anchor kind for one `word ptr [di/si + D]` consumer.

    A register load widened sign-extended (`cwd`, probes
    T464/T465 in probes/py/idxscale_probe.py) evidences an
    Integer field; widened zero-extended (`xor dx, dx`)
    evidences Word. Stores, compares, mul-reads, and loads
    widened neither way stay neutral "word", and a `cwd`
    feeding div/idiv is divider setup, not a widening.
    """
    ins = tail[pos]
    if ins.raw[:1] == b"\x8b" and pos + 1 < len(tail):
        wide = tail[pos + 1]
        if not wide.reloc and wide.raw == b"\x99":
            if pos + 2 >= len(tail):
                return "integer"
            third = tail[pos + 2]
            if third.reloc or len(third.raw) < 2 \
                    or third.raw[:1] != b"\xf7" \
                    or (third.raw[1] >> 3) & 7 not in (6, 7):
                return "integer"
        elif not wide.reloc and wide.raw == b"\x31\xd2":
            return "uword"
    return "word"


def sweep_record_tables(
        data: bytes, paragraphs: Sequence[int],
        main_insns: Sequence["Insn"],
        tables: Dict[int, Tuple[int, int, str, Optional[int]]],
        pre_entry: bytes = b"",
        pre_relocs: FrozenSet[int] = frozenset()
        ) -> Dict[int, Tuple[int, int,
                             Tuple[Tuple[int, str, Optional[int]], ...]]]:
    """Record-table layouts from clustered index uses.

    Item 6 statement catalog. Same scopes, counters, and
    uses as sweep_data_tables, but anchors group by
    stride: an explicit `add di, BASE` anchors its base,
    and folded `[di + D]` consumers (stores, compares,
    mul-reads, `les`) anchor their displacement. Anchors
    with equal stride clustering inside one stride window
    form a record at the lowest anchor when every field
    has unanimous evidence, fields tile [0, stride)
    exactly from offset zero (byte 1, word/integer 2,
    pointer 4, string capacity + 1 with explicit
    capacity), a bound counter sizes it, and its extent
    overlaps neither the unanimous tables nor a fellow
    cluster. A sign-extended word load votes Integer, a
    zero-extended one Word (see _word_anchor_kind). A
    1-based source
    array folds one stride out of every code address; when
    the folded cluster does not tile but direct field
    accesses confirm the next stride's base, the layout
    shifts there, uses the maximum bound as the count, and
    supersedes the folded string table it contains. When
    no direct access confirms the shift but the code-base
    tile is blocked solely by overlap while the shifted
    tile is free (every string anchor explicit-capacity),
    the shift is unambiguous and the layout shifts
    anyway. Pre-entry shells evidence shapes only through
    their explicit-base call tails (str_insert dests,
    whole-element Writes); their scaled reads replicate
    callee loops with shell-private counters and stale
    scales, and their absolute touches are shell-private
    logic, so neither widens clusters nor gates tiles.
    Single-anchor clusters tile as one-field layouts
    only on unit/main-body bound evidence (see
    _cell_full_bounds); shell-only singletons stay with
    the unanimous path. Rows decline without a layout
    instead of guessing shapes.
    Returns base -> (count, stride, ((off, kind, capacity),
    ...)) with fields in offset order.
    """
    from .reconstruct import analyse

    mz = parse_mz(data)
    art, _, system_seg, _, _ = analyse(data)
    if art.version != "7.0" or system_seg is None:
        return {}
    bounds = dict(mz.relocation_segment_ranges())
    if system_seg not in bounds:
        return {}
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    scoped, counts = _table_scopes_counts(data, paragraphs, main_insns,
                                           pre_entry, pre_relocs)
    fields: Dict[Tuple[int, int],
                 Dict[str, object]] = {}

    def anchors(counter: Tuple[object, str, int], factor: int,
                base: Optional[int], end: int,
                body: Sequence["Insn"]) -> List[Tuple[int, str,
                                                     Optional[int]]]:
        found: List[Tuple[int, str, Optional[int]]] = []
        tail = body[end:end + 6]
        if base is not None:
            if len(tail) >= 5 and tail[0].raw == b"\x1e" \
                    and tail[1].raw == b"\x57":
                mov, push, call = tail[2:5]
                if mov.raw[:1] == b"\xb8" and len(mov.raw) == 3 \
                        and not mov.reloc and push.raw == b"\x50" \
                        and not push.reloc and call.id == X86_INS_LCALL \
                        and call.far_call is not None:
                    shape = helpers.get(call.far_call[1])
                    if shape is not None \
                            and shape.name == "str_insert":
                        # The table arm is the LAST arm (dest):
                        # its element takes the maxlen (probe
                        # tablesrc dest order). The table arm
                        # FIRST (source, probe tablesrc_probe.py
                        # S1: `D := Tab[I].Name`) leaves the
                        # dest arm, maxlen, and call after its
                        # own pushes: match that tail too and
                        # read the source element's capacity
                        # from the record tiling (capacity None
                        # here; the word/byte consumers size the
                        # sibling fields).
                        capacity = int.from_bytes(mov.raw[1:3],
                                                  "little")
                        found.append((base, "string", capacity))
                elif mov.raw == b"\x31\xc0" and push.raw == b"\x50" \
                        and not push.reloc \
                        and call.id == X86_INS_LCALL \
                        and call.far_call is not None:
                    shape = helpers.get(call.far_call[1])
                    if shape is not None \
                            and shape.name == "text_write_str":
                        found.append((base, "string", factor - 1))
                else:
                    # A table-element source (probe
                    # tablesrc_probe.py S1): `push ds ; push di`
                    # close the source arm, then the dest arm,
                    # the maxlen, and the copy call follow. The
                    # six-wide tail holds only five of those;
                    # read two further for the maxlen push (the
                    # row verifies the call). The maxlen is the
                    # dest's, so the element stays capacity None
                    # for tiling.
                    wide = body[end:end + 8]
                    rest = wide[2:]
                    if len(rest) >= 6 and rest[0].id == X86_INS_LEA \
                            and not rest[0].reloc \
                            and rest[1].raw == b"\x16" \
                            and not rest[1].reloc \
                            and rest[2].raw == b"\x57" \
                            and not rest[2].reloc \
                            and rest[3].raw[:1] == b"\xb8" \
                            and len(rest[3].raw) == 3 \
                            and not rest[3].reloc \
                            and rest[4].raw == b"\x50" \
                            and not rest[4].reloc \
                            and rest[5].id == X86_INS_LCALL \
                            and rest[5].far_call is not None:
                        shape = helpers.get(rest[5].far_call[1])
                        if shape is not None \
                                and shape.name == "str_insert":
                            found.append((base, "string", None))
            return found
        for pos, ins in enumerate(tail):
            if ins.reloc:
                continue
            if _reassigns_index(ins):
                # A nested index recomputes di/si (the 0x46C3
                # stride-15 read under a stride-4 scale): later
                # consumers belong to the new index, not this
                # chain, so anchoring stops here (probes
                # T581/T461/T462 in
                # probes/py/idxscale_probe.py pin the direct
                # and nested shapes).
                break
            match = re.search(r"\[(di|si) \+ (0x[0-9a-f]+)\]", ins.text)
            if match is None:
                continue
            disp = int(match.group(2), 16)
            if "byte ptr" in ins.text:
                found.append((disp, "byte", None))
            elif "word ptr" in ins.text:
                found.append((disp, _word_anchor_kind(tail, pos), None))
            elif ins.id == X86_INS_LES:
                found.append((disp, "pointer", None))
        return found

    for scope, body in scoped:
        for counter, factor, base, end in sweep_table_uses(
                body, scope):
            if factor <= 0:
                continue
            for disp, kind, capacity in anchors(
                    counter, factor, base, end, body):
                key = (factor, disp)
                cell = fields.setdefault(
                    key, {"elems": set(), "bounds": [],
                          "immediate": []})
                cell["elems"].add((kind, capacity))  # type: ignore[union-attrs]
                bound = _loop_bound_after(body, end, counter, scope)
                if bound is not None:
                    cell["immediate"].append((counter, bound))  # type: ignore[union-attrs]
                elif counter in counts:
                    cell["bounds"].append((counter, counts[counter]))  # type: ignore[union-attrs]
    direct_bytes: Set[int] = set()
    direct_words: Set[int] = set()
    direct_strings: Dict[int, int] = {}
    for scope, body in scoped:
        if isinstance(scope, tuple) and scope[:1] == ("pre",):
            # Shell absolute touches are shell-private logic
            # (scalar globals and flags at table addresses),
            # not table indexing: only main and unit bodies
            # gate shifted tiles and single-anchor folds.
            continue
        for pos, ins in enumerate(body):
            if ins.reloc:
                continue
            match = re.search(r"\[(0x[0-9a-f]+)\]", ins.text)
            if match is not None:
                addr = int(match.group(1), 16)
                if "byte ptr" in ins.text:
                    direct_bytes.add(addr)
                elif "word ptr" in ins.text:
                    direct_words.add(addr)
            if pos + 5 < len(body):
                window = body[pos:pos + 6]
                mov, push_ds, push_di, size, push_size, call = window
                if mov.raw[:1] == b"\xbf" and len(mov.raw) == 3 \
                        and not mov.reloc and push_ds.raw == b"\x1e" \
                        and push_di.raw == b"\x57" \
                        and size.raw[:1] == b"\xb8" \
                        and len(size.raw) == 3 and not size.reloc \
                        and push_size.raw == b"\x50" \
                        and call.id == X86_INS_LCALL \
                        and call.far_call is not None:
                    shape = helpers.get(call.far_call[1])
                    if shape is not None and shape.name == "str_insert":
                        direct_strings[int.from_bytes(mov.raw[1:3],
                                                      "little")] = \
                            int.from_bytes(size.raw[1:3], "little")

    def folded_table(actual: int, off: int, factor: int) -> Optional[int]:
        base = actual + off - factor
        layout = tables.get(base)
        if layout is None or layout[1] != factor \
                or layout[2] != "string":
            return None
        return base

    other = sorted(
        (base, base + count * stride)
        for base, (count, stride, _, _) in tables.items())
    layouts: Dict[int, Tuple[int, int,
                             Tuple[Tuple[int, str, Optional[int]], ...]]] = {}
    by_factor: Dict[int, List[int]] = {}
    for (factor, disp) in fields:
        by_factor.setdefault(factor, []).append(disp)

    def groups(factor: int) -> List[List[int]]:
        out: List[List[int]] = []
        for disp in sorted(set(by_factor[factor])):
            if out and disp - out[-1][0] < factor:
                out[-1].append(disp)
            else:
                out.append([disp])
        return out

    # A folded 1-based array of strings has one anchor per element
    # (the string is the whole element), so it never clusters into
    # a multi-field record. A direct string access at the next
    # stride's base confirms the fold: declare the array at the
    # actual base with the source lower bound 1 and drop the folded
    # table it contains (probes/py/arrlo1_probe.py: only [1..N]
    # reproduces the bytes).
    for factor in sorted(by_factor):
        for group in groups(factor):
            if len(group) != 1:
                continue
            disp = group[0]
            cell = fields[(factor, disp)]
            if set(cell["elems"]) != {("string", factor - 1)} \
                    or not _cell_bounds(cell):
                continue
            actual = disp + factor
            if direct_strings.get(actual) != factor - 1:
                continue
            table = tables.get(disp)
            if table is None or table[1] != factor \
                    or table[2] != "string":
                continue
            count = max(_cell_bounds(cell))
            if count <= 0:
                continue
            own = (disp, disp + table[0] * factor)
            extent = count * factor
            if any(other < actual + extent and actual < other_end
                   for other, other_end in other if (other, other_end) != own):
                continue
            del tables[disp]
            layouts[actual] = RecordLayout(
                count, factor, ((0, "string", factor - 1),), 1)
    other = sorted(
        (base, base + count * stride)
        for base, (count, stride, _, _) in tables.items())
    spans: List[Tuple[int, int]] = list(other)
    for actual, layout in layouts.items():
        spans.append((actual, actual + layout[0] * layout[1]))
    # Coarse-to-fine: big strides place first, so a small
    # layout never evicts a big pinned one it overlaps (the
    # game 0x3732 word array overlaps 0x31EA[40]'s string
    # tail; both read true on their used bytes, so the
    # overlap needs a use-based theory before either yields).
    for factor in sorted(by_factor, reverse=True):
        disps = sorted(set(by_factor[factor]))
        clusters: List[List[int]] = []
        cluster: List[int] = []
        for disp in disps:
            if cluster and disp - cluster[0] >= factor:
                if len(cluster) == 1:
                    clusters.append(cluster)
                cluster = [disp]
            else:
                cluster.append(disp)
                if len(cluster) >= 2:
                    clusters.append(list(cluster))
        if len(cluster) == 1:
            clusters.append(cluster)
        # Multi-anchor clusters place before singletons of
        # the same stride (stable: formation order keeps).
        clusters.sort(key=len, reverse=True)
        for cluster in clusters:
            if len(cluster) == 1 and not _cell_full_bounds(
                    fields[(factor, cluster[0])]):
                continue
            base = cluster[0]
            cells = [(anchor, fields[(factor, anchor)])
                     for anchor in cluster]
            # A use's own loop test sizes its table: a
            # fallback from a counter that already observes
            # its enclosing loop's bound in the same cell is
            # an unrelated loop reusing that counter (one
            # shell frame local drives several loops with
            # different bounds over different tables - the
            # 0x346 D-var table's bound-20 loops share their
            # counters with bound-200/2000 loops elsewhere),
            # so the enclosing loop's bound wins for that
            # counter. Other counters keep the maximum.
            if any(not _cell_bounds(cell) for _, cell in cells):
                continue
            bound_vals = [b for _, cell in cells
                          for b in _cell_bounds(cell)]

            def tile(actual: int, shifted: bool,
                     need_direct: bool = True
                     ) -> Optional[List[Tuple[int, str, Optional[int]]]]:
                offsets: List[Tuple[int, str, Optional[int]]] = []
                direct_hits = 0
                for anchor, cell in cells:
                    off = anchor - base
                    elems = set(cell["elems"])
                    if shifted and "string" in {kind for kind, _ in elems}:
                        elems = {(kind, cap) for kind, cap in elems
                                 if kind == "string"}
                    kinds = {kind for kind, _ in elems}
                    if kinds <= {"word", "integer", "uword"} \
                            and all(cap is None
                                    for _, cap in elems):
                        # Signedness votes (see _word_anchor_kind):
                        # neutral stores/compares/mul-reads carry
                        # no vote, so unanimous sign-extended
                        # loads declare Integer; any
                        # zero-extended load keeps Word.
                        if "integer" in kinds and "uword" not in kinds:
                            elems = {("integer", None)}
                        else:
                            elems = {("word", None)}
                    if len(elems) != 1:
                        # A capacity-None source anchor duplicates
                        # an explicit-capacity dest anchor for the
                        # same element (probe tablesrc_probe.py:
                        # the S1 source use and the dest-order
                        # use): keep the explicit capacity. A
                        # capacity-None byte anchor at a string
                        # anchor is the string's own length
                        # byte: absorb it. A factor-1 capacity
                        # (the whole-element Write default) loses
                        # to a measured maxlen cap in the same
                        # cell or a sibling anchor (see the D-var
                        # table at 0x346: `Write` whole reads
                        # beside `str_insert` dest caps).
                        strcaps = {cap for kind, cap in elems
                                   if kind == "string"
                                   and cap is not None}
                        if strcaps and (factor - 1) in strcaps \
                                and (len(strcaps) > 1 or any(
                                    kind == "string" and cap is not None
                                    for anchor2, cell2 in cells
                                    if anchor2 != anchor
                                    for kind, cap in cell2["elems"])):
                            strcaps.discard(factor - 1)
                        if {kind for kind, cap in elems
                                if cap is not None} <= {"string", "byte"} \
                                and len(strcaps) == 1:
                            elems = {("string", next(iter(strcaps)))}
                        elif {kind for kind, _ in elems} == {"string"} \
                                and len(strcaps) == 1:
                            elems = {("string", next(iter(strcaps)))}
                        else:
                            return None
                    kind, capacity = next(iter(elems))
                    addr = actual + off
                    if kind == "byte":
                        if shifted and addr in direct_bytes:
                            direct_hits += 1
                    elif kind in ("word", "integer"):
                        if shifted and addr in direct_words:
                            direct_hits += 1
                    elif kind == "pointer":
                        if shifted and addr in direct_words:
                            direct_hits += 1
                    elif kind == "string":
                        if shifted:
                            if addr in direct_strings:
                                capacity = direct_strings[addr]
                                direct_hits += 1
                            elif capacity == factor - 1:
                                return None
                        # A capacity-None string (a table-element
                        # source arm evidences the element but
                        # not its maxlen, probe tablesrc_probe.py
                        # S1) sizes by contiguity: the tiling
                        # check below already forces fields
                        # back-to-back, so the string runs to
                        # the next field's offset (the game
                        # 0x167A record: string to the word at
                        # +101, capacity 100).
                        if capacity is None and not shifted:
                            later = [a2 - base for a2, _ in cells
                                     if a2 - base > off]
                            if not later:
                                return None
                            capacity = min(later) - off - 1
                            if capacity is None or capacity < 0:
                                return None
                        if capacity is None:
                            return None
                    else:
                        return None
                    offsets.append((off, kind, capacity))
                offsets.sort()
                if not offsets or offsets[0][0] != 0:
                    return None
                cursor = 0
                sized: List[Tuple[int, str, Optional[int]]] = []
                for off, kind, capacity in offsets:
                    if off != cursor:
                        return None
                    if kind == "byte":
                        cursor += 1
                    elif kind in ("word", "integer"):
                        cursor += 2
                    elif kind == "pointer":
                        cursor += 4
                    elif kind == "string" and capacity is not None:
                        cursor += capacity + 1
                    else:
                        return None
                    sized.append((off, kind, capacity))
                if cursor != factor:
                    return None
                if shifted and need_direct and direct_hits == 0:
                    return None
                return sized

            # The 1-based (shifted) tile first: a folded source
            # array tiles at the code address too, and the
            # unshifted layout can cover a genuine scalar or
            # string cell (the game 0x167A record sits inside
            # the open string G15DA, whose claim the element
            # uses never defeat). The shifted tile's direct
            # evidence gates keep it strict; fall back to the
            # code-address tile only when it declines.
            actual = base + factor
            count = max(bound_vals)
            if count > 0:
                shifted_sized = tile(actual, True)
            else:
                shifted_sized = None
            if shifted_sized is None and count > 0:
                # Unambiguous folded placement (see the
                # docstring): the code-base tile is sound
                # but overlaps an existing span while the
                # shifted tile is free. The shifted tile
                # rejects capacity-None strings itself, so
                # every string field stays explicit.
                if tile(base, False) is not None and any(
                        other < base + (count + 1) * factor
                        and base < other_end
                        for other, other_end in spans):
                    shifted_sized = tile(actual, True,
                                         need_direct=False)
            if shifted_sized is not None:
                folded = {folded_table(actual, off, factor)
                          for off, kind, _ in shifted_sized
                          if kind == "string"}
                folded.discard(None)
                extent = count * factor
                superseded = {(fb, fb + tables[fb][0] * factor)
                              for fb in folded if fb is not None}
                if not any(base2 < actual + extent and actual < end2
                           for base2, end2 in spans
                           if (base2, end2) not in superseded):
                    for fb in folded:
                        del tables[fb]
                    spans[:] = [span for span in spans
                                if span not in superseded]
                    spans.append((actual, actual + extent))
                    layouts[actual] = RecordLayout(
                        count, factor, tuple(shifted_sized), 1)
                    continue

            sized = tile(base, False)
            if sized is not None:
                count = max(bound_vals) + 1
                extent = count * factor
                if not any(other < base + extent and base < other_end
                           for other, other_end in spans):
                    spans.append((base, base + extent))
                    layouts[base] = (count, factor, tuple(sized))
                    continue
                # A folded 1-based source array can tile at
                # the code address and still overlap the table
                # it contains; try its actual base before
                # yielding to the overlapping table.

            actual = base + factor
            count = max(bound_vals)
            if count <= 0:
                continue
            sized = tile(actual, True)
            if sized is None:
                continue
            folded = {folded_table(actual, off, factor)
                      for off, kind, _ in sized if kind == "string"}
            folded.discard(None)
            extent = count * factor
            superseded = {(fb, fb + tables[fb][0] * factor)
                          for fb in folded if fb is not None}
            if any(base2 < actual + extent and actual < end2
                   for base2, end2 in spans
                   if (base2, end2) not in superseded):
                continue
            for fb in folded:
                del tables[fb]
            spans[:] = [span for span in spans if span not in superseded]
            spans.append((actual, actual + extent))
            layouts[actual] = RecordLayout(count, factor, tuple(sized), 1)
    return layouts


def scrub_var_evidence(global_items: Sequence[Tuple[str, int, int]],
                       evidence: Dict[int, str],
                       reserved: Optional[Set[int]] = None
                       ) -> Dict[int, str]:
    """Drop var evidence no carve can honor, deterministically.

    Item 6 statement catalog. Even offsets inside filler
    gaps carve to word/integer cells and word/integer
    cells agree or upgrade; anything else - odd offsets
    (TPC word-aligns multi-byte items, so those stores
    are element accesses, never variables), string/bytes
    extents (string surgery, not variables), tables,
    records, pointers, or uncovered offsets - would fail
    the whole refinement, vetoing every honest cell with
    it. Scrubbed evidence stays bytes, exactly like
    unparsable shapes.

    A byte cell is the exception: it has no alignment
    rule, so a byte-width reference inside a filler gap
    carves a one-byte cell at any offset (the gap's
    bytes are unclaimed either way). `reserved` names the
    offsets the string, table and record models own: a byte
    cell may not carve into one, or the record loses it.
    """
    kept: Dict[int, str] = {}
    for offset, kind in evidence.items():
        pos = next((n for n, (_, off, size) in enumerate(global_items)
                    if off <= offset < off + size), None)
        if pos is None:
            continue
        if kind == "byte":
            if global_items[pos][0] != "filler":
                continue
            if reserved and offset in reserved:
                continue
            kept[offset] = kind
            continue
        if offset % 2:
            continue
        if global_items[pos][0] not in ("filler", "word", "integer"):
            continue
        kept[offset] = kind
    return kept


def refine_global_items(global_items: Sequence[Tuple[str, int, int]],
                        evidence: Dict[int, str],
                        word_cells: Optional[Set[int]] = None
                        ) -> Optional[List[Tuple[str, int, int]]]:
    """Refine filler entries with unit-evidenced word/integer kinds.

    Carves exact 2-byte fields out of filler gaps (4-byte
    pointer fields for `pointer` evidence - a far pointer is
    two words, always even-aligned; leftovers stay filler); inferred non-filler kinds are immutable, except a
    word field with integer evidence upgrades: the evidence marks
    only airtight signedness (a signed jump the compiler never
    emits for Word, like _integer_refs), so the field was
    under-evidenced, not contested - and every consumer declines
    on kind mismatch, so bytes hold either way. A filler with
    `word` evidence is the generic 2-byte shape (stores, copies,
    Random limits): it carves Integer by default and Word only at
    an offset in `word_cells` (airtight unsigned use; None keeps
    the caller's evidence kind). Anything else
    uncarvable - an unknown kind, an odd offset, a gap overrun,
    an overlap, an offset no item covers - fails the whole
    refinement (None) so the unit keeps its OMF bytes. Layout is
    preserved by construction: every replacement tiles its
    filler's bytes exactly.
    """
    for kind in evidence.values():
        if kind not in ("word", "integer", "pointer", "byte"):
            return None
    items = list(global_items)
    filler_hits: Dict[int, List[Tuple[int, str]]] = {}
    for offset, kind in evidence.items():
        pos = next((n for n, (_, off, size) in enumerate(items)
                    if off <= offset < off + size), None)
        if pos is None:
            return None
        item_kind, _, _ = items[pos]
        if kind == "byte" and item_kind != "filler":
            # A byte cell inside a named cell cannot be carved
            # separately: the wider cell wins and the note drops
            # (the guest keeps addressing the wider cell).
            continue
        if item_kind == "filler":
            filler_hits.setdefault(pos, []).append((offset, kind))
        elif item_kind == "integer":
            continue
        elif item_kind == "word" and kind == "word":
            continue
        elif item_kind == "word" and kind == "integer":
            # Airtight signedness (see unit_var_evidence): the
            # field was under-evidenced, not contested - upgrade
            # it in place. Consumers decline on kind mismatch,
            # so bytes hold either way.
            _, off0, size0 = items[pos]
            if offset != off0 or size0 != 2:
                return None
            items[pos] = ("integer", off0, size0)
        elif item_kind == "pointer":
            # A carved pointer cell is layout-final like a
            # longint: only same-kind evidence agrees with it,
            # anything else contests the carve and fails the
            # refinement.
            if kind != "pointer":
                return None
            continue
        elif item_kind == "bytes":
            # Byte arrays are layout-final dense-evidence runs, not
            # carvable filler: word evidence on a member refines
            # nothing (element access still addresses the array).
            continue
        elif item_kind in ("longint",):
            # Fixed-layout cells: evidence of a signed access
            # (a word compare of a longint half) cannot carve
            # them, so the layout wins and the note is dropped
            # instead of failing the refinement.
            continue
        else:
            return None
    out: List[Tuple[str, int, int]] = []
    for pos, (kind, off, size) in enumerate(items):
        if pos not in filler_hits:
            out.append((kind, off, size))
            continue
        cursor = off
        for target, name in sorted(filler_hits[pos]):
            width = 4 if name == "pointer" else (
                1 if name == "byte" else 2)
            if name == "byte":
                # A byte cell carves out of a filler gap without
                # an alignment rule; an overlap with an earlier
                # carve drops the note instead of failing the
                # whole refinement.
                if target < cursor or target + width > off + size:
                    continue
            elif target < cursor or target + width > off + size \
                    or target % 2:
                return None
            if name == "word" and word_cells is not None \
                    and target not in word_cells:
                name = "integer"
            if target > cursor:
                out.append(("filler", cursor, target - cursor))
            out.append((name, target, width))
            cursor = target + width
        if cursor < off + size:
            out.append(("filler", cursor, off + size - cursor))
    return out


def _is_gplus(full: Sequence[Insn]) -> bool:
    """Whether a span's shell uses the {$G+} spellings
    (`enter` head or `leave` tail), so its regenerated form
    needs the directive in scope."""
    return bool(full) and (full[0].id == X86_INS_ENTER
                           or (len(full) >= 2
                               and full[-2].raw == b"\xC9"))


def _split_span_shell(insns: List[Insn], start: int, end: int,
                      system_seg: Optional[int], near: bool = False
                      ) -> Optional[Tuple[int, int, int, Optional[int], int, int, bool]]:
    """Shell cut points for one span: (check_end, sub_end, epi_start,
    check_off, sub_sp, ret, far), else None.

    Cuts the standard TPC frame shell around the convertible
    middle: `push bp; mov bp, sp` (ends at `check_end` when no
    check pair follows), an optional StackCheck pair (`xor ax,
    ax` or `mov ax, N` plus a 5-byte far System call, ending
    at `check_end` with its helper in `check_off`), an
    optional `sub sp, N` (`81 EC`/`83 EC`, ending at
    `sub_end` - a `mov ax, M` disagreeing with it keeps OMF),
    and the epilogue (an optional `mov sp, bp`, `pop bp`,
    then a far `ret`/`retf` with optional `N`, starting at
    `epi_start`). The {$G+} spellings cut identically
    (probes/py/gplusframe_probe.py, gplusregen_probe.py):
    an `enter N,0` head is head plus allocation in one (its
    immediate is `sub_sp`, no check pair ever follows), and
    a `leave` tail replaces `[mov sp,bp] pop bp` outright.
    TPC regenerates exactly this shell from a
    matching header - bare frame, ambient check consensus
    (the pair drops only then; otherwise it stays in BASM
    under `$S-`), declared locals sized to the dropped
    `sub sp` minus string temporaries, declared params sized
    to the dropped `ret N` (probes FARFR/STACKCHECK/FRM) - so
    only the middle renders, as Pascal statements or BASM.
    Anything else (missing frame, gapped sweep, unknown
    prologue bytes, a nonstandard tail) keeps the OMF path.
    `near` takes the main program's shells instead: the same
    head, a `ret`/`ret N` tail (probe NF* in
    probes/py/nearframe_probe.py: TPC rebuilds the near shell
    from the header and locals exactly like the far one).
    """
    if len(insns) < 3:
        return None
    enter = insns[0].id == X86_INS_ENTER \
        and len(insns[0].raw) == 4 and insns[0].raw[3] == 0
    if not enter and not (insns[0].raw == b"\x55"
                          and insns[1].raw == b"\x89\xE5"):
        return None
    if insns[0].addr != start or insns[-1].end != end:
        return None
    if any(left.end != right.addr
           for left, right in zip(insns, insns[1:])):
        return None
    pos = 1 if enter else 2
    check_off: Optional[int] = None
    mov_size: Optional[int] = None
    if not enter and pos + 1 < len(insns):
        setup, call = insns[pos], insns[pos + 1]
        if len(call.raw) == 5 and call.far_call is not None \
                and call.far_call[0] == system_seg:
            if setup.raw == b"\x31\xC0":
                mov_size = 0
            elif setup.raw[:1] == b"\xB8" and len(setup.raw) == 3:
                mov_size = int.from_bytes(setup.raw[1:3], "little")
            if mov_size is not None:
                check_off = call.far_call[1]
                pos += 2
    check_end = insns[pos].addr if pos < len(insns) else end
    sub_sp = int.from_bytes(insns[0].raw[1:3], "little") if enter else 0
    sub_end = check_end
    if not enter and pos < len(insns) \
            and insns[pos].raw[:2] == b"\x81\xEC" \
            and len(insns[pos].raw) == 4:
        sub_sp = int.from_bytes(insns[pos].raw[2:4], "little")
        pos += 1
        sub_end = insns[pos].addr if pos < len(insns) else end
    elif not enter and pos < len(insns) \
            and insns[pos].raw[:2] == b"\x83\xEC" \
            and len(insns[pos].raw) == 3:
        sub_sp = insns[pos].raw[2]
        pos += 1
        sub_end = insns[pos].addr if pos < len(insns) else end
    if mov_size is not None and mov_size != sub_sp:
        return None
    if len(insns) - pos < 2:
        return None
    last = insns[-1]
    ret_op, retn_op = (b"\xC3", b"\xC2") if near else (b"\xCB", b"\xCA")
    if last.raw == ret_op:
        ret, far = 0, not near
    elif len(last.raw) == 3 and last.raw[:1] == retn_op:
        ret = int.from_bytes(last.raw[1:3], "little")
        far = not near
    else:
        # Near shells regenerate unprobed - a later probe
        # extends this; today such spans keep OMF.
        return None
    prev = insns[-2]
    if prev.raw == b"\xC9":
        # `leave` covers the whole epilogue head under {$G+},
        # sized frame or not: no mov_sp pairing to check.
        epi_start = prev.addr
    elif prev.raw == b"\x5D":
        epi_start = prev.addr
        has_mov_sp = False
        if len(insns) >= 3 and pos <= len(insns) - 3 \
                and insns[-3].raw == b"\x89\xEC":
            epi_start = insns[-3].addr
            has_mov_sp = True
        if bool(has_mov_sp) != bool(sub_sp):
            # TPC pairs `mov sp, bp` with a sized frame exactly:
            # a bare epilogue never carries it and a sized one
            # never drops it. Anything else is not a TPC shell.
            return None
    else:
        return None
    if sub_end > epi_start:
        return None
    return check_end, sub_end, epi_start, check_off, sub_sp, ret, far


_RAW_SHELL_HEAD = (
    "pushf", "push ax", "push bx", "push cx", "push dx",
    "push si", "push di", "push ds", "push es")
_RAW_SHELL_TAIL = (
    "pop es", "pop ds", "pop di", "pop si",
    "pop dx", "pop cx", "pop bx", "pop ax", "popf", "ret")
_INTERRUPT_SHELL_HEAD = (
    "push ax", "push bx", "push cx", "push dx",
    "push si", "push di", "push ds", "push es",
    "push bp", "mov bp, sp")
_INTERRUPT_SHELL_TAIL = (
    "leave", "pop es", "pop ds", "pop di", "pop si",
    "pop dx", "pop cx", "pop bx", "pop ax", "iret")
_SEGMENT_SYMBOL = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _contiguous_shell(full: Sequence[Insn], start: int, end: int) -> bool:
    """The located span decodes with no gaps, like a standard shell."""
    return bool(full) and full[0].addr == start and full[-1].end == end \
        and all(left.end == right.addr
                for left, right in zip(full, full[1:]))


def _split_raw_span_shell(full: List[Insn], start: int, end: int
                          ) -> Optional[Tuple[str, List[Insn]]]:
    """A pushf-balanced `assembler;` shell, or None.

    TPC appends the closing RET to every `assembler;` body
    (probes/py/assemblerret_probe.py, both toolchains), so the
    emitted body keeps the manual saves/restores and drops only
    that final byte. The explicit-`ret` twin proves retaining it
    would duplicate the transfer.
    """
    if len(full) < len(_RAW_SHELL_HEAD) + len(_RAW_SHELL_TAIL) + 1:
        return None
    texts = [ins.text for ins in full]
    if tuple(texts[:len(_RAW_SHELL_HEAD)]) != _RAW_SHELL_HEAD:
        return None
    if tuple(texts[-len(_RAW_SHELL_TAIL):]) != _RAW_SHELL_TAIL:
        return None
    if not _contiguous_shell(full, start, end):
        return None
    return "assembler", full[:-1]


def _split_interrupt_span_shell(full: List[Insn], start: int, end: int,
                                data_para: int
                                ) -> Optional[Tuple[str, List[Insn]]]:
    """An `interrupt;` shell around an all-`asm` body, or None.

    TPC regenerates the register saves, frame, DS reload,
    restores, and `iret` from the `interrupt` header itself
    (probes/py/interruptframe_probe.py, both toolchains -
    the `mov ax, seg ; mov ds, ax` pair follows `mov bp, sp`
    even with no global references), so the emitted body is
    only the operations between the shells. A relocated
    `mov ax` naming the data paragraph plus `mov ds, ax`
    right after the frame setup drops with the head;
    anything else stays.
    """
    if len(full) < len(_INTERRUPT_SHELL_HEAD) + \
            len(_INTERRUPT_SHELL_TAIL) + 1:
        return None
    texts = [ins.text for ins in full]
    if tuple(texts[:len(_INTERRUPT_SHELL_HEAD)]) != _INTERRUPT_SHELL_HEAD:
        return None
    if tuple(texts[-len(_INTERRUPT_SHELL_TAIL):]) != \
            _INTERRUPT_SHELL_TAIL:
        return None
    if not _contiguous_shell(full, start, end):
        return None
    body = full[len(_INTERRUPT_SHELL_HEAD):-len(_INTERRUPT_SHELL_TAIL)]
    if len(body) >= 3:
        load, loadds = body[0], body[1]
        if load.id == X86_INS_MOV and load.raw[:1] == b"\xb8" \
                and len(load.raw) == 3 and load.reloc \
                and int.from_bytes(load.raw[1:3], "little") == data_para \
                and loadds.raw == b"\x8e\xd8" and not loadds.reloc:
            body = body[2:]
    return "interrupt", body


def _segment_data_symbol(variables: Dict[int, Tuple[str, str]]
                         ) -> Optional[str]:
    """One declared data-segment name for a `seg` expression.

    Every synthetic global lives in the same data segment, so any
    declared bare name carries the linked paragraph. Qualified
    guest names stay out: the committed `seg` probe pins only the
    bare spelling.
    """
    for _, (name, _) in sorted(variables.items()):
        if _SEGMENT_SYMBOL.fullmatch(name) and not name.startswith("_"):
            return name
    return None


def _segment_const_symbol(ins: Insn, paragraph: int, data_para: int,
                          data_symbol: Optional[str],
                          code_symbol: str) -> Optional[Insn]:
    """A loader-fixed segment word as a `seg` expression, or None.

    A relocated `mov reg, imm16` is not a plain constant: the DOS
    loader fixes the word to the linked paragraph. `seg SYMBOL`
    regenerates the same B8 opcode plus fixup for a symbol in the
    same segment (probes/py/segload_probe.py, both toolchains).
    Anything else stays a link-safety decline.
    """
    if not ins.reloc or ins.id != X86_INS_MOV or len(ins.raw) != 3 \
            or ins.raw[:1] != b"\xB8":
        return None
    dest, comma, src = ins.op_str.partition(",")
    src = src.strip()
    if not comma or "[" in src or "]" in src:
        return None
    if not re.fullmatch(r"(0[xX][0-9a-fA-F]+|[0-9]+)", src):
        return None
    value = int.from_bytes(ins.raw[1:3], "little")
    if value == data_para and data_symbol is not None:
        symbol = data_symbol
    elif value == paragraph and code_symbol:
        symbol = code_symbol
    else:
        return None
    return replace(ins, op_str=f"{dest.strip()}, seg {symbol}",
                   reloc=False)


def _offset_const_symbol(ins: Insn,
                         code_names: Dict[int, str]) -> Optional[Insn]:
    """A same-segment code immediate as an `offset` expression, or None.

    A relocated word is a loader-fixed segment (see
    `_segment_const_symbol`); without a relocation, a `mov` source
    operand equal to a known same-segment procedure start is that
    procedure's offset. `offset NAME` regenerates the same
    immediate with no fixup (probes/py/offsetref_probe.py, both
    toolchains), and the symbol keeps an otherwise
    address-only-referenced procedure in the smart-linked image.
    Byte immediates never rewrite: the symbol is word-sized,
    so `mov byte ptr [...], offset P` is Error 155
    (observed: a byte store whose imm8 merely equals a span
    start). Anything else stays numeric for the link-safety
    gates.
    """
    if ins.reloc or ins.id != X86_INS_MOV:
        return None
    pos = 0
    while pos < len(ins.raw) \
            and ins.raw[pos] in (0x26, 0x2E, 0x36, 0x3E):
        pos += 1
    first = ins.raw[pos] if pos < len(ins.raw) else -1
    if 0xB0 <= first <= 0xB7 or first == 0xC6:
        # mov reg8, imm8 / mov r/m8, imm8 (past any segment
        # override): a byte source cannot spell a
        # word-sized `offset` symbol.
        return None
    dest, comma, src = ins.op_str.partition(",")
    src = src.strip()
    if not comma or "[" in src or "]" in src:
        return None
    if not re.fullmatch(r"(0[xX][0-9a-fA-F]+|[0-9]+)", src):
        return None
    value = int(src, 0)
    if value == 0 or value not in code_names:
        return None
    return replace(ins,
                   op_str=f"{dest.strip()}, offset {code_names[value]}")


def _rewrite_link_consts(body: Sequence[Insn], paragraph: int,
                         data_para: int,
                         data_symbol: Optional[str],
                         code_symbol: str,
                         code_names: Dict[int, str]) -> Sequence[Insn]:
    """Loader-fixed and code-offset words as link-safe spellings.

    Recognized `mov reg, imm16` relocations rewrite to `seg`, and
    non-relocated `mov` sources equal to a known same-segment
    procedure start rewrite to `offset`; anything else stays
    untouched for `convert_span`'s own link-safety gate.
    """
    fixed: List[Insn] = []
    for ins in body:
        if ins.reloc and ins.far_call is None:
            new = _segment_const_symbol(ins, paragraph, data_para,
                                        data_symbol, code_symbol)
            if new is None:
                return body
            fixed.append(new)
        else:
            fixed.append(_offset_const_symbol(ins, code_names) or ins)
    return fixed


def _special_shell_lines(kind: str, body: Sequence[Insn], paragraph: int,
                         data_para: int, data_symbol: Optional[str],
                         code_symbol: str, code_names: Dict[int, str],
                         code_units, unit_entries, system_seg,
                         starts: Sequence[int]) -> Tuple[
                             Optional[List[str]], str]:
    """BASM lines for a non-frame shell body, or (None, gate).

    The same link-safety gates as `convert_span`: far transfers
    stay out, and only a loader-fixed segment word with a known
    same-segment `seg` spelling may lose its reloc flag. Known
    same-segment code immediates spell as `offset`, which keeps
    their procedures smart-linked with no fixup. The bundle link
    verifies every accepted line.
    """
    rewritten: List[Insn] = []
    for ins in body:
        if ins.far_call is not None:
            return None, "far-call"
        if ins.reloc:
            fixed = _segment_const_symbol(ins, paragraph, data_para,
                                          data_symbol, code_symbol)
            if fixed is None:
                return None, "reloc"
            rewritten.append(fixed)
        else:
            rewritten.append(_offset_const_symbol(ins, code_names)
                             or ins)
    lines = _asm_block(list(rewritten), code_units, unit_entries,
                       system_seg, proc_starts=frozenset(starts),
                       own_para=paragraph)
    return [line.text for line in lines], ""


def _tail_ret(tail: bytes) -> Optional[int]:
    """Popped argument bytes of a raw procedure tail, else None.

    `CB`/`C3` pop nothing, `CA`/`C2` pop their immediate;
    anything else (shared epilogues, conditional returns)
    stays unknown. Nearness never matters here - only the
    popped count feeds chain-aware push counting.
    """
    if tail[-1:] in (b"\xCB", b"\xC3"):
        return 0
    if len(tail) >= 3 and tail[-3:-2] in (b"\xCA", b"\xC2"):
        return int.from_bytes(tail[-2:], "little")
    return None


def _unit_ret_map(data: bytes, paras: List[int]
                  ) -> Dict[Tuple[int, int], int]:
    """(paragraph, offset) -> popped bytes from raw span tails.

    Every located span of every bundled unit contributes its
    tail count (plain `CB` spans pop nothing); anything
    unparseable stays absent (unknown calls stop the chain
    walk, fail-closed). No disassembly - tails are single
    instructions at known offsets.
    """
    if (_enabled() and hasattr(_rust, "linked_unit_returns") and type(data) is bytes
            and type(paras) is list and all(type(p) is int and 0 <= p <= 0xFFFF for p in paras)):
        return _rust.linked_unit_returns(data, paras)
    return _unit_ret_map_py(data, paras)


def _unit_ret_map_py(data, paras):
    mz = parse_mz(data)
    out: Dict[Tuple[int, int], int] = {}
    for para in paras:
        try:
            analysis = analyse_unit(data, para)
        except Exception:
            continue
        base = para * 16
        for start, end in analysis.spans:
            if end - start < 1:
                continue
            ret = _tail_ret(mz.image[base + end - 3:base + end])
            if ret is not None:
                out[(para, start)] = ret
    return out


def _pre_entry_ret_map(pre_entry: bytes) -> Dict[int, int]:
    """Offset -> popped bytes from raw pre-entry span tails.

    Near `C3`/`C2` tails only; shared epilogues and exotic
    exits stay unknown (the chain walk stops there, as
    before).
    """
    if _enabled() and hasattr(_rust, "pre_entry_returns") and type(pre_entry) is bytes:
        return _rust.pre_entry_returns(pre_entry)
    return _pre_entry_ret_map_py(pre_entry)


def _pre_entry_ret_map_py(pre_entry):
    out: Dict[int, int] = {}
    for start, end in _procedure_spans(pre_entry):
        if end - start < 1:
            continue
        ret = _tail_ret(pre_entry[end - 3:end])
        if ret is not None:
            out[start] = ret
    return out


def sweep_val_word_depths(instructions: Sequence[Insn],
                          helpers: Dict[int, HelperShape]
                          ) -> Set[int]:
    """Frame word locals addressed only as Val arguments.

    Val's code pointer and the compiler-stored value are word
    variables even when the only access is the `lea` address arm
    (see val_call), so the frame partitioner must carve them
    instead of leaving pad bytes.
    """
    depths: Set[int] = set()
    for pos in range(len(instructions)):
        try:
            hit = val_call(instructions, pos, helpers)
        except Exception:
            hit = None
        if hit is None:
            continue
        value, dest, _src, _length = hit
        if dest[0] == "local":
            depths.add(dest[1])
        if value[0] == "lword":
            depths.add(value[1])
    return depths


def sweep_frame_chars(instructions: Sequence[Insn],
                      helpers: Dict[int, HelperShape]) -> Set[int]:
    """Frame depths a Read/ReadLn Char arm stores into.

    The text_read_char core only serves a Char destination
    (a Byte destination reads a number through a wider
    core, probes RC3/RC4 in probes/py/readchar_probe.py),
    so its `mov [bp-N], al` store proves the depth holds a
    Char local (probe RC5). Positive depths, like
    sweep_val_word_depths: the frame partition carves the
    kind from these, since the bare byte accesses at the
    depth carry no kind of their own.
    """
    depths: Set[int] = set()
    for pos in range(len(instructions)):
        try:
            hit = read_char_call(instructions, pos, helpers)
        except Exception:
            hit = None
        if hit is None:
            continue
        _, dest, _, _ = hit
        if dest[0] == "frame":
            depths.add(dest[1])
    return depths


def sweep_frame_caps(instructions: Sequence[Insn],
                     helpers: dict
                     ) -> Dict[int, int]:
    """Frame-string capacities from bounded-core maxlens.

    Item 6 statement catalog. Scans one span body for
    assign tails with a frame destination (see
    str_expr_tail) and `Str` calls with one (see
    str_num_call): a bounded copy/conversion into it
    evidences a sized local string with the call's maxlen
    capacity (unanimous per depth - conflicts decline).
    The partition declares them; rows check maxlens
    against the declaration. Tails cover two-arm shapes
    too (the destination arm plus maxlen plus call match
    standalone).
    """
    caps: Dict[int, int] = {}
    bad: Set[int] = set()

    def note(dst_kind: str, dst: int, maxlen: int) -> None:
        if dst_kind != "lea" or dst in bad:
            return
        if dst not in caps:
            caps[dst] = maxlen
        elif caps[dst] != maxlen:
            bad.add(dst)
            caps.pop(dst, None)

    for pos in range(len(instructions)):
        try:
            got = str_expr_tail(instructions, pos, helpers)
        except Exception:
            got = None
        if got is not None:
            dst_kind, dst, maxlen, _ = got
            note(dst_kind, dst, maxlen)
            continue
        try:
            assign = lea_str_assign(instructions, pos, helpers)
        except Exception:
            assign = None
        if assign is not None:
            _, _, dst_kind, dst, maxlen, _ = assign
            note(dst_kind, dst, maxlen)
            continue
        try:
            called = str_num_call(instructions, pos, helpers)
        except Exception:
            called = None
        if called is not None:
            _, (dest_kind, dest_val), maxlen, _ = called
            note(dest_kind, dest_val, maxlen)
            continue
        try:
            read = readln_local_call(instructions, pos, helpers)
        except Exception:
            read = None
        if read is None:
            try:
                read = read_str_local_call(instructions, pos, helpers)
            except Exception:
                read = None
        if read is None:
            continue
        _, dest_val, maxlen, _ = read
        note("lea", dest_val, maxlen)
    for dst in bad:
        caps.pop(dst, None)
    return caps


def sweep_frame_files(instructions: Sequence[Insn],
                      helpers: dict
                      ) -> Set[int]:
    """Frame file-variable depths from Assign shapes.

    Item 6 statement catalog. Scans one span body for
    Assign calls with a frame file arm (see
    assign_local_call): the arm evidences a Text local at
    its depth. The partition declares them; rows resolve
    file arms through the declaration. Global arms stay
    out (the variable table owns them).
    """
    found: Set[int] = set()
    for pos in range(len(instructions)):
        try:
            hit = assign_local_call(instructions, pos, helpers)
        except Exception:
            hit = None
        if hit is not None:
            found.add(hit[0])
            continue
        try:
            depth = assign_file_depth(instructions, pos, helpers)
        except Exception:
            depth = None
        if depth is not None:
            found.add(depth)
    return found


def sweep_frame_untyped(instructions: Sequence[Insn],
                        helpers: dict
                        ) -> Set[int]:
    """Frame untyped-file depths from family-called arms.

    Mirrors sweep_frame_files for kind "file": scans one
    span body for `di` file arms (see text_file_arm)
    feeding the untyped family cores (see
    UNTYPED_FILE_HELPERS) within ten instructions: the arm
    evidences a 128-byte local at its depth. The scan is
    loose like the global one (see
    sweep_untyped_offsets), so the partition's
    bounds/clean/overlap/size gates plus the trial link
    arbitrate; callers decline depths also claimed by
    sweep_frame_files.
    """
    found: Set[int] = set()
    body = list(instructions)
    for pos, ins in enumerate(body):
        try:
            if ins.id != X86_INS_LCALL or ins.far_call is None:
                continue
            helper = helpers.get(ins.far_call[1])
            if helper is None \
                    or helper.name not in UNTYPED_FILE_HELPERS:
                continue
            for back in range(max(0, pos - 10), pos):
                arm = text_file_arm(body, back)
                if arm is not None:
                    if arm[0] < 0:
                        found.add(-arm[0])
                    break
        except Exception:
            continue
    return found


def _block_file_key(file_off: int) -> Tuple[str, int]:
    """Scope-local file identity for record-size pairing."""
    if file_off < 0:
        return ("frame", -file_off)
    return ("global", file_off)


def _block_recsize_span(body: Sequence["Insn"], helpers: dict
                        ) -> Dict[Tuple[str, int], int]:
    """Unanimous record size per opened file in one body, else absent.

    Collects sized Reset/Rewrite record sizes per file arm
    (see reset_rewrite_sized_call); a file with zero or
    conflicting sizes pairs no buffer extent - the rows
    decline instead of guessing a size.
    """
    sizes: Dict[Tuple[str, int], Set[int]] = {}
    for pos in range(len(body)):
        try:
            sized = reset_rewrite_sized_call(body, pos, helpers)
        except Exception:
            sized = None
        if sized is None:
            continue
        sizes.setdefault(_block_file_key(sized[0]), set()).add(sized[2])
    return {key: next(iter(value)) for key, value in sizes.items()
            if len(value) == 1}


def sweep_frame_bufs(instructions: Sequence[Insn],
                     helpers: dict
                     ) -> Tuple[Dict[int, int], Set[int], Set[int]]:
    """(buffer extents, pointer depths, result depths) for block calls.

    Item 6 variable model. Scans one span body for BlockRead/
    BlockWrite calls with a constant count (see
    block_transfer_call): a frame `lea` buffer evidences a
    byte array at its depth with the count times the file's
    paired record size (see _block_recsize_span - an
    unpaired or conflicted file pairs nothing), a frame
    `les` buffer a Pointer local, and a frame result arm a
    Word local. Move and FillChar buffers evidence the
    same way (see move_call, fillchar_call) with the
    count itself as the extent (byte transfers, no record
    size). Extents maximize per depth (the declaration
    covers every paired transfer); global arms stay out
    (the data sweep owns them).
    """
    body = list(instructions)
    recsize = _block_recsize_span(body, helpers)
    bufs: Dict[int, int] = {}
    ptrs: Set[int] = set()
    results: Set[int] = set()

    def note(kind: str, target: object, extent: int) -> None:
        if kind == "frame" and isinstance(target, int) \
                and 1 <= extent <= 65520:
            if extent > bufs.get(-target, 0):
                bufs[-target] = extent
        elif kind == "fles" and isinstance(target, int):
            ptrs.add(-target)

    for pos in range(len(body)):
        try:
            hit = block_transfer_call(body, pos, helpers)
        except Exception:
            hit = None
        if hit is None:
            continue
        (file_off, _, buf_kind, buf_target, count,
         res_kind, res_target, _) = hit
        size = recsize.get(_block_file_key(file_off))
        if size is None:
            continue
        note(buf_kind, buf_target, count * size)
        if res_kind == "frame" and isinstance(res_target, int):
            results.add(-res_target)
    for pos in range(len(body)):
        try:
            moved = move_call(body, pos, helpers)
        except Exception:
            moved = None
        if moved is not None:
            src_kind, src_target, dst_kind, dst_target, count, _ = \
                moved
            note(src_kind, src_target, count)
            note(dst_kind, dst_target, count)
            continue
        try:
            filled = fillchar_call(body, pos, helpers)
        except Exception:
            filled = None
        if filled is None:
            continue
        dst_kind, dst_target, count, _, _ = filled
        note(dst_kind, dst_target, count)
    return bufs, ptrs, results


def sweep_frame_arrays(instructions: Sequence[Insn],
                       scope: object
                       ) -> Dict[Tuple[int, int], int]:
    """Frame string-array candidates from scaled element addresses.

    Item 6 variable model. Every `[bp+di-D]` element arm (see
    frame_array_arm) names its index counter; the counter's
    equality compare bound sizes the array (an increment-then-test
    loop's last body index is bound - 1). Returns
    {(folded displacement, stride): max bound}; the partition
    derives the declared base and lower bound from the pad cell
    the array sits in (see _carve_frame_arrays).
    """
    bounds = sweep_table_bounds(instructions, scope)
    found: Dict[Tuple[int, int], int] = {}
    for pos in range(len(instructions)):
        try:
            arm = frame_array_arm(instructions, pos)
        except Exception:
            arm = None
        if arm is None:
            continue
        folded, stride, counter, _ = arm
        bound = bounds.get((scope, counter[0], counter[1]))
        if bound is None:
            continue
        key = (folded, stride)
        if bound > found.get(key, -1):
            found[key] = bound
    return found


def sweep_callarg_strings(instructions: Sequence[Insn],
                          spans: Set[int], ret_of: Dict[int, int],
                          paragraph: Optional[int],
                          cross_bytes: Optional[Dict[int, int]] = None
                          ) -> Set[int]:
    """Frame-string depths passed as call arguments.

    Item 6 statement catalog. Scans one span body for
    parsed calls (see call_with_args) with `lea` far arms:
    the arm evidences a string local at its depth -
    capacities never matter for an address, only the kind
    (see _param_arg_text). The partition declares them;
    rows resolve arguments through the declaration.
    Global and constant arms stay out (the variable table
    and the run own them). Cross-paragraph calls parse
    through `cross_bytes` (recovered cross-unit callee pop
    counts, key seg << 16 | off) exactly like the row's
    own cross arm, so a main procedure passing a frame
    string to a unit callee evidences it too.
    """
    found: Set[int] = set()
    span_set = set(spans)
    for pos in range(len(instructions)):
        try:
            hit = call_with_args(instructions, pos, span_set,
                                 ret_of, paragraph,
                                 cross_bytes=cross_bytes)
        except Exception:
            hit = None
        if hit is None:
            continue
        _, args, _ = hit
        for kind, _, at in args:
            if kind != "far":
                continue
            try:
                arm = lea_str_arm(instructions, at)
            except Exception:
                arm = None
            if arm is not None:
                found.add(arm[0])
    return found


def sweep_string_op_depths(instructions: Sequence[Insn],
                           helpers: dict
                           ) -> Set[int]:
    """Frame depths used as string operands.

    Item 6 statement catalog. `lea` depths compared
    through str_eq (see str_eq_cmp local sides and
    str_pair_cmp two-variable sides), written
    through Write string groups (see write_stmt), pushed as
    bounded-copy sources (see lea_str_assign), deleted
    through Delete (see delete_call), or copied through
    Copy (see str_expr_def) hold strings - the helper only
    accepts string operands, so the kind is exact like any
    evidence kind. Capacities still come only from maxlen
    sites; the partition declares these open when their
    256-byte region is clean, and rows decline without a
    declaration instead of guessing an owner.
    """
    depths: Set[int] = set()
    for pos in range(len(instructions)):
        try:
            cond = str_eq_cmp(instructions, pos, helpers, local=True)
        except Exception:
            cond = None
        if cond is not None:
            depths.add(cond[0])
        try:
            pair = str_pair_cmp(instructions, pos, helpers)
        except Exception:
            pair = None
        if pair is not None:
            for side in pair[:2]:
                if side[0] == "lea":
                    depths.add(side[1])
        try:
            pair = lea_str_assign(instructions, pos, helpers)
        except Exception:
            pair = None
        if pair is not None and pair[0] == "lea":
            depths.add(pair[1])
        try:
            delete = delete_call(instructions, pos, helpers)
        except Exception:
            delete = None
        if delete is not None and delete[0] == "lea":
            depths.add(delete[1])
        try:
            opened = str_expr_def(instructions, pos, helpers)
        except Exception:
            opened = None
        if opened is not None and opened[0] in ("copy", "copyfn"):
            src = opened[2][0]
            if src[0] == "lea":
                depths.add(src[1])
        try:
            written = write_stmt(instructions, pos, helpers)
        except Exception:
            written = None
        if written is not None:
            for group in written[1]:
                if group[0] == "str" and group[1] == "ss":
                    depths.add(group[2])
    return depths


def sweep_file_offsets(data: bytes, paragraphs: Sequence[int],
                         main_insns: Sequence["Insn"]
                         ) -> Set[int]:
    """Data offsets used as Text files.

    Item 6 statement catalog. Sweeps unit spans plus the
    main body for file setups of text-only helpers
    (readln_call, readln_local_call, read_int_call,
    write_stmt): a global file arm there names a Text
    variable exactly, since typed files use
    BlockRead/BlockWrite cores instead. Assign/Reset/
    Rewrite/Close arms stay out (any file kind takes
    them). Callers carve 256-byte Text cells for the
    offsets; rows decline without one.
    """
    from .reconstruct import analyse

    mz = parse_mz(data)
    art, _, system_seg, _, _ = analyse(data)
    if art.version != "7.0" or system_seg is None:
        return set()
    bounds = dict(mz.relocation_segment_ranges())
    if system_seg not in bounds:
        return set()
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    found: Set[int] = set()
    for _, body in _scoped_bodies(data, paragraphs, main_insns):
        for pos in range(len(body)):
            try:
                hit = readln_call(body, pos, helpers)
            except Exception:
                hit = None
            if hit is not None:
                if hit[0] >= 0:
                    found.add(hit[0])
                continue
            try:
                local = readln_local_call(body, pos, helpers)
            except Exception:
                local = None
            if local is None:
                try:
                    local = read_str_local_call(body, pos, helpers)
                except Exception:
                    local = None
            if local is not None:
                if local[0] >= 0:
                    found.add(local[0])
                continue
            try:
                numbered = read_int_call(body, pos, helpers)
            except Exception:
                numbered = None
            if numbered is not None:
                if numbered[0] >= 0:
                    found.add(numbered[0])
                continue
            try:
                ch = read_char_call(body, pos, helpers)
            except Exception:
                ch = None
            if ch is not None:
                if ch[0] >= 0:
                    found.add(ch[0])
                continue
            try:
                written = write_stmt(body, pos, helpers)
            except Exception:
                written = None
            if written is not None and written[0] >= 0:
                found.add(written[0])
    return found


def sweep_untyped_offsets(data: bytes, paragraphs: Sequence[int],
                          main_insns: Sequence["Insn"]
                          ) -> Set[int]:
    """Data offsets used as untyped/typed files.

    Mirrors sweep_file_offsets for kind "file": sweeps unit
    spans plus the main body for `di` file arms (see
    text_file_arm) feeding the untyped family cores (see
    UNTYPED_FILE_HELPERS). TPC statically dispatches file
    cores by declared type, so a family-called arm names a
    128-byte record exactly; `bx`/`si` arms stay out (their
    variables stay dormant, never wrong). The scan is
    loose - any arm within ten instructions before the
    call - so the segment qualifies (unit calls share
    bare offsets) and callers decline offsets also
    claimed by sweep_file_offsets; the carve and the
    trial link arbitrate the rest.
    """
    from .reconstruct import analyse

    mz = parse_mz(data)
    art, _, system_seg, _, _ = analyse(data)
    if art.version != "7.0" or system_seg is None:
        return set()
    bounds = dict(mz.relocation_segment_ranges())
    if system_seg not in bounds:
        return set()
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    found: Set[int] = set()
    for _, span in _scoped_bodies(data, paragraphs, main_insns):
        body = list(span)
        for pos, ins in enumerate(body):
            try:
                if ins.id != X86_INS_LCALL \
                        or ins.far_call is None:
                    continue
                seg, off = ins.far_call
                if seg != system_seg:
                    continue
                helper = helpers.get(off)
                if helper is None \
                        or helper.name not in UNTYPED_FILE_HELPERS:
                    continue
                for back in range(max(0, pos - 10), pos):
                    arm = text_file_arm(body, back)
                    if arm is not None:
                        if arm[0] >= 0:
                            found.add(arm[0])
                        break
            except Exception:
                continue
    return found


def sweep_buf_offsets(data: bytes, paragraphs: Sequence[int],
                      main_insns: Sequence["Insn"]
                      ) -> Tuple[Dict[int, int], Set[int]]:
    """(buffer extents, pointer offsets) for block-transfer buffers.

    Mirrors sweep_untyped_offsets for block buffers: sweeps
    unit spans plus the main body for BlockRead/BlockWrite
    calls with a constant count (see block_transfer_call).
    A global `mov` buffer evidences a byte array at its
    offset with the count times the file's paired record
    size (see _block_recsize_span - pairing runs per
    scope, so same-numbered frame files in different
    procedures never merge; an unpaired or conflicted
    file pairs nothing), and a global `les` buffer an
    untyped Pointer. Move and FillChar buffers evidence
    the same way (see move_call, fillchar_call) with the
    count itself as the extent. Extents maximize per
    offset (the declaration covers every paired transfer);
    frame arms stay out (the frame sweep owns them).
    """
    from .reconstruct import analyse

    mz = parse_mz(data)
    art, _, system_seg, _, _ = analyse(data)
    if art.version != "7.0" or system_seg is None:
        return {}, set()
    bounds = dict(mz.relocation_segment_ranges())
    if system_seg not in bounds:
        return {}, set()
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    bufs: Dict[int, int] = {}
    ptrs: Set[int] = set()

    def note(kind: str, target: object, extent: int) -> None:
        if kind == "global" and isinstance(target, int) \
                and 1 <= extent <= 65520:
            if extent > bufs.get(target, 0):
                bufs[target] = extent
        elif kind == "gles" and isinstance(target, int):
            ptrs.add(target)

    for _, span in _scoped_bodies(data, paragraphs, main_insns):
        body = list(span)
        recsize = _block_recsize_span(body, helpers)
        for pos in range(len(body)):
            try:
                hit = block_transfer_call(body, pos, helpers)
            except Exception:
                hit = None
            if hit is None:
                continue
            (file_off, _, buf_kind, buf_target, count,
             _, _, _) = hit
            size = recsize.get(_block_file_key(file_off))
            if size is None:
                continue
            note(buf_kind, buf_target, count * size)
        for pos in range(len(body)):
            try:
                moved = move_call(body, pos, helpers)
            except Exception:
                moved = None
            if moved is not None:
                src_kind, src_target, dst_kind, dst_target, \
                    count, _ = moved
                note(src_kind, src_target, count)
                note(dst_kind, dst_target, count)
                continue
            try:
                filled = fillchar_call(body, pos, helpers)
            except Exception:
                filled = None
            if filled is None:
                continue
            dst_kind, dst_target, count, _, _ = filled
            note(dst_kind, dst_target, count)
    return bufs, ptrs


def _string_chain_levels(parts: Sequence[Tuple]) -> int:
    """Frame workspace levels one rendered string expression needs.

    TPC allocates a 0x100-byte frame temp per live string
    temporary below the declared area (probes CHAIN/COPY in
    probes/py/frm_probe.py): every string-function result keeps
    its own buffer, and the accumulator needs one more unless
    the chain starts with a call-family operand - that buffer
    is the accumulator's own, so `F + S` and `c + S` take one
    level (probe O1/O2 in probes/py/headchain_probe.py)
    while `S + F` and `S + c` take two (probe L2 in
    probes/py/chainlevel_probe.py). A plain copy (one
    non-call part) needs none; a Char materialization (probe
    CS1..CS7 in probes/py/charassign_probe.py) banks its temp
    like a call result.
    """
    calls = sum(1 for part in parts
                if part and part[0] in ("call", "callsrc", "copyfn",
                                        "char", "threaded",
                                        "tcopyfn"))
    if not calls and len(parts) <= 1:
        return 0
    extra = 0 if parts and parts[0][0] in ("call", "callsrc",
                                           "copyfn", "char") else 1
    return calls + extra


def _carve_frame_arrays(
        decls: List[Tuple[str, str, int]],
        locals_map: Dict[int, Tuple[str, str]],
        arrays: Optional[Dict[Tuple[int, int], int]]
        ) -> None:
    """Split pad cells into declared frame string arrays.

    Item 6 variable model. A scaled frame element address (see
    frame_array_arm) proves an array; the displacement carries the
    declared base plus the lower bound times the stride, so a pad
    cell whose far end satisfies `folded = end + lo * stride` with
    lo 0 or 1 hosts the array at its own far end (the region TPC
    packs for the object). `bound` is the loop's equality compare
    value; an increment-then-test loop's last body index is
    bound - 1, so a 1-based array has bound - 1 elements and a
    0-based one bound. The remaining lower pad stays a pad, so the
    total tiling (and every later depth) is unchanged; an extent
    that does not tile cleanly is left as pad and its rows pool.
    """
    if not arrays:
        return
    for (folded, stride), bound in sorted(arrays.items(),
                                         key=lambda item: -item[0][0]):
        cursor = 1
        for k, (name, typename, size) in enumerate(decls):
            start = cursor
            end = cursor + size - 1
            cursor = end + 1
            if not name.startswith("Pad"):
                continue
            delta = folded - end
            if delta < 0 or delta % stride:
                continue
            lo = delta // stride
            if lo not in (0, 1):
                continue
            count = bound - lo
            if count < 1:
                continue
            asize = count * stride
            if asize > size or asize % 2 or end % 2:
                continue
            prefix = size - asize
            replacement: List[Tuple[str, str, int]] = []
            if prefix:
                replacement.append(
                    (name, f"array[0..{prefix - 1}] of Byte", prefix))
            arr_name = f"L{end:X}"
            replacement.append(
                (arr_name,
                 f"array[{lo}..{lo + count - 1}] of string[{stride - 1}]",
                 asize))
            decls[k:k + 1] = replacement
            locals_map[end] = (
                arr_name, f"array:{folded}:{stride}:{lo}")
            break


def _ptr_push_pair(body: Sequence["Insn"], pos: int, base: int) -> bool:
    """Whether a slot push pairs as a seg:off argument.

    A Pointer passed as a far call argument pushes its
    segment half (`[base + 2]`) immediately before its
    offset half (`[base]`); either half of such an
    adjacent pair is pointer traffic, while a lone or
    reversed push reads the slot as word values.
    """
    if pos < 0 or pos >= len(body):
        return False
    here = _bp_operands(body[pos])
    if len(here) != 1 or here[0][1] != 2:
        return False
    if here[0][0] == base + 2 and pos + 1 < len(body) \
            and body[pos + 1].id == X86_INS_PUSH:
        nxt = _bp_operands(body[pos + 1])
        return len(nxt) == 1 and nxt[0] == (base, 2)
    if here[0][0] == base and pos > 0 \
            and body[pos - 1].id == X86_INS_PUSH:
        prev = _bp_operands(body[pos - 1])
        return len(prev) == 1 and prev[0] == (base + 2, 2)
    return False


def _partition_frame_locals(body: List[Insn], sub_sp: int, temps: int,
                            caps: Optional[Dict[int, int]] = None,
                            op_depths: Optional[Set[int]] = None,
                            file_depths: Optional[Set[int]] = None,
                            untyped_depths: Optional[Set[int]] = None,
                            arg_depths: Optional[Set[int]] = None,
                            word_depths: Optional[Set[int]] = None,
                            array_depths: Optional[Dict[Tuple[int, int],
                                                        int]] = None,
                            buf_depths: Optional[Dict[int, int]] = None,
                            ptr_depths: Optional[Set[int]] = None,
                            char_depths: Optional[Set[int]] = None
                            ) -> Optional[Tuple[List[Tuple[str, str, int]], Dict[int, Tuple[str, str]]]]:
    """Partition the recovered local frame without moving declared cells."""
    if (_enabled() and hasattr(_rust, "linked_frame_locals") and type(body) in (list, tuple)
            and all(type(ins) is Insn for ins in body)
            and type(sub_sp) is int and 0 <= sub_sp <= 0xFFFF
            and type(temps) is int and 0 <= temps <= 0xFFFF
            and all(value is None or type(value) is dict for value in
                    (caps, array_depths, buf_depths))
            and all(value is None or type(value) in (set, frozenset) for value in
                    (op_depths, file_depths, untyped_depths, arg_depths,
                     word_depths, ptr_depths, char_depths))
            and all(type(depth) is int and -0xFFFF <= depth <= 0xFFFF
                    and type(cap) is int and 0 <= cap <= 0xFF
                    for depth, cap in (caps or {}).items())
            and all(type(depth) is int and -0xFFFF <= depth <= 0xFFFF
                    and type(width) is int and -0xFFFF <= width <= 0xFFFF
                    for depth, width in (buf_depths or {}).items())
            and all(type(key) is tuple and len(key) == 2
                    and all(type(item) is int for item in key) and key[1] > 0
                    for key in (array_depths or {}))):
        try:
            return _rust.linked_frame_locals(
                body, sub_sp, temps, (caps or {}, op_depths or set(),
                    file_depths or set(), untyped_depths or set(), arg_depths or set(),
                    word_depths or set(), array_depths or {}, buf_depths or {},
                    ptr_depths or set(), char_depths or set()))
        except (TypeError, OverflowError):
            pass
    return _partition_frame_locals_py(
        body, sub_sp, temps, caps, op_depths, file_depths, untyped_depths,
        arg_depths, word_depths, array_depths, buf_depths, ptr_depths, char_depths)


def _partition_frame_locals_py(body, sub_sp, temps, caps=None, op_depths=None,
                               file_depths=None, untyped_depths=None, arg_depths=None,
                               word_depths=None, array_depths=None, buf_depths=None,
                               ptr_depths=None, char_depths=None):
    """(decls, locals_map) partitioning the locals area, else None.

    Item 6 variable model, strings-only v1. String buffers
    with exact evidence - a length-byte store (or an
    FF-maxlen bounded copy, which writes the length byte
    exactly the same way) plus a far `lea` use at the same
    depth, a clean 256-byte region inside the declared
    area, no overlaps - become named open strings
    (`L<depth>: string`); everything else stays pad bytes
    (`PadN` arrays, single `Byte`s for odd ones). Declarations
    run depth-ascending (closest to bp first), which TPC
    packs densely with even-hi multi-byte items and even
    totals (probes LOC/FRM/TMP/ALN/ALN2) - string temps sit
    closest to bp undeclared, so named depths must clear
    them. Returns None only when the books cannot balance
    (negative locals size); fuzzy strings degrade to pad,
    never to fatal, and the trial link proves every placed
    address.
    """
    total = sub_sp - temps
    if total < 0:
        return None
    if total == 0:
        return ([], {})
    # Length stores: `mov byte [bp-L], imm` hanging a length
    # byte off a negative offset (C6 /0, disp8 or disp16).
    stored: Set[int] = set()
    for ins in body:
        if ins.id != X86_INS_MOV or len(ins.raw) not in (4, 5) \
                or ins.raw[:1] != b"\xC6":
            continue
        modrm = ins.raw[1]
        if modrm & 0xC7 not in (0x46, 0x86) \
                or (modrm >> 3) & 7 != 0:
            continue
        size = 4 if (modrm & 0xC0) == 0x40 else 5
        if len(ins.raw) != size:
            continue
        disp = int.from_bytes(ins.raw[2:size - 1], "little",
                              signed=True)
        if disp < 0:
            stored.add(-disp)
    # Far uses: `lea REG, [bp-L]` taking a frame address
    # (address registers only; `les`/`lds` name pointer
    # variables, a different kind).
    used: Set[int] = set()
    for ins in body:
        if ins.id != X86_INS_LEA or len(ins.raw) not in (3, 4) \
                or ins.raw[:1] != b"\x8D":
            continue
        modrm = ins.raw[1]
        if modrm & 0xC7 not in (0x46, 0x86):
            continue
        if (modrm >> 3) & 7 not in (3, 6, 7):
            continue
        disp = int.from_bytes(ins.raw[2:], "little", signed=True)
        if disp < 0:
            used.add(-disp)
    # Scalar locals: `[bp-N]` accesses with byte/word
    # width evidence plain data slots (probe F1 in
    # probes/py/framelocal_probe.py: counters compare and
    # store through bare `[bp-N]` operands). Width-2 slots
    # upgrade to Integer on a signed jump over a word
    # compare, exactly like the main model's integer rule -
    # anything else stays Word. A `push [bp-N]` word operand
    # is a load exactly like `mov` (probe RNDAR P2 in
    # probes/py/randar_probe.py: a value-parameter limit
    # rides the same slot a later store names): it evidences
    # a width-2 cell even with no other access. Depth N
    # width w covers depths N-w+1..N; string regions win
    # overlaps (a length-byte access at a string base stays
    # the string's), and depths inside the temp area stay pad.
    widths: Dict[int, int] = {}
    for ins in body:
        if ins.id == X86_INS_LEA:
            continue
        for off, width in _bp_operands(ins):
            if off >= 0 or width not in (1, 2):
                continue
            depth = -off
            if depth <= temps:
                continue
            if width == 2:
                widths[depth] = 2
            else:
                widths.setdefault(depth, 1)
    # Val code/value addresses are word variables with no direct
    # width evidence (see sweep_val_word_depths), as are block
    # result arms (see sweep_frame_bufs): a byte access to the
    # same depth is the low half of the wider cell.
    for depth in (word_depths or ()):
        if depth > temps:
            widths[depth] = max(widths.get(depth, 0), 2)
    # Read/ReadLn Char stores evidence a Char cell (see
    # sweep_frame_chars), width code 4: a width-2 access at
    # the same depth is a wider cell instead and keeps it.
    for depth in (char_depths or ()):
        if depth > temps and widths.get(depth, 1) == 1:
            widths[depth] = 4
    for first, second in zip(body, body[1:]):
        if second.branch_target is None or first.reloc \
                or second.reloc or first.id != X86_INS_CMP \
                or not ((second.id == X86_INS_JL and not _has_pfx(second.raw, b"\xf2")) or (second.id == X86_INS_JGE and not _has_pfx(second.raw, b"\xf2")) or (second.id == X86_INS_JLE and not _has_pfx(second.raw, b"\xf2")) or (second.id == X86_INS_JG and not _has_pfx(second.raw, b"\xf2"))) \
                or len(second.raw) != 2:
            continue
        if len(first.raw) == 4 and first.raw[:2] == b"\x83\x7e":
            disp = int.from_bytes(first.raw[2:3], "little",
                                  signed=True)
        elif len(first.raw) == 6 and first.raw[:2] == b"\x81\xbe":
            disp = int.from_bytes(first.raw[2:4], "little",
                                  signed=True)
        else:
            continue
        if disp < 0 and -disp in widths and widths[-disp] == 2 \
                and -disp > temps:
            widths[-disp] = 3
    for first, second in zip(body, body[1:]):
        # A `mov ax, [bp-N]` feeding `cdq` promotes signed:
        # only an Integer regenerates it (probe W9 in
        # probes/py/writelong_probe.py, like W5 globally).
        if first.reloc or second.reloc \
                or first.id != X86_INS_MOV or second.raw != b"\x99" \
                or len(first.raw) not in (3, 4) \
                or first.raw[:1] != b"\x8b":
            continue
        modrm = first.raw[1]
        if modrm & 0xC7 not in (0x46, 0x86):
            continue
        if (modrm >> 3) & 7 != 0:
            continue
        size = 3 if (modrm & 0xC0) == 0x40 else 4
        if len(first.raw) != size:
            continue
        disp = int.from_bytes(first.raw[2:size], "little",
                              signed=True)
        if disp < 0 and -disp in widths and widths[-disp] == 2 \
                and -disp > temps:
            widths[-disp] = 3
    scalar_regions: List[Tuple[int, int, str]] = []
    for depth in sorted(widths):
        kind = "byte" if widths[depth] == 1 else \
            "char" if widths[depth] == 4 else \
            "integer" if widths[depth] == 3 else "word"
        size = 1 if kind in ("byte", "char") else 2
        lo, hi = depth - size + 1, depth
        if lo < temps + 1 or hi > temps + total:
            continue
        if any(lo <= other_hi and other_lo <= hi
               for other_lo, other_hi, _ in scalar_regions):
            continue
        scalar_regions.append((lo, hi, kind))
    # Candidates: exact open-string evidence with a clean
    # 256-byte region fully inside the declared area, in
    # depth order; overlaps degrade to pad. An FF-maxlen
    # bounded copy evidences the length byte exactly like a
    # length store (see sweep_frame_caps - FF is the open
    # maxlen, never a capacity); string-operand depths (see
    # sweep_string_op_depths) and call-argument depths (see
    # sweep_callarg_strings) evidence the kind the same
    # exact way.
    ff_len = {depth for depth, capacity in (caps or {}).items()
              if capacity == 0xFF}
    sized_at = {depth for depth, capacity in (caps or {}).items()
                if capacity != 0xFF}
    kept: List[int] = []
    for depth in sorted((stored | ff_len | (op_depths or set())
                         | (arg_depths or set()))
                        & used):
        if depth in (buf_depths or {}) \
                and depth not in stored | ff_len | (op_depths or set()):
            # A bare call-argument address never outranks a
            # parsed block-transfer shape: the block arm is a
            # byte buffer, and the call use renders through
            # its address either way. Shape evidences
            # (stores, maxlens, helper operands) still win.
            continue
        if depth in sized_at:
            # Exact sized evidence wins over the open
            # candidacy (see the sized placement below).
            continue
        if depth < 256 or depth % 2 or depth > temps + total \
                or depth - 255 < temps + 1:
            continue
        base = -depth
        clean = True
        for pos, ins in enumerate(body):
            for off, width in _bp_operands(ins):
                if width < 2 or ins.id == X86_INS_LEA:
                    continue
                if base <= off < base + 256:
                    clean = False
                    break
            if not clean:
                break
        if not clean:
            continue
        lo, hi = depth - 255, depth
        if any(lo <= kept_hi and kept_lo <= hi
               for kept_lo, kept_hi in
               ((d - 255, d) for d in kept)):
            continue
        kept.append(depth)
    # Declarations in depth order with pads filling the gaps;
    # even gaps are byte arrays, odd ones a Byte plus an even
    # array (placement inside the gap moves nothing around
    # it). The books must balance exactly.
    decls: List[Tuple[str, str, int]] = []
    locals_map: Dict[int, Tuple[str, str]] = {}
    cursor = temps + 1
    pad_no = 0

    def pad_to(end: int) -> None:
        # Cover [cursor..end]; multi-byte chunks end even
        # (probes ALN/ALN2), single bytes anywhere. Byte
        # placement inside the gap moves nothing around it.
        # An empty range stays silent even when end is odd
        # (no phantom byte over already-placed addresses).
        nonlocal pad_no, cursor
        parts: List[Tuple[str, int, int]] = []
        lo, hi = cursor, end
        if hi % 2 == 1 and lo <= hi:
            parts.append(("byte", hi, hi))
            hi -= 1
        if lo <= hi:
            if lo == hi:
                parts.append(("byte", lo, hi))
            else:
                parts.append(("array", lo, hi))
        for kind, a, b in sorted(parts, key=lambda p: p[1]):
            pad_no += 1
            if kind == "byte":
                decls.append((f"Pad{pad_no}", "Byte", 1))
            else:
                decls.append((f"Pad{pad_no}",
                              f"array[0..{b - a}] of Byte", b - a + 1))
        cursor = end + 1

    sized: List[Tuple[int, int, int]] = []
    for depth, capacity in sorted((caps or {}).items()):
        # Sized frame strings from bounded-copy maxlens (see
        # str_expr_tail): extent capacity + 1 at depths
        # depth-capacity..depth, with the open-string rules
        # (even, bounded, clean - an open candidacy at the
        # same depth degrades both to pad). Byte scalars
        # overlapped (length/char accesses are
        # string-compatible) evict; word/integer overlaps
        # veto instead. The row checks maxlen against these
        # capacities.
        if capacity == 0xFF:
            continue
        size = capacity + 1
        lo, hi = depth - capacity, depth
        if depth % 2 or lo < temps + 1 or hi > temps + total:
            continue
        if any(lo <= kept_hi and kept_lo <= hi
               for kept_lo, kept_hi in
               ((d - 255, d) for d in kept)):
            continue
        if any(lo <= hi2 and lo2 <= hi
               for lo2, hi2, kind in scalar_regions
               if kind != "byte"):
            continue
        clean = True
        for ins in body:
            for off, width in _bp_operands(ins):
                if width < 2 or ins.id == X86_INS_LEA:
                    continue
                if -hi <= off < -hi + size:
                    clean = False
                    break
            if not clean:
                break
        if not clean:
            continue
        sized.append((lo, hi, size))
    shallow = sorted(((op_depths or set()) & used)
                     - sized_at - ff_len)
    bounds = set(shallow)
    for depth in shallow:
        # Use-only shallow strings: an equality-helper side
        # with a far lea at an even depth below the
        # open-string floor. Length stores stay out (a C6
        # byte init plus an address-taking call arg would
        # carve every passed byte), and so do call args
        # (every var-param address qualifies there,
        # including PREFIX_0A's L2) - only the helper
        # contract names strings exactly. TPC
        # aligns every string's length byte even, padding
        # before the string when the running total is odd
        # (probes V1/P2 in
        # probes/py/strframepair_probe.py: B[70] and B[71]
        # both land B-len on 146, the pad absorbing the
        # difference - so the carve fills down to the
        # previous placed region or candidate, maximal, and
        # joins `sized` for emission and byte eviction. No
        # bounded copy sizes it, so the rows see no
        # capacity. Odd, deep, single-byte, out-of-frame
        # and unclean candidates decline.
        if depth % 2 or depth >= 256:
            continue
        lo = depth
        while lo - 1 >= temps + 1:
            prev = lo - 1
            if prev in bounds:
                break
            if any(lo2 <= prev <= hi2 for lo2, hi2, _ in sized):
                break
            if any(lo2 <= prev <= hi2
                   for lo2, hi2 in ((d - 255, d) for d in kept)):
                break
            if any(lo2 <= prev <= hi2
                   for lo2, hi2, kind in scalar_regions
                   if kind != "byte"):
                break
            lo = prev
        size = depth - lo + 1
        if size < 2 or depth > temps + total:
            continue
        clean = True
        for ins in body:
            for off, width in _bp_operands(ins):
                if width < 2 or ins.id == X86_INS_LEA:
                    continue
                if -depth <= off < -depth + size:
                    clean = False
                    break
            if not clean:
                break
        if not clean:
            continue
        sized.append((lo, depth, size))
    # Exact-fit sized strings: kind evidence whose open
    # candidacy failed on room alone can still name a sized
    # string when the already-placed neighbors pin its
    # extent exactly (the window between the nearest
    # placed region below the depth and the depth itself).
    # The capacity never enters a statement spelling (see
    # _frame_string: sources need kind only), and any other
    # size would move a placed neighbor, so layout itself
    # is the evidence. No scalar evicts: a byte local in
    # the window is a bound, not a char access guess.
    fit_candidates = sorted(
        ((stored | ff_len | (op_depths or set())
          | (arg_depths or set())) & used) - set(kept) - sized_at)
    for depth in fit_candidates:
        if depth in (buf_depths or {}) \
                and depth not in stored | ff_len \
                | (op_depths or set()):
            continue
        if depth % 2 or depth > temps + total:
            continue
        if any(lo2 <= depth <= hi2 for lo2, hi2, _ in sized):
            continue
        lo = temps + 1
        inside = False
        obstacles = [(d - 255, d) for d in kept] \
            + [(a, b) for a, b, _ in scalar_regions] \
            + [(a, b) for a, b, _ in sized]
        for olo, ohi in obstacles:
            if olo <= depth <= ohi:
                inside = True
                break
            if ohi < depth:
                lo = max(lo, ohi + 1)
        if inside:
            continue
        size = depth - lo + 1
        if size < 2 or size > 255:
            continue
        clean = True
        for ins in body:
            for off, width in _bp_operands(ins):
                if width < 2 or ins.id == X86_INS_LEA:
                    continue
                if -depth <= off < -depth + size:
                    clean = False
                    break
            if not clean:
                break
        if not clean:
            continue
        sized.append((lo, depth, size))
    bufs: List[Tuple[int, int, int]] = []
    for depth, extent in sorted((buf_depths or {}).items()):
        # Frame block-transfer buffers (see sweep_frame_bufs):
        # extent count-times-recsize bytes at depths
        # depth-extent+1..depth, with the sized-string rules
        # (even, bounded, clean - an open candidacy at an
        # overlapped depth degrades the buffer to pad).
        # Byte scalars overlapped (element accesses are
        # buffer-compatible) evict; word/integer overlaps
        # veto instead.
        if extent < 2 or extent % 2 or depth % 2:
            continue
        lo, hi = depth - extent + 1, depth
        if lo < temps + 1 or hi > temps + total:
            continue
        if any(lo <= kept_hi and kept_lo <= hi
               for kept_lo, kept_hi in
               ((d - 255, d) for d in kept)):
            continue
        if any(lo <= hi2 and lo2 <= hi
               for lo2, hi2, kind in scalar_regions
               if kind != "byte"):
            continue
        if any(lo <= hi2 and lo2 <= hi
               for lo2, hi2, _ in sized):
            continue
        base = -depth
        clean = True
        for ins in body:
            for off, width in _bp_operands(ins):
                if width < 2 or ins.id == X86_INS_LEA:
                    continue
                if base <= off < base + extent:
                    clean = False
                    break
            if not clean:
                break
        if not clean:
            continue
        bufs.append((lo, hi, extent))
    ptrs: List[Tuple[int, int]] = []
    for depth in sorted(ptr_depths or ()):
        # Frame Pointer variables from les block-transfer
        # buffers (see sweep_frame_bufs): 4 bytes like any
        # far pointer, with the placement rules (even,
        # bounded, clean). Pointer traffic is word-shaped
        # (dx:ax stores, seg:off argument pushes, the
        # evidencing les itself), so word scalars fully
        # inside evict; byte traffic, partial overlaps,
        # and any other access veto instead.
        if depth % 2 or depth < 4 or depth > temps + total \
                or depth - 3 < temps + 1:
            continue
        lo, hi = depth - 3, depth
        if any(lo <= kept_hi and kept_lo <= hi
               for kept_lo, kept_hi in
               ((d - 255, d) for d in kept)):
            continue
        if any(lo <= hi2 and lo2 <= hi
               for lo2, hi2, _ in sized):
            continue
        if any(lo <= hi2 and lo2 <= hi
               for lo2, hi2, kind in scalar_regions
               if kind == "byte" or lo2 < lo or hi2 > hi):
            continue
        base = -depth
        clean = True
        for pos, ins in enumerate(body):
            for off, width in _bp_operands(ins):
                if ins.id == X86_INS_LEA:
                    continue
                if ins.id in (X86_INS_LES, X86_INS_LDS) and off == base \
                        and width == 4:
                    continue
                if not base <= off < base + 4:
                    continue
                if width < 2:
                    clean = False
                    break
                if ins.id == X86_INS_MOV and width == 2 \
                        and "[" in ins.op_str.split(",")[0]:
                    continue
                if ins.id == X86_INS_PUSH and width == 2 \
                        and _ptr_push_pair(body, pos, base):
                    continue
                clean = False
                break
            if not clean:
                break
        if not clean:
            continue
        ptrs.append((lo, hi))
    for lo, hi, _ in sized:
        scalar_regions = [(a, b, kind) for a, b, kind in scalar_regions
                          if kind != "byte" or b < lo or a > hi]
    for lo, hi, _ in bufs:
        scalar_regions = [(a, b, kind) for a, b, kind in scalar_regions
                          if kind != "byte" or b < lo or a > hi]
    for lo, hi in ptrs:
        scalar_regions = [(a, b, kind) for a, b, kind in scalar_regions
                          if kind == "byte" or b < lo or a > hi]
    combined: List[Tuple[int, int, str, int]] = [
        (depth - 255, depth, "string", 256) for depth in kept]
    for lo, hi, kind in scalar_regions:
        # String regions win overlaps: a scalar inside one
        # stays pad (its accesses pool as BASM, like any
        # unnameable operand).
        if any(lo <= kept_hi and kept_lo <= hi
               for kept_lo, kept_hi in
               ((d - 255, d) for d in kept)):
            continue
        combined.append((lo, hi, kind, hi - lo + 1))
    for lo, hi, size in sized:
        combined.append((lo, hi, "string", size))
    for depth in sorted(file_depths or ()):
        # Frame Text variables from Assign file arms (see
        # sweep_frame_files): 256 bytes like any Text, with
        # the open-string placement rules (even, bounded,
        # clean). Overlaps degrade to pad - the rows decline
        # without a declaration instead of guessing a kind.
        if depth % 2 or depth < 256 or depth > temps + total \
                or depth - 255 < temps + 1:
            continue
        lo, hi = depth - 255, depth
        if any(lo <= kept_hi and kept_lo <= hi
               for kept_lo, kept_hi in
               ((d - 255, d) for d in kept)):
            continue
        if any(lo <= hi2 and lo2 <= hi
               for lo2, hi2, kind in scalar_regions):
            continue
        if any(lo <= hi2 and lo2 <= hi
               for lo2, hi2, _ in sized):
            continue
        if any(lo <= hi2 and lo2 <= hi
               for lo2, hi2, _, _ in combined):
            continue
        base = -depth
        clean = True
        for ins in body:
            for off, width in _bp_operands(ins):
                if width < 2 or ins.id == X86_INS_LEA:
                    continue
                if base <= off < base + 256:
                    clean = False
                    break
            if not clean:
                break
        if not clean:
            continue
        combined.append((lo, hi, "text", 256))
    for depth in sorted(untyped_depths or ()):
        # Frame untyped-file variables from family-called
        # arms (see sweep_frame_untyped): 128 bytes like any
        # untyped/typed file record, with the same
        # placement rules (even, bounded, clean). Runs
        # after Text, so overlaps degrade to pad - the rows
        # decline without a declaration instead of guessing
        # a kind.
        if depth % 2 or depth < 128 or depth > temps + total \
                or depth - 127 < temps + 1:
            continue
        lo, hi = depth - 127, depth
        if any(lo <= kept_hi and kept_lo <= hi
               for kept_lo, kept_hi in
               ((d - 255, d) for d in kept)):
            continue
        if any(lo <= hi2 and lo2 <= hi
               for lo2, hi2, kind in scalar_regions):
            continue
        if any(lo <= hi2 and lo2 <= hi
               for lo2, hi2, _ in sized):
            continue
        if any(lo <= hi2 and lo2 <= hi
               for lo2, hi2, _, _ in combined):
            continue
        base = -depth
        clean = True
        for ins in body:
            for off, width in _bp_operands(ins):
                if width < 2 or ins.id == X86_INS_LEA:
                    continue
                if base <= off < base + 128:
                    clean = False
                    break
            if not clean:
                break
        if not clean:
            continue
        combined.append((lo, hi, "file", 128))
    for lo, hi in ptrs:
        # Pointers join after the files (their word traffic
        # evicted above): anything already placed wins the
        # overlap and the pointer degrades to pad.
        if any(lo <= hi2 and lo2 <= hi
               for lo2, hi2, _, _ in combined):
            continue
        combined.append((lo, hi, "pointer", 4))
    for lo, hi, size in bufs:
        # Frame block buffers join last (their extents are
        # the softest evidence): anything already placed
        # wins the overlap and the buffer degrades to pad.
        if any(lo <= hi2 and lo2 <= hi
               for lo2, hi2, _, _ in combined):
            continue
        combined.append((lo, hi, "buf", size))
    for lo, hi, kind, size in sorted(combined):
        pad_to(lo - 1)
        pad_to(lo - 1)
        if kind == "string" and size == 256:
            name = f"L{hi}"
            decls.append((name, "string", 256))
            locals_map[hi] = (name, "string")
        elif kind == "text":
            name = f"L{hi}"
            decls.append((name, "Text", 256))
            locals_map[hi] = (name, "text")
        elif kind == "file":
            name = f"L{hi}"
            decls.append((name, "file", 128))
            locals_map[hi] = (name, "file")
        elif kind == "pointer":
            name = f"L{hi}"
            decls.append((name, "Pointer", 4))
            locals_map[hi] = (name, "pointer")
        elif kind == "buf":
            name = f"L{hi}"
            decls.append((name, f"array[0..{size - 1}] of Byte",
                          size))
            locals_map[hi] = (name, "buf")
        elif kind == "string":
            name = f"L{hi}"
            decls.append((name, f"string[{size - 1}]", size))
            locals_map[hi] = (name, "string")
        else:
            name = f"L{hi}"
            pascal = {"byte": "Byte", "word": "Word",
                      "integer": "Integer", "char": "Char"}[kind]
            decls.append((name, pascal, hi - lo + 1))
            locals_map[hi] = (name, kind)
        cursor = hi + 1
    pad_to(temps + total)
    _carve_frame_arrays(decls, locals_map, array_depths)
    if cursor != temps + total + 1 or \
            sum(size for _, _, size in decls) != total:
        return None
    return (decls, locals_map)


def _unit_caller_shapes(paragraph: int,
                        bodies: Dict[int, List[Insn]],
                        ret_of: Dict[int, int],
                        far_of: Dict[int, bool],
                        streams: List[Tuple[str, List[Insn]]],
                        pops: Callable[[str, Insn], Optional[int]],
                        ) -> Dict[int, Tuple[List[int], List[Tuple[Tuple[str, int], ...]]]]:
    """Per-span caller pushes plus parsed push shapes.

    `bodies` holds every located span's instructions keyed by
    start, `ret_of`/`far_of` each span's popped bytes and
    far form, `streams` the caller streams as (kind,
    instructions) with kind "unit" (same-segment bodies:
    near calls plus same-paragraph far calls) or "main"
    (verified main body and pre-entry code groups: far
    calls only - a bare near call there can never target
    this segment, and sharing the number space would
    misattribute it), and `pops` resolves a call insn to
    its callee-popped bytes (None unknown). Each call site
    contributes its pushed argument bytes (chain-aware
    exact-peel to its own `ret`: split chains and persisting
    residue resolve instead of undercounting); each
    fully-parsed push sequence contributes its shapes in
    push order (found by forward search from arg starts -
    parsing consumes forward, so the call itself never
    starts one). Callers the streams miss cannot corrupt -
    headers derive shell sizes from span tails, never from
    pushes, so a missed disagreeing site fails the trial
    link instead of silently renaming.
    """
    totals: Dict[int, List[int]] = {}
    matched: Dict[int, List[Tuple[Tuple[str, int], ...]]] = {}
    span_set = set(bodies)
    for kind, stream in streams:
        resolve = lambda idx, k=kind, s=stream: pops(k, s[idx])
        for n, ins in enumerate(stream):
            target: Optional[int] = None
            if kind == "unit" and (ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")) \
                    and ins.branch_target in bodies:
                target = ins.branch_target
            elif ins.id == X86_INS_LCALL and ins.far_call is not None \
                    and ins.far_call[0] == paragraph \
                    and ins.far_call[1] in bodies:
                target = ins.far_call[1]
            if target is None:
                continue
            totals.setdefault(target, []).append(
                _chain_push_total(stream, n, ret_of[target],
                                  far_of.get(target, False), resolve))
        for k, ins in enumerate(stream):
            if ins.id not in (X86_INS_MOV, X86_INS_PUSH, X86_INS_LEA, X86_INS_LES, X86_INS_LDS):
                continue
            try:
                hit = call_with_args(stream, k, span_set, ret_of,
                                     paragraph, shapes_only=True)
            except Exception:
                hit = None
            if hit is None:
                continue
            target, args, length = hit
            stop = _walk_stop(stream, k, length)
            if stop is None or stop - 1 < 0:
                continue
            call_ins = stream[stop - 1]
            if kind == "main" and call_ins.id != X86_INS_LCALL:
                # A main-segment near call shares the number
                # space, never the segment: not ours.
                continue
            matched.setdefault(target, []).append(
                tuple((kk, c) for kk, c, _ in args))
    return {t: (totals.get(t, []), matched.get(t, []))
            for t in set(totals) | set(matched)}


_SPAN_REF_TOKEN = re.compile(r"0x[0-9a-fA-F]+|\d+")


def _copy_span_lines(rows):
    """Fresh _Line objects sharing their immutable facts.

    Drivers rewrite `text` in place (entry renames), so a
    rented outcome needs its own line objects - but every
    other field is read-only after emission, hence shared.
    """
    from dataclasses import replace as _replace
    return [_replace(row) for row in rows]


def _copy_span_shapes(shapes):
    """Fresh _SpanShapes with copied top-level containers.

    Drivers only read shapes after conversion, but the
    live conversion and the stored payload must not share
    containers a future writer could alias; inner values
    (tuples, strings) are immutable and shared.
    """
    import copy as _copy
    dup = _copy.copy(shapes)
    for field in ("flats", "conds", "elses", "ors", "repeats",
                  "gotos", "fors", "cases"):
        setattr(dup, field, dict(getattr(dup, field)))
    for field in ("eof_targets", "dropped", "crossed"):
        setattr(dup, field, set(getattr(dup, field)))
    for field in ("order", "pool"):
        setattr(dup, field, list(getattr(dup, field)))
    return dup


def _span_cache_fingerprint(instructions, slots, sub_sp, starts,
                            body_start, body_end, allow_temps,
                            paragraph):
    """Everything a cached span outcome may read besides the ctx.

    The bundle's kind-vote retry re-renders every span with
    a handful of scalar kinds and slot typenames flipped;
    a span whose inputs none of the flips touch converts
    identically, so its first outcome is reused (see
    convert_span's cache and _span_cache_snapshot).
    """
    return (tuple((ins.addr, ins.raw, ins.op_str, ins.reloc,
                   ins.branch_target,
                   tuple(ins.far_call) if ins.far_call else None)
                  for ins in instructions),
            tuple(slots) if slots is not None else None,
            sub_sp, tuple(starts), body_start, body_end,
            allow_temps, paragraph)


def _span_cache_snapshot(ctx, instructions, callee_rets):
    """The ctx entries one span conversion can observe, by value.

    Data offsets come from the operand spellings themselves
    (every immediate/displacement token, plus the +2 high
    half a LongInt row reads); callees from the call
    instructions. Whole-dict scans in the rows only ever
    pick string entries, so those ride as their own slice.
    Anything not listed is built from the instructions or
    the front-phase layouts, which a kind flip never moves.
    """
    refs: Set[int] = set()
    near: Set[int] = set()
    far: Set[Tuple[int, int]] = set()
    for ins in instructions:
        for tok in _SPAN_REF_TOKEN.findall(ins.op_str):
            value = int(tok, 16) if tok[:2] in ("0x", "0X") \
                else int(tok)
            refs.add(value)
            refs.add(value + 2)
        if ins.far_call is not None:
            far.add(tuple(ins.far_call))
        if (ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")) \
                and ins.branch_target is not None:
            near.add(ins.branch_target)
    variables = ctx.variables
    strings = tuple(sorted(
        (off, entry[0]) for off, entry in variables.items()
        if entry[1] == "string"))
    return (
        ctx.prefix,
        tuple((off, variables.get(off)) for off in sorted(refs)),
        tuple((off, ctx.arrays.get(off)) for off in sorted(refs)),
        strings,
        tuple((t, ctx.params.get(t)) for t in sorted(near)),
        tuple((t, ctx.results.get(t)) for t in sorted(near)),
        tuple((t, callee_rets.get(t)) for t in sorted(near)),
        tuple((k, ctx.cross_slots.get(k)) for k in sorted(far)),
        tuple((k, ctx.cross_results.get(k)) for k in sorted(far)),
        tuple((k, ctx.cross_names.get(k)) for k in sorted(far)),
        tuple((k, ctx.cross_bytes.get((k[0] << 16) | k[1]))
              for k in sorted(far)),
        tuple((k, (ctx.far_arity or {}).get(k))
              for k in sorted(far)),
        tuple((k, ctx.far_funcs.get(k)) for k in sorted(far)),
        tuple(sorted(ctx.local_names & refs)),
        tuple(sorted(ctx.local_tables & refs)),
    )


@dataclass
class SpanConversion:
    """One span body converted by the unit renderer (see convert_span)."""
    funct: Optional[str]
    var_decls: List[Tuple[str, str, int]]
    source_ids: List[_Line]
    source_lines: List[str]
    pascal_labels: Dict[int, str]
    shapes: "_SpanShapes"
    ctx: "_SpanCtx"
    instructions: Sequence[Insn]


def conv_insns(instructions: Sequence[Insn], slots) -> Sequence[Insn]:
    """The body a failed convert_span leaves for the BASM fallback.

    A scalar function's final reload is TPC's (see convert_span),
    so it never belongs to the body - not even to the fallback's.
    """
    if slots is not None and _result_decl_text(slots, instructions) \
            in ("Word", "Boolean"):
        return instructions[:-1]
    return instructions


def _span_shapes_fast(instructions: Sequence[Insn], ctx: _SpanCtx,
                      soft_abort: bool = False
                      ) -> Optional[_SpanShapes]:
    """One span body through the fastest span driver.

    Routes through the Rust S1 slice when built (one FFI
    crossing per span, no per-row calls); the pure-Python
    driver stays for builds without the extension.
    """
    from . import _accel
    routed, shapes = _accel.try_span_shapes(instructions, ctx,
                                            soft_abort)
    if routed:
        return shapes
    return _span_shapes(instructions, ctx, soft_abort)


_DEFAULT_SPAN_SHAPES_FAST = _span_shapes_fast


def _linked_span_shapes(instructions, ctx, sub_sp):
    if (_enabled() and hasattr(_rust, "linked_span_shapes")
            and _span_shapes_fast is _DEFAULT_SPAN_SHAPES_FAST
            and type(ctx) is _SpanCtx and type(instructions) in (list, tuple)
            and all(type(ins) is Insn for ins in instructions)):
        return _rust.linked_span_shapes(instructions, ctx)
    shapes = _span_shapes_fast(instructions, ctx)
    frame_fors = _frame_fors(shapes) if shapes is not None else ()
    if frame_fors:
        # TPC may put a byte limit at the bottom, with or without padding.
        bottom = max(row[6] for row in frame_fors) + 256 * ctx.frame_ws[0]
        if not bottom - 2 <= sub_sp <= bottom:
            ctx.allow_for = False
            ctx.frame_ws[0] = 0
            shapes = _span_shapes_fast(instructions, ctx)
    if shapes is None:
        # Pool vetoed shapes as assembler; the link gates still apply.
        shapes = _span_shapes_fast(instructions, ctx, soft_abort=True)
    return shapes


def _linked_local_evidence(instructions, helper_map, starts, callee_rets,
                           paragraph, body_start, cross_bytes, sub_sp, temps):
    if (_enabled() and hasattr(_rust, "prepare_linked_locals")
            and type(instructions) in (list, tuple)
            and all(type(ins) is Insn for ins in instructions)
            and type(helper_map) is dict and type(callee_rets) is dict
            and type(starts) in (list, tuple, set, frozenset)):
        try:
            return _rust.prepare_linked_locals(
                instructions, helper_map, starts, callee_rets, paragraph,
                cross_bytes, sub_sp, temps)
        except (TypeError, OverflowError):
            pass
    return _linked_local_evidence_py(
        instructions, helper_map, starts, callee_rets, paragraph, body_start,
        cross_bytes, sub_sp, temps)


def convert_span(instructions: Sequence[Insn], slots, sub_sp: int,
                 body_start: int, body_end: int, helper_map,
                 starts, callee_rets, code_units, paragraph,
                 make_ctx: Callable[..., "_SpanCtx"],
                 crossed: Optional[Set[Tuple[int, int]]] = None,
                 allow_temps: bool = True,
                 cross_bytes: Optional[Dict[int, int]] = None,
                 cache_in: Optional[Dict] = None,
                 cache_out: Optional[Dict] = None,
                 cache_key=None
                 ) -> Union[str, SpanConversion]:
    """Convert one procedure body through the unit renderer.

    The one per-span path for physical units and (behind
    TPDECOMP_MAIN_PROCS_AS_UNITS) main-program procedures: result
    kind, frame books (temps, locals partition, string workspace,
    `for` limits), shapes with the soft-abort retry, the link-safety
    gates, and emission. `make_ctx(locals_map, frame_caps,
    body_start, body_end, slots)` builds the caller's _SpanCtx.
    `cross_bytes` feeds the callarg sweep (see
    sweep_callarg_strings) ahead of the context. Returns the
    conversion, or the census gate name that declined.
    `cache_in`/`cache_out`/`cache_key` carry the span cache
    (see _span_cache_snapshot): a hit rents the stored
    outcome, a miss stores it. Off unless the driver arms it.
    """
    fingerprint = None
    payload = None
    if cache_key is not None and (cache_in is not None
                                   or cache_out is not None):
        fingerprint = _span_cache_fingerprint(
            instructions, slots, sub_sp, starts, body_start,
            body_end, allow_temps, paragraph)
        if cache_in is not None:
            payload = cache_in.get(cache_key)
            if payload is not None \
                    and payload[0] != fingerprint:
                payload = None
            if payload is not None and payload[1] is None:
                # A pre-context decline: slots and bytes alone
                # decided it, and the fingerprint covers both.
                return payload[2]

    def cache_store(snapshot, outcome):
        if cache_out is not None and fingerprint is not None:
            cache_out[cache_key] = (fingerprint, snapshot, outcome)

    native_frame = (_enabled() and hasattr(_rust, "linked_span_frame")
                    and type(instructions) in (list, tuple)
                    and all(type(ins) is Insn for ins in instructions)
                    and type(slots) in (list, tuple)
                    and all(type(slot) is ParamSlot for slot in slots)
                    and type(code_units) is dict)
    relocation_gate = None
    if native_frame:
        frame_plan, gate = _rust.linked_span_frame(
            instructions, slots, sub_sp, body_start, body_end, set(code_units), paragraph)
        if gate is not None:
            cache_store(None, gate)
            return gate
        funct, kept, body_start, body_end, temps, array, relocation_gate = frame_plan
        if kept < len(instructions):
            instructions = instructions[:kept]
    else:
        funct = _result_decl_text(slots, instructions)
        if funct in ("Word", "Boolean"):
            # TPC appends the scalar result reload outside the statement part.
            body_end = instructions[-1].addr
            instructions = instructions[:-1]
            if not instructions:
                body_start = body_end
        temps = frame_temp_bytes(slots)
        result = _result_temp_bytes(funct, slots)
        if temps is None or result is None:
            cache_store(None, "temps")
            return "temps"
        temps += result
        array = sub_sp - temps
        if array < 0 or (array % 2 and not (funct == "Boolean" and result == 1)):
            cache_store(None, "array")
            return "array"
    snapshot = None
    if fingerprint is not None:
        # Probe before the sweeps: the snapshot reads only
        # driver-fixed ctx fields (never frame locals, which
        # derive from the fingerprinted bytes alone), so an
        # empty-locals ctx snapshots identically and a hit
        # skips every sweep, the partition, and the shapes.
        probe = make_ctx({}, {}, body_start, body_end, slots)
        probe.allow_temps = allow_temps
        probe.funct = funct
        probe.sub_sp = sub_sp
        snapshot = _span_cache_snapshot(probe, instructions,
                                        callee_rets)
        if payload is not None and payload[1] == snapshot:
            outcome = payload[2]
            if crossed is not None:
                crossed.update(outcome[-1])
            if outcome[0] == "decline":
                return outcome[1]
            (_, hit_funct, hit_decls, hit_ids, hit_lines,
             hit_labels, hit_shapes, hit_outs, _) = outcome
            probe.vrelax[:] = hit_outs[0]
            probe.vsink[:] = hit_outs[1]
            probe.i_minus[:] = hit_outs[2]
            probe.frame_ws[0] = hit_outs[3]
            probe.chain_temps[:] = hit_outs[4]
            probe.allow_for = hit_outs[5]
            return SpanConversion(
                hit_funct, list(hit_decls),
                _copy_span_lines(hit_ids), list(hit_lines),
                dict(hit_labels), _copy_span_shapes(hit_shapes),
                probe, instructions)
    var_decls, locals_map, partitioned, evidence = _linked_local_evidence(
        instructions, helper_map, starts, callee_rets, paragraph, body_start,
        cross_bytes, sub_sp, temps)
    ctx = make_ctx(locals_map, evidence[0], body_start, body_end, slots)
    ctx.allow_temps = allow_temps
    ctx.funct = funct
    ctx.sub_sp = sub_sp
    return _convert_prepared_span(
        instructions, ctx, sub_sp, crossed, native_frame, code_units, paragraph,
        relocation_gate, cache_store, snapshot, fingerprint, funct, var_decls,
        locals_map, partitioned, evidence, array, temps)


def _linked_local_evidence_py(instructions, helper_map, starts, callee_rets,
                              paragraph, body_start, cross_bytes, sub_sp, temps):
    from . import _accel
    array = sub_sp - temps
    routed, bundle = _accel.try_sweep_bundle(
        instructions, helper_map, starts, callee_rets, paragraph,
        (paragraph, body_start), cross_bytes)
    if routed:
        (word_depths, char_depths, frame_caps, file_depths,
         untyped_depths, buf_out, array_depths, arg_depths,
         op_depths) = bundle
        buf_depths, ptr_depths, block_results = buf_out
    else:
        frame_caps = sweep_frame_caps(instructions, helper_map)
        op_depths = sweep_string_op_depths(instructions, helper_map)
        file_depths = sweep_frame_files(instructions, helper_map)
        untyped_depths = sweep_frame_untyped(instructions,
                                             helper_map)
        arg_depths = sweep_callarg_strings(
            instructions, starts, callee_rets, paragraph,
            cross_bytes=cross_bytes)
        word_depths = sweep_val_word_depths(instructions,
                                            helper_map)
        char_depths = sweep_frame_chars(instructions, helper_map)
        array_depths = sweep_frame_arrays(instructions,
                                          (paragraph, body_start))
        buf_depths, ptr_depths, block_results = sweep_frame_bufs(
            instructions, helper_map)
    # A depth claimed by both file sweeps declines both
    # kinds (conflicting evidence never declares).
    clash = file_depths & untyped_depths
    file_depths -= clash
    untyped_depths -= clash
    word_depths |= block_results
    part = _partition_frame_locals(instructions, sub_sp, temps,
                                   caps=frame_caps,
                                   op_depths=op_depths,
                                   file_depths=file_depths,
                                   untyped_depths=untyped_depths,
                                   arg_depths=arg_depths,
                                   word_depths=word_depths,
                                   array_depths=array_depths,
                                   buf_depths=buf_depths,
                                   ptr_depths=ptr_depths,
                                   char_depths=char_depths)
    if part is None:
        var_decls: List[Tuple[str, str, int]] = [] if not array else [
            ("Frame", f"array[0..{array - 1}] of Byte", array)]
        locals_map: Dict[int, Tuple[str, str]] = {}
    else:
        var_decls, locals_map = part
        if not locals_map:
            # No named locals: the lone pad is the
            # historical `Frame` array, byte for byte.
            var_decls = [] if not array else [
                ("Frame", f"array[0..{array - 1}] of Byte",
                 array)]
        else:
            # Exact-fit sized strings (see the fit placement
            # in _partition_frame_locals) have no maxlen
            # site, so the sweep never named their capacity:
            # the declaration the partition pinned carries
            # it. Rows consult frame_caps for var-string
            # sizing (a sized actual at an open `var string`
            # slot needs {$V-}), so merge the pinned caps in.
            decl_types = {name: typ for name, typ, _ in var_decls}
            for depth, (name, kind) in locals_map.items():
                if kind != "string" or depth in frame_caps:
                    continue
                m = re.fullmatch(r"string\[(\d+)\]",
                                 decl_types.get(name, ""))
                if m is not None:
                    frame_caps[depth] = int(m.group(1))
    return var_decls, locals_map, part is not None, (
        frame_caps, op_depths, file_depths, untyped_depths, arg_depths,
        word_depths, array_depths, buf_depths, ptr_depths, char_depths)


def _convert_prepared_span(
    instructions, ctx, sub_sp, crossed, native_frame, code_units, paragraph,
    relocation_gate, cache_store, snapshot, fingerprint, funct, var_decls,
    locals_map, partitioned, evidence, array, temps,
):
    (frame_caps, op_depths, file_depths, untyped_depths, arg_depths,
     word_depths, array_depths, buf_depths, ptr_depths, char_depths) = evidence
    shapes = _linked_span_shapes(instructions, ctx, sub_sp)
    if shapes is None:
        cache_store(snapshot, ("decline", "shapes", ()))
        return "shapes"
    if crossed is not None:
        crossed.update(shapes.crossed)
    # A far relocation must remain an assembler instruction to
    # preserve its segment fixup. Reject any target the current
    # bundle cannot name safely. A far call into this same
    # segment keeps OMF too: no probed spelling reproduces a
    # same-segment `lcall` (`call Name` assembles near by
    # site - byte-exact for the manual-far shape, wrong for
    # a true far transfer, whose fixup a `db` would drop).
    if not native_frame:
        for ins in instructions:
            if ins.reloc and ins.far_call is None:
                relocation_gate = "reloc"
                break
            if ins.far_call is not None:
                target_segment, _ = ins.far_call
                if target_segment not in code_units or target_segment == paragraph:
                    relocation_gate = "far-call"
                    break
    if relocation_gate is not None:
        cache_store(snapshot, ("decline", relocation_gate, tuple(sorted(shapes.crossed))))
        return relocation_gate
    emitted = _emit_span(instructions, shapes, ctx)
    if emitted is None:
        cache_store(snapshot, ("decline", "emit",
                               tuple(sorted(shapes.crossed))))
        return "emit"
    source_ids, pascal_labels = emitted
    # A physical unit never splits on Error 124, so it
    # needs only the text; the identity rides the lines
    # for the pre-entry splice (see _splice_pre_entry_
    # _unit_spans), which meters them into the main
    # program's statement parts.
    source_lines = [line.text for line in source_ids]
    ws = ctx.frame_ws[0]
    if _frame_fors(shapes):
        # A `for` limit is a compiler temp at the frame bottom
        # (probes FLA/FLC in probes/py/forlocal_probe.py): the
        # declared area ends right above the deepest limit, and
        # the statement temps sit below it. Every named local
        # must survive the trimmed books, the limit must name
        # none, and the counter must stay declared.
        deepest = max(l for *_, l in _frame_fors(shapes))
        trimmed = _partition_frame_locals(
            instructions, deepest - 2, temps,
            caps=frame_caps, op_depths=op_depths,
            file_depths=file_depths, untyped_depths=untyped_depths,
            arg_depths=arg_depths,
            word_depths=word_depths, array_depths=array_depths,
            buf_depths=buf_depths, ptr_depths=ptr_depths,
            char_depths=char_depths) \
            if deepest - 2 >= temps else None
        if trimmed is None \
                or any(depth not in trimmed[1]
                       for depth in locals_map
                       if depth <= deepest - 2) \
                or any(depth > deepest - 2 for depth in locals_map
                       if re.search(r"\b%s\b" % re.escape(
                           locals_map[depth][0]),
                           "\n".join(source_lines))) \
                or any(i not in trimmed[1]
                       for _, _, _, _, i, _, _ in _frame_fors(shapes)):
            cache_store(snapshot, ("decline", "for-books",
                                   tuple(sorted(shapes.crossed))))
            return "for-books"
        var_decls = trimmed[0]
        for _, _, _, _, i, signed, _ in _frame_fors(shapes):
            if signed:
                # The past-test signedness decides the counter
                # type (`jg`/`jle`: Integer).
                name = trimmed[1][i][0]
                var_decls = [(n, "Integer" if n == name else t, w)
                             for n, t, w in var_decls]
    elif ws and array >= 256 * ws:
        # TPC allocates one 0x100-byte temp per live
        # string expression below the declared area (see
        # _string_chain_levels), so the pad only covers
        # the levels TPC does not add itself. A local the
        # trimmed books drop stays safe only when no
        # emitted statement names it - BASE asm operands
        # keep the original literal depth, which the
        # workspace then covers.
        target = array - 256 * ws
        if partitioned and locals_map:
            trimmed = _partition_frame_locals(
                instructions, sub_sp - 256 * ws, temps,
                caps=frame_caps, op_depths=op_depths,
                file_depths=file_depths,
                untyped_depths=untyped_depths,
                arg_depths=arg_depths, word_depths=word_depths,
                char_depths=char_depths)
            if trimmed is not None:
                lost = [name for depth, (name, _) in
                        locals_map.items()
                        if depth not in trimmed[1]]
                body_text = "\n".join(source_lines)
                if not any(re.search(r"\b%s\b" % re.escape(name),
                                     body_text)
                           for name in lost):
                    var_decls = trimmed[0]
        elif var_decls and var_decls[0][0] == "Frame":
            var_decls = [] if not target else [
                ("Frame", f"array[0..{target - 1}] of Byte",
                 target)]
    conversion = SpanConversion(funct, var_decls, source_ids,
                                source_lines, pascal_labels, shapes,
                                ctx, instructions)
    if fingerprint is not None:
        outs = (tuple(ctx.vrelax), tuple(ctx.vsink),
                tuple(ctx.i_minus), ctx.frame_ws[0],
                tuple(ctx.chain_temps), ctx.allow_for)
        # Copy in: the caller keeps (and rewrites) the live
        # conversion's lines, so the bag stores its own.
        cache_store(snapshot, ("ok", funct, list(var_decls),
                               _copy_span_lines(source_ids),
                               list(source_lines),
                               dict(pascal_labels),
                               _copy_span_shapes(shapes), outs,
                               tuple(sorted(shapes.crossed))))
    return conversion


def _capped_string_alias(capacity: int) -> str:
    """Named type for a `string[N]` parameter.

    Inline sized-string parameters are Error 89, so unit headers
    spell this alias (probes/py/strcapframe_probe.py, both
    toolchains). The `TSTR` prefix cannot collide with the
    offset-named `T....` pointee types: those use hex digits only.
    """
    return f"TSTR{capacity}"


def _capped_string_aliases(callee_params: Dict[int, object]
                           ) -> Dict[int, str]:
    """Capacity -> named string type for recovered parameters."""
    aliases: Dict[int, str] = {}
    for slots in callee_params.values():
        if slots is None:
            continue
        for slot in slots:
            if getattr(slot, "typename", None) == "string" \
                    and getattr(slot, "capacity", None) is not None:
                aliases[slot.capacity] = \
                    _capped_string_alias(slot.capacity)
    return aliases


_ES_WORD_LOAD_RE = re.compile(
    r"^mov (?:ax|bx|cx|dx|si|di), "
    r"(?:word ptr )?es:\[(ax|bx|cx|dx|si|di|bp)\]$")
_LES_BP_RE = re.compile(
    r"^les (ax|bx|cx|dx|si|di|bp), .*\[bp \+ (0x[0-9a-f]+|\d+)\]$")
_REG_WRITE_RE = re.compile(
    r"^(mov|lea|pop|xchg|add|adc|sub|sbb|and|or|xor|shl|shr|sar|"
    r"rol|ror|rcl|rcr|inc|dec|neg|not) "
    r"(ax|bx|cx|dx|si|di|bp|sp)\b")


def _var_word_slot_unsigned(body: Sequence[Insn],
                            slot_off: int) -> bool:
    """Whether the body reads the [bp+slot_off] var slot unsigned.

    A `les REG, [bp+slot_off]` feeding `mov r16, es:[REG]`
    plus `xor dx, dx` (probe slotread_probe.py W1) proves
    the slot unsigned: flipping its declaration to Integer
    would render the read bare and regenerate `cwd`
    instead. Each xor-fed load links backward to its
    nearest same-register les (a nearer les supersedes -
    straight-line sound, since every les clobbers its
    register); clobbers, calls and returns stop the walk
    (probe W2/I2: TPC keeps each les adjacent to its
    access), and anything unattributed taints nothing.
    `cwd`/`cdq` reads, bare moves and stores never taint:
    all spell identically under an Integer declaration.
    """
    for i, ins in enumerate(body):
        if ins.text != "xor dx, dx" or i == 0:
            continue
        load = _ES_WORD_LOAD_RE.match(body[i - 1].text)
        if load is None:
            continue
        reg = load.group(1)
        for back in range(i - 2, -1, -1):
            prev = body[back]
            if ((prev.id == X86_INS_CALL and not _has_pfx(prev.raw, b"\xf2"))
                    or prev.id == X86_INS_LCALL
                    or (prev.id == X86_INS_RET
                        and not _has_pfx(prev.raw, b"\xf2\xf3"))
                    or (prev.id == X86_INS_RETF
                        and not _has_pfx(prev.raw, b"\xf2"))
                    or prev.id == X86_INS_IRET):
                break
            if prev.id == X86_INS_LES:
                if not prev.text.startswith(f"les {reg},"):
                    continue
                found = _LES_BP_RE.match(prev.text)
                if found is not None \
                        and int(found.group(2), 0) == slot_off:
                    return True
                break
            if prev.id in (X86_INS_MUL, X86_INS_DIV, X86_INS_IMUL, X86_INS_IDIV) \
                    and reg in ("ax", "dx"):
                break
            wrote = _REG_WRITE_RE.match(prev.text)
            if wrote is not None and wrote.group(2) == reg:
                break
    return False


def _linked_entries_py(spans, init, entries, extra):
    starts = [start for start, _ in spans]
    if not starts:
        return [], {}, "no-spans"
    if starts != sorted(starts):
        return [], {}, "unsorted"
    entries = dict(entries)
    if extra:
        names = set(entries.values())
        for offset, name in sorted(extra.items()):
            if offset in starts and name not in names:
                entries[offset] = name
                names.add(name)
    if (not entries and init is None) or any(offset not in starts for offset in entries):
        return [], {}, "entries"
    return starts, entries, None


def _tiled_literal_ranges_py(spans, records):
    ranges = []
    lo = 0
    for hi, end in spans:
        cursor = lo
        for offset, size in records:
            if not lo <= offset < hi:
                continue
            if offset != cursor:
                return None
            cursor += size + 1
        if cursor != hi:
            return None
        ranges.append((lo, hi))
        lo = end
    return ranges


def reconstruct_linked_unit(
        data: bytes, paragraph: int, unit_name: str,
        dependencies: Sequence[str],
        code_units: Dict[int, Tuple[str, str]],
        unit_entries: Dict[int, Dict[int, str]],
        global_items: Sequence[Tuple[str, int, int]],
        globals_host: Optional[str] = None,
        name_prefix: Optional[Callable[[int], str]] = None,
        sigs: Optional[Dict[int, Dict[int, "Signature"]]] = None,
        skip_vars: FrozenSet[int] = frozenset(),
        interface_deps: Sequence[str] = (),
        pointer_layouts: Optional[
            Dict[int, Dict[int, Tuple[str, Optional[int]]]]] = None,
        string_caps: Optional[Dict[int, int]] = None,
        table_layouts: Optional[
            Dict[int, Tuple[int, int, str, Optional[int]]]] = None,
        record_layouts: Optional[
            Dict[int, Tuple[int, int, Tuple[Tuple[int, str, Optional[int]], ...]]]] = None,
        overlay_layouts: Optional[
            Dict[int, Tuple[int, int, str, Optional[int]]]] = None,
        file_offsets: Optional[Set[int]] = None,
        untyped_offsets: Optional[Set[int]] = None,
        buf_arrays: Optional[Dict[int, int]] = None,
        buf_pointers: Optional[Set[int]] = None,
        span_census: Optional[list] = None,
        partial: bool = False,
        cross_ifaces: Optional[Dict[Tuple[int, int],
                                    Tuple[str, str, Optional[str],
                                          int, tuple]]] = None,
        dep_paras: FrozenSet[int] = frozenset(),
        fields_range: Optional[Tuple[int, int]] = None,
        low_unit: Optional[str] = None,
        extra_entries: Optional[Dict[int, str]] = None,
        absolute_cells: Optional[Dict[int, Tuple[str, str]]] = None,
        absolute_lines: Sequence[str] = (),
        pad_base: bool = False,
        rtl_safe: bool = True,
        data_syms: Optional[Dict[int, int]] = None,
        declined_calls: Optional[Dict[int, int]] = None,
        line_tables: Optional[Dict[str, ProcLines]] = None,
        rename_map: Optional[Dict[str, str]] = None,
        slot_votes: Optional[Dict[Tuple[int, int, int], str]] = None,
        span_cache: Optional[Dict] = None,
        ) -> Optional[UnitSource]:
    """Emit a conservative Pascal unit for fully literal-backed spans.

    Every located span becomes one far procedure preceded by its
    literal run: native statements regenerate each run's records in
    first-use order, frames and far epilogues regenerate, and the
    remaining instructions stay BASM. A span opening with the
    framed StackCheck pair (`xor ax, ax` plus the far call every
    checked span agrees on) drops it and compiles under the
    ambient `{$S+}` instead (probe STACKCHECK in
    probes/py/stackcheck_probe.py: TPC generates the identical
    prologue itself); directives are transitions only, since the
    default needs no emitting. `globals_host` names the unit
    hosting the shared synthetic data record; None hosts it here
    (the pilot shape). Returns None unless every span, run, and the
    zero tail converts - otherwise the segment keeps its OMF bytes.
    With span_census given, every failing span (or segment gate)
    appends (span start or None, gate name) and conversion keeps
    going through the remaining spans, so callers can report
    progress; the return contract is unchanged. With `partial`
    every failing span additionally renders its body as BASM
    and the assembled (incomplete) unit returns instead of
    None - an audit artifact for PAS+OBJ wrappers parked on
    span coverage, never linked (unit-level gates like the
    var block, layouts, and tail stay strict).
    """
    from .reconstruct import analyse, frame_of

    failed = False
    failed_starts: Set[int] = set()

    def note_span(start: Optional[int], gate: str) -> None:
        nonlocal failed
        failed = True
        if span_census is not None:
            span_census.append((start, gate))

    mz = parse_mz(data)
    analysis: UnitAnalysis = analyse_unit(data, paragraph)
    # Extra publics are near entries that the far-call census misses.
    # Admit only real span starts.
    args = (analysis.spans, analysis.init, unit_entries.get(paragraph, {}), extra_entries)
    if (_enabled() and hasattr(_rust, "linked_entries") and type(args[2]) is dict
            and (extra_entries is None or type(extra_entries) is dict)):
        starts, entries, gate = _rust.linked_entries(*args)
    else:
        starts, entries, gate = _linked_entries_py(*args)
    if gate is not None:
        note_span(None, gate)
        return None
    host = globals_host or unit_name
    prefix = "" if host == unit_name else f"{host}."

    base = paragraph * 16
    segment = mz.image[base:base + analysis.size]
    art, split, system_seg, _, rel = analyse(data)
    if art.version != "7.0" or system_seg is None:
        note_span(None, "version")
        return None
    bounds = dict(mz.relocation_segment_ranges())
    if system_seg not in bounds:
        note_span(None, "bounds")
        return None
    helper_map = shape_offsets(mz.image[system_seg * 16:bounds[system_seg] * 16])
    relocs: Set[int] = {offset for seg, offset in mz.relocs if seg == paragraph}

    records = unit_strings(data, paragraph)
    record_text = {record.offset: record.text for record in records}
    # The runs tile the segment when records cover every inter-span
    # gap byte-for-byte; anything else (frameless code, stray data)
    # keeps the OMF path.
    record_sizes = [(record.offset, len(record.text)) for record in records]
    if _enabled() and hasattr(_rust, "tiled_literal_ranges"):
        ranges = _rust.tiled_literal_ranges(analysis.spans, record_sizes)
    else:
        ranges = _tiled_literal_ranges_py(analysis.spans, record_sizes)
    if ranges is None:
        note_span(None, "tiling")
        return None
    run_ranges = tuple(ranges)

    layouts = pointer_layouts if pointer_layouts is not None \
        else sweep_pointer_fields(data, [paragraph], list(split.body))
    if string_caps is None:
        string_caps = sweep_string_capacities(data, [paragraph],
                                              list(split.body))
    tables = table_layouts if table_layouts is not None \
        else sweep_data_tables(data, [paragraph], list(split.body))
    record_tables = record_layouts if record_layouts is not None \
        else sweep_record_tables(data, [paragraph], list(split.body),
                                 tables)
    if overlay_layouts:
        # File-I/O overlays (see sweep_overlay_tables) ride
        # the unit's tables past the sweeps: their layouts
        # resolve rows and declare through the
        # _global_record post-pass. The merge stays out of
        # the record sweep above (an overlay extent would
        # veto its own truncated host) and out of the
        # bundle's unanimous tables (their extents must
        # not scrub the overlapped scalar evidence).
        tables = {**tables, **overlay_layouts}
    low_limit = min((off for kind, off, _ in global_items
                     if kind not in ("filler", "bytes", "shbytes")),
                    default=0x52)
    # Only layouts that can declare suppress a low view
    # (same rule as the bundle path in project.py): a carved
    # base below the var block keeps its K view instead of
    # shadowing it with an undeclared name.
    absolute_tables = sweep_absolute_tables(
        data, paragraph, low_limit,
        {base for base in set(tables) | set(record_tables)
         if base >= low_limit})
    file_offs = set(file_offsets) if file_offsets is not None \
        else sweep_file_offsets(data, [paragraph], list(split.body))
    untyped_offs = set(untyped_offsets) \
        if untyped_offsets is not None \
        else sweep_untyped_offsets(data, [paragraph], list(split.body))
    # An offset claimed by both file sweeps declines both
    # kinds (conflicting evidence never declares).
    clash = file_offs & untyped_offs
    file_offs -= clash
    untyped_offs -= clash
    if buf_arrays is None or buf_pointers is None:
        swept_bufs, swept_ptrs = sweep_buf_offsets(
            data, [paragraph], list(split.body))
        if buf_arrays is None:
            buf_arrays = swept_bufs
        if buf_pointers is None:
            buf_pointers = swept_ptrs
    if (_enabled() and hasattr(_rust, "carve_linked_data")
            and all(type(layout) is dict for layout in
                    (layouts, tables, record_tables, string_caps, buf_arrays))
            and type(buf_pointers) is set):
        carved_items = _rust.carve_linked_data(
            global_items, list(layouts), tables, record_tables, string_caps,
            file_offs, untyped_offs, buf_pointers, buf_arrays)
    else:
        carved_items = _carve_string_cells(
            _carve_table_cells(_carve_pointer_cells(global_items, layouts),
                               tables, record_tables), string_caps)
        carved_items = _carve_buf_arrays(_carve_buf_pointers(
            _carve_untyped_cells(_carve_file_cells(carved_items, file_offs), untyped_offs),
            buf_pointers), buf_arrays)
    type_lines: List[str] = []
    # With fields_range set only this unit's own block's cells
    # (pointer/record declares included) belong to these lines.
    # A blockless per-owner guest declares no var section and
    # needs none of these type declarations.
    emit_types = name_prefix is None or fields_range is not None
    if (emit_types and _enabled() and hasattr(_rust, "linked_type_declarations")
            and all(type(layout) is dict for layout in (layouts, tables, record_tables))
            and all(type(layout) is dict for layout in layouts.values())):
        declared = _rust.linked_type_declarations(
            carved_items, layouts, tables, record_tables, fields_range)
        if declared is None:
            note_span(None, "layouts")
            return None
        type_lines = declared
    elif emit_types:
        emitted_type_names: Set[str] = set()
        for kind, off, size in carved_items:
            # Layout-backed pointer cells declare their
            # pointee types here (see sweep_pointer_fields);
            # a layout-less cell declares as untyped
            # `Pointer` in _global_record and needs no type
            # lines. A present-but-undeclinable layout still
            # fails closed.
            if kind != "pointer":
                continue
            if fields_range is not None and not (
                    fields_range[0] <= off
                    and off + size <= fields_range[1]):
                continue
            layout = layouts.get(off)
            if layout is None:
                continue
            got = pointer_type_decl(off, layout)
            if got is None:
                note_span(None, "layouts")
                return None
            type_lines.extend(got[1])
            emitted_type_names.add(got[0])
        for base, (count, stride, kind, _) in sorted(tables.items()):
            # A carved pointer table declares its pointee type
            # from the first pointer cell it superseded; that
            # cell no longer emits the type itself.
            if kind != "pointer" or not stride:
                continue
            if fields_range is not None and not (
                    fields_range[0] <= base
                    and base + count * stride <= fields_range[1]):
                continue
            for probe in range(base, base + count * stride, stride):
                layout = layouts.get(probe)
                if layout is None:
                    continue
                got = pointer_type_decl(probe, layout)
                if got is None:
                    note_span(None, "layouts")
                    return None
                if got[0] not in emitted_type_names:
                    type_lines.extend(got[1])
                    emitted_type_names.add(got[0])
                break
        for kind, off, size in carved_items:
            # Record cells carve with their layouts (see
            # sweep_record_tables): same dangling rule as
            # pointers above.
            if kind != "record":
                continue
            if fields_range is not None and not (
                    fields_range[0] <= off
                    and off + size <= fields_range[1]):
                continue
            record_layout = record_tables.get(off)
            got = record_type_decl(off, record_layout[2]) \
                if record_layout is not None else None
            if got is None:
                note_span(None, "layouts")
                return None
            type_lines.extend(got[1])
    # The var-carve splits the shared record into one block per
    # home (see reconstruct_bundle): this unit declares only the
    # cells inside its own byte range, while the name maps below
    # stay complete so foreign cells still resolve qualified.
    if fields_range is not None:
        lo, hi = fields_range
        block_items = [item for item in carved_items
                       if item[1] >= lo and item[1] + item[2] <= hi]
        fields_base = lo
    else:
        block_items = carved_items
        fields_base = 0x52
    if pad_base and fields_base == 0x52 and block_items:
        # No emitted source in the bundle performs a live
        # Read/Write transfer, so TPC links this block at
        # ds:0050h, not the original ds:0052h (see
        # reconstruct._visible_file_io): declare the pad
        # word the main path uses so every cell keeps its
        # measured offset. The caller makes the bundle-wide
        # call; the name maps below stay on the 0052h base.
        block_items = [("pad", 0x50, 2)] + list(block_items)
        fields_base = 0x50
    block_record = _global_record(block_items, base=fields_base,
                                  skip=skip_vars,
                                  pointer_layouts=layouts,
                                  table_layouts=tables,
                                  record_layouts=record_tables)
    if block_record is None:
        note_span(None, "record")
        return None
    fields, block_vars, block_size = block_record
    if name_prefix is not None:
        # Per-owner names: the unit's own block stays bare, a
        # foreign cell is bare when its owner is one of this
        # unit's uses and qualified otherwise (the carve only
        # assigns visible owners). The block record above is the
        # declaration; the full record below is the name map.
        if fields_range is None:
            variables = block_vars
            global_size = block_size
        else:
            full_record = _global_record(
                carved_items, base=0x52, skip=skip_vars,
                pointer_layouts=layouts, table_layouts=tables,
                record_layouts=record_tables)
            if full_record is None:
                note_span(None, "record")
                return None
            _, variables, _ = full_record
            global_size = block_size
        for off, (name, kind) in list(variables.items()):
            leader = name_prefix(off, kind)
            if leader:
                variables[off] = (leader + name, kind)
        arrays = _byte_arrays(carved_items, prefix_of=name_prefix)
        for off, entry in _byte_cell_names(
                carved_items, prefix_of=name_prefix).items():
            # Byte cells behind the condition catalog (see
            # if_cond_text): names carry the per-owner prefix.
            variables.setdefault(off, entry)
    else:
        variables = dict(block_vars)
        if fields_range is not None and any(
                not (fields_range[0] <= item[1]
                     and item[1] + item[2] <= fields_range[1])
                for item in carved_items):
            # Legacy host-lump carve: this unit declares only its
            # own block, but the original data segment is shared.
            # Foreign cells still need reference names, which
            # the host interface exposes qualified. With no
            # foreign cell the map is vacuous (its names are a
            # subset of the block's), so an all-owned carve
            # skips it instead of failing the block.
            full_record = _global_record(
                carved_items, base=0x52, skip=skip_vars,
                pointer_layouts=layouts, table_layouts=tables,
                record_layouts=record_tables)
            if full_record is None:
                note_span(None, "record")
                return None
            _, full_vars, _ = full_record
            for off, entry in full_vars.items():
                variables.setdefault(off, entry)
        global_size = block_size
        arrays = _byte_arrays(carved_items, prefix)
        for off, entry in _byte_cell_names(carved_items,
                                           elements=False).items():
            # Byte cells behind the condition catalog (see
            # if_cond_text): element names without the prefix the
            # callers add, kind "byte" no other consumer honors.
            variables.setdefault(off, entry)

    if absolute_cells:
        # Fixed DS cells outside every source block (System's
        # RandSeed): absolute views allocate no bytes, so the
        # measured offsets stay put while the code keeps names.
        variables = dict(variables)
        variables.update(absolute_cells)
    absolute_vars = sweep_absolute_vars(data, paragraph, variables)
    absolute_local = set(absolute_vars) | set(absolute_cells or ())
    unit_variables = variables
    unit_tables = tables
    if absolute_tables or absolute_vars:
        # A low base the absolute tables also claim keeps its
        # K view: no G declaration can exist below the var
        # block, so the carved layout and its name drop out
        # and the loop below installs the linked view. High
        # bases keep the carved entries (cross-unit G refs).
        unit_variables = {
            base: name for base, name in variables.items()
            if base >= low_limit or base not in absolute_tables}
        unit_tables = {
            base: layout for base, layout in tables.items()
            if base >= low_limit or base not in absolute_tables}
        for base, (count, factor) in absolute_tables.items():
            low_name = f"K{base:04X}" if low_unit is None \
                else f"{low_unit}.Low.K{base + factor:04X}"
            unit_variables.setdefault(base, (low_name, "table"))
            unit_tables.setdefault(
                base, (count, factor, "string", factor - 1))
        for off, (name, kind, _) in absolute_vars.items():
            unit_variables.setdefault(off, (name, kind))
    data_para = max(mz.reloc_targets())
    data_symbol = _segment_data_symbol(unit_variables)

    # Cross-unit recovered callees (item 5): a caller `lcall`
    # into another unit's span renders only when that callee
    # recovered a plain slot list (no static link, no hidden
    # result - both would need push forms other rows own), its
    # unit names in this unit's uses (the wrapper must link the
    # reference), and it is an observed entry of its unit. The
    # byte map encodes (seg << 16 | off) so the shared
    # call_with_args contract stays integer-keyed; the
    # same-paragraph arm precedes it there.
    cross_bytes: Dict[int, int] = {}
    cross_slots: Dict[Tuple[int, int], Tuple] = {}
    cross_names: Dict[Tuple[int, int], str] = {}
    cross_results: Dict[Tuple[int, int], str] = {}
    uses_names = set(dependencies) | set(interface_deps)
    # Dependencies flow per paragraph as well (guest and merged
    # drives pass [] as the names audit-only): the cross gate
    # reads both spellings - a para is a dependency when the
    # wrapper's uses maps name it, so recovered cross callees
    # render only where the compiled wrapper can resolve them.
    for target in dep_paras:
        if target in code_units:
            uses_names.add(code_units[target][0])
    if cross_ifaces:
        for (seg, off), rec in sorted(cross_ifaces.items()):
            if seg == paragraph or seg not in code_units \
                    or off not in unit_entries.get(seg, {}):
                continue
            if code_units[seg][0] not in uses_names:
                continue
            _, _, cross_result, argwords, callee_slots = rec
            if any(getattr(s, "is_link", False)
                   or getattr(s, "is_result", False)
                   for s in callee_slots):
                continue
            key = (seg, off)
            cross_slots[key] = tuple(callee_slots)
            cross_bytes[(seg << 16) | off] = argwords * 2
            cross_names[key] = (f"{code_units[seg][0]}."
                                + unit_entries.get(seg, {}).get(
                                    off, f"P{off:04X}"))
            if cross_result is not None:
                cross_results[key] = cross_result

    procedures: List[str] = []
    unit_crossed: Set[Tuple[int, int]] = set()
    bodies: List[Tuple[List[str], Dict[int, str]]] = []
    needs_check: List[bool] = []
    unit_iminus = False
    unit_vrelax = False
    unit_votes: List[Tuple[int, str]] = []
    span_cache_in = span_cache
    span_cache_out: Optional[Dict] = {} if span_cache is not None \
        else None
    headers: List[str] = []
    functs: List[Optional[str]] = []
    var_sections: List[List[Tuple[str, str, int]]] = []
    gplus_of: Dict[int, bool] = {}
    unit_expr_names: Optional[Dict[int, Tuple[str, str]]] = None
    # (off -> (text, kind)) expression-row names, built once
    # per unit on first span ctx (unit-invariant inputs
    # only): every span of one unit shares the build
    # instead of re-rendering all variables per span.

    def partial_fallback(procedure: str, insns: Sequence[Insn],
                         needs: bool = False,
                         slots: Optional[Tuple[ParamSlot, ...]] = None
                         ) -> None:
        # Audit BASM body for a failed span in partial mode,
        # aligned with the success-path lists. Recovered slots
        # still name the interface (the BASM addresses stack
        # offsets numerically), so cross-unit calls can render
        # against a matching declaration.
        lines = [line.text for line in _asm_block(
            list(insns), code_units, unit_entries, system_seg,
            proc_starts=frozenset(starts), own_para=paragraph)]
        procedures.append(procedure)
        headers.append(param_decl_text(slots) if slots is not None else "")
        functs.append(_result_decl_text(slots, insns)
                      if slots is not None else None)
        var_sections.append([])
        bodies.append((lines, {}))
        needs_check.append(needs)
        for start, name in entries.items():
            if name == procedure:
                failed_starts.add(start)
                break

    span_bodies: List[Tuple[str, int, int, List[Insn],
                            Optional[int], int, int, int, int,
                            int, bool]] = []
    special_shells: Dict[int, Tuple[str, List[Insn]]] = {}
    native_middles = {}
    native_calls = {} if _enabled() and hasattr(_rust, "linked_public_entries") else None
    for start, end in analysis.spans:
        procedure = entries.get(start, f"P{start:04X}")
        span_relocs = {o for o in relocs if start <= o < end}
        if _enabled() and hasattr(_rust, "decode_linked_span"):
            full, gplus, shell, shell_range, shell_middles, *metadata = _rust.decode_linked_span(
                segment[start:end], start, end, span_relocs, system_seg, data_para)
            if native_calls is not None and metadata and metadata[0]:
                native_calls[start] = metadata[0]
            if shell_middles is not None:
                native_middles[start] = shell_middles
            special = None
            if shell_range is not None:
                kind, lo, hi = shell_range
                special = kind, full[lo:hi]
        else:
            full = disassemble(segment[start:end], start, span_relocs)
            gplus = _is_gplus(full)
            # Near-model private routines have a different return opcode.
            shell = (_split_span_shell(full, start, end, system_seg)
                     or _split_span_shell(full, start, end, system_seg, near=True))
            special = None if shell is not None else (
                _split_raw_span_shell(full, start, end)
                or _split_interrupt_span_shell(full, start, end, data_para))
        gplus_of[start] = gplus
        if not full:
            note_span(start, "shell")
            if span_census is None and not partial:
                return None
            if partial:
                partial_fallback(procedure, [])
            continue
        if shell is None:
            if special is not None:
                kind, body = special
                special_shells[start] = (kind, body)
                span_bodies.append(
                    (procedure, start, end, body, None, start,
                     body[0].addr, body[-1].end, 0, 0,
                     kind == "interrupt"))
                continue
            note_span(start, "shell")
            if span_census is None and not partial:
                return None
            if partial:
                partial_fallback(procedure, full)
            continue
        check_end, sub_end, epi_start, check_off, sub_sp, ret, far = shell
        span_bodies.append((procedure, start, end, full, check_off,
                            check_end, sub_end, epi_start, sub_sp,
                            ret, far))
    offs = {off for _, _, _, _, off, _, _, _, _, _, _ in span_bodies
            if off is not None}
    check = next(iter(offs)) if len(offs) == 1 else None
    far_of = {}
    ret_of = {}
    for _, start, _, _, _, _, _, _, _, ret, far in span_bodies:
        far_of[start] = far
        ret_of[start] = ret
    # Middles, needs, and recovery triage per span: the cut
    # drops an agreed check (kept in BASM under `$S-`
    # otherwise), while `sub sp` always drops (TPC rebuilds it
    # from the declared locals). Recovery runs only where a
    # frame access or a popped byte count needs it - no
    # currently-converting span does, so their path is
    # untouched and the scan stays off the hot path.
    # {$G} is a global directive (header-adjacent only,
    # probes/py/gplusregen_probe.py GPOS), so one setting
    # must regenerate every converted shell in this unit.
    # TPC originals are unanimous; a majority decides, and a
    # span in the minority (a hand-framed assembler routine)
    # declines below instead of regenerating wrong.
    gplus_voters = [
        s for _, s, *_ in span_bodies
        if s not in special_shells or special_shells[s][0] == "interrupt"]
    unit_gplus = 2 * sum(
        1 for s in gplus_voters if gplus_of.get(s)) \
        >= len(gplus_voters) and bool(gplus_voters)
    middles: List[Tuple[str, int, int, List[Insn], bool, int, int,
                        int, int, bool]] = []
    for procedure, start, end, full, span_off, check_end, sub_end, \
            epi_start, sub_sp, ret, far in span_bodies:
        if start in special_shells:
            # Non-frame shells bypass frame/minority triage: the
            # header regenerates them outright.
            _, body = special_shells[start]
            body_start, body_end = body[0].addr, body[-1].end
            middles.append((procedure, start, end, body, False, 0,
                            0, body_start, body_end, False))
            continue
        if bool(gplus_of.get(start)) != unit_gplus:
            note_span(start, "g-mixed")
            if span_census is None and not partial:
                return None
            if partial:
                # The BASM fallback keeps the raw shell bytes,
                # so the mismatch survives verbatim.
                partial_fallback(procedure, full)
            continue
        needs = check is not None and span_off == check
        if start in native_middles:
            middle = native_middles[start][int(needs)]
            if middle is None:
                note_span(start, "empty")
                if span_census is None and not partial:
                    return None
                if partial:
                    partial_fallback(procedure, [], needs)
                continue
            indices, body_start, body_end, needs_rec = middle
            kept = [full[index] for index in indices]
            middles.append((procedure, start, end, kept, needs, sub_sp,
                            ret, body_start, body_end, needs_rec))
            continue
        if needs:
            cut = True
            needs = True
            kept = [i for i in full if sub_end <= i.addr < epi_start]
        else:
            cut = False
            needs = False
            kept = [i for i in full
                    if start + 3 <= i.addr < check_end
                    or sub_end <= i.addr < epi_start]
        if not kept:
            # Only a span that was exactly frame (plus check
            # pair when present) and epilogue may stand empty:
            # an empty procedure regenerates the whole shell
            # (probe STACKCHECK in probes/py/stackcheck_probe.py
            # for the checked form; the unchecked twin is the
            # same shell minus the pair, emitted under `$S-`).
            # Anything longer keeps the OMF path.
            if sub_end != epi_start:
                note_span(start, "empty")
                if span_census is None and not partial:
                    return None
                if partial:
                    partial_fallback(procedure, [], needs)
                continue
            body_start = body_end = sub_end
        else:
            body_start, body_end = kept[0].addr, kept[-1].end
        frame = frame_of(kept)
        middles.append((procedure, start, end, kept, needs, sub_sp,
                        ret, body_start, body_end,
                        bool(frame.params) or bool(ret)))
    caller_map: Dict[int, Tuple[List[int], List[Tuple[Tuple[str, int], ...]]]] = {}
    if any(needs_rec for _, _, _, _, _, _, _, _, _, needs_rec
           in middles):
        bodies_map = {start: full for _, start, _, full, _, _, _, _,
                      _, _, _ in span_bodies}
        streams: List[Tuple[str, List[Insn]]] = [
            ("unit", insns) for insns in bodies_map.values()]
        pre_relocs = {r for r in rel if r < mz.ip}
        streams.append(("main", _verified_code(split, pre_relocs)))
        # Callee-popped bytes for the chain walk: unit span
        # tails everywhere (raw, no decode), pre-entry span
        # tails for main-segment near calls, fingerprinted
        # System pops for far helpers. Anything else stops
        # the walk where the flow-break rule would - catalog
        # pops describe balanced forms, so a chained-position
        # variant only ever declines here, never corrupts
        # (shells derive from tails, never from pushes).
        unit_rets = _unit_ret_map(
            data, [para for para in code_units])
        pre_rets = _pre_entry_ret_map(split.pre_entry) \
            if split.pre_entry else {}
        def pops(kind: str, ins: Insn) -> Optional[int]:
            if (ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")) \
                    and ins.branch_target is not None:
                if kind == "unit":
                    return unit_rets.get((paragraph,
                                          ins.branch_target))
                return pre_rets.get(ins.branch_target)
            if ins.id == X86_INS_LCALL and ins.far_call is not None:
                seg, off = ins.far_call
                if seg == system_seg:
                    helper = helper_map.get(off)
                    return helper.pops if helper is not None \
                        else None
                return unit_rets.get((seg, off))
            return None
        from . import _accel
        routed, bridged = _accel.try_unit_caller_shapes(
            paragraph, bodies_map, ret_of, far_of, streams,
            unit_rets, pre_rets,
            {off: shape.pops for off, shape in helper_map.items()},
            system_seg)
        if routed:
            caller_map = bridged
        else:
            caller_map = _unit_caller_shapes(paragraph, bodies_map,
                                             ret_of, far_of, streams,
                                             pops)
    sig_info: Dict[int, tuple] = {}

    # Callee interfaces for caller rows: recover every
    # body's slots up front (same call as in the loop
    # below) so _SpanCtx.params names call targets
    # unit-wide. Recovery failures map to None and stay
    # out of params (an unknown interface never renders
    # arguments); argless bodies map to ().
    recovered: Dict[int, object] = {}
    body_by_start: Dict[int, Sequence[Insn]] = {}
    for _, start, _, instructions, _, _, ret, _, _, needs_rec in middles:
        body_by_start[start] = instructions
        if needs_rec:
            totals, shapes_ = caller_map.get(start, ([], []))
            got, _ = recover_params(instructions, ret, far_of[start],
                                    totals, variables, helper_map,
                                    push_shapes=shapes_)
            recovered[start] = got
        else:
            recovered[start] = ()
    if slot_votes:
        # Slot-vote adoption (see _select_kind_votes): a
        # firing vote flips a default-Word `var` slot to
        # Integer when the taint scan clears it (a body
        # that reads the slot unsigned keeps Word - the
        # read would regenerate `cwd`). Everything below
        # (headers, contexts, signatures) reads the
        # adopted slots.
        for (seg, off, slot_off), kind in sorted(slot_votes.items()):
            if seg != paragraph or kind != "Integer":
                continue
            slots = recovered.get(off)
            body = body_by_start.get(off)
            if not slots or body is None:
                continue
            if _var_word_slot_unsigned(body, slot_off):
                continue
            flipped = tuple(
                replace(slot, typename="Integer")
                if slot.offset == slot_off and slot.is_var
                and not slot.is_link and not slot.is_result
                and slot.size == 4 and slot.typename == "Word"
                else slot
                for slot in slots)
            if flipped != slots:
                recovered[off] = flipped
    callee_params = {start: slots for start, slots in recovered.items()
                     if slots is not None}
    callee_rets = {start: sum(s.size for s in slots if not s.is_result)
                   for start, slots in callee_params.items()}
    string_aliases = _capped_string_aliases(callee_params)
    declare_block_for_types = fields_range is not None \
        if name_prefix is not None else host == unit_name
    alias_type_lines: List[str] = []
    for capacity in sorted(string_aliases):
        line = f"  {string_aliases[capacity]} = string[{capacity}];"
        if declare_block_for_types:
            type_lines.append(line)
        else:
            alias_type_lines.append(line)
    callee_results: Dict[int, str] = {}
    for _, start, _, instructions, _, _, _, _, _, _ in middles:
        slots = callee_params.get(start)
        if slots is None:
            continue
        result = _result_decl_text(slots, instructions)
        if result is not None:
            callee_results[start] = result
    # Final procedure names for `offset` code references: every
    # non-init span becomes a declared procedure, so a numeric
    # same-segment immediate equal to its start spells as its
    # name. The init span has no procedure (it emits as the
    # section), so it stays out.
    code_names = {s: entries.get(s, f"P{s:04X}") for s in starts}
    if analysis.init in code_names:
        del code_names[analysis.init]
    entry_names = [entries[s] for s in sorted(entries)]
    io_check_offs = {off for off, entry in helper_map.items()
                     if getattr(entry, "name", None) == "io_check"}
    # Checked I/O exists iff an io_check call exists: TPC
    # emits one after every I/O statement under `{$I+}` and
    # none under `{$I-}`, so a raw-instruction scan decides
    # purity before any conversion runs (rows render bare
    # under the header when this stays false).
    unit_checked = any(
        ins.id == X86_INS_LCALL and ins.far_call is not None
        and ins.far_call[0] == system_seg
        and ins.far_call[1] in io_check_offs
        for _, _, _, body, _, _, _, _, _, _ in middles
        for ins in body)
    for procedure, start, end, instructions, needs, sub_sp, ret, \
            body_start, body_end, needs_rec in middles:
        if needs_rec:
            got = recovered.get(start)
            if got is None:
                note_span(start, "recover")
                if span_census is None and not partial:
                    return None
                if partial:
                    partial_fallback(procedure, instructions, needs, None)
                continue
            slots = got
        else:
            slots = ()
        if start in special_shells:
            kind, _ = special_shells[start]
            lines, gate = _special_shell_lines(
                kind, instructions, paragraph, data_para,
                data_symbol, procedure, code_names, code_units,
                unit_entries, system_seg, starts)
            if lines is None:
                note_span(start, gate)
                if span_census is None and not partial:
                    return None
                if partial:
                    partial_fallback(procedure, instructions, needs,
                                     None)
                continue
            procedures.append(procedure)
            headers.append("")
            functs.append(None)
            var_sections.append([])
            bodies.append((lines, {}))
            needs_check.append(False)
            continue
        if start == analysis.init and entry_names:
            # The init span emits as the anonymous section, so a
            # same-segment `seg` names the first entry instead of
            # the span's (never declared) procedure name; entries
            # are externally referenced, hence linked and kept.
            code_symbol = entry_names[0]
        else:
            code_symbol = procedure
        instructions = _rewrite_link_consts(
            instructions, paragraph, data_para, data_symbol,
            code_symbol, code_names)
        run = tuple(record.offset for record in records
                    if _previous_span_end(start, analysis.spans)
                    <= record.offset < start)
        def make_span_ctx(locals_map, frame_caps, body_start,
                          body_end, slots):
            nonlocal unit_expr_names
            ctx = _SpanCtx(helper_map, unit_variables,
                            "" if name_prefix is not None else prefix,
                            {off: record_text[off] for off in run}, run,
                            run_ranges, tuple(starts), unit_entries,
                            unit_entries, code_units, system_seg,
                            paragraph, body_start, body_end, sigs or {},
                            arrays, params=callee_params,
                            results=callee_results,
                            frame_locals=locals_map,
                            pointer_layouts=layouts,
                            string_caps=string_caps,
                            frame_caps=frame_caps, slots=slots,
                            local_tables=frozenset(absolute_tables),
                            local_names=frozenset(absolute_local),
                            table_layouts=unit_tables,
                            record_layouts=record_tables,
                            cross_bytes=cross_bytes,
                            cross_slots=cross_slots,
                            cross_names=cross_names,
                            cross_results=cross_results,
                            rtl_safe=rtl_safe,
                            data_syms=dict(data_syms or {}),
                            declined_calls=dict(
                                declined_calls or {}),
                            io_bare=not unit_checked)
            if unit_expr_names is None:
                unit_expr_names = {
                    off: (_var_text(ctx, off, entry), entry[1])
                    for off, entry in unit_variables.items()}
            ctx.expr_names_memo = unit_expr_names
            return ctx

        # NOTE (parked): the callarg sweep takes cross_bytes
        # (see convert_span), but threading the unit loop's
        # map here renames DIGIWARR TPD0C6B.P044B to the
        # segment symbol TPDR0C6B through an unmapped
        # entries interaction (same span, same signature,
        # callers follow via cross_names). Main procs thread
        # theirs in _scan_span_job; units stay on
        # same-paragraph calls until that interaction is
        # mapped (no census site currently needs it).
        conv = convert_span(
            instructions, slots, sub_sp, body_start, body_end,
            helper_map, starts, callee_rets, code_units, paragraph,
            make_span_ctx, crossed=unit_crossed,
            cache_in=span_cache_in, cache_out=span_cache_out,
            cache_key=(start, True))
        if not isinstance(conv, str) \
                and not _chain_temps_land(conv.ctx, sub_sp):
            # Raw asm keeps a frame level above the converted
            # chains' workspace (a tail Copy rebuilt a frame
            # level above the source's, beside the asm chain's
            # own levels).
            # Re-render with temp rows pooled as asm: the full
            # pad then reproduces the original frame exactly.
            conv = convert_span(
                instructions, slots, sub_sp, body_start, body_end,
                helper_map, starts, callee_rets, code_units, paragraph,
                make_span_ctx, crossed=unit_crossed,
                allow_temps=False,
                cache_in=span_cache_in, cache_out=span_cache_out,
                cache_key=(start, False))
        if isinstance(conv, str):
            note_span(start, conv)
            if span_census is None and not partial:
                return None
            if partial:
                partial_fallback(procedure, conv_insns(instructions, slots),
                                 needs, slots)
            continue
        funct, var_decls, source_lines, pascal_labels = (
            conv.funct, conv.var_decls, conv.source_lines,
            conv.pascal_labels)
        if rename_map:
            # Final spellings land before any relay: relayed
            # widths meter names, never placeholders.
            for row in conv.source_ids:
                for placeholder, name in rename_map.items():
                    row.text = row.text.replace(placeholder, name)
            source_lines = [row.text for row in conv.source_ids]
        if line_tables:
            table = line_tables.get(procedure) or line_tables.get(
                procedure.lower())
            if table is not None:
                # Best effort per body: a declined reflow keeps
                # the emitted lines, so recovery never regresses
                # a procedure it cannot place.
                relaid = reflow_body(conv.source_ids, table)
                if relaid is not None:
                    source_lines = relaid
                elif span_census is not None:
                    span_census.append((start, "lines"))
        procedures.append(procedure)
        headers.append(param_decl_text(slots,
                                       string_aliases=string_aliases))
        functs.append(funct)
        sig_info[start] = (procedure, headers[-1], functs[-1], slots)
        var_sections.append(var_decls)
        bodies.append((source_lines, pascal_labels))
        needs_check.append(needs)
        unit_iminus = unit_iminus or bool(conv.ctx.i_minus)
        unit_vrelax = unit_vrelax or bool(conv.ctx.vrelax)
        unit_votes.extend(conv.ctx.vsink)

    if partial:
        # A parked unit still publishes the recovered
        # interfaces of its failed spans: cross-unit callers
        # use the slot list to render arguments, while the
        # failed body itself stays BASM. Unknown interfaces
        # stay out, exactly like the success path.
        for start in sorted(failed_starts):
            if start in sig_info:
                continue
            slots = recovered.get(start)
            procedure = entries.get(start)
            if slots is None or procedure is None:
                continue
            sig_info[start] = (
                procedure, param_decl_text(slots),
                _result_decl_text(slots, body_by_start.get(start, ())),
                slots)
    if any(segment[analysis.spans[-1][1]:]):
        note_span(None, "tail")
        return None
    if failed and not partial:
        # Census mode saw failing spans: the segment keeps
        # OMF bytes, like any other failed conversion.
        return None

    # The traced init span is the unit's initialization-section
    # body, not a procedure (segments.proc_name;
    # probes/py/initsec_probe.py: TPC frames a section
    # `push bp; mov bp,sp ... leave; retf`, links its block
    # last, and the main program calls it from the startup
    # glue). Emitted as a procedure it stays unreferenced and
    # the smart linker drops it - plus whatever only it calls.
    # Strict gates keep the section byte-identical to the
    # span: last span (the section block links last), no
    # `sub sp` (a section has no local declarations to size
    # it with), parameterless plain far return, and no call
    # sites besides the main segment's startup glue. Pascal
    # labels are allowed: they declare once at implementation
    # level, where the section body already defines them.
    init_start: Optional[int] = None
    init_labels: Dict[int, str] = {}
    if not partial and analysis.init is not None \
            and starts and analysis.init == starts[-1]:
        cand = analysis.init
        shell = next((b for b in span_bodies if b[1] == cand), None)
        pos = len(starts) - 1
        ranges = mz.relocation_segment_ranges()
        main_para = ranges[0][0] if ranges else None
        called = shell is None
        for holder, off in mz.relocs:
            site = holder * 16 + off
            if site < 3 or mz.word(site) != paragraph:
                continue
            if int.from_bytes(mz.image[site - 2:site],
                              "little") != cand:
                continue
            if holder == main_para and mz.image[site - 3] == 0x9A:
                continue
            called = True
            break
        if not called and any(
                ins.branch_target == cand
                for b in span_bodies for ins in b[3]):
            called = True
        if not called and cand not in special_shells \
                and shell[8] == 0 and shell[9] == 0 \
                and shell[10] and not headers[pos] \
                and functs[pos] is None and not var_sections[pos]:
            init_start = cand
            init_labels = dict(bodies[pos][1])
            sig_info.pop(cand, None)

    declare_block = fields_range is not None \
        if name_prefix is not None else host == unit_name
    comments = comments_enabled()
    source = source_context() if comments else None
    # $G must cover the whole unit; mixed I/O uses local $I transitions.
    directives = (unit_gplus, unit_iminus and not unit_checked, unit_vrelax)
    if _enabled() and hasattr(_rust, "linked_unit_preamble"):
        lines = _rust.linked_unit_preamble(
            unit_name, source, directives, interface_deps, alias_type_lines,
            type_lines, fields, declare_block, comments)
    else:
        lines = []
        if source and source[0]:
            lines.append(f"{{ tpdecomp: reconstructed from {source[0]} "
                         f"(Turbo Pascal {source[1]}) }}")
        lines.append(f"unit {unit_name};")
        lines.extend(directive for enabled, directive in
                     zip(directives, ("{$G+}", "{$I-}", "{$V-}")) if enabled)
        lines.append("interface")
        if interface_deps:
            lines.append("uses " + ", ".join(interface_deps) + ";")
        if alias_type_lines:
            lines.append("type")
            lines.extend(alias_type_lines)
        if declare_block:
            if type_lines:
                lines.append("type")
                lines.extend(type_lines)
            if fields:
                lines.append("var")
                if comments:
                    lines.extend([
                        "  { Synthetic globals reproduce the original data-segment layout;",
                        "    names encode original ds offsets. TPC 7.0 starts",
                        "    data at ds:0052h with file I/O and ds:0050h otherwise.",
                        "    F names mark unreferenced gaps; their types are layout-only",
                        "    placeholders, not recovered declarations. }",
                    ])
                lines.extend(fields)
    near_entries = {start for start, far in far_of.items() if not far}
    if native_calls is not None:
        publics, near_fwd = _rust.linked_public_entries(
            starts, set(entries), native_calls, init_start, set(special_shells), near_entries)
    else:
        order_index = {start: pos for pos, (start, _) in enumerate(analysis.spans)}
        forward_privates = {
            ins.branch_target for _, start, _, full, *_ in span_bodies for ins in full
            if ins.id == X86_INS_CALL and not _has_pfx(ins.raw, b"\xf2")
            and ins.branch_target in order_index
            and order_index[ins.branch_target] > order_index[start]
            and ins.branch_target not in entries
        }
        publics = set(entries) | forward_privates
        # Entry 0 names the init section; it is not a callable entry.
        publics.discard(init_start)
        near_fwd = {start for start in forward_privates if start != init_start
                    and start not in special_shells and start in near_entries}
    # Near forward-called privates stay out of the interface:
    # an interface listing forces TPC far, regenerating a
    # near `ret N` tail as `retf N` (probe FWU/FWN in
    # probes/py/forward_probe.py). They forward-declare in
    # the implementation instead; far forward privates keep
    # the old interface listing (far either way).
    headings = list(zip(starts, procedures, headers, functs))
    special_kinds = {start: kind for start, (kind, _) in special_shells.items()}
    local_absolute_tables = absolute_tables if low_unit is None else {}
    if _enabled() and hasattr(_rust, "linked_unit_declarations"):
        lines.extend(_rust.linked_unit_declarations(
            headings, publics, near_fwd, special_kinds, dependencies,
            local_absolute_tables, absolute_vars, absolute_lines, init_labels))
    else:
        for start, procedure, header, funct in headings:
            if start not in publics or start in near_fwd:
                continue
            if start in special_kinds:
                lines.append(f"procedure {procedure}; {special_kinds[start]};")
            elif funct is None:
                lines.append(f"procedure {procedure}{header};")
            else:
                lines.append(f"function {procedure}{header}: {funct};")
        lines.append("implementation")
        if dependencies:
            lines.append("uses " + ", ".join(dependencies) + ";")
        if local_absolute_tables or absolute_vars or absolute_lines:
            lines.append("var")
            for base, (count, factor) in sorted(local_absolute_tables.items()):
                lines.append(
                    f"  K{base:04X}: array[0..{count - 1}] of "
                    f"string[{factor - 1}] absolute $0000:${base:04X};")
            for off, (name, _, typename) in sorted(absolute_vars.items()):
                lines.append(f"  {name}: {typename} absolute $0000:${off:04X};")
            lines.extend(absolute_lines)
        # Init labels are implementation-scoped.
        if init_labels:
            lines.extend(_label_decl(init_labels))
        for start, procedure, header, funct in headings:
            if start not in near_fwd:
                continue
            if funct is None:
                lines.append(f"procedure {procedure}{header}; forward;")
            else:
                lines.append(f"function {procedure}{header}: {funct}; forward;")
    # Stack checking is on by default: emit transitions only,
    # and no dead restore (nothing follows the last procedure).
    state = True
    span_procs = list(zip(starts, procedures))
    slots = list(zip(span_procs, bodies, needs_check,
                     headers, functs, var_sections))

    def finish_source(text):
        return UnitSource(text,
                          tuple(start for start, _ in analysis.spans),
                          tuple(procedures), global_size,
                          tuple((start, procedure, header, funct,
                                 sum(s.size for s in params
                                     if not getattr(s, "is_result", False))
                                 // 2, params)
                                for start, (procedure, header, funct, params)
                                in sorted(sig_info.items())),
                          tuple(sorted(unit_crossed)),
                          bool(absolute_vars
                               or (absolute_tables and low_unit is None)),
                          tuple(unit_votes),
                          tuple(span_cache_out.items())
                          if span_cache_out else ())

    if (_enabled() and hasattr(_rust, "finish_linked_unit")
            and (line_tables is None or type(line_tables) is dict)):
        text_slots = []
        for (start, name), (statements, labels), needs, header, funct, decls in slots:
            record = (line_tables.get(name) or line_tables.get(name.lower())) if line_tables else None
            text_slots.append((start, name, header, funct, decls, statements,
                               labels, needs, record.c if record is not None else None))
        return finish_source(_rust.finish_linked_unit(
            lines, text_slots, init_start,
            special_kinds,
            near_fwd, publics, near_entries))

    def emit_gap(pos, top):
        # Inter-procedure blanks from the tables: the next
        # header must land on its recorded C, so the gap is
        # the C distance minus the lines just laid (plus the
        # next transition when one fires). Best effort on any
        # doubt; the file tail stays the caller's (_pad).
        if not line_tables or pos + 1 >= len(slots):
            return
        (_, procedure), _, _, _, _, _ = slots[pos]
        (_, following), _, follows_needs, _, _, _ = slots[pos + 1]
        here = line_tables.get(procedure) or line_tables.get(
            procedure.lower())
        there = line_tables.get(following) or line_tables.get(
            following.lower())
        if here is None or there is None:
            return
        taken = len(lines) - top + (follows_needs != state)
        blanks = there.c - here.c - taken
        lines.extend([""] * max(0, blanks))

    for pos, ((start, procedure), (source_lines, pascal_labels),
              needs, header, funct, decls) in enumerate(slots):
        top = len(lines)
        if needs != state:
            lines.append("{$S+}" if needs else "{$S-}")
            state = needs
        if start == init_start:
            lines.append("begin")
            lines.extend(source_lines)
            lines.append("end.")
            continue
        if start in special_shells:
            kind, _ = special_shells[start]
            lines.append(f"procedure {procedure}; {kind};")
            if kind == "interrupt":
                lines.append("begin")
                lines.extend(source_lines)
                lines.append("end;")
            else:
                lines.extend(source_lines)
            emit_gap(pos, top)
            continue
        if start in near_fwd:
            # The forward above carries the header; the body
            # repeats the name only (probe FWU).
            if funct is None:
                head = f"procedure {procedure};"
            else:
                head = f"function {procedure};"
        elif funct is None:
            head = f"procedure {procedure}{header};"
        else:
            head = f"function {procedure}{header}: {funct};"
        if start in publics or not far_of.get(start, True):
            # Publics take their far model from the interface;
            # a near-model private span (near `ret` shell)
            # declares with no model word, the TPC default.
            lines.append(head)
        else:
            lines.append(head[:-1] + "; far;")
        if decls:
            # Locals TPC rebuilds from declarations (probes
            # LOC/FRM/TMP): named string buffers plus pad
            # bytes size the dropped `sub sp` exactly, while
            # the BASM body keeps addressing `[bp-N]`
            # numerically. A lone pad is the historical
            # `Frame` array, byte for byte.
            lines.append("var")
            for name, type_text, _ in decls:
                lines.append(f"  {name}: {type_text};")
        if pascal_labels:
            lines.extend(_label_decl(pascal_labels))
        lines.append("begin")
        lines.extend(source_lines)
        lines.append("end;")
        emit_gap(pos, top)
    if init_start is None:
        lines.append("end.")
    text, _, _ = reindent_plan("\n".join(lines) + "\n", 127)
    return finish_source(text)
